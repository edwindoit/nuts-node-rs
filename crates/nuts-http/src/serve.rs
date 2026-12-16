//! Per-listener connection and protocol budgets. Router timeouts by
//! themselves do not cover a client that never finishes sending its headers.
use axum::Router;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use std::{io::ErrorKind, net::SocketAddr, time::Duration};
use tokio::{
    net::TcpListener,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_io_timeout::TimeoutStream;
use tokio_util::sync::CancellationToken;
use tower::Service;

const MAX_CONNECTIONS: usize = 1024;
const MAX_HEADER: usize = 32 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(40);

pub(super) async fn serve(listener: TcpListener, router: Router, stop: CancellationToken) {
    accept(listener, router, stop, Duration::from_secs(10)).await
}

async fn accept(
    listener: TcpListener,
    router: Router,
    stop: CancellationToken,
    header_timeout: Duration,
) {
    let mut connections = JoinSet::new();
    let mut service = router.into_make_service_with_connect_info::<SocketAddr>();
    loop {
        let incoming = tokio::select! {
            biased;
            _=stop.cancelled()=>break,
            Some(done)=connections.join_next(), if !connections.is_empty()=>{
                if done.is_err(){tracing::error!("HTTP connection task failed");}
                continue;
            }
            next=listener.accept(), if connections.len()<MAX_CONNECTIONS=>next,
        };
        let (socket, peer) = match incoming {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionReset
                        | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                // Back off on resource exhaustion. Do not spin on a full fd table.
                tracing::warn!(kind=?e.kind(),"could not accept HTTP connection");
                tokio::select! {
                    _=stop.cancelled()=>break,
                    _=sleep(Duration::from_millis(250))=>continue,
                }
            }
        };
        let service = service
            .call(peer)
            .await
            .unwrap_or_else(|never| match never {});
        let cancel = stop.clone();
        connections.spawn(async move {
            let _ = socket.set_nodelay(true);
            let mut socket = TimeoutStream::new(socket);
            socket.set_read_timeout(Some(IO_TIMEOUT));
            socket.set_write_timeout(Some(IO_TIMEOUT));
            let io = TokioIo::new(Box::pin(socket));
            let mut builder = Builder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .max_buf_size(MAX_HEADER)
                .max_headers(80)
                .header_read_timeout(header_timeout);
            builder
                .http2()
                .timer(TokioTimer::new())
                .max_concurrent_streams(32)
                .max_header_list_size(MAX_HEADER as u32)
                .max_send_buf_size(64 * 1024)
                .keep_alive_interval(Duration::from_secs(20))
                .keep_alive_timeout(Duration::from_secs(5));
            let mut conn =
                std::pin::pin!(builder.serve_connection(io, TowerToHyperService::new(service)));
            tokio::select! {
                _=conn.as_mut()=>{},
                _=cancel.cancelled()=>{
                    conn.as_mut().graceful_shutdown();
                    let _=timeout(IO_TIMEOUT,conn).await;
                }
            }
        });
    }
    drop(listener);
    while let Some(done) = connections.join_next().await {
        if done.is_err() {
            tracing::error!("HTTP connection task failed during shutdown");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::ConnectInfo, routing::get};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    #[tokio::test]
    async fn bounds_partial_headers_and_serves_both_protocols() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }),
        );
        let stop = CancellationToken::new();
        let task = tokio::spawn(accept(
            listener,
            router,
            stop.clone(),
            Duration::from_millis(300),
        ));
        let mut partial = TcpStream::connect(addr).await.unwrap();
        partial
            .write_all(b"GET / HTTP/1.1\r\nHost: node")
            .await
            .unwrap();
        let mut buf = [0; 512];
        let count = timeout(Duration::from_secs(3), partial.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(count == 0 || buf[..count].starts_with(b"HTTP/1.1 408"));

        let mut large = TcpStream::connect(addr).await.unwrap();
        large
            .write_all(b"GET / HTTP/1.1\r\nHost: node\r\nX-Long: ")
            .await
            .unwrap();
        large.write_all(&vec![b'a'; MAX_HEADER]).await.unwrap();
        let count = timeout(Duration::from_secs(3), large.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(buf[..count].starts_with(b"HTTP/1.1 431"));
        for h2 in [false, true] {
            let builder = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2));
            let client = if h2 {
                builder.http2_prior_knowledge()
            } else {
                builder.http1_only()
            }
            .build()
            .unwrap();
            let response = client.get(format!("http://{addr}/")).send().await.unwrap();
            assert!(response.status().is_success());
            assert_eq!(response.text().await.unwrap(), "127.0.0.1");
        }
        let _idle = TcpStream::connect(addr).await.unwrap();
        stop.cancel();
        timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
    }
}
