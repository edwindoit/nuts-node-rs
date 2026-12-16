#![forbid(unsafe_code)]
use nuts_core::{Config, Outbound};
use reqwest::{Method, StatusCode};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

/// The only peers used by these tests are ephemeral loopback sockets.
async fn client(strict: bool) -> Outbound {
    let (_, cfg) = Config::load(
        vec![
            "config".to_string(),
            format!("--strictmode={strict}"),
            "--httpclient.timeout=400ms".into(),
            "--http.client.allowedinternalcidrs=10.10.0.0/16".into(),
        ],
        [],
    )
    .await
    .unwrap();
    Outbound::new(&cfg).await.unwrap()
}

#[tokio::test]
async fn filters_the_connector_dns_answers_and_canonical_addresses() {
    let client = client(true).await;
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://localhost:{}/", local.local_addr().unwrap().port());
    // The configuration grants a different private network. The connector
    // must reject localhost even though the URL alone passes syntactic checks.
    assert!(client.validate(&url).is_ok());
    assert!(client.get(&url).await.is_err());
    assert!(
        timeout(Duration::from_millis(100), local.accept())
            .await
            .is_err()
    );
    for candidate in [
        "https://2130706433/",
        "https://0x7f000001/",
        "https://[::ffff:169.254.169.254]/",
        "https://[fd00:ec2::254]/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://0/",
        "https://100.100.100.200/",
        "https://168.63.129.16/",
        "https://192.168.1.1/",
        "http://example.test/",
        "https://user@example.test/",
        "https://example.test/#other",
        "file:///tmp/unused",
    ] {
        assert!(client.validate(candidate).is_err(), "{candidate}");
    }
    assert!(client.validate("https://10.10.0.1/").is_ok());
}

async fn peer(response: &'static [u8]) -> (String, tokio::task::JoinHandle<()>) {
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", local.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut connection, _) = local.accept().await.unwrap();
        let mut buf = [0; 1024];
        let count = connection.read(&mut buf).await.unwrap();
        assert!(count > 0);
        connection.write_all(response).await.unwrap();
        if response.is_empty() {
            // Wait for the client's own request timeout to close the socket.
            while connection.read(&mut buf).await.unwrap_or_default() > 0 {}
        }
    });
    (url, server)
}

#[tokio::test]
async fn refuses_redirects_and_caps_declared_and_chunked_response_sizes() {
    let http = client(false).await;
    let (url, server) = peer(
        b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert_eq!(http.get(&url).await.unwrap().status, StatusCode::FOUND);
    server.await.unwrap();
    for response in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n4\r\n5678\r\n0\r\n\r\n",
    ] {
        let (url, server) = peer(response).await;
        let req = http.request(Method::GET, &url).unwrap();
        let err = http.send_bounded(req, 6).await.err().unwrap();
        assert_eq!(err.detail, "response exceeds limit");
        server.await.unwrap();
    }
}

#[tokio::test]
async fn closes_an_unresponsive_connection_on_deadline() {
    let http = client(false).await;
    let (url, server) = peer(b"").await;
    let request = http
        .request(Method::GET, &url)
        .unwrap()
        .timeout(Duration::from_secs(30));
    let err = timeout(Duration::from_secs(3), http.send(request))
        .await
        .unwrap()
        .err()
        .unwrap();
    assert_eq!(err.detail, "request timed out");
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}
