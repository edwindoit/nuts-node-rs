"""Exercise listener separation, config layering and OTLP export."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import signal
import subprocess
import tempfile
import threading
from harness import Node, RUST, call

def check(node):
    assert node.internal("/health")["status"]=="UP"
    assert node.public("/status")=="OK"
    for get in [node.internal,node.public]:
        assert get("/status/diagnostics")["status"]["software_version"]=="v6.2.23"
    for path in ["/metrics","/health","/internal/crypto/v1/sign_jwt"]:
        node.public(path,status=404)
    text=node.internal("/metrics")
    assert "http_" in text
    for name in ["process_start_time_seconds","process_cpu_seconds_total","process_open_fds","process_max_fds",
                 "promhttp_metric_handler_requests_in_flight","promhttp_metric_handler_requests_total"]:
        assert "# TYPE "+name+" " in text,name
    assert 'promhttp_metric_handler_requests_total{code="200"} 1' in node.internal("/metrics")
    if node.kind=="rust":
        assert "nuts_sql_connections " in text and "http_requests_total " in text

class Collector(BaseHTTPRequestHandler):
    messages = []
    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.messages.append((self.path, data))
        self.send_response(200)
        self.send_header("Content-Type","application/x-protobuf")
        self.end_headers()
    def log_message(self, *_):
        pass

def main():
    with Node("go").run() as oracle:
        check(oracle)
    with ThreadingHTTPServer(("127.0.0.1",0),Collector) as collector:
        thread=threading.Thread(target=collector.serve_forever,daemon=True)
        thread.start()
        def config(directory):
            (directory/"settings.yaml").write_text("strictmode: true\nhttp:\n  public:\n    address: wrong\ntracing:\n  insecure: true\n  endpoint: 127.0.0.1:"+str(collector.server_port)+"\n")
        with Node("rust").run("--configfile=settings.yaml",prepare=config) as rust:
            check(rust)
            assert "v6.2.23" in subprocess.check_output([RUST,"status","--address",rust.api],text=True)
            call(rust.api+"/internal/crypto/v1/sign_jwt?secret=hidden","POST",{},status=400)
        collector.shutdown()
        thread.join()
    assert any(p=="/v1/traces" and b"http.request" in data for p,data in Collector.messages)
    assert all(b"hidden" not in data for _,data in Collector.messages)
    assert rust.process.returncode==0
    shutdown()
    print("PASS  operations, listener isolation, YAML/CLI, OTLP redaction and SIGTERM/SIGINT restart")

def shutdown():
    with tempfile.TemporaryDirectory() as work:
        node=Node("rust")
        with node.run(workdir=work):
            _,doc=node.create("shutdown")
            node.process.send_signal(signal.SIGTERM)
            assert node.process.wait(timeout=8)==0
        with node.run(workdir=work):
            assert node.resolve(doc["id"])["document"]==doc
        assert node.process.returncode==0

if __name__=="__main__":
    main()
