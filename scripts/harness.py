"""Black-box process harness. Only the pinned Go reference and Rust binary."""
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time
from urllib.parse import quote, urlsplit

TOOLS = Path(os.getenv("NUTS_TOOLS","/tmp/nuts-tools"))
ROOT = Path(__file__).resolve().parents[1]
GO = Path(os.getenv("ORACLE", "/tmp/nuts-tools/nuts"))
RUST = Path(os.getenv("RUST_NODE", Path(os.getenv("CARGO_TARGET_DIR", ROOT/"target"))/"debug"/"nuts-node"))
REF = Path(os.getenv("REF", "/tmp/nuts-node-v6.2.23"))

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def call(url, method="GET", body=None, headers=None, status=200, raw=False, timeout=15):
    u = urlsplit(url)
    assert u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1")
    con = http.client.HTTPConnection("127.0.0.1", u.port, timeout=timeout)
    h = {"Accept":"application/json", **(headers or {})}
    if body is not None and not isinstance(body, (str, bytes)):
        body = json.dumps(body, separators=(",",":"))
        h.setdefault("Content-Type","application/json")
    try:
        con.request(method, u.path + ("?" + u.query if u.query else ""), body, h)
        res = con.getresponse()
        payload = res.read()
        if status is not None and res.status != status:
            raise AssertionError(f"{method} {u.path}: wanted {status}, got {res.status}, {payload[:480]!r}")
        if raw:
            return res.status, dict(res.getheaders()), payload
        if not payload:
            return None
        if "json" in res.getheader("Content-Type", ""):
            return json.loads(payload)
        return payload.decode("utf8")
    finally:
        con.close()

class Node:
    def __init__(self, kind, public=None, internal=None):
        self.kind = kind
        self.binary = GO if kind=="go" else RUST
        self.pub_port = public or port()
        self.api_port = internal or port()
        self.pub = f"http://localhost:{self.pub_port}"
        self.api = f"http://localhost:{self.api_port}"
        self.identity = self.pub
        self.ca = None
    @contextmanager
    def run(self, *extra, prepare=None, workdir=None, issuer_driver=False, environment=None, discard_log=False):
        with tempfile.TemporaryDirectory(prefix=f"nuts-{self.kind}-") as tmp:
            directory = Path(workdir or tmp)
            if prepare:
                prepare(directory)
            binary=TOOLS/"nuts-offer-driver" if issuer_driver else self.binary
            args = [str(binary),"server","--strictmode=false","--didmethods=web",
                    "--url="+self.identity, "--http.internal.address=127.0.0.1:"+str(self.api_port),
                    "--http.public.address=127.0.0.1:"+str(self.pub_port),
                    "--http.log=nothing", "--verbosity=warn", "--auth.authorizationendpoint.enabled=true"]
            if self.kind=="go":
                args.extend(["--auth.contractvalidators=dummy","--auth.irma.autoupdateschemas=false"])
            if self.ca and self.kind=="rust":
                args.append("--tls.truststorefile="+str(self.ca))
            args.extend(extra)
            env = {k:v for k,v in os.environ.items() if not k.startswith("NUTS_")}
            env["NUTS_PKI_DENYLIST_URL"] = ""
            env.update(environment or {})
            if self.ca:
                env["NUTS_INTEROP_CA"]=str(self.ca)
            with (directory/"process.log").open("wb") as log:
                self.started = time.perf_counter_ns()
                sink = subprocess.DEVNULL if discard_log else log
                self.process = subprocess.Popen(args, cwd=directory, env=env, stdout=sink, stderr=sink,
                                                stdin=subprocess.PIPE if issuer_driver else subprocess.DEVNULL)
                try:
                    deadline = time.monotonic()+15
                    while time.monotonic()<deadline:
                        if self.process.poll() is not None:
                            raise RuntimeError(f"{self.kind} startup failed: "+ (directory/"process.log").read_text()[-1600:])
                        try:
                            if call(self.api+"/status",timeout=0.25)=="OK":
                                break
                        except (OSError,http.client.HTTPException):
                            time.sleep(.002)
                    else:
                        raise TimeoutError("node startup timed out")
                    self.start_ms = (time.perf_counter_ns()-self.started)/1e6
                    yield self
                finally:
                    if self.process.stdin:
                        self.process.stdin.close()
                    if self.process.poll() is None:
                        self.process.send_signal(signal.SIGINT)
                        try:
                            self.process.wait(timeout=8)
                        except subprocess.TimeoutExpired:
                            self.process.kill()
                            self.process.wait()
                            raise
    def internal(self, path, *args, **kwargs):
        return call(self.api+path,*args,**kwargs)
    def public(self, path, *args, **kwargs):
        return call(self.pub+path,*args,**kwargs)
    def create(self, name=None):
        result = self.internal("/internal/vdr/v2/subject","POST",{"subject":name} if name else None)
        assert result["documents"][0]["@context"][0]=="https://www.w3.org/ns/did/v1"
        return result["subject"], result["documents"][0]
    def resolve(self, did):
        return self.internal("/internal/vdr/v2/did/"+quote(did,safe="%:"))

@contextmanager
def tls_nodes(*nodes,mutual=False):
    """Expose just these test nodes behind an isolated HTTPS reverse proxy."""
    with tempfile.TemporaryDirectory(prefix="nuts-tls-") as tmp:
        ca = Path(tmp)/"ca.pem"
        environment={**os.environ,"NUTS_TEST_MTLS":"1" if mutual else "0"}
        with subprocess.Popen([TOOLS/"tlsproxy",ca,*[str(n.pub_port) for n in nodes]],stdout=subprocess.PIPE,
                              text=True,env=environment) as proxy:
            try:
                ports=json.loads(proxy.stdout.readline())
                for n,p in zip(nodes,ports,strict=True):
                    n.ca=ca
                    n.identity=f"https://localhost:{p}"
                    if n.kind=="go":
                        n.binary=TOOLS/"nuts-local-ca"
                yield nodes
            finally:
                proxy.terminate()
                proxy.wait(timeout=5)
