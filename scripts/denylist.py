"""Verify TLS and X.509 rejection using the signed Go denylist format."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import subprocess
import threading
from urllib.parse import quote
from discovery import wait_for
from harness import REF,TOOLS,Node,tls_nodes
from vcr import verify

FIXTURES=REF/"e2e-tests/oauth-flow/didx509/certs"

@contextmanager
def serve(files,forged=False):
    proof=json.loads(subprocess.check_output([TOOLS/"sign-denylist",*files]))
    body=proof["signed"].encode()
    if forged:
        body=subprocess.check_output([TOOLS/"sign-denylist"])
        body=json.loads(body)["signed"].encode()
    seen=threading.Event()
    class List(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            assert self.path=="/updates"
            self.send_response(200)
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            seen.set()
    with ThreadingHTTPServer(("127.0.0.1",0),List) as server:
        t=threading.Thread(target=server.serve_forever,daemon=True)
        t.start()
        try:
            yield {"NUTS_PKI_DENYLIST_URL":f"http://127.0.0.1:{server.server_port}/updates",
                   "NUTS_PKI_DENYLIST_TRUSTEDSIGNER":proof["trusted"]},seen
        finally:
            server.shutdown()
            t.join()

def check(kind,mode):
    a,b=Node(kind),Node("rust")
    with tls_nodes(a,b),b.run():
        _,doc=b.create("vendor")
        vc=subprocess.check_output([TOOLS/"x509-vc",FIXTURES,doc["id"]],text=True).strip()
        paths={"issuer":[FIXTURES/"nodeA.pem"],"tls":[str(b.ca)+".server"],"forged":[],"allowed":[]}
        with serve(paths[mode],mode=="forged") as (environment,seen),a.run("--pki.softfail=false",environment=environment):
            assert seen.wait(4)
            if mode!="forged":
                wait_for(lambda:a.internal("/health")["status"]=="UP")
            else:
                assert a.internal("/health")["status"]=="UNKNOWN"
            verify(a,"vc",vc,mode in ("tls","allowed"))
            if kind=="rust":
                if mode in ("tls","forged"):
                    url="/internal/vdr/v2/did/"+quote(doc["id"],safe="%:")
                    response=a.internal(url,status=None)
                    assert "document" not in response and response["status"]>=400
                else:
                    assert a.resolve(doc["id"])["document"]==doc
    print("PASS  signed denylist",kind,mode)

if __name__=="__main__":
    for kind in ("go","rust"):
        for mode in ("allowed","issuer"):
            check(kind,mode)
    for mode in ("tls","forged"):
        check("rust",mode)
