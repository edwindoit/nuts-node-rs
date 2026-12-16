"""Check cache rules through real loopback TLS without changing host trust."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from urllib.parse import quote,urlsplit

from harness import Node, tls_nodes
from vcr import issue, verify

DID="/internal/vdr/v2/did/"
AS="/.well-known/oauth-authorization-server"
SERVICE="/internal/auth/v2/site/request-service-access-token"

@contextmanager
def peer(remote,issuer):
    counts=Counter()
    root="did:web:"+remote.identity.removeprefix("https://").replace(":","%3A")

    class Remote(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            path=self.path
            counts[path]+=1
            n=counts[path]
            headers=[("Cache-Control","max-age=300")]
            mime="application/json"
            if path.startswith(("/iam/","/statuslist/")):
                # The actual issuer generates and signs both documents.
                doc=issuer.public(path)
                if path.startswith("/statuslist/"):
                    headers.append(("Cache-Control","NO-cache"))
            elif path.startswith(AS+"/"):
                name=path[len(AS):]
                url=remote.identity+name
                doc={"issuer":url,"token_endpoint":url+"/token","presentation_definition_endpoint":url+"/policy",
                     "did_methods_supported":["web"]}
                if name=="/wrong" and n==1:
                    doc["issuer"]=remote.identity
                if name=="/forbidden":
                    doc["token_endpoint"]="http://169.254.169.254/token"
                if name=="/cross":
                    doc["presentation_definition_endpoint"]="https://example.com/policy"
            elif path.endswith("/did.json"):
                name=path.split("/")[1]
                identity=root if name==".well-known" else root+":"+name
                doc={"id":identity,"service":[{"id":identity+"#s","type":"test","serviceEndpoint":remote.identity+"/"+str(n)}]}
                mime="Application/DID+LD+JSON; charset=utf-8"
                if name=="invalid" and n==1:
                    doc["id"]=root
                if name=="private":
                    headers.append(("Cache-Control","PrIvAtE"))
                if name=="nostore":
                    headers.append(("Cache-Control","No-StOrE"))
                if name=="old":
                    headers.append(("Age","301"))
                if name=="variant":
                    headers.append(("Vary","Cookie"))
                if name=="fresh":
                    headers=[("Cache-Control",'public, s-maxage="30"'),("Age","10")]
                if name=="limit":
                    doc["large"]="."*(1024*1024)
                if name=="concurrent":
                    time.sleep(.04)
            else:
                self.send_error(404)
                return
            body=json.dumps(doc).encode()
            self.send_response(200)
            self.send_header("Content-Type",mime)
            self.send_header("Content-Length",str(len(body)))
            for key,value in headers:
                self.send_header(key,value)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError,ConnectionResetError):
                pass

    with ThreadingHTTPServer(("127.0.0.1",remote.pub_port),Remote) as srv:
        thread=threading.Thread(target=srv.serve_forever,daemon=True)
        thread.start()
        try:
            yield root,counts
        finally:
            srv.shutdown()
            thread.join()

def check():
    user,proxy,issuer=Node("rust"),Node("rust"),Node("rust")
    with tls_nodes(user,proxy),peer(proxy,issuer) as (root,counts):
        issuer.identity=proxy.identity
        issuer.ca=proxy.ca
        with issuer.run(),user.run():
            for name in [".well-known","fresh","private","nostore","old","variant","invalid"]:
                did=root if name==".well-known" else root+":"+name
                if name=="invalid":
                    user.internal(DID+did,status=400)
                first=user.resolve(did)
                second=user.resolve(did)
                assert first["document"]["id"]==did
                expected=name in (".well-known","fresh","invalid")
                assert (first==second)==expected,name
                assert counts["/"+name+"/did.json"]==(1 if expected and name!="invalid" else 2),name
            user.internal(DID+root+":limit",status=502)
            with ThreadPoolExecutor(12) as pool:
                results=list(pool.map(lambda _:user.resolve(root+":concurrent"),range(24)))
            assert all(item==results[0] for item in results) and counts["/concurrent/did.json"]==1
            _,subject=user.create("site")
            for name,status in [("/valid",404),("/cross",400),("/forbidden",400),("/wrong",502)]:
                body={"authorization_server":proxy.identity+name,"scope":"test"}
                user.internal(SERVICE,"POST",body,status=status)
                user.internal(SERVICE,"POST",body,status=404 if name=="/wrong" else status)
                assert counts[AS+name]==(1 if name=="/valid" else 2)
            assert counts["/valid/policy?scope=test"]==2
            assert counts["/wrong/policy?scope=test"]==1

            _,doc=issuer.create("issuer")
            vc=issue(issuer,doc["id"],subject["id"])
            verify(user,"vc",vc)
            issuer.internal("/internal/vcr/v2/issuer/vc/"+quote(vc["id"],safe=""),"DELETE",status=204)
            verify(user,"vc",vc,False)
            assert counts[urlsplit(vc["credentialStatus"]["statusListCredential"]).path]==2
            print("PASS  shared DID and OAuth metadata cache, single fetch for 24 reads, no-cache revocation and endpoint validation")

        for size in (0,1):
            with user.run("--http.cache.maxbytes="+str(size)):
                did=root+":small"+str(size)
                assert user.resolve(did)!=user.resolve(did)
        print("PASS  disabled and undersized cache budgets")

if __name__=="__main__":
    check()
