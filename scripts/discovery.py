"""Pinned discovery shell assertions and cross-implementation directory checks."""
from contextlib import nullcontext
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import sqlite3
import tempfile
import threading
from pathlib import Path
import json
import os
import time
from urllib.parse import quote, urlencode
from harness import REF, Node, tls_nodes
from upstream import shell
from vcr import B, claims, issue, load, modify

S = "dev:eOverdracht2023"
P = "/discovery/"+S
I = "/internal/discovery/v1"
Q = I+"/"+S
DEFINITION = REF/"e2e-tests/discovery/definitions/definition.json"

def service(a,lifetime=None):
    def prepare(directory):
        f=directory/"config/discovery/definition.json"
        f.parent.mkdir(parents=True,exist_ok=True)
        spec=json.loads(DEFINITION.read_text())
        spec["endpoint"]=a.identity+P
        if lifetime:
            spec["presentation_max_validity"]=lifetime
        f.write_text(json.dumps(spec))
    return prepare

def organization(node,name):
    subject,doc=node.create(name)
    did=doc["id"]
    load(node,subject,issue(node,did,did,status=False))
    return subject,did

def wait_for(predicate,timeout=6):
    deadline=time.monotonic()+timeout
    while not predicate():
        if time.monotonic()>=deadline:
            raise TimeoutError("discovery update timeout")
        time.sleep(0.05)

def post(node,token,status):
    return node.public(P,"POST",json.dumps(token),{"Content-Type":"application/json"},status=status)

def interop(server,client,postgres=False):
    from postgres import database
    a,b=Node(server),Node(client)
    with tls_nodes(a,b), (database() if postgres else nullcontext()) as db:
        if db and server=="go":
            db=db.replace("postgresql://","postgres://",1)
        extra=["--storage.sql.connection="+db] if db else []
        with a.run("--discovery.server.ids="+S,*extra,prepare=service(a)),b.run("--discovery.client.refreshinterval=500ms",prepare=service(a)):
            assert a.internal(I)==b.internal(I)
            assert a.public(P)=={"timestamp":0,"seed":"","entries":{}}
            a.public("/discovery/unknown",status=404)
            a.internal(Q+"/nobody",status=404)
            b.internal(P,status=404)
            b.public(Q,status=404)
            subject,doc=b.create("beta")
            path=Q+"/"+subject
            assert b.internal(path)=={"activated":False}
            b.internal(path,"POST",status=412)
            did=doc["id"]
            load(b,subject,issue(b,did,did,status=False))
            b.internal(path,"POST",{"registrationParameters":{"category":"lab"}})
            first=a.public(P)
            assert first["seed"] and first["timestamp"]==1
            vp=first["entries"]["1"]
            assert b.internal(path)=={"activated":True,"status":"active","vp":[vp]}
            assert a.public(P+"?timestamp=1") == first | {"entries":{}}
            assert b.public(P)==first
            assert claims(vp)["aud"]==[S] and claims(vp)["sub"]==did
            search={"credentialSubject.organization.name":"Care*","credentialSubject.organization.city":"*town","issuer":did}
            for node in [a,b]:
                results=node.internal(Q+"?"+urlencode(search))
                assert len(results)==1
                r=results[0]
                assert r["credential_subject_id"]==did and r["vp"]==vp and r["id"]==claims(vp)["jti"]
                assert r["fields"]=={"auth_server_url":b.identity+"/oauth2/beta"}
                assert r["registrationParameters"]=={"category":"lab","authServerURL":b.identity+"/oauth2/beta"}
                assert node.internal(Q+"?credentialSubject.organization.name=Nomatch*")==[]
            post(a,vp,400)
            post(a,modify(vp,"vp"),400)
            assert a.public(P)==first
            b.internal(path,"DELETE")
            assert b.internal(path)=={"activated":False}
            delta=a.public(P+"?timestamp=1")
            assert delta["seed"]==first["seed"] and delta["timestamp"]==2
            retraction=claims(delta["entries"]["2"])
            assert retraction["retract_jti"]==claims(vp)["jti"]
            assert "RetractedVerifiablePresentation" in retraction["vp"]["type"]
            assert a.internal(Q)==[]
            wait_for(lambda:b.internal(Q)==[])
            if server=="rust":
                post(a,vp,400)
                assert a.internal(Q)==[]
            report=shell("discovery",a,b)
            assert report.count("Registration found")==2 and report.count("Registration not found")==2
            assert "Authorization server URL found" in report
            print("PASS  pinned discovery/run-test.sh",client,"->",server)
    print("PASS  discovery server",server,"client",client,"PostgreSQL" if postgres else "SQLite")

def rollover():
    """A fresh server on the same origin has a new seed, possibly a lower clock."""
    a,b=Node("rust"),Node("rust")
    with tls_nodes(a,b),b.run("--discovery.client.refreshinterval=150ms",prepare=service(a)):
        with a.run("--discovery.server.ids="+S,prepare=service(a)):
            who,_=organization(b,"seed1")
            b.internal(Q+"/"+who,"POST")
            b.internal(Q+"/"+who,"POST")
            first=a.public(P)
            assert first["timestamp"]==2 and len(b.internal(Q))==1
        with a.run("--discovery.server.ids="+S,prepare=service(a)):
            who,did=organization(a,"seed2")
            a.internal(Q+"/"+who,"POST")
            current=a.public(P)
            assert current["timestamp"]==1 and current["seed"]!=first["seed"]
            wait_for(lambda:[r["credential_subject_id"] for r in b.internal(Q)]==[did])
    print("PASS  client resynchronizes after a server seed reset")

def isolation():
    """A stalled peer must not stop another service or hide its revocation."""
    a,b=Node("rust"),Node("rust")
    waiting,released=threading.Event(),threading.Event()
    class Stalled(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            waiting.set()
            released.wait(12)
            self.send_response(503)
            self.end_headers()
    with tls_nodes(a,b),ThreadingHTTPServer(("127.0.0.1",0),Stalled) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        def two_services(directory):
            service(a)(directory)
            spec=json.loads(DEFINITION.read_text())
            spec.update(id="aa:slow",endpoint=f"http://localhost:{server.server_port}/discovery/aa:slow")
            (directory/"config/discovery/slow.json").write_text(json.dumps(spec))
        flags=["--discovery.client.refreshinterval=100ms","--http.cache.maxbytes=0"]
        try:
            with tempfile.TemporaryDirectory() as work,a.run("--discovery.server.ids="+S,*flags,prepare=service(a)),b.run(*flags,prepare=two_services,workdir=work):
                assert waiting.wait(2)
                subject,doc=a.create("revoke")
                vc=issue(a,doc["id"],doc["id"])
                load(a,subject,vc)
                a.internal(Q+"/"+subject,"POST")
                wait_for(lambda:len(b.internal(Q))==1,3)
                original=a.public(P)["entries"]["1"]
                a.internal(B+"/issuer/vc/"+quote(vc["id"],safe=""),"DELETE",status=204)
                wait_for(lambda:not a.internal(Q) and not b.internal(Q),3)
                assert a.public(P)["entries"]=={}
                post(a,original,400)
                with sqlite3.connect(Path(work)/"data/sqlite.db") as db:
                    assert db.execute("SELECT COUNT(*) FROM discovery_presentation").fetchone()[0]==0
                assert not released.is_set()
                released.set()
        finally:
            released.set()
            server.shutdown()
            thread.join()
    print("PASS  independent polling and confirmed revocation pruning with a stalled discovery peer")

def replicated_renewal(postgres):
    """Two clients share a database and the same public subject namespace."""
    from concurrent.futures import ThreadPoolExecutor
    from postgres import database
    from subprocess import run
    a,b,c=Node("rust"),Node("rust"),Node("rust")
    started,duplicate,release=threading.Event(),threading.Event(),threading.Event()
    updates=[]
    class Gateway(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def relay(self,body=None):
            code,_,data=a.public(self.path,self.command,body,{"Content-Type":"application/json"},raw=True,status=None)
            self.send_response(code)
            self.send_header("Content-Type","application/json")
            self.end_headers()
            self.wfile.write(data)
        def do_GET(self):
            self.relay()
        def do_POST(self):
            raw=self.rfile.read(int(self.headers["Content-Length"]))
            vp=claims(json.loads(raw))
            if vp["sub"]==first and "retract_jti" not in vp:
                updates.append(vp["jti"])
                if len(updates)==2:
                    started.set()
                    release.wait(10)
                elif len(updates)>2:
                    duplicate.set()
            self.relay(raw)
    with tls_nodes(a,b,c),ThreadingHTTPServer(("127.0.0.1",0),Gateway) as server, \
            tempfile.TemporaryDirectory() as work,(database() if postgres else nullcontext()) as dsn:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        c.identity=b.identity
        flags=["--datadir="+work,"--crypto.storage=sql","--discovery.client.refreshinterval=100ms"]
        if dsn:
            flags+=["--storage.sql.connection="+dsn]
        def configure(directory):
            target=directory/"config/discovery/definition.json"
            target.parent.mkdir(parents=True,exist_ok=True)
            spec=json.loads(DEFINITION.read_text())
            spec["endpoint"]=f"http://localhost:{server.server_port}"+P
            target.write_text(json.dumps(spec))
        try:
            with a.run("--discovery.server.ids="+S,prepare=service(a)),b.run(*flags,prepare=configure),c.run(*flags,prepare=configure),ThreadPoolExecutor(2) as pool:
                one,first=organization(b,"one")
                two,second=organization(c,"two")
                b.internal(Q+"/"+one,"POST")
                assert len(updates)==1
                command="UPDATE discovery_presentation_refresh SET next_refresh=0"
                if dsn:
                    run([Path(os.environ["NUTS_TEST_PG_TOOLS"])/"psql","-X","-q",dsn,"-c",command],check=True)
                else:
                    with sqlite3.connect(Path(work)/"sqlite.db") as db:
                        db.execute(command)
                assert started.wait(3)
                # The same subject must wait for renewal to finish. A second
                # subject can register immediately on either replica.
                try:
                    other=pool.submit(c.internal,Q+"/"+two,"POST")
                    other.result(timeout=3)
                    deleting=pool.submit(b.internal,Q+"/"+one,"DELETE")
                    assert not duplicate.wait(.4)
                    assert not deleting.done()
                finally:
                    release.set()
                deleting.result(timeout=5)
                wait_for(lambda:len(b.internal(Q))==1)
                assert [v["credential_subject_id"] for v in a.internal(Q)]==[second]
                assert not b.internal(Q+"/"+one)["activated"]
                assert c.internal(Q+"/"+two)["activated"]
                assert len(updates)==2 and a.public(P)["timestamp"]==4
        finally:
            release.set()
            server.shutdown()
            thread.join()
    print("PASS  two clients, single renewal, concurrent registration and serialized retraction", "PostgreSQL" if postgres else "SQLite")

def refresh():
    a,b=Node("rust"),Node("rust")
    with tls_nodes(a,b),a.run("--discovery.server.ids="+S,prepare=service(a,6)),b.run("--discovery.client.refreshinterval=0","--discovery.client.refresh_interval=.15s",prepare=service(a,6)):
        who,_=organization(b,"refresh")
        b.internal(Q+"/"+who,"POST")
        wait_for(lambda:a.public(P)["timestamp"]>=2)
        assert len(a.internal(Q))==1
        b.internal(Q+"/"+who,"DELETE")
        assert a.internal(Q)==[]
    print("PASS  automatic discovery renewal with the legacy interval fallback")

if __name__=="__main__":
    for pair in [("go","go"),("go","rust"),("rust","go"),("rust","rust")]:
        interop(*pair)
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        interop("rust","go",postgres=True)
        interop("go","rust",postgres=True)
        replicated_renewal(True)
    rollover()
    refresh()
    isolation()
    replicated_renewal(False)
