"""Pinned discovery shell assertions and cross-implementation directory checks."""
from contextlib import nullcontext
import json
import os
import time
from urllib.parse import urlencode
from harness import REF, Node, tls_nodes
from upstream import shell
from vcr import claims, issue, load, modify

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
            if server==client=="rust":
                report=shell("discovery",a,b)
                assert report.count("Registration found")==2 and report.count("Registration not found")==2
                assert "Authorization server URL found" in report
                print("PASS  pinned discovery/run-test.sh assertions with native services")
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

def refresh():
    a,b=Node("rust"),Node("rust")
    with tls_nodes(a,b),a.run("--discovery.server.ids="+S,prepare=service(a,6)),b.run("--discovery.client.refreshinterval=150ms",prepare=service(a,6)):
        who,_=organization(b,"refresh")
        b.internal(Q+"/"+who,"POST")
        wait_for(lambda:a.public(P)["timestamp"]>=2)
        assert len(a.internal(Q))==1
        b.internal(Q+"/"+who,"DELETE")
        assert a.internal(Q)==[]
    print("PASS  automatic discovery renewal")

if __name__=="__main__":
    for pair in [("go","rust"),("rust","go"),("rust","rust")]:
        interop(*pair)
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        interop("rust","go",postgres=True)
    rollover()
    refresh()
