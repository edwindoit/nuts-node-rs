"""Differential subject, resolution, service and key tests against the tag."""
import base64
from contextlib import ExitStack
import os
import json
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from urllib.parse import quote
from harness import Node,tls_nodes

BASE="/internal/vdr/v2"
SERVICE={"type":"example","serviceEndpoint":"https://example.net/"}

def subject_contract(node):
    name,doc=node.create("site-A")
    did=doc["id"]
    assert node.internal(BASE+"/subject")=={name:[did]}
    path=BASE+"/subject/"+name
    assert node.internal(path)==[did]
    assert node.resolve(did)["document"]==doc
    assert node.public("/iam/"+did.rsplit(":",1)[1]+"/did.json")==doc
    node.public("/.well-known/did.json",status=404)
    node.internal(BASE+"/subject","POST",{"subject":name},status=409)
    node.internal(BASE+"/subject","POST",{"subject":"bad:name"},status=400)
    node.internal(path+"/verificationmethod","POST",{"encryptionKey":True},status=400)
    added=node.internal(path+"/verificationmethod","POST",{"assertionKey":True})[0]
    assert added["id"] in node.resolve(did)["document"]["assertionMethod"]
    service=node.internal(path+"/service","POST",SERVICE)[0]
    assert service["id"]==did+"#F5aMwxSZL2zWhFoTpuBvoizQLU7XcNEdQQEy1RV33ut6"
    assert node.internal(path+"/service","POST",SERVICE)==[service]
    assert node.internal(path+"/service?type=example&endpointType=string")==[service]
    assert node.internal(path+"/service?type=missing") is None
    target=path+"/service/"+quote(service["id"],safe=":")
    updated=node.internal(target,"POST",{"type":"example","serviceEndpoint":{"msg":"hello"}})[0]
    assert node.internal(path+"/service?type=example&endpointType=object")==[updated]
    node.internal(path+"/service/"+quote(updated["id"],safe=":"),"DELETE",status=204)
    assert node.internal(path+"/service?type=example") is None
    return did,node.resolve(did)["document"]

def service_ids(go, rust):
    path = BASE + "/subject/clinic/service"
    for node in (go, rust):
        node.create("clinic")
    # NewIDForService marshals a map of interface{} values. Check negative
    # zero, decimal cutovers, rounding and escaped strings against the tag.
    endpoints = [
        {"n": 0}, {"n": -0.0}, {"n": 1.0}, {"n": 1.25e-6},
        {"n": 1e-7}, {"n": 1e-6}, {"n": 1e18}, {"n": 1e20}, {"n": 1e21},
        {"n": 9007199254740993}, {"n": -12500000000000000000},
        {"z": "\n\u2028\u2029<>'&♥", "nested": {"β": True, "α": None}},
        ["https://example.net", "https://b.test"],
        {"numbers": [5e-324, 1.7976931348623157e308, 0.8455124082255701]},
    ]
    for endpoint in endpoints:
        services = []
        for node in (go, rust):
            body = {"type":"probe", "serviceEndpoint":endpoint}
            entry = node.internal(path, "POST", body)[0]
            services.append((entry["id"].split("#")[-1], entry["serviceEndpoint"]))
        assert services[0] == services[1], (endpoint, services)
    for node in (go, rust):
        entry = node.internal(path, "POST", SERVICE)[0]
        fragment = entry["id"].split("#")[-1]
        node.internal(path+"/"+fragment,"DELETE",status=204)
        assert node.internal(path+"?type=example") == [entry]
        node.internal(path+"/%23"+fragment,"DELETE",status=204)
        assert node.internal(path+"?type=example") is None
    print("PASS  14 pinned numeric, nested and escaped service IDs and URI fragment matching")

def interop(postgres):
    from postgres import database_flags
    go,rust=Node("go"),Node("rust")
    with ExitStack() as stack:
        stack.enter_context(tls_nodes(go,rust))
        for node in (go,rust):
            stack.enter_context(node.run(*database_flags(stack,node,postgres)))
        left,ldoc=subject_contract(go)
        right,rdoc=subject_contract(rust)
        assert rust.resolve(left)["document"]==ldoc
        assert go.resolve(right)["document"]==rdoc
        jwk=ldoc["verificationMethod"][0]["publicKeyJwk"]
        encoded=base64.urlsafe_b64encode(json.dumps(jwk,separators=(",",":")).encode()).decode().rstrip("=")
        for did in ["did:jwk:"+encoded,
                    "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
                    "did:key:z6LSeu9HkTHSfLLeUs2nnzUSNedgDUevfNQgQjQC23ZCit6F",
                    "did:key:zDnaeucDGfhXHoJVqot3p21RuupNJ2fZrs8Lb1GV83VnSo2jR",
                    "did:key:z82Lm1MpAkeJcix9K8TMiLd5NMAhnwkjjCBeWHXyu3U4oT2MVJJKXkcVBgjGhnLBn2Kaau9"]:
            assert go.resolve(did)==rust.resolve(did),did
        for node,did in [(go,left),(rust,right)]:
            node.internal(BASE+"/subject/site-A","DELETE",status=204)
            node.internal(BASE+"/did/"+did,status=409)
            node.public("/iam/"+did.rsplit(":",1)[1]+"/did.json",status=404)
        print("PASS  Go <-> Rust did:web over HTTPS, did:jwk, did:key and vdr/v2 lifecycle")
        service_ids(go, rust)
    print("PASS  bidirectional VDR", "PostgreSQL" if postgres else "SQLite")

def root_document(host,peer):
    """Neither node creates a root DID through the tenant API. Build a root
    fixture from a node-generated identity in a disposable, offline database.
    Keep the real signing key and all of the corresponding SQL relationships."""
    from contextlib import closing
    from pathlib import Path
    import sqlite3
    from vcr import issue,verify

    a,b=Node(host),Node(peer)
    with TemporaryDirectory() as work,tls_nodes(a,b):
        with a.run(workdir=work):
            _,tenant=a.create("root-web")
            a.public("/.well-known/did.json",status=404)
        old=tenant["id"]
        root=old.split(":iam:")[0]
        expected=json.loads(json.dumps(tenant).replace(old,root))
        with closing(sqlite3.connect(Path(work)/"data/sqlite.db")) as db,db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            db.execute("PRAGMA defer_foreign_keys=ON")
            for table,field in [
                ("did","id"),("did_document_version","did"),("did_document_version","raw"),
                ("did_verification_method","id"),("did_verification_method","data"),
                ("did_document_to_verification_method","verification_method_id"),
                ("key_reference","kid"),
            ]:
                db.execute(f"UPDATE {table} SET {field}=replace({field},?,?)",(old,root))
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
        with a.run(workdir=work),b.run():
            assert a.public("/.well-known/did.json")==expected
            a.public("/iam/"+old.rsplit(":",1)[1]+"/did.json",status=404)
            assert b.resolve(root)["document"]==expected
            holder=b.create("holder")[1]["id"]
            verify(b,"vc",issue(a,root,holder,"jwt_vc",False))
            a.internal(BASE+"/subject/root-web","DELETE",status=204)
            a.public("/.well-known/did.json",status=404)
    print("PASS  root did:web hosting, resolution, signed credential and deactivation",host,"->",peer)

def main():
    root_document("go","rust")
    root_document("rust","go")
    interop(False)
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        interop(True)
    node=Node("rust")
    with TemporaryDirectory() as workdir:
        with node.run("--crypto.storage=sql",workdir=workdir):
            def attempt(_):
                return node.internal(BASE+"/subject","POST",{"subject":"parallel"},status=None,raw=True)[0]
            with ThreadPoolExecutor(8) as pool:
                results=list(pool.map(attempt,range(16)))
            assert sorted(results)==[200]+[409]*15,results
            did=node.internal(BASE+"/subject/parallel")[0]
            doc=node.resolve(did)["document"]
        with node.run("--crypto.storage=sql",workdir=workdir):
            assert node.resolve(did)["document"]==doc
            kid=doc["assertionMethod"][0]
            token=node.internal("/internal/crypto/v1/sign_jwt","POST",{"kid":kid,"claims":{"iss":did}})
            assert token.count(".")==2
        print("PASS  16-way create race and encrypted SQL key restart")

if __name__=="__main__":
    main()
