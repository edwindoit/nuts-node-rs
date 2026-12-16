"""Differential subject, resolution, service and key tests against the tag."""
import base64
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

def main():
    go,rust=Node("go"),Node("rust")
    with tls_nodes(go,rust),go.run(),rust.run():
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
