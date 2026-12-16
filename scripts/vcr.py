"""HTTPS interop for both proof formats and signed StatusList2021 credentials."""
import base64
from contextlib import ExitStack
import os
import copy
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from urllib.parse import quote, urlencode, urlsplit
from harness import Node,tls_nodes

B="/internal/vcr/v2"
KIND="NutsOrganizationCredential"
ORG={"name":"Caresoft B.V.","city":"Caretown"}

def decode64(s):
    return base64.urlsafe_b64decode(s + "="*(-len(s)%4))

def claims(jwt):
    return json.loads(decode64(jwt.split(".")[1]))

def template(issuer,holder,fmt="ldp_vc",status=True):
    return {"issuer":issuer,"type":KIND,"format":fmt,
            "credentialSubject":{"id":holder,"organization":ORG},
            "withStatusList2021Revocation":status}

def issue(node,issuer,holder,fmt="ldp_vc",status=True):
    return node.internal(B+"/issuer/vc","POST",template(issuer,holder,fmt,status))

def load(node,subject,vc,status=204):
    node.internal(B+"/holder/"+subject+"/vc","POST",json.dumps(vc),{"Content-Type":"application/json"},status=status)

def modify(raw,member):
    if isinstance(raw,str):
        h,p,s=raw.split(".")
        forged=json.loads(decode64(p))
        forged["jti"]=forged["jti"]+"x"
        return ".".join([h,base64.urlsafe_b64encode(json.dumps(forged).encode()).decode().rstrip("="),s])
    forged=copy.deepcopy(raw)
    if member=="vp":
        forged["proof"]["challenge"]="different"
    else:
        forged["credentialSubject"]["organization"]["name"]="Other"
    return forged

def verify(node,member,raw,valid=True):
    field={"vc":"verifiableCredential","vp":"verifiablePresentation"}[member]
    res=node.internal(B+"/verifier/"+member,"POST",{field:raw})
    assert res["validity"] is valid,(node.kind,member,res.get("message"))
    return res

def exchange(a,b,issuer,holder,name,fmt):
    vc=issue(a,issuer,holder,fmt)
    jwt=isinstance(vc,str)
    doc=claims(vc)["vc"] if jwt else vc
    cid=claims(vc)["jti"] if jwt else vc["id"]
    assert doc["type"]==[KIND,"VerifiableCredential"]
    # jsonld.AddContext in the tag materializes a Go map, with variable order.
    expected={"https://www.w3.org/2018/credentials/v1","https://nuts.nl/credentials/v1","https://w3id.org/vc/status-list/2021/v1"}
    if not jwt: expected.add("https://w3c-ccg.github.io/lds-jws2020/contexts/lds-jws2020-v1.json")
    assert set(doc["@context"])==expected and len(doc["@context"])==len(expected)
    if a.kind=="rust": assert doc["@context"][0]=="https://www.w3.org/2018/credentials/v1"
    status=doc["credentialStatus"][0] if jwt else doc["credentialStatus"]
    verify(b,"vc",vc)
    verify(b,"vc",modify(vc,"vc"),False)
    if b.kind=="rust" and not jwt:
        forged=copy.deepcopy(vc)
        forged["credentialSubject"]["https://example.org/role"]=[]
        verify(b,"vc",forged,False)
    load(b,name,vc)
    load(b,name,vc)
    path=B+"/holder/"+name+"/vc"
    assert b.internal(path)==[vc]
    # Private wallet copies and issuer copies are separate from the registry.
    assert b.internal("/status/diagnostics")["vcr"]["credential_count"]==0
    assert a.internal("/status/diagnostics")["vcr"]["credential_count"]==0
    assert b.internal(path+"/search")=={"verifiableCredentials":[{"verifiableCredential":vc}]}
    for vp_format in (["jwt_vp"] if jwt else ["ldp_vp","jwt_vp"]):
        vp=b.internal(B+"/holder/vp","POST",{"verifiableCredentials":[vc],"challenge":"nonce","domain":"example.org","format":vp_format})
        assert verify(a,"vp",vp)["credentials"]==[vc]
        verify(a,"vp",modify(vp,"vp"),False)
    assert a.internal(B+"/verifier/"+KIND+"/trusted")==[issuer]
    search=B+"/issuer/vc/search?"+urlencode({"issuer":issuer,"credentialType":KIND,"subject":holder})
    by_id=quote(cid,safe="")
    assert vc in [r["verifiableCredential"] for r in a.internal(search)["verifiableCredentials"]]
    a.internal(B+"/issuer/vc/"+by_id,"DELETE",status=204)
    a.internal(B+"/issuer/vc/"+by_id,"DELETE",status=409)
    verify(a,"vc",vc,False)
    listed=a.public(urlsplit(status["statusListCredential"]).path)
    verify(b,"vc",listed)
    subject=listed["credentialSubject"]
    if isinstance(subject,list): subject=subject[0]
    bits=gzip.decompress(decode64(subject["encodedList"]))
    idx=int(status["statusListIndex"])
    assert len(bits)==16384 and bits[idx//8] & (0x80>>(idx%8))
    assert any(r.get("revocation",{}).get("subject")==cid for r in a.internal(search)["verifiableCredentials"])
    b.internal(path+"/"+quote(cid,safe=":"),"DELETE",status=204)
    assert b.internal(path)==[]
    print("PASS ",a.kind,"->",b.kind,fmt,"issuance, wallet, VP, signature failures and revocation")

def revocation_views(node):
    name,doc=node.create("revocation-views")
    did=doc["id"]
    held=B+"/holder/"+name+"/vc"
    issued=B+"/issuer/vc/search?"+urlencode({"issuer":did,"credentialType":KIND,"subject":did})
    def find(path,vc):
        records=node.internal(path)["verifiableCredentials"]
        return next(v for v in records if v["verifiableCredential"]==vc)
    for fmt in ("ldp_vc","jwt_vc"):
        vc=issue(node,did,did,fmt)
        cid=claims(vc)["jti"] if isinstance(vc,str) else vc["id"]
        load(node,name,vc)
        assert "revocation" not in find(issued,vc)
        assert "revocation" not in find(held+"/search",vc)
        vp=node.internal(B+"/holder/vp","POST",{"verifiableCredentials":[vc],"challenge":"binding","domain":"example.org",
                                              "format":fmt.replace("_vc","_vp")})
        def check(**extra):
            return node.internal(B+"/verifier/vp","POST",{"verifiablePresentation":vp,**extra})
        assert check()["validity"] and check(verifyCredentials=False)["credentials"]==[vc]
        assert not check(validAt="2000-01-01T00:00:00Z")["validity"]
        node.internal(B+"/issuer/vc/"+quote(cid,safe=""),"DELETE",status=204)
        assert not check()["validity"] and check(verifyCredentials=False)["validity"]
        assert node.internal(held)==[]
        rev=find(issued,vc)["revocation"]
        assert datetime.fromisoformat(rev.pop("date").replace("Z","+00:00")).timestamp()==0
        assert rev=={"subject":cid,"issuer":did,"reason":"revocation"}
        assert find(held+"/search",vc)["revocation"]=={"subject":cid,"issuer":did,"date":"0001-01-01T00:00:00Z"}
    print("PASS ",node.kind,"issuer and wallet revocation views, proof-only and validAt checks")

def local(node):
    revocation_views(node)
    name,doc=node.create("status-test")
    did=doc["id"]
    bad=template(did,did)
    bad.pop("withStatusList2021Revocation")
    node.internal(B+"/issuer/vc","POST",bad,status=400)
    with ThreadPoolExecutor(8) as pool:
        creds=list(pool.map(lambda _:issue(node,did,did,"jwt_vc"),range(12)))
    assert sorted(int(claims(v)["vc"]["credentialStatus"][0]["statusListIndex"]) for v in creds)==list(range(12))
    item=creds[0]
    load(node,name,item)
    url=B+"/issuer/vc/"+quote(claims(item)["jti"],safe="")
    with ThreadPoolExecutor(8) as pool:
        results=list(pool.map(lambda _:node.internal(url,"DELETE",status=None,raw=True)[0],range(12)))
    assert results.count(204)==1 and results.count(409)==11
    assert node.internal(B+"/holder/"+name+"/vc")==[]
    load(node,name,item,400)
    trust=B+"/verifier/trust"
    change={"issuer":did,"credentialType":KIND}
    node.internal(trust,"DELETE",change,status=204)
    assert did not in node.internal(B+"/verifier/"+KIND+"/trusted")
    node.internal(trust,"POST",change,status=204)
    assert did in node.internal(B+"/verifier/"+KIND+"/trusted")
    print("PASS  status allocation race, wallet filtering and trust management")

def interop(postgres):
    from postgres import database_flags
    g,r=Node("go"),Node("rust")
    with ExitStack() as stack:
        stack.enter_context(tls_nodes(g,r))
        for node in (g,r):
            stack.enter_context(node.run(*database_flags(stack,node,postgres)))
        gd=g.create("go")[1]["id"]
        rd=r.create("rust")[1]["id"]
        for a,b,i,h in [(g,r,gd,rd),(r,g,rd,gd)]:
            for fmt in ("ldp_vc","jwt_vc"):
                exchange(a,b,i,h,b.kind,fmt)
        revocation_views(g)
        local(r)
    print("PASS  bidirectional VCR", "PostgreSQL" if postgres else "SQLite")

if __name__=="__main__":
    interop(False)
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        interop(True)
