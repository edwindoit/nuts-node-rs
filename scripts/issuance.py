"""Exercise the tagged public Go issuer method and Rust equivalent over TLS."""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import subprocess
import tempfile
import time
from urllib.parse import quote, urlencode
from harness import Node,tls_nodes,RUST
from vcr import B, issue, verify

GRANT="urn:ietf:params:oauth:grant-type:pre-authorized_code"
SERVICE="node-http-services-baseurl"

def provision(n):
    name,doc=n.create("site")
    n.internal("/internal/vdr/v2/subject/"+name+"/service","POST",{"type":SERVICE,"serviceEndpoint":n.identity})
    n.did=doc["id"]
    n.kid=doc["assertionMethod"][0]
    n.n2n="/n2n/identity/"+quote(n.did,safe="")
    n.identifier=n.public(n.n2n+"/.well-known/openid-credential-issuer")["credential_issuer"]
    assert n.public(n.n2n+"/.well-known/openid-credential-wallet")["credential_offer_endpoint"]==n.identifier+"/openid4vci/credential_offer"
    assert n.public(n.n2n+"/.well-known/oauth-authorization-server")["token_endpoint"]==n.identifier+"/token"
    n.public(n.n2n+"/.well-known/openid-credential-issuer","HEAD",raw=True)
    n.public(n.n2n+"/openid4vci/credential","POST",{},status=401)

def rust_offer(mode,node,workdir,cid):
    cmd=[str(RUST.parent/"examples"/"offer"),mode,cid,"--strictmode=false","--url="+node.identity,
         "--tls.truststorefile="+str(node.ca)]
    if getattr(node,"mutual",False):
        cmd.extend(identity_flags(node))
    return subprocess.check_output(cmd,cwd=workdir,text=True,timeout=30)

def sign(holder,issuer,nonce):
    claims={"iat":int(time.time()),"aud":[issuer.identifier],"nonce":nonce}
    body={"kid":holder.kid,"headers":{"typ":"openid4vci-proof+jwt"},
          "payload":base64.b64encode(json.dumps(claims).encode()).decode()}
    return holder.internal("/internal/crypto/v1/sign_jws","POST",body)

def single_use(a,b,workdir):
    vc=issue(a,a.did,b.did,status=False)
    offer=json.loads(rust_offer("json",a,workdir,vc["id"]))
    code=offer["grants"][GRANT]["pre-authorized_code"]
    def redeem(_):
        return a.public(a.n2n+"/token","POST",urlencode({"grant_type":GRANT,"pre-authorized_code":code}),
                        {"Content-Type":"application/x-www-form-urlencoded"},status=None)
    with ThreadPoolExecutor(6) as pool:
        results=list(pool.map(redeem,range(12)))
    assert results.count({"error":"invalid_grant"})==11
    token=next(r for r in results if "access_token" in r)
    assert token["token_type"]=="bearer" and token["expires_in"]==900
    def request(proof):
        return a.public(a.n2n+"/openid4vci/credential","POST",offer["credentials"][0]|{"proof":{"proof_type":"jwt","jwt":proof}},
                        {"Authorization":"Bearer "+token["access_token"]},status=None)
    stale=sign(b,a,token["c_nonce"])
    err=request(sign(a,a,token["c_nonce"]))
    assert err["error"]=="invalid_proof" and err["c_nonce"]!=token["c_nonce"]
    err=request(stale)
    assert err["error"]=="invalid_proof"
    proof=sign(b,a,err["c_nonce"])
    with ThreadPoolExecutor(6) as pool:
        results=list(pool.map(request,[proof]*12))
    assert results.count({"format":"ldp_vc","credential":vc})==1
    assert results.count({"error":"invalid_token"})==11
    print("PASS  single-use grants, wrong holder, proof rotation and concurrent replay")

def deliver(sender,receiver,directory,organization=False):
    # Same subject and purpose as e2e-tests/util.sh createAuthCredential.
    request={"type":"NutsAuthorizationCredential","issuer":sender.did,
        "credentialSubject":{"id":receiver.did,"resources":[],"purposeOfUse":"example",
        "subject":"urn:oid:2.16.840.1.113883.2.4.6.3:123456780"},"withStatusList2021Revocation":False}
    vc=issue(sender,sender.did,receiver.did,status=False) if organization else sender.internal(B+"/issuer/vc","POST",request)
    if sender.kind=="rust":
        rust_offer("send",sender,directory,vc["id"])
    else:
        sender.process.stdin.write(json.dumps({"Credential":vc,"Wallet":receiver.identifier}).encode()+b"\n")
        sender.process.stdin.flush()
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        found=receiver.internal(B+"/vc/"+quote(vc["id"],safe=""),status=None)
        if found==vc:break
        time.sleep(.025)
    else:
        raise AssertionError("OpenID4VCI delivery failed")
    verify(receiver,"vc",vc)
    assert (vc in receiver.internal(B+"/holder/site/vc"))==organization
    print("PASS ",sender.kind,"->",receiver.kind,"OpenID4VCI offer, proof and",'wallet' if organization else 'registry')

def identity_flags(node):
    return ["--tls.certfile="+str(node.ca)+".client","--tls.certkeyfile="+str(node.ca)+".key"]

def fallback(kind):
    n=Node(kind)
    with tls_nodes(n,mutual=True):
        base=n.identity
        # The Go self-probe sends raw colons. A DID containing an escaped
        # port is not decoded by Echo in that form. Use a host-only DID here.
        n.identity="https://localhost"
        with n.run(*identity_flags(n),"--tls.truststorefile="+str(n.ca)):
            for name in (["one","two"] if kind=="rust" else ["one"]):
                did=n.create(name)[1]["id"]
                path="/n2n/identity/"+quote(did,safe="")+"/.well-known/openid-credential-issuer"
                for _ in range(2):
                    assert n.public(path)["credential_issuer"]==base+"/n2n/identity/"+did
    print("PASS  local certificate identifier probe with mTLS",kind)

def references(kind):
    n=Node(kind)
    with tls_nodes(n),n.run():
        a,b=[n.create(name)[1]["id"] for name in ["a","b"]]
        def add(subject,kind,value):
            n.internal("/internal/vdr/v2/subject/"+subject+"/service","POST",{"type":kind,"serviceEndpoint":value})
        add("b","shared",n.identity)
        add("a",SERVICE,b+"/serviceEndpoint?type=shared")
        def path(did):
            return "/n2n/identity/"+quote(did,safe="")+"/.well-known/openid-credential-issuer"
        reply=n.public(path(a))
        assert reply["credential_issuer"]==n.identity+"/n2n/identity/"+a.replace("%","%25")
        if kind=="rust":
            c=n.create("c")[1]["id"]
            add("c",SERVICE,c+"/serviceEndpoint?type="+SERVICE)
            n.public(path(c),status=404)
            d=n.create("d")[1]["id"]
            add("d",SERVICE,b+"/serviceEndpoint?type=shared&type=shared")
            n.public(path(d),status=404)
    print("PASS  DID service reference",kind)

def mutual():
    a,b=Node("rust"),Node("rust")
    a.mutual=True
    with tempfile.TemporaryDirectory() as d,tls_nodes(a,b,mutual=True),a.run(*identity_flags(a),workdir=d),b.run(*identity_flags(b)):
        provision(a)
        provision(b)
        deliver(a,b,d,True)
        assert a.resolve(b.did)["document"]["id"]==b.did
    print("PASS  required mTLS on issuance and anonymous HTTPS for DID resolution")

def main():
    for kind in ("go","rust"):
        fallback(kind)
        references(kind)
    mutual()
    g,r=Node("go"),Node("rust")
    with tempfile.TemporaryDirectory() as d,tls_nodes(g,r),r.run(workdir=d),g.run(
            "--tls.certfile="+str(g.ca)+".client","--tls.certkeyfile="+str(g.ca)+".key",
            "--tls.truststorefile="+str(g.ca),issuer_driver=True):
        provision(g)
        provision(r)
        deliver(r,g,d)
        deliver(g,r,d)
        deliver(r,g,d,True)
        deliver(g,r,d,True)
    a,b=Node("rust"),Node("rust")
    with tempfile.TemporaryDirectory() as d,tls_nodes(a,b),a.run(workdir=d),b.run():
        provision(a)
        provision(b)
        single_use(a,b,d)
        deliver(a,b,d,True)

if __name__=="__main__":
    main()
