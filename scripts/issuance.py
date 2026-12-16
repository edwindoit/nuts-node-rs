"""Exercise the tagged public Go issuer method and Rust equivalent over TLS."""
import base64
from contextlib import ExitStack
import os
import re
import shlex
from concurrent.futures import ThreadPoolExecutor
import json
import subprocess
import tempfile
import time
from urllib.parse import quote, urlencode
from harness import Node,tls_nodes,RUST,REF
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
    cmd=[os.getenv("NUTS_TEST_OFFER",str(RUST.parent/"examples"/"offer")),mode,cid,"--strictmode=false","--url="+node.identity,
         "--tls.truststorefile="+str(node.ca)]
    cmd.extend(getattr(node,"storage_args",[]))
    if getattr(node,"mutual",False):
        cmd.extend(identity_flags(node))
    return subprocess.check_output(cmd,cwd=workdir,text=True,timeout=30)

def sign(holder,issuer,nonce,**updates):
    claims={"iat":int(time.time()),"aud":[issuer.identifier],"nonce":nonce,**updates}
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
    def request(proof,extra=None):
        return a.public(a.n2n+"/openid4vci/credential","POST",offer["credentials"][0]|{"proof":{"proof_type":"jwt","jwt":proof}},
                        {"Authorization":"Bearer "+token["access_token"],**(extra or {})},status=None)
    stale=sign(b,a,token["c_nonce"])
    assert request(stale,{"authorization":"Bearer wrong"})=={"error":"invalid_token"}
    err=request(sign(a,a,token["c_nonce"]))
    assert err["error"]=="invalid_proof" and err["c_nonce"]!=token["c_nonce"]
    err=request(stale)
    assert err["error"]=="invalid_proof"
    for changes in ({"iat":int(time.time())-90},{"iat":int(time.time())+90},
                    {"iss":a.did},{"aud":[b.identifier]},{"aud":[a.identifier,2]}):
        nonce=err["c_nonce"]
        err=request(sign(b,a,nonce,**changes))
        assert err["error"]=="invalid_proof" and err["c_nonce"]!=nonce
    proof=sign(b,a,err["c_nonce"],iss=b.did)
    with ThreadPoolExecutor(6) as pool:
        results=list(pool.map(request,[proof]*12))
    assert results.count({"format":"ldp_vc","credential":vc})==1
    assert results.count({"error":"invalid_token"})==11
    print("PASS  single-use grants, duplicate auth, wrong holder, stale, future and mixed claims, rotation and concurrent replay")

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
    return vc

def check_counts(suite,a,b):
    # Keep the original diagnostic polling and expected values. Supply the
    # actual CLI address instead of running it inside a Compose container.
    root=REF/"e2e-tests"
    util=(root/"util.sh").read_text()
    helper=re.search(r"(?ms)^function waitForDiagnostic \{.*?^\}",util).group()
    assertions=re.findall(r"(?m)^waitForDiagnostic .*$",(root/"openid4vci"/suite/"run-test.sh").read_text())
    assert len(assertions)==(2 if suite=="issuer-initiated" else 4)
    command='if [[ "$SERVICE_NAME" == nodeA-backend ]]; then addr='+a.api+'; elif [[ "$SERVICE_NAME" == nodeB-backend ]]; then addr='+b.api+'; else exit 2; fi; '
    command+=shlex.quote(str(RUST))+' status --address "$addr"'
    script=helper.replace("docker compose exec $SERVICE_NAME nuts status",command)
    assert "docker compose" not in script
    with tempfile.TemporaryDirectory() as home:
        subprocess.run(["bash","-e"],cwd=home,env={"HOME":home,"PATH":os.environ["PATH"]},
                       input=script+"\n"+"\n".join(assertions)+"\n",text=True,check=True,
                       stdout=subprocess.PIPE,timeout=45)

def counters(postgres):
    from postgres import database
    a,b=Node("rust"),Node("rust")
    with ExitStack() as stack:
        stack.enter_context(tls_nodes(a,b))
        for node in [a,b]:
            node.workspace=stack.enter_context(tempfile.TemporaryDirectory())
            node.storage_args=["--crypto.storage=sql"]
            if postgres:
                node.storage_args.append("--storage.sql.connection="+stack.enter_context(database()))
            stack.enter_context(node.run(*node.storage_args,workdir=node.workspace))
            provision(node)
        first=deliver(a,b,a.workspace)
        check_counts("issuer-initiated",a,b)
        second=deliver(b,a,b.workspace)
        check_counts("network-issuance",a,b)
        for node in [a,b]:
            for vc in [first,second]:
                assert node.internal(B+"/vc/"+quote(vc["id"],safe=""))==vc
            data=node.internal("/status/diagnostics")["vcr"]
            assert data["credential_count"]==2
            assert data["issuer"]["issued_credentials_count"]==1
            assert data["wallet_credential_count"]["credential_count"]==0
    print("PASS  pinned OpenID4VCI diagnostic assertions with two web issuers", "PostgreSQL" if postgres else "SQLite")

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

def mixed_offers(postgres,mutual_tls):
    from postgres import database_flags
    g,r=Node("go"),Node("rust")
    with ExitStack() as stack:
        d=stack.enter_context(tempfile.TemporaryDirectory())
        stack.enter_context(tls_nodes(g,r,mutual=mutual_tls))
        go_options=identity_flags(g)+["--tls.truststorefile="+str(g.ca)]+database_flags(stack,g,postgres)
        r.storage_args=database_flags(stack,r,postgres)
        if postgres:
            r.storage_args.append("--crypto.storage=sql")
        r.mutual=mutual_tls
        stack.enter_context(r.run(*r.storage_args,*(identity_flags(r) if mutual_tls else []),workdir=d))
        stack.enter_context(g.run(*go_options,issuer_driver=True))
        provision(g)
        provision(r)
        for organization_credential in (False,True):
            deliver(r,g,d,organization_credential)
            deliver(g,r,d,organization_credential)
        assert r.resolve(g.did)["document"]["id"]==g.did
        assert g.resolve(r.did)["document"]["id"]==r.did
    print("PASS  bidirectional OpenID4VCI", "PostgreSQL" if postgres else "SQLite", "mTLS" if mutual_tls else "TLS")

def main():
    counters(False)
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        counters(True)
    for kind in ("go","rust"):
        fallback(kind)
        references(kind)
    mutual()
    mixed_offers(False,False)
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        mixed_offers(True,True)
    a,b=Node("rust"),Node("rust")
    with tempfile.TemporaryDirectory() as d,tls_nodes(a,b),a.run(workdir=d),b.run():
        provision(a)
        provision(b)
        single_use(a,b,d)
        deliver(a,b,d,True)

if __name__=="__main__":
    main()
