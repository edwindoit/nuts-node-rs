"""The experimental v6 credential client with an independent PKCE and proof verifier."""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import secrets
import subprocess
import threading
import time
from urllib.parse import urlsplit,parse_qsl,urlencode
from harness import Node,tls_nodes,TOOLS
from iam import A
from openid4vp import APP,get,params
from vcr import B,claims,decode64,issue,modify

def pkce(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

def run(kind):
    issuer,wallet=Node("rust"),Node(kind)
    with tls_nodes(issuer,wallet),issuer.run(),wallet.run():
        _,doc=wallet.create("org")
        holder=doc["id"]
        _,org=issuer.create("issuer")
        did=org["id"]
        details=[{"type":"openid_credential","credential_configuration_id":"NutsOrganizationCredential"}]
        path=A+"org/request-credential"
        invocations=[]
        class Remote(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def reply(self,data):
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())
            def do_GET(self):
                if self.path=="/.well-known/openid-credential-issuer/issuer":
                    self.reply({"credential_issuer":base,"credential_endpoint":base+"/credential",
                                "authorization_servers":[server]})
                elif self.path=="/.well-known/oauth-authorization-server/delegated":
                    self.reply({"issuer":server,"token_endpoint":server+"/token","authorization_endpoint":server+"/authorize",
                                "grant_types_supported":["authorization_code"],"response_types_supported":["code"]})
                else:
                    self.send_error(404)
            def do_POST(self):
                data=self.rfile.read(int(self.headers["Content-Length"]))
                if self.path=="/delegated/token":
                    body=dict(parse_qsl(data.decode()))
                    assert body["client_id"]==client and body["grant_type"]=="authorization_code"
                    assert body["code"]==code and body["redirect_uri"]==client+"/callback"
                    assert pkce(body["code_verifier"])==q["code_challenge"]
                    assert "DPoP" not in self.headers
                    invocations.append("token")
                    self.reply({"access_token":access,"token_type":"Bearer","expires_in":120,"c_nonce":nonce,**change})
                elif self.path=="/issuer/credential":
                    assert self.headers["Authorization"]=="Bearer "+access
                    proof=json.loads(data)["proof"]
                    assert proof["proof_type"]=="jwt"
                    jwt=proof["jwt"]
                    h=json.loads(decode64(jwt.split(".")[0]))
                    assert h["typ"]=="openid4vci-proof+jwt" and h["alg"]=="ES256"
                    jwk=next(m["publicKeyJwk"] for m in doc["verificationMethod"] if m["id"]==h["kid"])
                    subprocess.run([TOOLS/"check-proof"],input=json.dumps({"key":jwk,"proof":jwt}),text=True,check=True)
                    c=claims(jwt)
                    assert c["iss"]==holder and c["aud"] in ([server],server) and c["nonce"]==nonce
                    assert abs(c["iat"]-time.time())<=5
                    invocations.append("credential")
                    self.reply([] if response is None else {"credential":response})
                else:
                    self.send_error(404)
        with ThreadingHTTPServer(("127.0.0.1",0),Remote) as srv:
            thread=threading.Thread(target=srv.serve_forever,daemon=True)
            thread.start()
            base="http://localhost:"+str(srv.server_port)+"/issuer"
            server="http://localhost:"+str(srv.server_port)+"/delegated"
            client=wallet.identity+"/oauth2/org"
            request={"wallet_did":holder,"issuer":base,"redirect_uri":APP,"authorization_details":details}
            try:
                wallet.internal(path,"POST",request|{"wallet_did":did},status=400)
                valid=issue(issuer,did,holder,"jwt_vc",False)
                wrong=issue(issuer,did,did,"jwt_vc",False)
                variants=[(wrong,{}),(modify(valid,"vc"),{}),(valid,{})]
                if kind=="rust":
                    invalid=[{"token_type":"DPoP"},{"expires_in":0},{"c_nonce":23},{"access_token":"a b"},
                             {"c_nonce_expires_in":-1},{"error":"invalid_grant"}]
                    variants=[(None,{})]+[(valid,change) for change in invalid]+variants
                for response,change in variants:
                    invocations.clear()
                    code,access,nonce=(secrets.token_urlsafe(32) for _ in range(3))
                    start=wallet.internal(path,"POST",request)
                    authorize=start["redirect_uri"]
                    assert authorize.startswith(server+"/authorize?")
                    q=params(authorize)
                    assert q["client_id"]==client and q["client_id_scheme"]=="entity_id"
                    assert q["response_type"]=="code" and q["redirect_uri"]==client+"/callback"
                    assert q["code_challenge_method"]=="S256"
                    assert json.loads(q["authorization_details"])==details
                    url=q["redirect_uri"]+"?"+urlencode({"state":q["state"],"code":code})
                    target,_=get(wallet,url)
                    assert invocations==(["token"] if change else ["token","credential"])
                    stored=wallet.internal(B+"/holder/org/vc")
                    if response==valid and not change:
                        assert target==APP and stored==[valid]
                    else:
                        assert urlsplit(target).hostname==urlsplit(APP).hostname
                        assert params(target)["error"]=="server_error" and not stored
                    if kind=="rust":
                        get(wallet,url,status=400)
            finally:
                srv.shutdown()
                thread.join()
    print("PASS  OpenID4VCI authorization code",kind,"delegated server, PKCE, nonce, proof, issuer signature and subject")

if __name__=="__main__":
    for kind in ("rust","go"):
        run(kind)
