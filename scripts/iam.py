"""RFC 021 over ephemeral HTTPS, with the original policy and both proof formats."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from copy import deepcopy
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
import threading
from urllib.parse import quote,urlencode
from harness import REF,Node,tls_nodes
from discovery import organization
from vcr import claims

A="/internal/auth/v2/"
F={"Content-Type":"application/x-www-form-urlencoded"}
SOURCE=REF/"e2e-tests/oauth-flow"
EMP={"@context":["https://www.w3.org/2018/credentials/v1","https://nuts.nl/credentials/v1"],
     "type":["VerifiableCredential","NutsEmployeeCredential"],
     "credentialSubject":{"name":"John Doe","roleName":"Janitor","identifier":"123456"}}
HTU="https://nodeA:443/resource?patient=123"

def mapping():
    def read(suite):
        return json.loads((SOURCE/suite/"node-A/presentationexchangemapping.json").read_text())["test"]
    policies={"test":read("rfc021"),"web":read("openid4vp"),"jwt":read("openid4vp")}
    policies["jwt"]["organization"]["format"]={"jwt_vp":{"alg":["ES256"]},"ldp_vc":{"proof_type":["JsonWebSignature2020"]}}
    policies["repeat"]=deepcopy(policies["jwt"])
    descriptors=policies["repeat"]["organization"]["input_descriptors"]
    descriptors.append(deepcopy(descriptors[0]))
    descriptors[1]["id"]="same_credential"
    for i,d in enumerate(descriptors):
        d["constraints"]["fields"][2]["id"]="city"+str(i)
    policies["two"]=read("openid4vp")
    policies["two"]["user"]={"id":"user-employee","format":{"jwt_vp":{"alg":["ES256"]},"jwt_vc":{"alg":["ES256"]}},
                              "input_descriptors":[policies["test"]["organization"]["input_descriptors"][1]]}
    return policies

def policy(directory):
    p=directory/"config/policy"
    p.mkdir(parents=True,exist_ok=True)
    (p/"test.json").write_text(json.dumps(mapping()))

def introspect(a,token,extended=False):
    return a.internal(A+"accesstoken/introspect"+("_extended" if extended else ""),"POST",urlencode({"token":token}),F)

def proof(b,res,jkt):
    request={"htm":"GET","htu":HTU,"token":res["access_token"]}
    signed=b.internal(A+"dpop/"+quote(res["dpop_kid"],safe=""),"POST",request)
    return {"dpop_proof":signed["dpop"],"method":"GET","url":HTU,"thumbprint":jkt,"token":res["access_token"]}

def check_proof(a,b,res,jkt):
    body=proof(b,res,jkt)
    def valid(req):
        return a.internal(A+"dpop/validate","POST",req)["valid"]
    for change in [{"method":"PUT"},{"url":"https://nodeA:443/other"},{"thumbprint":"wrong"},{"token":"other"}]:
        assert not valid(body|change)
    if a.kind=="rust":
        assert not valid(body|{"url":"https://nodeA:444/resource"})
        assert not valid(body|{"url":"http://nodeA/resource"})
        assert valid(proof(b,res,jkt)|{"url":"nodeA/resource"})
        with ThreadPoolExecutor(12) as pool:
            assert sum(pool.map(valid,[body]*12))==1
    else:
        assert valid(body)
    assert not valid(body)

def negative(a,subject,issuer,url,data):
    endpoint="/oauth2/"+subject+"/token"
    m=next(iter(data["presentation_submissions"].values()))
    vp=data["vps"][0]
    def exchange(assertion,submission=m,code="invalid_request"):
        form={"client_id":url,"grant_type":"vp_token-bearer","scope":data["scope"],
              "assertion":assertion if isinstance(assertion,str) else json.dumps(assertion),
              "presentation_submission":json.dumps(submission)}
        out=a.public(endpoint,"POST",urlencode(form),F,status=400)
        assert out["error"]==code,(out,issuer)
        return out["error_description"]
    assert "nonce" in exchange(vp)
    wrong=deepcopy(m)
    wrong["descriptor_map"][0]["path"]="$.holder"
    assert "submission" in exchange(vp,wrong)
    if data["scope"]=="test":
        forged=deepcopy(vp)
        forged["verifiableCredential"][1]["credentialSubject"]["roleName"]="Administrator"
        assert "verification" in exchange(forged)
        forged=deepcopy(vp)
        forged["verifiableCredential"][1]["issuer"]="did:web:attacker.invalid"
        assert "verification" in exchange(forged)
    elif data["scope"]=="jwt":
        h,p,s=vp.split(".")
        assert "verification" in exchange(".".join([h,p,("x" if s[0]!="x" else "y")+s[1:]]))

def interop(server,client,postgres=False):
    from postgres import database_flags
    a,b=Node(server),Node(client)
    with tls_nodes(a,b),ExitStack() as stack:
        sa=database_flags(stack,a,postgres)
        sb=database_flags(stack,b,postgres)
        with a.run(*sa,prepare=policy),b.run(*sb):
            subject,_=a.create("vendorA")
            client,did=organization(b,"vendorB")
            issuer=a.identity+"/oauth2/"+subject
            url=b.identity+"/oauth2/"+client
            path=A+client+"/request-service-access-token"
            assert introspect(a,"absent")=={"active":False}
            meta=a.public("/.well-known/oauth-authorization-server/oauth2/"+subject)
            assert meta["issuer"]==issuer and meta["token_endpoint"]==issuer+"/token"
            assert "vp_token-bearer" in meta["grant_types_supported"] and meta["require_signed_request_object"]
            path_md="/oauth2/"+subject+"/presentation_definition"
            assert a.public(path_md+"?scope=test")==mapping()["test"]["organization"]
            assert a.public(path_md+"?scope=unknown",status=400)["error"]=="invalid_scope"
            assert a.public("/oauth2/"+subject+"/oauth-client")["client_id_scheme"]=="entity_id"
            entity=claims(a.public("/.well-known/openid-configuration/oauth2/"+subject))
            assert entity["iss"]==entity["sub"]==issuer and entity["metadata"]["openid_provider"]==meta
            for scope in ["test","web","jwt","repeat"]:
                req={"authorization_server":issuer,"scope":scope}
                if scope=="test":
                    req["credentials"]=[EMP]
                res=b.internal(path,"POST",req)
                token=res["access_token"]
                assert res["dpop_kid"].startswith(did+"#") and res["token_type"]=="DPoP"
                assert res["scope"]==scope and 895<=res["expires_in"]<=900
                assert b.internal(path,"POST",req)["access_token"]==token
                assert b.internal(path,"POST",req,{"Cache-Control":"no-cache"})["access_token"]!=token
                standard=introspect(a,token)
                assert standard["active"] and standard["iss"]==issuer and standard["client_id"]==url
                assert standard["exp"]-standard["iat"]==900 and standard["scope"]==scope
                assert "vps" not in standard
                if scope=="test":
                    assert (standard["employee_name"],standard["employee_role"],standard["employee_identifier"])==("John Doe","Janitor","123456")
                if scope=="repeat":
                    assert standard["city0"]==standard["city1"]
                ext=introspect(a,token,True)
                assert ext["presentation_definitions"]==mapping()[scope]
                assert len(ext["vps"])==1 and isinstance(ext["vps"][0],str)==(scope in ("jwt","repeat"))
                if server=="rust":
                    negative(a,subject,issuer,url,ext)
                check_proof(a,b,res,standard["cnf"]["jkt"])
            res=b.internal(path,"POST",{"authorization_server":issuer,"scope":"web","token_type":"Bearer"})
            assert res["token_type"]=="Bearer" and "dpop_kid" not in res
            assert "cnf" not in introspect(a,res["access_token"])
            if b.kind=="rust":
                for unsafe in ["http://169.254.169.254/", "file:///etc/hosts","https://username@localhost/"]:
                    b.internal(path,"POST",{"authorization_server":unsafe,"scope":"web"},status=400)
                fake=deepcopy(EMP)
                fake["credentialSubject"]["id"]=did
                b.internal(path,"POST",{"authorization_server":issuer,"scope":"test","credentials":[fake]},status=400)
            # The pinned subject existence check still sees inactive rows in
            # development. Strict Rust deployments reject both uses, covered
            # by pg_tls.py and the cache regression test in nuts-auth.
            bearer={"authorization_server":issuer,"scope":"web","token_type":"Bearer"}
            a.internal("/internal/vdr/v2/subject/"+subject,"DELETE",status=204)
            fresh=b.internal(path,"POST",bearer,{"Cache-Control":"no-cache"})
            assert fresh["access_token"]!=res["access_token"]
            b.internal("/internal/vdr/v2/subject/"+client,"DELETE",status=204)
            assert b.internal(path,"POST",bearer)["access_token"]==fresh["access_token"]
    print("PASS  RFC021",b.kind,"->",a.kind,"PostgreSQL" if postgres else "SQLite", "JWT, LD, employee, Bearer, DPoP, introspection")

def external():
    from urllib.parse import parse_qs,urlsplit
    requests=[]
    allowed=json.dumps(mapping()["web"]).encode()
    class Remote(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            path=urlsplit(self.path)
            params=parse_qs(path.query,keep_blank_values=True)
            scope=params.get("scope",[""])[0]
            requests.append((path.path,params,self.headers))
            status,mime,payload=200,"application/json; charset=utf-8",allowed
            if scope in ("web","x &scope=forged","ambiguous"):
                pass
            elif scope=="changed" and sum(p["scope"]==[scope] for _,p,_ in requests)==1:
                pass
            elif scope in ("changed","absent"):
                status=404
            elif scope=="double":
                payload=b'{"organization":null,'+allowed[1:]
            elif scope=="invalid":
                payload=b'{"organization":{"id":"a","input_descriptors":[{}]}}'
            elif scope=="wrong-type":
                mime="text/html"
            elif scope=="wrong-status":
                status=202
            elif scope=="redirect":
                status=302
            else:
                status=503
            self.send_response(status)
            if status==302:
                self.send_header("Location","/policy?scope=web")
            self.send_header("Content-Type",mime)
            if scope=="ambiguous":
                self.send_header("Content-Type","text/html")
            self.send_header("Content-Length",str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
    with ThreadingHTTPServer(("127.0.0.1",0),Remote) as srv:
        thread=threading.Thread(target=srv.serve_forever,daemon=True)
        thread.start()
        a,b=Node("rust"),Node("rust")
        try:
            with tls_nodes(a,b),a.run("--policy.url=http://127.0.0.1:"+str(srv.server_port)+"/policy"),b.run():
                a.create("as")
                organization(b,"app")
                req={"authorization_server":a.identity+"/oauth2/as","scope":"web"}
                service=A+"app/request-service-access-token"
                res=b.internal(service,"POST",req)
                assert introspect(a,res["access_token"])["active"]
                path="/oauth2/as/presentation_definition?"
                for scope in ("double","invalid","wrong-type","wrong-status","ambiguous","redirect","down"):
                    result=a.public(path+urlencode({"scope":scope}),status=500)
                    assert result["error"]=="server_error" and "input_descriptors" not in str(result)
                assert a.public(path+"scope=absent",status=400)["error"]=="invalid_scope"
                scope="x &scope=forged"
                assert a.public(path+urlencode({"scope":scope}))==mapping()["web"]["organization"]
                assert requests[-1][1]=={"scope":[scope]}
                # Lookup succeeds, then the policy is removed before the
                # client posts its presentation. No stale mapping can grant access.
                denied=b.internal(service,"POST",req|{"scope":"changed"},status=502)
                assert "access_token" not in denied
                assert [params["scope"][0] for _,params,_ in requests]==[
                    "web","web","double","invalid","wrong-type","wrong-status","ambiguous","redirect",
                    "down","absent",scope,"changed","changed"]
                for route,params,headers in requests:
                    assert route=="/policy" and list(params)==["scope"]
                    assert not {"authorization","cookie","dpop","content-length"} & {k.lower() for k in headers}
        finally:
            srv.shutdown()
            thread.join()
    print("PASS  external policy client, invalid responses, live withdrawal, scope and credential isolation")

if __name__=="__main__":
    for pair in [("go","rust"),("rust","go"),("rust","rust")]:
        interop(*pair)
        if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
            interop(*pair,postgres=True)
    external()
