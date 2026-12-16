"""Follow the v6 redirect chain without copying tokens across origins."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from urllib.parse import parse_qsl,urlsplit,urlencode
import os
from harness import Node,tls_nodes
from iam import A,F,introspect,policy,proof,organization
from vcr import claims

APP="https://portal.example/complete?target=home"
USER={"id":"1","name":"John Doe","role":"Janitor"}
PENDING={"access_token":"","token_type":""}

def route(node,url):
    assert url.startswith(node.identity+"/")
    return url[len(node.identity):]

def get(node,url,cookie=None,status=302):
    headers={"Cookie":cookie} if cookie else {}
    _,headers,_=node.public(route(node,url),headers=headers,status=status,raw=True)
    headers={k.lower():v for k,v in headers.items()}
    if status==302:
        if node.kind=="rust":
            assert headers["cache-control"]=="no-store" and headers["referrer-policy"]=="no-referrer"
        target=headers["location"]
        assert "access_token" not in target
        return target,headers.get("set-cookie")

def params(url):
    return dict(parse_qsl(urlsplit(url).query,strict_parsing=True))

def run(server,client,postgres=False):
    from postgres import database
    a,b=Node(server),Node(client)
    with ExitStack() as stack:
        stack.enter_context(tls_nodes(a,b))
        for node in (a,b):
            flags=["--storage.sql.connection="+stack.enter_context(database())] if postgres else []
            stack.enter_context(node.run(*flags,prepare=policy if node is a else None))
        a.create("as")
        _,did=organization(b,"app")
        issuer=a.identity+"/oauth2/as"
        local=b.identity+"/oauth2/app"
        path=A+"app/request-user-access-token"
        req={"authorization_server":issuer,"scope":"two","preauthorized_user":USER,"redirect_uri":APP}
        if b.kind=="rust":
            for bad in [{"preauthorized_user":{}},{"redirect_uri":"javascript:alert(1)"},{"authorization_server":"http://169.254.169.254"}]:
                b.internal(path,"POST",req|bad,status=400)
        for scope in ("web","two"):
            start=b.internal(path,"POST",req|{"scope":scope})
            access=A+"accesstoken/"+start["session_id"]
            for _ in range(2):
                assert b.internal(access)==PENDING
            authorize,cookie=get(b,start["redirect_uri"])
            assert cookie.startswith("__Secure-SID=")
            for attr in ["HttpOnly","Secure","SameSite=Strict","Max-Age=3600"]:
                assert attr in cookie.split("; ")
            cookie=cookie.split(";")[0]
            if b.kind=="rust":
                get(b,start["redirect_uri"],status=403)
            assert params(authorize)["client_id"]==local
            assert params(authorize)["request_uri_method"]=="get"
            wallet,_=get(a,authorize)
            assert params(wallet)["client_id"]==issuer
            callback,_=get(b,wallet,cookie)
            assert callback.startswith(local+"/callback?")
            assert "code" in params(callback) and "state" in params(callback)
            if b.kind=="rust":
                get(b,local+"/callback?code=abc&state=absent",status=400)
            assert get(b,callback)[0]==APP
            if b.kind=="rust":
                get(b,callback,status=400)
                with ThreadPoolExecutor(12) as pool:
                    results=list(pool.map(lambda _: b.internal(access,status=None),range(12)))
                assert sum(r.get("status")==404 for r in results)==11
                res=next(r for r in results if "access_token" in r)
            else:
                res=b.internal(access)
            assert res["scope"]==scope and res["token_type"]=="DPoP" and res["dpop_kid"].startswith(did+"#")
            b.internal(access,status=404)
            evidence=introspect(a,res["access_token"],True)
            assert evidence["active"] and evidence["scope"]==scope and evidence["client_id"]==local
            standard=introspect(a,res["access_token"])
            assert len(evidence["vps"])==(2 if scope=="two" else 1)
            if scope=="two":
                assert standard["employee_name"]==USER["name"] and standard["employee_identifier"]==USER["id"]
                assert standard["employee_role"]==USER["role"]
                vp=next(v for v in evidence["vps"] if isinstance(v,str))
                assert claims(vp)["sub"].startswith("did:jwk:")
            check=proof(b,res,evidence["cnf"]["jkt"])
            assert a.internal(A+"dpop/validate","POST",check)["valid"]
            assert not a.internal(A+"dpop/validate","POST",check)["valid"]
            if a.kind=="rust":
                form={"client_id":local,"code":params(callback)["code"],"redirect_uri":local+"/callback",
                      "grant_type":"authorization_code","code_verifier":"x"*43}
                out=a.public("/oauth2/as/token","POST",urlencode(form),F,status=400)
                assert out["error"]=="invalid_grant"
        if server==client=="rust":
            def start_flow():
                start=b.internal(path,"POST",req)
                auth,cookie=get(b,start["redirect_uri"])
                return auth,cookie.split(";")[0]
            # Each JAR and browser entry is single-use, even when rejected.
            auth,cookie=start_flow()
            uri=params(auth)["request_uri"]
            signed=b.public(route(b,uri))
            b.public(route(b,uri),status=400)
            payload=claims(signed)
            assert payload["code_challenge_method"]=="S256" and payload["exp"]-payload["iat"]==60
            def inline(jwt,status):
                url=issuer+"/authorize?"+urlencode({"client_id":local,"request":jwt})
                return get(a,url,status=status)
            h,p,s=signed.split(".")
            inline(".".join([h,p,("a" if s[0]!="a" else "b")+s[1:]]),400)
            wallet,_=inline(signed,302)
            inline(signed,400)
            get(b,wallet,status=400)
            for invalid in [cookie+"; "+cookie,"__Secure-SID="+"x"*43]:
                auth,_=start_flow()
                wallet,_=get(a,auth)
                get(b,wallet,invalid,status=400)
            bad={"client_id":local,"request_uri":"http://169.254.169.254/request"}
            get(a,issuer+"/authorize?"+urlencode(bad),status=400)
    print("PASS  OpenID4VP",client,"->",server,"PostgreSQL" if postgres else "SQLite","organization and employee, PKCE, DPoP")

if __name__=="__main__":
    for pair in [("go","rust"),("rust","go"),("rust","rust")]:
        run(*pair)
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        run("rust","rust",True)
