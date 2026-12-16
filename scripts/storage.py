"""Restart tests use distinct temporary data directories and PostgreSQL databases."""
from contextlib import closing, nullcontext
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from urllib.parse import quote

from harness import Node,tls_nodes
from iam import A,organization,policy,introspect,proof
from openid4vp import APP,USER,PENDING,get,params
from postgres import database
from vcr import B,claims,issue,load,verify

def sql(work):
    return closing(sqlite3.connect(Path(work)/"data/sqlite.db"))

def expect_startup_error(node,work,flags,detail):
    try:
        with node.run(*flags,workdir=work):
            raise AssertionError("invalid persistence accepted")
    except RuntimeError as err:
        assert detail in str(err),str(err)[:160]

def restart(backend,postgres=False):
    a,b=Node("rust"),Node("rust")
    with tls_nodes(a,b),tempfile.TemporaryDirectory() as work,(database() if postgres else nullcontext()) as dsn,b.run():
        flags=["--crypto.storage="+backend]
        if dsn:
            flags.append("--storage.sql.connection="+dsn)
        organization(b,"app")
        issuer=a.identity+"/oauth2/as"
        path=A+"app/request-service-access-token"
        req={"authorization_server":issuer,"scope":"jwt"}
        with a.run(*flags,prepare=policy,workdir=work):
            _,doc=a.create("as")
            did=doc["id"]
            valid=issue(a,did,did,"jwt_vc")
            revoked=issue(a,did,did,"jwt_vc")
            for vc in [valid,revoked]:
                load(a,"as",vc)
                verify(a,"vc",vc)
            a.internal(B+"/issuer/vc/"+quote(claims(revoked)["jti"],safe=""),"DELETE",status=204)
            response=b.internal(path,"POST",req)
            token=response["access_token"]
            projected=introspect(a,token)
            evidence=introspect(a,token,True)
            used=proof(b,response,projected["cnf"]["jkt"])
            assert a.internal(A+"dpop/validate","POST",used)["valid"]
        if not postgres:
            with sql(work) as db:
                records=db.execute("select name,payload from nuts_session").fetchall()
                assert records and token not in str(records)
                if backend=="sql":
                    assert db.execute("select count(*) from nuts_key").fetchone()[0] >= 1
        with a.run(*flags,workdir=work):
            assert a.internal("/health")["status"]=="UP"
            assert a.resolve(did)["document"]==doc
            assert a.internal(B+"/holder/as/vc")==[valid]
            verify(a,"vc",valid)
            verify(a,"vc",revoked,False)
            next_vc=issue(a,did,did,"jwt_vc")
            assert int(claims(next_vc)["vc"]["credentialStatus"][0]["statusListIndex"])==2
            assert introspect(a,token)==projected
            assert introspect(a,token,True)==evidence
            assert not a.internal(A+"dpop/validate","POST",used)["valid"]
            assert a.internal(A+"dpop/validate","POST",proof(b,response,projected["cnf"]["jkt"]))["valid"]
            fresh=b.internal(path,"POST",req,{"Cache-Control":"no-cache"})
            assert fresh["access_token"]!=token and introspect(a,fresh["access_token"])["active"]
        if backend=="sql":
            wrapping=Path(work)/"data/crypto/sql.wrapping-key"
            # Loss of the sidecar must not cause a new unrelated key to be generated.
            wrapping.rename(wrapping.with_suffix(".missing"))
            expect_startup_error(a,work,flags,"missing SQL wrapping key")
            assert not wrapping.exists()
        elif not postgres:
            with sql(work) as db:
                db.execute("update nuts_schema set checksum='invalid' where version=1")
                db.commit()
            expect_startup_error(a,work,flags,"database migration checksum mismatch")
    print("PASS  restart",backend,"PostgreSQL" if postgres else "SQLite","subject, wallet, status bits, DPoP replay, introspection")

def browser():
    a,b=Node("rust"),Node("rust")
    with tls_nodes(a,b),tempfile.TemporaryDirectory() as work,a.run(prepare=policy):
        def sessions():
            with sql(work) as db:
                return {k:json.loads(v) for k,v in db.execute("select namespace,payload from nuts_session")}
        a.create("as")
        req={"authorization_server":a.identity+"/oauth2/as","scope":"two","preauthorized_user":USER,"redirect_uri":APP}
        flags=["--crypto.storage=sql"]
        with b.run(*flags,workdir=work):
            organization(b,"app")
            start=b.internal(A+"app/request-user-access-token","POST",req)
            access=A+"accesstoken/"+start["session_id"]
            rows=sessions()
            assert isinstance(rows["iam.landing"],str)
            assert all(s not in str(rows) for s in [USER["name"],start["session_id"],params(start["redirect_uri"])["token"]])
            authorize,cookie=get(b,start["redirect_uri"])
            cookie=cookie.split(";")[0]
            rows=sessions()
            assert all(isinstance(rows[space],str) for space in ["iam.client","iam.jar","iam.wallet"])
            assert all(s not in str(rows) for s in [cookie.split("=")[1],USER["name"],start["session_id"]])
        # Both the authorization request and the employee wallet survive restart.
        with b.run(*flags,workdir=work):
            assert b.internal(access)==PENDING
            wallet,_=get(a,authorize)
            callback,_=get(b,wallet,cookie)
            assert get(b,callback)[0]==APP
            rows=sessions()
            assert "iam.client" not in rows and "iam.jar" not in rows
            assert isinstance(rows["iam.result"]["Ready"],str)
        with b.run(*flags,workdir=work):
            result=b.internal(access)
            token=result["access_token"]
            assert token not in str(rows) and start["session_id"] not in str(rows)
            assert introspect(a,token)["active"]
            assert "iam.result" not in sessions()
            b.internal(access,status=404)
    print("PASS  encrypted browser session, two client restarts and one-use result")

if __name__=="__main__":
    restart("fs")
    restart("sql")
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        restart("sql",True)
    browser()
