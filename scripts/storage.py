"""Restart tests use distinct temporary data directories and PostgreSQL databases."""
from contextlib import closing, ExitStack, nullcontext
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
from urllib.parse import quote, urlencode

from harness import Node,tls_nodes,REF
from iam import A,F,organization,policy,introspect,proof
from openid4vp import APP,USER,PENDING,get,params
from postgres import database
from vcr import B,KIND,claims,issue,load,verify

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
                assert records and token not in str(records) and issuer not in str(records)
                assert evidence["vps"][0] not in str(records)
                encrypted=db.execute("select payload from nuts_session where namespace='iam.server'").fetchone()[0]
                assert isinstance(json.loads(encrypted),str)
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
        if not postgres:
            # Even a valid ciphertext from a second grant cannot be substituted.
            with sql(work) as db:
                changed=db.execute("update nuts_session set payload=? where namespace='iam.server' and payload<>?",
                                   (encrypted,encrypted)).rowcount
                assert changed==1
                db.commit()
            with a.run(*flags,workdir=work):
                assert introspect(a,token)==projected
                result=a.internal(A+"accesstoken/introspect","POST",urlencode({"token":fresh["access_token"]}),F,status=500)
                assert "active" not in result and fresh["access_token"] not in str(result)
        if backend=="sql":
            wrapping=Path(work)/"data/crypto/sql.wrapping-key"
            original=wrapping.read_bytes()
            wrapping.write_bytes(os.urandom(len(original)))
            expect_startup_error(a,work,flags,"SQL wrapping key does not match the database")
            wrapping.write_bytes(original)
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

def pinned_counts(node, phase):
    """Reuse the pinned storage checks that refer to the v6 issuer and empty registry."""
    root=REF/"e2e-tests"
    util=(root/"util.sh").read_text()
    helper=re.search(r"(?ms)^function assertDiagnostic\(\) \{.*?^\}",util).group()
    text=(root/"storage/backup-restore/run-test.sh").read_text()
    checks=re.findall('(?m)^assertDiagnostic .*$',text)
    expected={
        "backed up": ["issued_credentials_count: 2"],
        "empty": ["credential_count: 0"],
        "restored": ["issued_credentials_count: 2","revoked_credentials_count: 1"],
    }
    script=['function curl() { command curl -q --noproxy "*" --max-time 5 "$@" ; }', helper]
    for fragment in expected[phase]:
        check=next(line for line in checks if f'"{fragment}"' in line)
        script.append(check.replace("http://localhost:18081",node.api))
    with tempfile.TemporaryDirectory() as work:
        subprocess.run(["bash","-e"],cwd=work,input="\n".join(script),check=True,
                       stdout=subprocess.PIPE,text=True,timeout=10)


def database_copy(src, dst, postgres):
    if postgres:
        tools=Path(os.environ["NUTS_TEST_PG_TOOLS"])
        image=subprocess.check_output([tools/"pg_dump","--format=custom","--no-owner","--no-privileges",
                                       "--dbname",src],timeout=30)
        subprocess.run([tools/"pg_restore","--exit-on-error","--single-transaction","--no-owner",
                        "--no-privileges","--dbname",dst],input=image,timeout=30,check=True)
    else:
        dst.parent.mkdir(exist_ok=True,parents=True)
        with closing(sqlite3.connect(src)) as db,closing(sqlite3.connect(dst)) as target:
            db.backup(target)
            assert target.execute("pragma integrity_check").fetchall()==[("ok",)]
            assert not target.execute("pragma foreign_key_check").fetchall()
        dst.chmod(0o600)


def restore(backend,postgres=False):
    a=Node("rust")
    def flags(dsn):
        options=["--crypto.storage="+backend]
        if postgres:
            options.append("--storage.sql.connection="+dsn)
        return options
    with tls_nodes(a),tempfile.TemporaryDirectory() as work:
        root=Path(work)
        source,target,empty=(root/k for k in ("source","target","empty"))
        for directory in (source,target,empty):
            directory.mkdir(mode=0o700)
        def db(directory):
            return database() if postgres else nullcontext(directory/"data/sqlite.db")
        with db(source) as src,db(target) as dst:
            with a.run(*flags(src),workdir=source):
                _,doc=a.create("subject")
                did=doc["id"]
                valid,revoked=[issue(a,did,did,"jwt_vc") for _ in range(2)]
                for credential in (valid,revoked):
                    load(a,"subject",credential)
                a.internal(B+"/issuer/vc/"+quote(claims(revoked)["jti"],safe=""),"DELETE",status=204)
                query=B+"/issuer/vc/search?"+urlencode({"issuer":did,"credentialType":KIND})
                expected=a.internal(query)
                assert len(expected["verifiableCredentials"])==2
                assert a.internal(B+"/holder/subject/vc")==[valid]
                snapshot=a.internal("/status/diagnostics")["vcr"]
                pinned_counts(a,"backed up")
            # Use online-backup / pg_dump on the stopped writer and restore into a fresh DB.
            database_copy(src,dst,postgres)
            shutil.copytree(source/"data/crypto",target/"data/crypto")
            with db(empty) as blank,a.run(*flags(blank),workdir=empty):
                assert a.internal("/internal/vdr/v2/subject")=={}
                pinned_counts(a,"empty")
            # Make the original directory inaccessible through its old path.
            source.rename(root/"archived")
            with a.run(*flags(dst),workdir=target):
                pinned_counts(a,"restored")
                assert a.internal("/status/diagnostics")["vcr"]==snapshot
                assert a.resolve(did)["document"]==doc
                assert a.internal(query)==expected
                assert a.internal(B+"/holder/subject/vc")==[valid]
                assert a.internal(B+"/verifier/"+KIND+"/trusted")==[did]
                verify(a,"vc",valid)
                verify(a,"vc",revoked,False)
                fresh=issue(a,did,did,"jwt_vc")
                assert int(claims(fresh)["vc"]["credentialStatus"][0]["statusListIndex"])==2
                verify(a,"vc",fresh)
    print("PASS  backup and restore",backend,"PostgreSQL" if postgres else "SQLite",
          "issuer counts, exact documents, key, trust and revocation")


def replicas(postgres):
    primary,replica,client=Node("rust"),Node("rust"),Node("rust")
    with tls_nodes(primary,replica,client), tempfile.TemporaryDirectory() as work, \
            (database() if postgres else nullcontext()) as dsn:
        # Share the database, wrapping key and public URL across two processes.
        # All calls to the external issuer go through the first node.
        replica.identity=primary.identity
        flags=["--crypto.storage=sql","--datadir="+str(Path(work)/"data")]
        if dsn:
            flags+=["--storage.sql.connection="+dsn]
        with primary.run(*flags,prepare=policy),replica.run(*flags,prepare=policy),client.run(), \
                ThreadPoolExecutor(max_workers=12) as pool:
            nodes=[primary,replica]*12
            subject="/internal/vdr/v2/subject"
            def create(n):
                return n.internal(subject,"POST",{"subject":"as"},status=None,raw=True)[0]
            creations=list(pool.map(create,nodes))
            assert creations.count(200)==1 and creations.count(409)==23
            did=primary.internal(subject+"/as")[0]
            assert replica.internal(subject+"/as")==[did]
            def make(n):
                return issue(n,did,did,"jwt_vc")
            creds=list(pool.map(make,nodes))
            indexes=[int(claims(v)["vc"]["credentialStatus"][0]["statusListIndex"]) for v in creds]
            assert sorted(indexes)==list(range(24))
            listing=B+"/verifier/Parallel/trusted"
            issuers=["did:web:clinic-"+str(i)+".example.org" for i in range(12)]
            def grant(pair):
                n,issuer=pair
                n.internal(B+"/verifier/trust","POST",{"issuer":issuer,"credentialType":"Parallel"},status=204)
            batch=list(zip(nodes,[d for d in issuers for _ in range(2)],strict=True))
            list(pool.map(grant,batch))
            order=primary.internal(listing)
            assert len(order)==len(issuers) and set(order)==set(issuers)
            list(pool.map(grant,reversed(batch)))
            assert replica.internal(listing)==order
            replica.internal(B+"/verifier/trust","DELETE",{"issuer":order[0],"credentialType":"Parallel"},status=204)
            grant((primary,order[0]))
            assert replica.internal(listing)==order[1:]+order[:1]
            for n in nodes[:2]:
                verify(n,"vc",creds[0])
            first=quote(claims(creds[0])["jti"],safe="")
            def revoke(n):
                return n.internal(B+"/issuer/vc/"+first,"DELETE",status=None,raw=True)[0]
            results=list(pool.map(revoke,nodes))
            assert results.count(204)==1 and results.count(409)==23
            for n in nodes[:2]:
                verify(n,"vc",creds[0],False)
            organization(client,"app")
            req={"authorization_server":primary.identity+"/oauth2/as","scope":"jwt"}
            response=client.internal(A+"app/request-service-access-token","POST",req)
            token=response["access_token"]
            projected=introspect(replica,token)
            assert projected["active"] and introspect(primary,token)==projected
            signed=proof(client,response,projected["cnf"]["jkt"])
            def validate(n):
                return n.internal(A+"dpop/validate","POST",signed)["valid"]
            assert sum(pool.map(validate,nodes))==1
    print("PASS  two processes sharing", "PostgreSQL" if postgres else "SQLite",
          "subject, ordered trust, 24 status positions, one revocation and one DPoP consumption")


def browser(postgres=False):
    a,b=Node("rust"),Node("rust")
    with tls_nodes(a,b),tempfile.TemporaryDirectory() as work,tempfile.TemporaryDirectory() as server,ExitStack() as stack:
        connections={path:stack.enter_context(database()) for path in (work,server)} if postgres else {}
        def flags(path):
            result=["--crypto.storage=sql"]
            if postgres:
                result.append("--storage.sql.connection="+connections[path])
            return result
        def sessions(path=work):
            if postgres:
                psql=Path(os.environ["NUTS_TEST_PG_TOOLS"])/"psql"
                query="SELECT coalesce(json_object_agg(namespace,payload::json), '{}'::json) FROM nuts_session"
                raw=subprocess.check_output([psql,"-XAtq","-v","ON_ERROR_STOP=1","--dbname",connections[path],
                                             "-c",query],timeout=10)
                return json.loads(raw)
            with sql(path) as db:
                return {k:json.loads(v) for k,v in db.execute("select namespace,payload from nuts_session")}
        req={"authorization_server":a.identity+"/oauth2/as","scope":"two","preauthorized_user":USER,"redirect_uri":APP}
        with a.run(*flags(server),workdir=server,prepare=policy),b.run(*flags(work),workdir=work):
            a.create("as")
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
        with b.run(*flags(work),workdir=work):
            assert b.internal(access)==PENDING
            with a.run(*flags(server),workdir=server):
                wallet,_=get(a,authorize)
                rows=sessions(server)
                assert isinstance(rows["iam.verifier"],str)
                assert b.identity not in str(rows)
            with a.run(*flags(server),workdir=server):
                callback,_=get(b,wallet,cookie)
                rows=sessions(server)
                assert "iam.verifier" not in rows and isinstance(rows["iam.code"],str)
                assert all(s not in str(rows) for s in [b.identity,USER["name"],params(callback)["state"],params(callback)["code"]])
            with a.run(*flags(server),workdir=server):
                assert get(b,callback)[0]==APP
                rows=sessions(server)
                assert "iam.code" not in rows and isinstance(rows["iam.server"],str)
                assert USER["name"] not in str(rows)
            rows=sessions()
            assert "iam.client" not in rows and "iam.jar" not in rows
            assert isinstance(rows["iam.result"]["Ready"],str)
        with a.run(*flags(server),workdir=server),b.run(*flags(work),workdir=work):
            result=b.internal(access)
            token=result["access_token"]
            assert token not in str(rows) and start["session_id"] not in str(rows)
            projected=introspect(a,token)
            assert projected["active"] and projected["employee_name"]==USER["name"]
            assert "iam.result" not in sessions()
            b.internal(access,status=404)
    print("PASS  encrypted browser grants and evidence on","PostgreSQL" if postgres else "SQLite",
          "four server and two client restarts, one-use result")

if __name__=="__main__":
    restart("fs")
    restart("sql")
    restore("fs")
    restore("sql")
    replicas(False)
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        restart("fs",True)
        restart("sql",True)
        restore("fs",True)
        restore("sql",True)
        replicas(True)
        browser(True)
    browser()
