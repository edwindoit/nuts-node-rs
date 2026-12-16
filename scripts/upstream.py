"""Run assertion sections from the pinned shell suites against supervised nodes."""
from contextlib import contextmanager, ExitStack
from pathlib import Path
import json
import os
import re
import shlex
import subprocess
import tempfile
import yaml
from harness import REF,ROOT,TOOLS,Node,tls_nodes,call

SUITES = REF/"e2e-tests"

def shell(suite, a, b=None, *, script="run-test.sh", collector=None, x509=None, replica=None):
    """Adapt only the named fixture, keeping all pinned success and failure branches."""
    directory=SUITES/suite
    assert suite in {"discovery","ops/create-subject","oauth-flow/statuslist2021",
                     "oauth-flow/openid4vp","oauth-flow/rfc021","oauth-flow/didx509",
                     "clustering/redis","clustering/memcached"}
    text = (directory/script).read_text()
    util = (SUITES/"util.sh").read_text()
    # The harness owns process cleanup. Preserve the suite's failure code
    # without invoking Docker or stopping containers on the test machine.
    util, exits = re.subn(r"(?ms)^function exitWithDockerLogs \{.*?^\}",
                          'function exitWithDockerLogs { exit "$1"; }', util)
    assert exits == 1
    # A port in a did:web identifier is %3A. A second encoding is needed
    # when that identifier is itself an HTTP path parameter in these tests.
    util=util.replace('issuer/vc/${2//#/%23}', 'issuer/vc/$(urlencode "$2")')
    if suite=="oauth-flow/openid4vp":
        text=text.replace('source "${1}.sh"',(directory/"didweb-user.sh").read_text())
    if suite=="oauth-flow/rfc021":
        assert collector
        text=text.replace('source "${1}.sh"',":")
        text=re.sub(r'(?m)^db_dc=.*|^createDB .*',":",text)
        text=text.replace("$db_dc exec nodeB-backend curl","curl")
        text=text.replace("${VENDOR_B_CREDENTIAL_ID//#/%23}", "${ENCODED_ID}")
        text=text.replace('RESPONSE=$(curl -s -X DELETE','ENCODED_ID=$(urlencode "$VENDOR_B_CREDENTIAL_ID")\nRESPONSE=$(curl -s -X DELETE')
        text=text.replace("http://localhost:16686","http://"+collector)
        # The Go client creates the gorm.Query span, while the Go server
        # checks subject existence outside the request context. Check the
        # actual SQL instrumentation on the client and each Rust process.
        sql="gorm.Query" if b.kind=="go" else "sqlx.query"
        if a.kind=="rust" and b.kind=="go":
            sql+=" sqlx.query"
        text=text.replace('"gorm.Query http-client"',f'"{sql} http-client"')
        for n in (16,8):
            text=text.replace(f"openssl rand -hex {n}",f"python3 -c 'import secrets; print(secrets.token_hex({n}))'")
    if suite=="oauth-flow/didx509":
        assert x509
        text,n=re.subn(r'CREDENTIAL=\$\(docker run .*?\)',lambda _: 'CREDENTIAL=$('+shlex.join(x509)+' "$VENDOR_A_DID")',
                       text.replace('$(pwd)','.'),count=1,flags=re.S)
        assert n==1
    if suite.startswith("clustering/"):
        # The primary issues the grant. Read it through the other process.
        assert replica and replica.identity == a.identity and replica.api != a.api
        endpoint = "/internal/auth/v2/accesstoken/introspect"
        assert text.count("http://localhost:18081"+endpoint) == 1
        text = text.replace("http://localhost:18081"+endpoint, replica.api+endpoint)
    if suite in ("oauth-flow/openid4vp","oauth-flow/rfc021") or replica:
        host=("resource:80" if a.kind=="rust" else "resource") if suite.endswith("openid4vp") else "nodeA"
        adapter=shlex.join(["node",str(ROOT/"scripts/resource.mjs"),str(SUITES/"scripts/oauth2.js"),(replica or a).api,host])
        text,n=re.subn(r"(?m)^RESPONSE=\$\((?:docker compose|\$db_dc) exec nodeB.* /?.*resource .*$",
                       lambda _: "RESPONSE=$("+adapter+")",text)
        assert n==(2 if suite.endswith("rfc021") else 1),n
    text=text.replace("https://nodeA/oauth2",a.identity+"/oauth2")
    text, count = re.subn(r"(?m)^[ \t]*(?:docker compose|\$db_dc) (?:up|down|rm|stop)\b[^\n]*", ":", text)
    assert count and not re.search(r"(?m)^(?!#).*?(?:docker (?:run|compose)|\$db_dc)",text),suite
    for base, node in [(18080,a), (28080,b)]:
        if node:
            text = text.replace(f"http://localhost:{base+1}",node.api)
            text = text.replace(f"http://localhost:{base}",node.pub)
    with tempfile.TemporaryDirectory(prefix="nuts-upstream-") as tmp:
        target = Path(tmp)/suite
        (target/"node-B").mkdir(parents=True)
        (Path(tmp)/"util.sh").write_text(util)
        # Match the tag's HTTP/1.1 header checks and keep requests local.
        preface='function curl() { command curl -q --http1.1 --noproxy "*" --max-time 10 "$@" ; }\n'
        proc = subprocess.run(["bash","-e"],cwd=target,input=preface+text,text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,timeout=60)
        if proc.returncode:
            # The scripts print tokens, session cookies and signed proofs.
            why=[line[:140] for line in proc.stdout.splitlines()
                 if any(x in line for x in ("FAILED:", "not found", "error:", "command not found", "Error:"))]
            raise AssertionError(f"{suite} failed ({proc.returncode})\n"+"\n".join(why[-5:]))
        return proc.stdout

@contextmanager
def receiver():
    with subprocess.Popen([TOOLS/"collector"],stdout=subprocess.PIPE,text=True) as proc:
        try:
            host=proc.stdout.readline().strip()
            assert re.fullmatch(r"127\.0\.0\.1:\d+",host)
            yield host
        finally:
            proc.terminate()
            proc.wait(timeout=5)

def configure(suite,server,which):
    source=SUITES/"clustering" if suite=="clustering" else SUITES/"oauth-flow"/suite
    def prepare(directory):
        if which=="nodeA":
            policy=directory/"config/policy/policy.json"
            policy.parent.mkdir(parents=True,exist_ok=True)
            file="accesspolicy.json" if suite=="didx509" else "node-A/presentationexchangemapping.json"
            if suite=="clustering":
                file="shared/presentationexchangemapping.json"
            policy.write_bytes((source/file).read_bytes())
        if suite in ("rfc021","didx509","clustering"):
            file="discovery.json" if suite=="didx509" else "shared/discovery/definition.json"
            doc=json.loads((source/file).read_text())
            doc["endpoint"]=server.identity+"/discovery/e2e-test"
            definition=directory/"config/discovery/definition.json"
            definition.parent.mkdir(parents=True,exist_ok=True)
            definition.write_text(json.dumps(doc))
    return prepare

def basic(kind):
    a,b=Node(kind),Node(kind)
    with tls_nodes(a,b),a.run(),b.run():
        shell("ops/create-subject",a)
        assert a.internal("/internal/vdr/v2/subject")
        report=shell("oauth-flow/statuslist2021",a,b)
        assert report.count("VC considered revoked")==2
    print("PASS  pinned ops/create-subject and oauth-flow/statuslist2021 assertions on",kind)

def auth(server,client,postgres=False):
    from postgres import database_flags
    from iam import A,EMP
    for suite in ("openid4vp","rfc021"):
        a,b=Node(server),Node(client)
        with ExitStack() as stack:
            stack.enter_context(tls_nodes(a,b))
            collector=stack.enter_context(receiver()) if suite=="rfc021" else None
            if collector:
                compose=yaml.safe_load((SUITES/"oauth-flow/rfc021/docker-compose.yml").read_text())
            for node,name in [(a,"nodeA"),(b,"nodeB")]:
                flags=database_flags(stack,node,postgres)
                environment={}
                if suite=="rfc021":
                    # Match the tag's batch interval, including on an optimized node
                    # that reaches the first trace check in less than a second.
                    fixture=compose["services"][name+"-backend"]["environment"]
                    assert fixture["NUTS_TRACING_SERVICENAME"]==name
                    environment["OTEL_BSP_SCHEDULE_DELAY"]=fixture["OTEL_BSP_SCHEDULE_DELAY"]
                    if node is a:
                        flags.append("--discovery.server.ids=e2e-test")
                    flags.extend(["--tracing.insecure=true","--tracing.servicename="+name,
                                  "--tracing.endpoint="+collector])
                stack.enter_context(node.run(*flags,prepare=configure(suite,a,name),environment=environment))
            out=shell("oauth-flow/"+suite,a,b,script="do-test.sh",collector=collector)
            assert "success!" in out
            if collector:
                trace_id=re.search(r"Verified trace '([a-f0-9]+)'",out).group(1)
                spans=call("http://"+collector+"/api/traces/"+trace_id)["data"][0]["spans"]
                clients={s["spanID"] for s in spans if s["processID"]=="nodeB" and "http-client" in s["operationName"]}
                assert any(s["processID"]=="nodeA" and s["parentID"] in clients for s in spans)
                for node,name in [(a,"nodeA"),(b,"nodeB")]:
                    if node is a and node.kind=="go":
                        continue
                    expected="gorm.Query" if node.kind=="go" else "sqlx.query"
                    assert any(s["processID"]==name and expected in s["operationName"] for s in spans), (node.kind,name,expected)
                # The shell retries the same proof, which is independently a replay.
                # Also ask for a fresh token with the now revoked credential.
                req={"authorization_server":a.identity+"/oauth2/vendorA","scope":"test","credentials":[EMP]}
                result=b.internal(A+"vendorB/request-service-access-token","POST",req,{"Cache-Control":"no-cache"},status=None)
                assert "access_token" not in result and result["status"]>=400
        print("PASS  pinned oauth-flow/"+suite,client,"->",server,"PostgreSQL" if postgres else "SQLite")

def cluster(suite, client, postgres):
    """Run the two identical application scenarios on SQL-backed replicas."""
    from postgres import database_flags
    a,replica,b=Node("rust"),Node("rust"),Node(client)
    with ExitStack() as stack:
        stack.enter_context(tls_nodes(a,replica,b))
        replica.identity=a.identity
        data=Path(stack.enter_context(tempfile.TemporaryDirectory()))/"data"
        shared=["--datadir="+str(data),"--crypto.storage=sql","--discovery.server.ids=e2e-test",
                *database_flags(stack,a,postgres)]
        for node in (a,replica):
            stack.enter_context(node.run(*shared,prepare=configure("clustering",a,"nodeA")))
        stack.enter_context(b.run(*database_flags(stack,b,postgres),prepare=configure("clustering",a,"nodeB")))
        report=shell("clustering/"+suite,a,b,replica=replica)
        for expected in ("Vendor B registered","access token is active","employee_name claim is present","success!"):
            assert expected in report, expected
    print("PASS  pinned clustering/"+suite,"assertions",client,"-> Rust SQL replicas",
          "PostgreSQL" if postgres else "SQLite")

def x509(kind):
    from iam import A,introspect
    from vcr import claims,decode64,B
    a=Node(kind)
    command=[str(TOOLS/"x509-vc"),str(SUITES/"oauth-flow/didx509/certs")]
    with tls_nodes(a),a.run("--discovery.server.ids=e2e-test",prepare=configure("didx509",a,"nodeA")):
        report=shell("oauth-flow/didx509",a,x509=command)
        assert "Registration found" in report and "Introspection response" in report
        token=re.search(r"Access token: ([^\s]+)",report).group(1)
        evidence=introspect(a,token,True)
        vp=evidence["vps"][0]
        vc=a.internal(B+"/holder/vendorA/vc")[0]
        def alg(compact):
            return json.loads(decode64(compact.split(".")[0]))["alg"]
        assert alg(vc)=="PS256" and alg(vp)=="ES256"
        assert claims(vc)["iss"].startswith("did:x509:0:sha256:")
    print("PASS  pinned oauth-flow/didx509 on",kind,"real PS256 fixture and ES256 holder")

if __name__=="__main__":
    for kind in ("go","rust"):
        basic(kind)
        x509(kind)
        for suite in ("redis","memcached"):
            cluster(suite,kind,False)
            if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
                cluster(suite,kind,True)
    for pair in [("go","go"),("rust","rust"),("go","rust"),("rust","go")]:
        auth(*pair)
        if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
            auth(*pair,postgres=True)
