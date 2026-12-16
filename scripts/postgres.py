"""Black-box checks in a fresh local PostgreSQL database owned by this test."""
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
from urllib.parse import urlsplit, urlencode
from uuid import uuid4
from harness import Node
from vdr import subject_contract
from vcr import B, KIND, issue, local, verify

@contextmanager
def database():
    base=os.environ["NUTS_TEST_DATABASE"]
    uri=urlsplit(base)
    assert uri.scheme in ("postgres","postgresql") and uri.hostname in ("localhost","127.0.0.1")
    assert not uri.password
    name="nuts_test_"+uuid4().hex
    tools=os.getenv("NUTS_TEST_PG_TOOLS")
    def run(program):
        executable=str(Path(tools)/program) if tools else shutil.which(program)
        assert executable, "PostgreSQL command line tools required"
        subprocess.run([executable,"--maintenance-db",base,name],check=True)
    run("createdb")
    try:
        yield uri._replace(path="/"+name).geturl()
    finally:
        run("dropdb")

def database_flags(stack,node,postgres):
    """Assign one fresh database to this node for the lifetime of stack."""
    if not postgres:
        return []
    dsn=stack.enter_context(database())
    if node.kind=="go":
        # The pinned Go migrations require the postgres URL scheme.
        dsn=dsn.replace("postgresql://","postgres://",1)
    return ["--storage.sql.connection="+dsn]

def main():
    n=Node("rust")
    with database() as dsn,n.run("--crypto.storage=sql","--storage.sql.connection="+dsn):
        subject_contract(n)
        local(n)
        did=n.internal("/internal/vdr/v2/subject/status-test")[0]
        vc=issue(n,did,did)
        verify(n,"vc",vc)
        verify(n,"vc",n.public(urlsplit(vc["credentialStatus"]["statusListCredential"]).path))
        response=n.internal(B+"/issuer/vc/search?"+urlencode({"issuer":did,"credentialType":KIND,"subject":did}))
        assert len(response["verifiableCredentials"])==13
    print("PASS  isolated PostgreSQL application lifecycle")

if __name__=="__main__":
    main()
