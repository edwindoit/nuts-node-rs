"""Internal listener authentication with signatures from the Go module."""
import http.client
import json
from pathlib import Path
import secrets
import subprocess
import tempfile

from harness import Node, TOOLS, RUST
from cli import cli

ROUTE = "/internal/vdr/v2/subject"
FLAGS = ["--http.internal.auth.type=token_v2",
         "--http.internal.auth.audience=internal.example",
         "--http.internal.auth.authorizedkeyspath=authorized_keys"]

def check(kind, credentials):
    node = Node(kind)
    marker = secrets.token_urlsafe(30)
    tokens = credentials["Valid"]
    assert len(tokens) == 12 and len(credentials["Invalid"]) == 9
    with tempfile.TemporaryDirectory() as workdir:
        path = Path(workdir)
        (path/"authorized_keys").write_text(credentials["Keys"])
        with node.run(*FLAGS,"--loggerformat=json",workdir=path):
            assert node.internal("/health")["status"] == "UP"
            assert node.public("/status") == "OK"
            node.public(ROUTE,status=401 if kind=="go" else 404)
            node.public(ROUTE,headers={"Authorization":"Bearer "+tokens[0]},status=404)
            for route, method in [(ROUTE,"GET"),("/internal/vcr/v2/issuer/vc","POST"),
                 ("/internal/auth/v2/accesstoken/introspect","POST"),
                 ("/internal/crypto/v1/sign_jwt","POST"),("/internal/discovery/v1","GET")]:
                node.internal(route,method,status=401)
            for token in tokens:
                node.internal(ROUTE,headers={"Authorization":"Bearer "+token})
            jwt = tokens[0]
            client_file=path/"client-token"
            client_file.write_text(jwt+"\n")
            env={"NUTS_ADDRESS":node.api,"NUTS_TOKEN_FILE":str(client_file)}
            assert json.loads(cli(RUST,"vdr","create-did","--v2","cli-from-file",env=env))[0]["id"]
            client_file.unlink()
            cli(RUST,"vdr","create-did","cli-missing-file",env=env,ok=False)
            env["NUTS_TOKEN"]=jwt
            assert json.loads(cli(RUST,"vdr","create-did","cli-env",env=env))[0]["id"]
            h,p,s = jwt.split(".")
            forged = ".".join([h,p,("x" if s[0]!="x" else "y")+s[1:]])
            for token in [*credentials["Invalid"],forged,"not-a-jwt","x"*4097]:
                node.internal(ROUTE,headers={"Authorization":"Bearer "+token},status=401)
            node.internal(ROUTE,"POST",{"subject":"audited"},{"Authorization":"Bearer "+jwt})
            node.internal(ROUTE+"?secret="+marker,headers={"Authorization":"Bearer "+jwt})
            if kind=="rust":
                con=http.client.HTTPConnection("127.0.0.1",node.api_port,timeout=5)
                try:
                    con.putrequest("GET",ROUTE)
                    con.putheader("Authorization","Bearer "+jwt)
                    con.putheader("Authorization","Bearer "+tokens[1])
                    con.endheaders()
                    assert con.getresponse().status==401
                finally:
                    con.close()
                node.internal(ROUTE,"POST",{"subject":marker},{"Authorization":"Bearer "+jwt})
                node.internal(ROUTE+"/"+marker,headers={"Authorization":"Bearer "+jwt})
                node.internal(ROUTE,headers={"Authorization":"Bearer "+marker},status=401)
        if kind=="rust":
            log=(path/"process.log").read_text()
            assert marker not in log and all(t not in log for t in tokens+credentials["Invalid"])
            events=[json.loads(line) for line in log.splitlines()]
            audit=[e["fields"] for e in events if e["target"]=="audit"]
            assert any(r.get("event")=="AccessGranted" and r.get("issuer")=="operator@example.test" for r in audit)
            assert any(r.get("event")=="AccessDenied" for r in audit)
    print("PASS  token_v2",kind,"12 SSH/JWK combinations, invalid claims, tampering, listener separation")

if __name__=="__main__":
    fixtures=json.loads(subprocess.check_output([TOOLS/"internal-tokens"]))
    for implementation in ["go","rust"]:
        check(implementation,fixtures)
