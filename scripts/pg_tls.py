"""Verify the strict Rust profile over mutually authenticated PostgreSQL TLS.

The disposable database accepts Unix connections only. A loopback TLS terminator
authenticates ephemeral clients, then pipes the real PostgreSQL protocol to it.
No operating system trust or database authentication settings are changed.
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit
from harness import Node, TOOLS
from postgres import database
from security import FLAGS, ROUTE


def main():
    with tempfile.TemporaryDirectory() as work, database() as dsn:
        uri = urlsplit(dsn)
        directory = parse_qs(uri.query).get("host", [""])[0]
        if not directory.startswith("/"):
            print("SKIP  PostgreSQL mTLS test requires a private test socket")
            return
        socket = Path(directory) / (".s.PGSQL." + str(uri.port or 5432))
        assert socket.is_socket()
        ca = Path(work)/"test-ca.pem"
        keys = json.loads(subprocess.check_output([TOOLS/"internal-tokens"]))
        (Path(work)/"authorized_keys").write_text(keys["Keys"])
        auth = {"Authorization":"Bearer "+keys["Valid"][0]}
        args = [TOOLS/"tlsproxy",ca,"postgres:"+str(socket)]
        with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proxy:
            try:
                port, = json.loads(proxy.stdout.readline())
                options = {"sslmode":"verify-full", "sslrootcert":str(ca),
                           "sslcert":str(ca)+".client","sslkey":str(ca)+".key"}
                marker = secrets.token_urlsafe(24)
                node = Node("rust")
                node.identity = "https://node.example.nl"
                def start(host, params):
                    url = f"postgresql://{uri.username}:{marker}@{host}:{port}{uri.path}?{urlencode(params)}"
                    return node.run(*FLAGS,"--strictmode=true","--crypto.storage=sql","--loggerformat=json",
                                    workdir=work,environment={"NUTS_STORAGE_SQL_CONNECTION":url})
                with start("localhost",options):
                    assert node.internal("/health")["status"]=="UP"
                    node.internal(ROUTE,status=401)
                    node.public(ROUTE,headers=auth,status=404)
                    result=node.internal(ROUTE,"POST",{"subject":"strict"},auth)
                    doc=result["documents"][0]
                    assert doc["id"].startswith("did:web:node.example.nl:iam:")
                    assert node.public("/iam/"+doc["id"].split(":")[-1]+"/did.json")==doc
                log = Path(work)/"process.log"
                assert marker not in log.read_text()
                for host, omit in [("127.0.0.1",set()),("localhost",{"sslrootcert"}),
                                   ("localhost",{"sslcert","sslkey"})]:
                    try:
                        with start(host,{k:v for k,v in options.items() if k not in omit}):
                            raise AssertionError("unverified TLS connection")
                    except RuntimeError as err:
                        assert "startup failed" in str(err) and marker not in str(err)
                        assert marker not in log.read_text()
                with start("localhost",options):
                    assert node.internal(ROUTE,headers=auth)=={"strict":[doc["id"]]}
                    body={"kid":doc["assertionMethod"][0],"claims":{"iss":doc["id"]}}
                    assert node.internal("/internal/crypto/v1/sign_jwt","POST",body,auth).count(".")==2
                    assert node.public("/oauth2/strict/oauth-client")["client_id_scheme"]=="entity_id"
                    node.internal(ROUTE+"/strict","DELETE",headers=auth,status=204)
                    assert node.internal(ROUTE+"/strict",headers=auth)==[doc["id"]]
                    node.public("/oauth2/strict/oauth-client",status=400)
                    node.internal("/internal/crypto/v1/sign_jwt","POST",body,auth,status=400)
                    endpoint="/internal/auth/v2/strict/request-service-access-token"
                    result=node.internal(endpoint,"POST",{"scope":"s","authorization_server":node.identity+"/oauth2/strict"},auth,status=400)
                    assert "subject not found" in result["detail"]
                    assert node.public("/oauth2/strict/token","POST","grant_type=invalid",
                                       {"Content-Type":"application/x-www-form-urlencoded"},status=400)["error"]=="invalid_request"
            finally:
                proxy.terminate()
    print("PASS  strict profile with PostgreSQL mTLS, hostname, CA, client certificate, restart and deactivation")


if __name__ == "__main__":
    main()
