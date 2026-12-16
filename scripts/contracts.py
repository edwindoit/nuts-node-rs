"""Compare minimal requests, listener placement, media type and top-level shape.

This checks the contract boundaries in the pinned specifications. Successful
protocol and cryptographic behavior are checked separately in the flow suites.
"""
from urllib.parse import quote
import json
import os
import re

from harness import Node
from iam import policy
from inventory import inventory
from issuance import provision
from postgres import database

PROBLEM = ("application/problem+json", ["detail", "status", "title"])
# The Go router permits changing trust and services without the required data.
# The Rust router rejects those changes and validates scope before doing I/O.
EARLY_REJECTION = {
    "trustIssuer": (204, "", None),
    "untrustIssuer": (204, "", None),
    "createService": (200, "application/json", "list"),
    "updateService": (200, "application/json", "list"),
    "requestServiceAccessToken": (500, *PROBLEM),
}


def resource(node, path, op):
    params = {
        "subjectID": "site", "id": "absent", "serviceId": "missing", "serviceID": "missing",
        "page": "0", "credentialType": "NutsOrganizationCredential",
        "kid": quote(node.kid, safe=""), "sessionID": "missing",
        "did": quote(node.did, safe="") if path.startswith("/n2n") else node.did,
    }
    if op == "subjectDIDs" or "service" in path or "verificationmethod" in path:
        params["id"] = "site"
    if op == "getTenantWebDID":
        params["id"] = node.did.rsplit(":", 1)[1]
    return path.format(**params)


def listener(path):
    if path == "/status" or path.startswith("/status/"):
        return "Both"
    if path in {"/health", "/metrics"} or path.startswith("/internal/"):
        return "Internal"
    return "Public"


def request(node, method, path, op, operation):
    path=resource(node,path,op)
    placement = listener(path)
    call = node.internal if placement == "Internal" else node.public
    body, headers = None, {}
    if method in ("POST", "PUT", "PATCH") or op == "untrustIssuer":
        fields = operation.get("requestBody", {}).get("content", {})
        if "application/x-www-form-urlencoded" in fields:
            body, headers = "", {"Content-Type": "application/x-www-form-urlencoded"}
        else:
            body = {}
    if placement == "Internal":
        node.public(path, method, body, headers, status=404)
    elif placement == "Public":
        node.internal(path, method, body, headers, status=404)
    else:
        node.internal(path, method, body, headers)
    code, headers, data = call(path, method, body, headers, status=None, raw=True)
    media = {k.lower(): v for k, v in headers.items()}.get("content-type", "").split(";")[0]
    shape = "text" if data else None
    if data and "json" in media:
        obj = json.loads(data)
        if media == PROBLEM[0]:
            assert int(obj["status"]) == code, op
        if op == "listSubjects":
            assert len(obj) == 2 and "site" in obj
            shape = "map"
        elif op == "getDiagnostics":
            if node.kind == "go":
                del obj["network"]
            shape = sorted(obj)
        else:
            shape = sorted(obj) if isinstance(obj, dict) else type(obj).__name__
        if op == "verifyVC":
            assert obj["validity"] is False
    return code, media, shape


def probe(node, specs):
    provision(node)
    results = {}
    excluded = 0
    for methods in specs.values():
        for method, path, op, operation, state in methods:
            if state.startswith("Excluded"):
                excluded += 1
                if node.kind == "rust":
                    # No v1 network, auth, didman or did:nuts route may be
                    # reachable via either of the web-only listeners.
                    target = re.sub(r"\{[^}]+\}", "absent", path)
                    node.internal(target, method, status=404)
                    node.public(target, method, status=404)
                continue
            assert op not in results, op
            results[op] = request(node, method, path, op, operation)
    assert len(results) == 69 and excluded == 36
    return results


def compare(go, rust, storage):
    assert set(go) == set(rust)
    for op, expected in go.items():
        if op in EARLY_REJECTION:
            assert expected == EARLY_REJECTION[op], (op, expected)
            expected = (400, *PROBLEM)
        assert rust[op] == expected, (op, expected, rust[op])
    if storage:
        print(f"PASS  {storage} {len(go)} pinned HTTP operations, {len(go)-len(EARLY_REJECTION)} matching "
              f"minimal responses, {len(EARLY_REJECTION)} expected earlier rejections, 36 excluded on both listeners")


def sqlite_pair(specs, announce=False):
    with Node("go").run(prepare=policy) as oracle:
        go = probe(oracle, specs)
    with Node("rust").run(prepare=policy) as node:
        rust = probe(node, specs)
    compare(go, rust, "SQLite" if announce else None)
    return go, rust


def malformed(specs):
    from discovery import S,service
    from pathlib import Path
    from tempfile import TemporaryDirectory
    node=Node("rust")
    samples=(b"[]",b"123",b"false",b'"string"',b"null",b'{"item":1,"it\\u0065m":2}',
             b'{"a":',b'{"a":1}{}',b'{"a":"\\udc00"}',b'{"a":'+b'['*65+b'0'+b']'*65+b'}')
    attempts=0
    with TemporaryDirectory() as work:
        with node.run("--discovery.server.ids="+S,"--discovery.client.refreshinterval=0s",prepare=service(node),
                      workdir=work):
            provision(node)
            for methods in specs.values():
                for method,template,op,operation,state in methods:
                    if state.startswith("Excluded") or "application/json" not in operation.get("requestBody",{}).get("content",{}):
                        continue
                    path=resource(node,template,op).replace("/discovery/missing","/discovery/"+S).replace("/discovery/v1/missing","/discovery/v1/"+S)
                    call=node.internal if path.startswith("/internal/") else node.public
                    for i,body in enumerate(samples):
                        code,_,data=call(path,method,body,{"Content-Type":"application/json"},status=None,raw=True)
                        if op=="validateDPoPProof" and code==200:
                            assert json.loads(data)["valid"] is False
                        else:
                            assert 400<=code<500,(op,i,code,data[:100])
                        attempts+=1
            assert node.internal("/internal/vdr/v2/subject")=={"site":[node.did]}
            assert len(node.resolve(node.did)["document"]["verificationMethod"])==1
            assert node.internal("/health")["status"]=="UP"
        assert "panicked" not in (Path(work)/"process.log").read_text()
    print("PASS ",attempts,"malformed JSON request checks with no state change or panic")


def main():
    specs = inventory()
    malformed(specs)
    baseline, _ = sqlite_pair(specs, announce=True)
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        with database() as dsn:
            # The pinned Go migrations require the postgres URL scheme.
            conn = dsn.replace("postgresql://", "postgres://", 1)
            with Node("go").run("--storage.sql.connection=" + conn, prepare=policy) as oracle:
                go = probe(oracle, specs)
        with database() as dsn, Node("rust").run("--storage.sql.connection=" + dsn, prepare=policy) as node:
            compare(go, probe(node, specs), "PostgreSQL")
        for op in go:
            assert go[op] == baseline[op], (op, go[op], baseline[op])


if __name__ == "__main__":
    main()
