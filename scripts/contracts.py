"""Compare minimal requests, listener placement, media type and top-level shape.

This checks the contract boundaries in the pinned specifications. Successful
protocol and cryptographic behavior are checked separately in the flow suites.
"""
from urllib.parse import quote
import json
import os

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


def request(node, method, path, op, operation):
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
    path = path.format(**params)
    internal = path.startswith(("/internal/", "/metrics", "/health"))
    call = node.internal if internal else node.public
    body, headers = None, {}
    if method in ("POST", "PUT", "PATCH") or op == "untrustIssuer":
        fields = operation.get("requestBody", {}).get("content", {})
        if "application/x-www-form-urlencoded" in fields:
            body, headers = "", {"Content-Type": "application/x-www-form-urlencoded"}
        else:
            body = {}
    if internal:
        node.public(path, method, body, headers, status=404)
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
    for methods in specs.values():
        for method, path, op, operation, state in methods:
            if state.startswith("Excluded"):
                continue
            assert op not in results, op
            results[op] = request(node, method, path, op, operation)
    assert len(results) == 69
    return results


def compare(go, rust, storage):
    assert set(go) == set(rust)
    for op, expected in go.items():
        if op in EARLY_REJECTION:
            assert expected == EARLY_REJECTION[op], (op, expected)
            expected = (400, *PROBLEM)
        assert rust[op] == expected, (op, expected, rust[op])
    print(f"PASS  {storage} {len(go)} pinned HTTP operations, {len(go)-len(EARLY_REJECTION)} matching "
          f"minimal responses, {len(EARLY_REJECTION)} expected earlier rejections, internal port isolation")


def main():
    specs = inventory()
    with Node("go").run(prepare=policy) as oracle:
        go = probe(oracle, specs)
    with Node("rust").run(prepare=policy) as node:
        compare(go, probe(node, specs), "SQLite")
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        with database() as dsn, Node("rust").run("--storage.sql.connection=" + dsn, prepare=policy) as node:
            compare(go, probe(node, specs), "PostgreSQL")


if __name__ == "__main__":
    main()
