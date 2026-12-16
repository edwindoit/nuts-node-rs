"""Exercise the tagged JOSE endpoints with independent PKCS#8 keys.

The native web method issues only signing keys. Provision ephemeral did:key
agreements through the common key_reference schema before starting the nodes.
"""
from base64 import b64encode, urlsafe_b64decode, urlsafe_b64encode
from contextlib import contextmanager, closing
from datetime import datetime, timezone
from pathlib import Path
import json
import sqlite3
import subprocess
import tempfile
from harness import ROOT, Node

BASE = "/internal/crypto/v1/"
DRIVER = ROOT / "scripts/crypto-fixture.mjs"
RAW = b"\x00Nuts JOSE\xff.2026\r\n"
PAYLOAD = b64encode(RAW).decode()
MULTICODEC = {"EdDSA": b"\xed\x01", "ES256": b"\x80\x24", "ES384": b"\x81\x24", "PS256": b"\x85\x24"}


def unb64(text):
    return urlsafe_b64decode(text + "==")


def b58(data):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(data, "big")
    digits = []
    while n:
        n, d = divmod(n, 58)
        digits.append(alphabet[d])
    return "".join(reversed(digits))


def did_key(alg, info):
    jwk = info["jwk"]
    if alg == "PS256":
        raw = unb64(info["pkcs1"])
    else:
        raw = unb64(jwk["x"])
        if jwk["kty"] == "EC":
            raw = bytes([2 + (unb64(jwk["y"])[-1] & 1)]) + raw
    code = "z" + b58(MULTICODEC[alg] + raw)
    return "did:key:" + code, "did:key:" + code + "#" + code


@contextmanager
def provision(kind):
    node = Node(kind)
    with tempfile.TemporaryDirectory(prefix="nuts-jose-") as directory:
        with node.run(workdir=directory):
            node.create("native")
        data = Path(directory) / "data"
        keys = json.loads(subprocess.check_output(["node", DRIVER, "generate", data/"crypto"]))
        with closing(sqlite3.connect(data/"sqlite.db")) as db, db:
            for alg, info in keys.items():
                info["did"], info["kid"] = did_key(alg, info)
                db.execute("INSERT INTO key_reference(kid,key_name,version) VALUES(?,?,'1')", (info["kid"], info["name"]))
        node.agreements = keys
        with node.run(workdir=directory):
            yield node


def signatures(node):
    checks = []
    for alg, info in node.agreements.items():
        kid = info["kid"]
        claims = {"sub": "patient", "iat": 1700000000.5, "roles": ["doctor"],
                  "aud": "https://verifier.example", "exp": "2030-01-01T00:00:00Z", "nbf": "1700000000"}
        jwt = node.internal(BASE+"sign_jwt", "POST", {"kid": kid, "claims": claims})
        header, data, sig = jwt.split(".")
        assert json.loads(unb64(header)) == {"kid":kid, "alg":alg, "typ":"JWT"}
        assert json.loads(unb64(data)) == claims | {"aud": [claims["aud"]], "iat": 1700000000,
                                                    "exp": 1893456000, "nbf": 1700000000}
        checks.append(dict(jwk=info["jwk"], alg=alg, input=b64encode((header+"."+data).encode()).decode(), signature=sig))
        for detached in (False, True):
            req = {"kid": kid, "payload": PAYLOAD, "headers": {"kid": "replace", "typ": "test"}, "detached": detached}
            jws = node.internal(BASE+"sign_jws", "POST", req)
            header, data, sig = jws.split(".")
            assert json.loads(unb64(header)) == {"kid":kid, "alg":alg, "typ":"test"}
            enc = urlsafe_b64encode(RAW).rstrip(b"=")
            assert data == ("" if detached else enc.decode())
            signed = header.encode()+b"."+enc
            checks.append(dict(jwk=info["jwk"], alg=alg, input=b64encode(signed).decode(), signature=sig))
    node.internal(BASE+"sign_jws", "POST", {"kid":kid, "headers":{}, "payload":PAYLOAD, "detached":"true"}, status=400)
    node.internal(BASE+"encrypt_jwe", "POST", {"receiver":kid, "headers":{"kid":kid}, "payload":PAYLOAD}, status=400)
    subprocess.run(["node", DRIVER, "verify"], input=json.dumps(checks).encode(), check=True)
    print("PASS ", node.kind, "JWT, embedded and detached JWS via independent EdDSA, ES256, ES384, PS256 verification")


def credentials(*nodes):
    cases = json.loads(subprocess.check_output(["node", DRIVER, "credentials"]))
    assert len(cases) == 16
    for node in nodes:
        for case in cases:
            jwt = case["jwt"]
            header, data, sig = jwt.split(".")
            assert ("kid" in json.loads(unb64(header))) == case["hasKid"]
            allowed = case["alg"] != "RS512"
            if case["alg"].startswith("PS"):
                assert len(json.loads(unb64(data))["iss"]) > 370
            changed = ("A" if sig[0] != "A" else "B") + sig[1:]
            for wire, expected in ((jwt, allowed), (case["expired"], False), (".".join([header, data, changed]), False)):
                response = node.internal("/internal/vcr/v2/verifier/vc", "POST", {"verifiableCredential":wire})
                assert response["validity"] == expected, (node.kind, case["alg"], case["hasKid"], expected)
            for delta in (-1, 0, 599, 600):
                t=datetime.fromtimestamp(case["now"]+delta,timezone.utc).isoformat()
                response = node.internal("/internal/vcr/v2/verifier/vp", "POST",
                                         {"verifiablePresentation":case["vp"],"validAt":t})
                assert response["validity"]==(allowed and 0<=delta<600), (node.kind,case["alg"],case["hasKid"],delta,response)
                if response["validity"]:
                    assert response["credentials"] is None
        print("PASS ", node.kind, "did:jwk VC and VP, seven algorithms, key IDs, RS512, time boundaries and forged signatures")


def exchange(sender, receiver):
    for alg, info in receiver.agreements.items():
        if alg == "EdDSA":
            continue
        doc = sender.resolve(info["did"])["document"]
        assert doc["keyAgreement"] == [info["kid"]]
        algs = (["RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512"] if alg == "PS256" else
                ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"])
        for mode in algs:
            for enc in ["A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"]:
                headers = {"alg":mode, "enc":enc}
                if sender.kind == "rust" and alg != "PS256":
                    # The pinned Go encryptor does not feed apu/apv to its KDF.
                    # Its decryptor supports both fields.
                    headers.update(apu="YQ", apv="Yg")
                req = {"receiver": info["did"], "payload": PAYLOAD, "headers": headers}
                jwe = sender.internal(BASE+"encrypt_jwe", "POST", req)
                clear = receiver.internal(BASE+"decrypt_jwe", "POST", {"message": jwe})
                assert clear["body"] == PAYLOAD
                expected = dict(headers)
                if "apu" in headers:
                    expected.update(apu="YQ==", apv="Yg==")
                assert expected.items() <= clear["headers"].items(), (alg, mode, enc)
                if "apu" in headers and mode == "ECDH-ES" and enc == "A128GCM":
                    req["receiver"] = sender.agreements[alg]["did"]
                    local = sender.internal(BASE+"encrypt_jwe", "POST", req)
                    received = sender.internal(BASE+"decrypt_jwe", "POST", {"message": local})
                    assert expected.items() <= received["headers"].items()
        for target in ("did", "kid"):
            req = {"receiver": info[target], "payload": PAYLOAD, "headers": {"typ": "test", "example": "ok"}}
            jwe = sender.internal(BASE+"encrypt_jwe", "POST", req)
            h, _, _, _, tag = jwe.split(".")
            header = json.loads(unb64(h))
            assert header["alg"] == ("RSA-OAEP-256" if alg == "PS256" else "ECDH-ES+A256KW")
            assert header["enc"] == "A256GCM" and header["kid"] == info["kid"]
            assert header["typ"] == "test" and header["example"] == "ok"
            res = receiver.internal(BASE+"decrypt_jwe", "POST", {"message": jwe})
            assert res == {"body": PAYLOAD, "headers": header}, (alg, res.keys(), res["headers"].keys())
            altered = ("A" if tag[0] != "A" else "B") + tag[1:]
            corrupted = jwe.rsplit(".", 1)[0] + "." + altered
            bad = receiver.internal(BASE+"decrypt_jwe", "POST", {"message": corrupted}, raw=True, status=None)
            assert bad[0] >= 400 and PAYLOAD.encode() not in bad[2]
    print("PASS ", sender.kind, "->", receiver.kind, "54 explicit JWE combinations, default DID and KID encryption, tampered tags")


if __name__ == "__main__":
    with provision("go") as go, provision("rust") as rust:
        credentials(go,rust)
        signatures(go)
        signatures(rust)
        exchange(go, rust)
        exchange(rust, go)
