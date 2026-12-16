"""Send independent, freshly signed X.509 credentials to both HTTP verifiers."""
import json
import subprocess
from harness import TOOLS, Node
from vcr import verify

VALID = {
    "sha256", "SHA256", "sha384", "sha512", "intermediate", "subject",
    "san", "no-thumbprint", "boundaries", "last-group",
}
# The pinned Go verifier accepts a SHA-1 DID fingerprint and ignores an
# incorrect x5t#S256. The Rust verifier deliberately fails closed on each.
GO_ONLY = {"sha1", "wrong-thumbprint"}


def main():
    cases = json.loads(subprocess.check_output([TOOLS/"x509-cases"]))
    assert len(cases) == 41 and (VALID | GO_ONLY) <= cases.keys()
    for kind in ("go", "rust"):
        accepted = VALID | GO_ONLY if kind == "go" else VALID
        with Node(kind).run() as node:
            for name, token in cases.items():
                try:
                    verify(node, "vc", token, valid=name in accepted)
                except AssertionError as exc:
                    raise AssertionError((kind, name)) from exc
    print("PASS  41 signed did:x509 cases on Go and Rust, 39 matches and two stronger Rust checks")


if __name__ == "__main__":
    main()
