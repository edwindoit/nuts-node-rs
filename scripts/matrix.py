#!/usr/bin/env python3
"""Regenerate the inventory from the pinned checkout and binary (requires PyYAML)."""
from argparse import ArgumentParser
import re
import subprocess
from harness import GO, ROOT
from inventory import COVERAGE, inventory

parser = ArgumentParser()
parser.add_argument("--check", action="store_true", help="fail if the checked-in matrix is stale")
args = parser.parse_args()
parts = [(ROOT / "scripts/matrix-intro.md").read_text().rstrip(), "", "## Operations", ""]
groups = inventory()
states = [operation[-1] for methods in groups.values() for operation in methods]
excluded = sum(state.startswith("Excluded") for state in states)
parts += [f"The pinned specifications contain {len(states)} operations. "
          f"{len(states)-excluded} are in scope. {excluded} belong to the excluded APIs.", ""]
for group, methods in groups.items():
    parts.extend([f"### `{group}`", "", "| Method and path | Operation | Coverage |", "|---|---|---|"])
    for method, path, op, _, state in methods:
        parts.append(f"| `{method} {path}` | {op} | {state} |")
    parts.append("")
help_text = subprocess.check_output([GO, "server", "--help"],text=True)
flags = set(re.findall(r"^.*?--([a-z][a-z0-9._-]+)\s",help_text,re.M))
extra = {"auth.http.timeout","pki.denylist.url","pki.denylist.trustedsigner","crypto.external.address",
         "crypto.external.timeout","discovery.client.refresh_interval"}
parts.extend(["## Server options", "", f"The table includes {len(flags)} options from `server --help` "
              f"and {len(extra-flags)} additional engine settings. CLI uses dotted names. The environment "
              "prefix is `NUTS_` with uppercase keys and underscores for dots.", "",
              "| Option | Coverage |", "|---|---|"])
for key in sorted(flags | extra):
    candidates = [(len(k), v) for k,v in COVERAGE["config"].items() if key == k or key.startswith(k+".")]
    assert candidates, key
    state = max(candidates)[1]
    parts.append(f"| `{key}` | {state} |")
result = "\n".join(parts)+"\n"
path = ROOT / "SPEC_MATRIX.md"
if args.check:
    assert path.read_text() == result, "Run python3 scripts/matrix.py to regenerate SPEC_MATRIX.md"
else:
    path.write_text(result)
