#!/usr/bin/env python3
"""Regenerate the inventory from the pinned checkout and binary (requires PyYAML)."""
from pathlib import Path
import os, re, subprocess
import yaml

ref = Path(os.getenv("REF", "/tmp/nuts-node-v6.2.23"))
oracle = os.getenv("ORACLE", "/tmp/nuts-tools/nuts")
commit = "9c3bc8e0a2ada88973399f3066d63590df229c6e"
assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ref, text=True).strip() == commit
coverage = yaml.safe_load(Path("scripts/coverage.yaml").read_text())
parts = [Path("scripts/matrix-intro.md").read_text().rstrip(), "", "## Operations", ""]
for file in sorted((ref / "docs/_static").rglob("*.yaml")):
    group = str(file.relative_to(ref / "docs/_static"))
    paths = yaml.safe_load(file.read_text()).get("paths", {})
    if not paths:
        continue
    parts.extend([f"### `{group}`", "", "| Method and path | Operation | Coverage |", "|---|---|---|"])
    for path, methods in paths.items():
        for method, op in methods.items():
            if method not in ("get", "post", "put", "head", "delete", "patch"):
                continue
            key = op["operationId"]
            state = coverage["api"].get(f"{group}#{key}", coverage["api"].get(group, "Pending"))
            parts.append(f"| `{method.upper()} {path}` | {key} | {state} |")
    parts.append("")
help_text = subprocess.check_output([oracle, "server", "--help"],text=True)
flags = set(re.findall(r"^.*?--([a-z][a-z0-9._-]+)\s",help_text,re.M))
parts.extend(["## Server options", "", "Includes YAML-only engine options. CLI uses dotted names. The environment prefix is `NUTS_` with uppercase keys and underscores for dots.", "", "| Option | Coverage |", "|---|---|"])
extra = {"auth.http.timeout","pki.denylist.url","pki.denylist.trustedsigner","crypto.external.address","crypto.external.timeout","discovery.client.refresh_interval"}
for key in sorted(flags | extra):
    candidates = [(len(k), v) for k,v in coverage["config"].items() if key == k or key.startswith(k+".")]
    state = max(candidates)[1] if candidates else "Pending"
    parts.append(f"| `{key}` | {state} |")
Path("SPEC_MATRIX.md").write_text("\n".join(parts)+"\n")
