#!/usr/bin/env python3
"""Regenerate the inventory and HTTP samples from the pinned node and Rust build."""
from argparse import ArgumentParser
import os
import re
import subprocess
import tempfile
from contracts import listener, sqlite_pair
from harness import GO, ROOT, RUST
from inventory import COVERAGE, inventory


def operations(parts):
    groups = inventory()
    states = [operation[-1] for methods in groups.values() for operation in methods]
    excluded = sum(state.startswith("Excluded") for state in states)
    go, rust = sqlite_pair(groups)
    assert len(go) == len(states) - excluded
    parts.extend([
        "## Operations", "",
        f"The pinned specifications contain {len(states)} operations. {len(go)} are in scope. "
        f"{excluded} belong to the excluded APIs.", "",
        "The **Go / Rust** columns show observed HTTP status codes for one [minimal request](scripts/contracts.py) "
        "per operation on SQLite. The fixtures include missing objects and empty request bodies. "
        "A 4xx or 5xx in this column can be the expected response to that input. "
        "The [test report](TEST_RESULTS.md) covers successful workflows and negative tests. "
        "An em dash means the operation was excluded.", "",
    ])
    for group, methods in groups.items():
        parts.extend([f"### `{group}`", "",
                      "| Method and path | Operation | Listener | Go / Rust | Coverage |",
                      "|---|---|---|---|---|"])
        for method, path, op, _, state in methods:
            if state.startswith("Excluded"):
                port, sample = "—", "—"
            else:
                port = listener(path)
                sample = f"{go[op][0]} / {rust[op][0]}"
            parts.append(f"| `{method} {path}` | {op} | {port} | {sample} | {state} |")
        parts.append("")


def config_keys(binary):
    with tempfile.TemporaryDirectory() as work:
        config = subprocess.check_output([binary, "config"], cwd=work, text=True,
                                         env={"HOME": work, "PATH": os.environ["PATH"]})
    return set(re.findall(r"^([a-z][a-z0-9._-]+) -> ", config, re.M))


def settings(parts):
    help_text = subprocess.check_output([GO, "server", "--help"], text=True)
    flags = set(re.findall(r"^.*?--([a-z][a-z0-9._-]+)\s", help_text, re.M))
    keys = config_keys(GO)
    rust = config_keys(RUST)
    extra = keys - flags
    assert len(keys) == 105 and len(flags) == 99 and len(extra) == 6
    assert rust - keys == {"storage.sql.maxconnections", "policy.url"}
    parts.extend([
        "## Server options", "",
        f"The table includes {len(flags)} options from `server --help` and {len(extra)} additional engine settings. "
        f"The Rust config command lists {len(keys & rust)} shared keys. A listed key may have a restricted "
        "set of values or apply only to a legacy subsystem. The coverage column describes these cases.", "",
        "Use dotted names on the command line. Environment variables have the prefix `NUTS_` with uppercase "
        "keys and underscores for dots. For example, use `NUTS_DISCOVERY_CLIENT_REFRESHINTERVAL` for "
        "`discovery.client.refreshinterval`. Use a flag or YAML for the deprecated key with a literal underscore.", "",
        "| Option | Rust input | Coverage |", "|---|---|---|",
    ])
    for key in sorted(flags | extra):
        candidates = [(len(k), v) for k, v in COVERAGE["config"].items()
                      if key == k or key.startswith(k+".")]
        assert candidates, key
        mode = "Yes" if key in rust else "CLI only" if key == "help" else "No"
        parts.append(f"| `{key}` | {mode} | {max(candidates)[1]} |")
    parts.extend([
        "", "### Rust extensions", "",
        "| Option | Default | Behavior |", "|---|---|---|",
        "| `policy.url` | Empty | Use a remote scope mapping in place of local policy files |",
        "| `storage.sql.maxconnections` | 16 | Total SQL pool limit from 1 to 1024 |",
    ])


def main():
    parser = ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail if the checked-in matrix is stale")
    args = parser.parse_args()
    parts = [(ROOT / "scripts/matrix-intro.md").read_text().rstrip(), ""]
    operations(parts)
    settings(parts)
    result = "\n".join(parts)+"\n"
    path = ROOT / "SPEC_MATRIX.md"
    if args.check:
        assert path.read_text() == result, "Run python3 scripts/matrix.py to regenerate SPEC_MATRIX.md"
    else:
        path.write_text(result)


if __name__ == "__main__":
    main()
