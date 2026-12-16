"""Inventory shared by the generated matrix and the live HTTP comparisons."""
from collections import defaultdict
from pathlib import Path
import subprocess
import yaml
from harness import REF, ROOT

COMMIT = "9c3bc8e0a2ada88973399f3066d63590df229c6e"
COVERAGE = yaml.safe_load((ROOT / "scripts/coverage.yaml").read_text())


def inventory():
    def git(*args):
        return subprocess.check_output(["git", "--no-optional-locks", *args], cwd=REF, text=True).strip()

    assert git("rev-parse", "HEAD") == git("rev-parse", "v6.2.23^{commit}") == COMMIT
    assert not git("status", "--porcelain"), "reference checkout has local edits"
    groups = defaultdict(list)
    used = set()
    root = REF / "docs/_static"
    for file in sorted(root.rglob("*.yaml")):
        group = str(file.relative_to(root))
        paths = yaml.safe_load(file.read_text()).get("paths", {})
        for path, methods in paths.items():
            for method, operation in methods.items():
                if method not in ("get", "post", "put", "head", "delete", "patch"):
                    continue
                op = operation["operationId"]
                key = f"{group}#{op}"
                key = key if key in COVERAGE["api"] else group
                state = COVERAGE["api"][key]
                assert state and "Pending" not in state, (group, op)
                used.add(key)
                groups[group].append((method.upper(), path, op, operation, state))
    assert set(COVERAGE["api"]) == used, set(COVERAGE["api"]) - used
    return groups
