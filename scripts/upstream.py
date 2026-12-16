"""Run assertion sections from the pinned shell suites against supervised nodes."""
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from harness import REF

SUITES = REF/"e2e-tests"

def shell(suite, a, b=None, *, script="run-test.sh"):
    """Replace Docker lifecycle commands and the assigned loopback ports only."""
    source = SUITES/suite/script
    text = source.read_text()
    text, count = re.subn(r"(?m)^[ \t]*docker compose (?:up|down|rm|stop)\b[^\n]*", ":", text)
    assert count and "docker " not in text.lower().replace("docker containers", ""), suite
    for base, node in [(18080,a), (28080,b)]:
        if node:
            text = text.replace(f"http://localhost:{base+1}",node.api)
            text = text.replace(f"http://localhost:{base}",node.pub)
    with tempfile.TemporaryDirectory(prefix="nuts-upstream-") as tmp:
        target = Path(tmp)/suite
        target.mkdir(parents=True)
        shutil.copyfile(SUITES/"util.sh",Path(tmp)/"util.sh")
        proc = subprocess.run(["bash","-e"],cwd=target, input=text,text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,timeout=60)
        if proc.returncode:
            raise AssertionError(f"{suite} failed ({proc.returncode})\n"+proc.stdout[-1000:])
        return proc.stdout
