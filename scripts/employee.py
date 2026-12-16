"""Run the pinned employee test with a local HTTPS redirect client in place of Chrome."""
from contextlib import ExitStack
import os
import re
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from harness import REF, ROOT, Node, tls_nodes
from postgres import database_flags

SUITE = REF / "e2e-tests/browser/openid4vp_employeecredential"


def build(work):
    """Reuse the upstream Go client, setup, user data and all token assertions."""
    test = (SUITE / "main_test.go").read_text()
    flow = (SUITE / "openid4vp.go").read_text()
    util = (SUITE.parent / "util.go").read_text()
    for source, replacement in [
        ('"github.com/chromedp/chromedp"', ""),
        ('"github.com/nuts-foundation/nuts-node/v6/e2e-tests/browser"', ""),
        ("browser.IssueOrganizationCredential", "IssueOrganizationCredential"),
        ('"http://localhost:18081"', 'os.Getenv("INTERNAL_A")'),
        ('"http://localhost:28081"', 'os.Getenv("INTERNAL_B")'),
        ("browser.NewChrome(headless)", "context.WithTimeout(context.Background(), 25*time.Second)"),
        ('err := chromedp.Run(ctx, chromedp.Navigate("about:blank"))\n\trequire.NoError(t, err)', ""),
        ("chromedp.Run(ctx, chromedp.Navigate(redirectSession.RedirectUri))",
         "followRedirects(ctx, redirectSession.RedirectUri)"),
        ('"https://nodeA/oauth2/"', 'publicA+"/oauth2/"'),
        ('"https://nodeB/oauth2/"', 'publicB+"/oauth2/"'),
    ]:
        assert test.count(source) == 1, source
        test = test.replace(source, replacement)
    flow = flow.replace('"https://nodeA/oauth2/"', 'publicA+"/oauth2/"').replace('"https://nodeA"', 'publicA')
    util = util.replace("package browser", "package openid4vp_employeecredential")
    assert "chromedp" not in test and "https://node" not in test + flow
    for name, source in [("main_test.go", test), ("openid4vp.go", flow), ("util.go", util)]:
        (work / name).write_text(source)
    shutil.copyfile(ROOT / "scripts/employee/redirect.go", work / "employee.go")
    exe = work / "employee.test"
    subprocess.run(["go", "test", "-c", "-mod=readonly", "-tags=e2e_tests", "-o", exe,
                    *sorted(work.glob("*.go"))], cwd=REF, check=True,
                   env={**os.environ, "GOTOOLCHAIN": "go1.26.12", "CGO_ENABLED": "0"})
    return exe


def check(exe, server, client, postgres):
    a, b = Node(server), Node(client)
    with ExitStack() as stack:
        stack.enter_context(tls_nodes(a, b))
        for node in (a, b):
            stack.enter_context(node.run("--policy.directory=" + str(SUITE / "config/policy"),
                                         *database_flags(stack, node, postgres)))
        env = {"HOME": str(exe.parent), "PATH": os.environ["PATH"], "TEST_CA": str(a.ca),
               "INTERNAL_A": a.api, "INTERNAL_B": b.api, "PUBLIC_A": a.identity, "PUBLIC_B": b.identity}
        result = subprocess.run([exe, "-test.v", "-test.timeout=30s"], env=env, cwd=exe.parent,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=35)
        if result.returncode != 0 or "--- PASS: Test_UserAccessToken_EmployeeCredential" not in result.stdout:
            # Go failure bodies can include private redirects or token responses.
            lines = sorted(set(re.findall(r"main_test\.go:[0-9]+", result.stdout)))
            raise AssertionError(f"Employee test failed for {client} -> {server} at {lines}")
    print("PASS  pinned Go employee credential assertions", client, "->", server,
          "PostgreSQL" if postgres else "SQLite")


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        binary = build(Path(work))
        for pair in [("go", "go"), ("rust", "rust"), ("go", "rust"), ("rust", "go")]:
            check(binary, *pair, False)
            if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
                check(binary, *pair, True)
