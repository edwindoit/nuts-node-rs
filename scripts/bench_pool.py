#!/usr/bin/env python3
"""Verify many distinct credentials instead of repeating one.

benchmark.py sends the same credential in every request, so a server that caches
per document answers almost every request from that cache. This control issues a
pool larger than such a cache, for several issuers, and restarts the server so
that it starts cold. Each format is measured in three ways:

once    every credential is verified at most once
zipf    skewed reuse of the pool (s=1.1)
repeat  one credential, as in benchmark.py
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

from benchmark import GO, RELEASE, Node, digest, order, source_digest
from vcr import B, issue

FORMATS = ("jwt_vc", "ldp_vc")
MODES = ("once", "zipf", "repeat")
WARMUP = 600


def prepare(node, work, args):
    """Issue the pool. The caller restarts the node on the same data and ports."""
    with node.run(workdir=work, discard_log=True):
        dids = [node.create(f"issuer{i}")[1]["id"] for i in range(args.issuers)]
        def body(fmt, i):
            did = dids[i % len(dids)]
            return json.dumps({"verifiableCredential": issue(node, did, did, fmt, False)}, separators=(",", ":"))
        with ThreadPoolExecutor(args.connections) as pool:
            bodies = {fmt: list(pool.map(lambda i: body(fmt, i), range(WARMUP+args.pool))) for fmt in FORMATS}
    for values in bodies.values():
        if len(set(values)) != len(values):
            raise RuntimeError("credentials must be unique")
    return bodies


def measure(loader, node, bodies, mode, args):
    cfg = {"URL": node.api+B+"/verifier/vc", "Method": "POST", "ContentType": "application/json",
           "Expected": '"validity":true', "Connections": args.connections,
           "WarmupMS": args.warmup_ms, "MeasureMS": args.measure_ms}
    if mode == "repeat":
        cfg["Body"] = bodies[0]
    else:
        cfg |= {"Bodies": bodies, "WarmupBodies": WARMUP, "Mode": mode}
    res = subprocess.run([loader], input=json.dumps(cfg), text=True, capture_output=True,
                         timeout=(args.measure_ms+args.warmup_ms)/1000+30)
    if res.returncode:
        raise RuntimeError("load client failed: "+res.stderr[-512:])
    return json.loads(res.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rust", type=Path, default=RELEASE)
    parser.add_argument("--pool", type=int, default=8000, help="distinct credentials per format")
    parser.add_argument("--issuers", type=int, default=50)
    parser.add_argument("--connections", type=int, default=12)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--measure-ms", type=int, default=5000)
    parser.add_argument("--warmup-ms", type=int, default=1000)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.pool < 2 or args.issuers < 1 or args.trials < 1:
        parser.error("invalid sample settings")
    binaries = {"go": GO, "rust": args.rust.resolve()}
    result = {"sha256": {k: digest(v) for k, v in binaries.items()}, "source_sha256": source_digest(),
              "connections": args.connections, "pool": args.pool, "issuers": args.issuers,
              "warmup_ms": args.warmup_ms, "measure_ms": args.measure_ms,
              "runs": {k: [] for k in binaries}}
    with TemporaryDirectory(prefix="nuts-pool-") as tmp:
        loader = Path(tmp)/"load"
        subprocess.run(["go", "build", "-o", loader, Path(__file__).parent/"load/main.go"], check=True)
        nodes = {}
        for kind, binary in binaries.items():
            node = Node(kind)
            node.binary = binary
            work = Path(tmp)/kind
            work.mkdir()
            nodes[kind] = node, work, prepare(node, work, args)
        for i in range(args.trials):
            for kind in order(list(nodes), i):
                node, work, bodies = nodes[kind]
                samples = {}
                for fmt in FORMATS:
                    for mode in MODES:
                        # A new process for every sample, so no cache carries over.
                        with node.run(workdir=work, discard_log=True):
                            sample = measure(loader, node, bodies[fmt], mode, args)
                        samples[f"{fmt}_{mode}"] = sample
                        print(kind, i+1, fmt, mode, sample["count"], "responses", round(sample["rps"]), "req/s", flush=True)
                result["runs"][kind].append(samples)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2)+"\n")
    print("\n| Request | Go | Rust | Rust / Go |\n|---|---:|---:|---:|")
    for name in result["runs"]["go"][0]:
        go, rust = (median(run[name]["rps"] for run in result["runs"][k]) for k in ("go", "rust"))
        print(f"| {name} | {go:,.0f} | {rust:,.0f} | {rust/go:.2f}× |")


if __name__ == "__main__":
    main()
