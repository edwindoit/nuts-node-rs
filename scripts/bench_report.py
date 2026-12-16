#!/usr/bin/env python3
"""Collect the release measurements or regenerate the report without running a benchmark."""
import argparse
import json
import math
import os
from pathlib import Path
import re
from statistics import geometric_mean, median
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OPERATIONS = {
    "status": "Status",
    "did_web": "Local did:web",
    "introspect": "Active token",
    "jwt_vc": "Verify JWT VC",
    "ldp_vc": "Verify JSON-LD VC",
    "s2s": "New service token",
}
CASES = {
    "JWS/EdDSA": "Ed25519",
    "JWS/ES256": "P-256",
    "JWS/ES384": "P-384",
    "JWS/PS256": "RSA-3072 PSS",
    "PEX/match": "PEX match",
    "PEX/miss": "PEX miss",
    "PEX/select": "PEX selection and claims",
    "RFC7662/standard": "Standard introspection",
    "RFC7662/extended": "Extended introspection",
    "RFC7662/unknown_sqlite": "Unknown token",
}
JSON_CASES = {"vp": "JWT presentation claims", "extended": "Extended introspection", "ldp": "Signed JSON-LD credential"}
SERVERS = {"go": "Go v6.2.23", "r1": "Rust R1", "r2": "Rust R2 turbo"}
ALLOCATORS = {"native": "System", "mimalloc": "mimalloc", "jemalloc": "jemalloc"}


def read(path):
    return json.loads(path.read_text())


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n")


def criterion(simd=False):
    root = Path(os.environ.get("CARGO_TARGET_DIR", ROOT/"target"))/"criterion"
    names = list(CASES)
    if simd:
        names.extend(f"JSON/{kind}_{case}" for case in JSON_CASES for kind in ("serde", "simd"))
    out = {}
    for name in names:
        results = read(root/name/"new/estimates.json")
        data = results["slope"] or results["mean"]
        assert data["confidence_interval"]["confidence_level"] == 0.95
        out[name] = data
    return out


def go_benchmarks(path):
    text = path.read_text()
    assert "\nPASS\n" in text and "FAIL" not in text
    out = {}
    for name, count, ns in re.findall(
        r"^BenchmarkNuts(?:Policy/)?([\w/]+)-\d+\s+(\d+)\s+([\d.]+) ns/op", text, re.M
    ):
        out.setdefault(name, []).append({"iterations": int(count), "ns": float(ns)})
    assert set(out) == {name.replace("unknown_sqlite", "unknown_memory") for name in CASES}
    assert all(len(trials) == 3 for trials in out.values())
    return out


def collect(folder, allocator):
    return {
        "http": read(folder/"http.json"),
        "r1_commit": subprocess.check_output(
            ["git", "rev-parse", "v6.2.23-r1^{commit}"], cwd=ROOT, text=True
        ).strip(),
        "allocator": allocator,
        "pgo_training": {"profile_sha256": (folder/"profile.sha256").read_text().strip(),
                         "http": read(folder/"training.json")},
        "ablation": {name: read(folder/f"{name}.json") for name in ("build", "paths", "allocators", "pgo")},
        "controls": {name: read(folder/f"{name}.json") for name in ("distinct", "serial")},
        "go_benchmarks": go_benchmarks(folder/"go.txt"),
        "criterion_ns": {key: read(folder/f"criterion-{key}.json") for key in ("r1", "r2")},
    }


def check_run(run, labels, connections=12, operations=OPERATIONS):
    assert set(run["runs"]) == set(run["startup"]) == set(run["sha256"]) == set(labels)
    assert (run["connections"], run["warmup_ms"], run["measure_ms"]) == (connections, 1000, 5000)
    for label in labels:
        assert len(run["runs"][label]) == 5 and len(run["startup"][label]) == 21
        for trial in run["runs"][label]:
            assert set(trial) == set(operations)
            for s in trial.values():
                assert 0 < s["p50_us"] <= s["p99_us"] < 1_000_000 and s["count"] > 0
                assert s["seconds"] >= run["measure_ms"]/1000
                assert math.isclose(s["rps"], s["count"]/s["seconds"], rel_tol=0.000002)


def validate(data):
    http, ab = data["http"], data["ablation"]
    check_run(http, SERVERS)
    check_run(ab["build"], ["r1", "fat", *ALLOCATORS])
    check_run(ab["paths"], ["base", "ld", "shared", "grouped", "wide", "tight", "simd"])
    check_run(ab["allocators"], ALLOCATORS)
    check_run(ab["pgo"], ["plain", "serde", "pgo"])
    for key in ("paths", "allocators", "pgo"):
        assert len(set(ab[key]["sha256"].values())) == len(ab[key]["runs"])
    for run in ab.values():
        for key in ("spec", "go_commit", "rust_version", "go_version", "cpu", "platform", "logical_cpu", "memory_bytes"):
            assert run[key] == http[key], key
    for key in ("paths", "allocators", "pgo"):
        assert ab[key]["source_sha256"] == http["source_sha256"]
    assert ab["build"]["sha256"]["r1"] == http["sha256"]["r1"]
    assert ab["build"]["sha256"]["mimalloc"] == ab["paths"]["sha256"]["base"]
    assert ab["paths"]["sha256"]["simd"] == ab["allocators"]["sha256"]["mimalloc"]
    assert ab["allocators"]["sha256"][data["allocator"]] == ab["pgo"]["sha256"]["plain"]
    if data["allocator"] == "mimalloc":
        assert ab["paths"]["sha256"]["tight"] == ab["pgo"]["sha256"]["serde"]
    assert ab["pgo"]["sha256"]["pgo"] == http["sha256"]["r2"]
    training = data["pgo_training"]
    assert re.fullmatch(r"[a-f0-9]{64}", training["profile_sha256"])
    assert training["http"]["source_sha256"] == http["source_sha256"]
    train, = training["http"]["runs"]["train"]
    assert set(train) == set(OPERATIONS) and all(t["count"] > 0 for t in train.values())
    distinct, serial = data["controls"]["distinct"], data["controls"]["serial"]
    assert distinct["source_sha256"] == serial["source_sha256"] == http["source_sha256"]
    assert distinct["sha256"] == http["sha256"] and distinct["connections"] == 1
    for k in SERVERS:
        assert len(distinct["runs"][k]) == 5
        for sample in distinct["runs"][k]:
            for name in ("first", "repeat"):
                s = sample[name]
                assert s["count"] == 512 and 0 < s["p50_us"] <= s["p99_us"]
                assert math.isclose(s["rps"], s["count"]/s["seconds"])
    check_run(serial, ["shared", "grouped"], 1, ["s2s"])
    for name in ("shared", "grouped"):
        assert serial["sha256"][name] == ab["paths"]["sha256"][name]
    for release in ("r1", "r2"):
        for case in CASES:
            assert data["criterion_ns"][release][case]["point_estimate"] > 0


def metric(run, variant, name, key="rps"):
    return median(trial[name][key] for trial in run["runs"][variant])


def requests(run):
    return sum(s["count"] for trials in run["runs"].values() for t in trials for s in t.values())


def memory(run, label):
    ready = median(s["rss_kib"] for s in run["startup"][label])
    loaded = median(max(s["rss_kib"] for s in t.values()) for t in run["runs"][label])
    return ready/1024, loaded/1024


def relative(run, before, after, key="rps"):
    return geometric_mean(metric(run, after, op, key)/metric(run, before, op, key) for op in OPERATIONS)


def ablations(data):
    ab = data["ablation"]
    for label, run, before, after in [
        ("Fat LTO profile", "build", "r1", "fat"),
        ("Native CPU", "build", "fat", "native"),
        ("mimalloc before code changes", "build", "native", "mimalloc"),
        ("jemalloc before code changes", "build", "native", "jemalloc"),
        ("JSON-LD digest reuse", "paths", "base", "ld"),
        ("Shared router state", "paths", "ld", "shared"),
        ("SQLite group commit", "paths", "shared", "grouped"),
        ("Compact cached bodies", "paths", "grouped", "tight"),
        ("SIMD encoding on mimalloc", "paths", "tight", "simd"),
        ("mimalloc after code changes", "allocators", "native", "mimalloc"),
        ("jemalloc after code changes", "allocators", "native", "jemalloc"),
        ("SIMD encoding recheck", "pgo", "serde", "plain"),
        ("PGO", "pgo", "plain", "pgo"),
    ]:
        ratios = [metric(ab[run], after, op)/metric(ab[run], before, op) for op in OPERATIONS]
        tail = relative(ab[run], before, after, "p99_us")
        yield [label, *(f"{value-1:+.1%}" for value in ratios + [geometric_mean(ratios), tail])]


def table(columns, rows):
    def row(items):
        return "| " + " | ".join(items) + " |"
    return [row(columns), "|---|" + "---:|"*(len(columns)-1), *map(row, rows), ""]


def report(data):
    validate(data)
    run = data["http"]
    ct = data["criterion_ns"]
    winner = ALLOCATORS[data["allocator"]]
    total = requests(run)
    slow = sum(s["over_1s"] for trials in run["runs"].values() for t in trials for s in t.values())
    out = ["# Nuts v6.2.23 performance", "",
           f"Go at `{run['go_commit'][:12]}`, Rust `v6.2.23-r1` at `{data['r1_commit'][:12]}` and the `v6.2.23-r2` turbo build from `{run['rust_commit'][:12]}` ran on the same host, one server at a time.",
           f"The client checked **{total:,} responses** in the three-way run, excluding warm-up. It rejected any wrong status, missing response marker or repeated service token. {slow:,} responses reached the one-second histogram bucket.",
           "", "## Throughput", "",
           "Values are medians of five trials in requests per second. Ratios divide the two medians.", ""]
    rows = []
    for op, title in OPERATIONS.items():
        go, r1, r2 = (metric(run, k, op) for k in SERVERS)
        rows.append([title, f"{go:,.0f}", f"{r1:,.0f}", f"{r2:,.0f}", f"{r2/go:.2f}×", f"{r2/r1:.2f}×"])
    out += table(["Request", "Go", "R1", "R2", "R2 / Go", "R2 / R1"], rows)
    out += [f"The geometric mean of the six throughput ratios was **{relative(run,'go','r2'):.2f}× Go** and **{relative(run,'r1','r2'):.2f}× R1**. Each operation has equal weight.", ""]
    out += ["## Latency", "", "Microseconds, median of the five trial percentiles. Lower is better.", ""]
    out += table(["Request", "Go p50", "R1 p50", "R2 p50", "Go p99", "R1 p99", "R2 p99"],
                 ([title, *(f"{metric(run, k, op, m):,.0f}" for m in ("p50_us", "p99_us") for k in SERVERS)]
                  for op, title in OPERATIONS.items()))
    out += ["## Startup and resident memory", ""]
    rows = []
    for k, title in SERVERS.items():
        times = [s["ms"] for s in run["startup"][k]]
        ready, loaded = memory(run, k)
        reads = median(max(s["rss_kib"] for op,s in trial.items() if op != "s2s") for trial in run["runs"][k])/1024
        rows.append([title, f"{median(times):.1f}", f"{min(times):.1f}–{max(times):.1f}", f"{ready:.1f}", f"{reads:.1f}", f"{loaded:.1f}",
                     f"{run['binary_bytes'][k]/2**20:.1f}"])
    out += table(["Server", "Startup ms", "Range ms", "Ready MiB", "Reads MiB", "Loaded MiB", "Binary MiB"], rows)
    out += [
        "Each binary ran once before 21 timed launches. Startup ends at the first successful internal `/status` response. The harness polls every 2 ms after connection errors and uses a new database for every launch.",
        "Ready RSS is the median at readiness. Reads and Loaded give the median of the largest server RSS sample in each trial before and including fresh token issuance, respectively. Faster servers issue and retain more tokens in the same time. The harness samples with `ps` after each workload, so it can miss peaks. Client memory is excluded.",
        "", "## What changed throughput", "",
        "Each row compares two builds in the same run. The two mean columns use geometric means across six workloads. Higher throughput and lower p99 are better. Small differences can be noise.", ""]
    out += table(["Change", "Status", "DID", "Active", "JWT", "JSON-LD", "New token", "Mean req/s", "Mean p99"], ablations(data))
    if run["cpu"] == "Apple M1 Pro" and "rustc 1.100.1" in run["rust_version"]:
        out += ["On this Apple M1 Pro, rustc emitted the same LLVM CPU name (`apple-m1`) and target features for the portable target and `-C target-cpu=native`. Both already expose NEON, AES, SHA-2 and LSE atomics. The native run shows no clear extra gain.", ""]
    out += [
        "The first step bundles fat LTO, one code generation unit, abort on panic and symbol stripping at optimization level 3. Native CPU follows. Each allocator is compared with native system allocation. The code changes accumulate on mimalloc. A second allocator run checks whether the choice still holds after digest reuse. The SIMD recheck uses the release allocator and reverses the initial server order. PGO compares the final code with and without profile feedback.",
        "", "### Allocators", "",
        f"Turbo uses **{winner}**. Each request cell gives requests per second and p99 in microseconds. The two memory columns use MiB.", ""]
    rows = []
    for stage, label in (("build", "Before"), ("allocators", "After")):
        alloc = data["ablation"][stage]
        for k, title in ALLOCATORS.items():
            ready, loaded = memory(alloc, k)
            pairs = [f"{metric(alloc,k,op):,.0f} / {metric(alloc,k,op,'p99_us'):,.0f}" for op in OPERATIONS]
            rows.append([f"{label} · {title}", *pairs, f"{ready:.1f}", f"{loaded:.1f}"])
    out += table(["Allocator", "Status", "DID", "Active", "JWT", "JSON-LD", "New token", "Ready", "Loaded"], rows)
    paths = data["ablation"]["paths"]
    out += ["### Encoder on real protocol values", "",
            f"The first SIMD implementation retained spare capacity reserved for worst-case string escaping. Loaded RSS was {memory(paths,'wide')[1]:.1f} MiB. Storing only the occupied bytes brought it to {memory(paths,'simd')[1]:.1f} MiB on the same allocator. The equivalent compact serde_json build used {memory(paths,'tight')[1]:.1f} MiB.",
            "",
            "Criterion measures both encoders on the same decoded objects in the R2 executable. Each pair must produce identical bytes. Times are in nanoseconds.", ""]
    rows = []
    for key, title in JSON_CASES.items():
        before, after = (ct["r2"][f"JSON/{name}_{key}"]["point_estimate"] for name in ("serde", "simd"))
        rows.append([title, f"{before:,.1f}", f"{after:,.1f}", f"{before/after:.2f}×"])
    out += table(["Value", "serde_json", "sonic-rs", "Speedup"], rows)
    out += [
        "### Why these paths", "",
        "On the M1 Pro, three-second [R1 stack samples](benchmarks/profile-r1.json) found JSON-LD processing in 1,536 of 1,988 non-wait samples during linked-data verification and 415 of 1,360 during service token issuance. Only 36 of 1,318 JWT verification samples showed selected JSON codec frames. Optimized code can inline calls. These counts guide profiling and do not estimate CPU time.",
        "",
        "R2 reuses the two normalization digests for a previously verified signed document under embedded contexts. The 2,048-entry cache keys on a SHA-256 digest of the entire encoded value. Remote contexts bypass it. Verification still resolves the key, checks the signature and applies time and status checks. The public DID and verifier routes share server state. File-backed SQLite can commit up to 16 already queued session claims together. Each caller waits for a successful commit.",
        "",
        "The local DID path already serves stored JSON. Active token hits reuse serialized responses. Discovery validates incoming pages and is outside these six workloads. A parser comparison mapped negative zero to positive zero with sonic-rs. The strict serde_json parser, duplicate and depth limits, raw values, float round trips and JSON-LD canonicalization remain unchanged. The SIMD feature only encodes decoded JWT claims, extended token evidence and the digest cache input.",
        "",
    ]
    out += ["## Microbenchmarks", "",
            "Go uses the median of three five-second `testing.B` runs. Rust uses Criterion with 80 samples, a two-second warm-up and a five-second measurement target. Brackets give Criterion’s 95% confidence intervals. Fixture generation is outside the timed loops.", ""]
    rows = []
    for name, title in CASES.items():
        scale, unit = (1000, "µs") if name.startswith("JWS/") or "unknown" in name else (1, "ns")
        go = median(s["ns"] for s in data["go_benchmarks"][name.replace("unknown_sqlite", "unknown_memory")])
        cells = [f"{title} ({unit})", f"{go/scale:,.2f}"]
        for k in ("r1", "r2"):
            s = ct[k][name]
            ci = s["confidence_interval"]
            cells.append(f"{s['point_estimate']/scale:,.2f} [{ci['lower_bound']/scale:,.2f}–{ci['upper_bound']/scale:,.2f}]")
        rows.append(cells)
    out += table(["Operation", "Go", "R1", "R2"], rows)
    out += [
        "- JWS parses a signed compact token, verifies against a loaded public key and decodes claims. Clock checks are outside the timed operation.",
        "- Presentation Exchange uses a parsed three-field policy and two signed credentials. The first fails the city constraint. The miss checks only that credential. Go’s match also constructs descriptor mappings.",
        "- Both introspection cases return serialized responses. The Go test seeds the real in-memory session store with a signed presentation. Rust obtains a token from the RFC 021 handler and uses a cache of encoded responses. A miss queries Go memory or Rust in-memory SQLite. The implementations do different work, so use HTTP for the end-to-end comparison.",
        "", "## Variation", "",
        "Minimum and maximum requests per second across the five trials. Raw timings, response counts, latency percentiles and hashes are in [measurements-r2.json](benchmarks/measurements-r2.json).", ""]
    rows = []
    for op, title in OPERATIONS.items():
        spans = []
        for k in SERVERS:
            rates = [trial[op]["rps"] for trial in run["runs"][k]]
            spans.append(f"{min(rates):,.0f}–{max(rates):,.0f}")
        rows.append([title, *spans])
    out += table(["Request", "Go", "R1", "R2"], rows)
    distinct, serial = data["controls"]["distinct"], data["controls"]["serial"]
    out += [
        "## One-connection controls", "",
        "Each server issued 544 distinct JSON-LD credentials without a status list and restarted to clear memory. A Python client warmed up with 32 other credentials and verified the remaining 512 twice in the same order on one persistent connection. The table gives medians of five trials. Client overhead and concurrency differ from the main run.", ""]
    rows = []
    for k, title in SERVERS.items():
        rows.append([title, *(f"{metric(distinct,k,step,m):,.0f}" for step in ("first", "repeat")
                            for m in ("rps", "p50_us", "p99_us"))])
    out += table(["Server", "Distinct req/s", "p50 µs", "p99 µs", "Repeat req/s", "p50 µs", "p99 µs"], rows)
    before, after = (metric(serial, k, "s2s") for k in ("shared", "grouped"))
    out += [f"With one Go client connection, fresh service tokens moved from {before:,.0f} to {after:,.0f} req/s ({after/before-1:+.1%}) when group commit was enabled. This isolates the cost when no other request is queued. The 12-connection effect is in the ablation table.", ""]
    out += [
        "## Method and limits", "",
        f"- {run['cpu']}, {run['logical_cpu']} logical CPUs, {run['memory_bytes']/2**30:.0f} GiB RAM. {run['platform']}. `{run['go_version']}`. `{run['rust_version']}`.",
        f"- PGO trained on {requests(data['pgo_training']['http']):,} measured HTTP responses across all six operations and the Criterion suite. Training is separate from all reported benchmarks. The raw data records the merged profile digest and source fingerprint.",
        "- Each trial rotates server order and read order. The Go client uses 12 persistent HTTP/1.1 connections on loopback with one request in flight per connection. It warms up for one second, measures for five seconds and drains outstanding requests. Timing includes response validation. Histograms round up to one microsecond.",
        "- The servers use development mode, two listeners, filesystem keys, SQLite, the same policy and no internal bearer middleware. HTTP logging is off, verbosity is warn and output goes to the null device. Rust still formats internal audit events.",
        "- Go uses memory for tokens and nonces. Rust persists hashed replay markers and encrypted token records. Concurrent SQLite claims can share a durable commit. PostgreSQL correctness was tested separately.",
        "- Status and DID use the public listener. The internal listener handles introspection of a real DPoP token and repeated verification of two organization credentials without status lists. The DID is local. The JSON-LD result measures a warm normalization cache. A new document must still expand and normalize its graph.",
        "- The last workload requests fresh DPoP-bound service tokens with `Cache-Control: no-cache`. It includes wallet selection, a signed JWT presentation with linked-data evidence, proof verification, replay storage and issuance. The client checks every grant for uniqueness, including warm-up.",
        "- Client and server share the host. This closed-loop benchmark cannot predict queueing under open-loop overload, remote network latency, TLS overhead or PostgreSQL performance.",
        "", "## Reproduction", "",
        "Use [the build and measurement instructions](README.md#turbo-performance). The Go HTTP server uses the pinned source without an overlay. Only the Go microbenchmarks add a test file to the IAM package.",
        "Run `python3 scripts/bench_report.py --replay` to regenerate this file. The [archived R1 measurements](benchmarks/measurements-r1.json) are separate from the R1 rerun above.",
    ]
    return "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--replay", action="store_true")
    action.add_argument("--save-criterion", type=Path)
    action.add_argument("--results", type=Path)
    parser.add_argument("--simd", action="store_true", help="include the R2 encoder cases")
    parser.add_argument("--allocator", choices=ALLOCATORS, default="mimalloc")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    if not __debug__:
        parser.error("report validation requires Python assertions")
    if args.save_criterion:
        save(args.save_criterion, criterion(args.simd))
        return
    saved = args.root/"benchmarks/measurements-r2.json"
    data = read(saved) if args.replay else collect(args.results, args.allocator)
    text = report(data)
    if not args.replay:
        save(saved, data)
    (args.root/"BENCHMARKS.md").write_text(text)


if __name__ == "__main__":
    main()
