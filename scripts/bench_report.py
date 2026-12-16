#!/usr/bin/env python3
"""Summarize measured trials. No modeled or extrapolated results."""
from pathlib import Path
import argparse
import json
import os
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
OPERATIONS = {
    "status":"Status",
    "did_web":"Local did:web",
    "introspect":"Active token",
    "jwt_vc":"Verify JWT VC",
    "ldp_vc":"Verify JSON-LD VC",
    "s2s":"New service token",
}
CASES = {
    "JWS/EdDSA":"Ed25519",
    "JWS/ES256":"P-256",
    "JWS/ES384":"P-384",
    "JWS/PS256":"RSA-3072 PSS",
    "PEX/match":"PEX match",
    "PEX/miss":"PEX miss",
    "PEX/select":"PEX selection and claims",
    "RFC7662/standard":"Cached standard response",
    "RFC7662/extended":"Cached extended response",
    "RFC7662/unknown_sqlite":"Unknown token, in-memory SQLite",
}
KINDS = ("go","rust")

def criterion():
    root=Path(os.environ.get("CARGO_TARGET_DIR",ROOT/"target"))/"criterion"
    out={}
    for name in CASES:
        results=json.loads((root/name/"new/estimates.json").read_text())
        data=results["slope"] or results["mean"]
        assert data["confidence_interval"]["confidence_level"]==0.95
        out[name]=data
    return out

def report(data):
    http=data["http"]
    ct=data["criterion_ns"]
    startup=http["startup"]
    trials=http["runs"]
    assert len(trials["go"])==len(trials["rust"]) and len(startup["go"])==len(startup["rust"])
    assert all(set(t)==set(OPERATIONS) for kind in KINDS for t in trials[kind])
    total=sum(sample["count"] for kind in KINDS for t in trials[kind] for sample in t.values())
    slow=sum(sample["over_1s"] for kind in KINDS for t in trials[kind] for sample in t.values())
    rows=["# Benchmarks", "",
          f"These measurements compare upstream `{http['spec']}` at `{http['go_commit'][:12]}` with the Rust release at `{http['rust_commit'][:12]}`.",
          "The two server processes ran separately. The client and server shared one machine.",
          f"The client checked {total:,} measured responses for HTTP 200 and a workload-specific value. A failed check stops the run.",
          "", "## HTTP results","",
          "Each cell is the median of the per-trial results. Latencies are in microseconds. The ratio divides Rust throughput by Go throughput.",
          "",
          "| Request | Go req/s | Rust req/s | Ratio | Go p50 | Rust p50 | Go p99 | Rust p99 |",
          "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for name,title in OPERATIONS.items():
        def med(kind,value):
            return median(t[name][value] for t in trials[kind])
        go,rust=(med(k,"rps") for k in KINDS)
        lat=" | ".join(f"{med(k,v):,.0f}" for v in ("p50_us","p99_us") for k in KINDS)
        rows.append(f"| {title} | {go:,.0f} | {rust:,.0f} | {rust/go:.2f}× | {lat} |")
    rows.extend(["", "## Variation across runs", "",
        "These are the smallest and largest observations across the trials. The request counts exclude warm-up. The p99 columns give the range of the per-trial percentiles in microseconds.", "",
        "| Request | Go requests | Rust requests | Go req/s | Rust req/s | Go p99 | Rust p99 |",
        "|---|---:|---:|---:|---:|---:|---:|"])
    for name,title in OPERATIONS.items():
        def span(kind,key):
            values=[t[name][key] for t in trials[kind]]
            return f"{min(values):,.0f}–{max(values):,.0f}"
        counts=[f"{sum(t[name]['count'] for t in trials[kind]):,}" for kind in KINDS]
        ranges=[span(kind,key) for key in ("rps","p99_us") for kind in KINDS]
        rows.append("| "+" | ".join([title,*counts,*ranges])+" |")
    rows.extend(["","## Startup and resident memory","",
        "| Server | Median startup, ms | Startup range, ms | Ready RSS, MiB | Loaded RSS, MiB |",
        "|---|---:|---:|---:|---:|"])
    for kind in KINDS:
        times=[s["ms"] for s in startup[kind]]
        rss=median(s["rss_kib"] for s in startup[kind])/1024
        loaded=median(max(s["rss_kib"] for s in t.values()) for t in trials[kind])/1024
        rows.append(f"| {kind.capitalize()} | {median(times):.1f} | {min(times):.1f}–{max(times):.1f} | {rss:.1f} | {loaded:.1f} |")
    rows.extend(["",
        f"Startup spans process launch through the first successful internal `/status` check. The harness used {len(startup['go'])} launches per server and polled at two-millisecond intervals after connection errors. Both binaries ran once before recording. Each launch used a new data directory and database.",
        "",
        "Ready RSS is the median server resident set at readiness. Loaded RSS is the median of each trial's largest post-workload sample. The samples use `ps` and exclude the client. A transient memory peak between samples can be higher.",
        "", "## Rust microbenchmarks", "",
        "Criterion used 80 samples, a two-second warm-up and a five-second measurement target per case. Times include function calls and exclude test setup. The interval is Criterion's 95% confidence interval for the estimate.",
        "", "| Operation | Time | Interval |","|---|---:|---:|"])
    for name,title in CASES.items():
        sample=ct[name]
        point=sample["point_estimate"]
        low=sample["confidence_interval"]["lower_bound"]
        high=sample["confidence_interval"]["upper_bound"]
        scale,unit=(1000,"µs") if point>=1000 else (1,"ns")
        rows.append(f"| {title} | {point/scale:.2f} {unit} | {low/scale:.2f}–{high/scale:.2f} {unit} |")
    rows.extend(["",
        "JWS tests parse a compact token, verify the signature against a loaded public key and decode claims. PEX uses a compiled policy with three fields. The matching wallet has two signed credentials. The first fails the city filter. The miss case tests that credential alone. The cached token comes from the actual RFC 021 endpoint. For the SQL miss, each run reuses one randomly generated unknown token of the correct length.",
        "", "## Method and limits","",
        f"- {http.get('cpu','CPU')}, {http['logical_cpu']} logical CPUs, {http.get('memory_bytes',0)/2**30:.0f} GiB RAM. {http['platform']}.",
        f"- `{http['go_version']}` with the pinned Dockerfile flags and no overlay. `{http['rust_version']}` with the workspace release profile.",
        "- Both servers used the same policy, filesystem keys, SQLite, development mode, two listeners and no internal bearer middleware. Both nodes used `http.log=nothing` and `verbosity=warn`. The processes wrote output to the null device. Rust still formatted internal audit events.",
        "- The programs used their respective default session backends. Go keeps tokens and nonces in memory. Rust writes replay markers and encrypted token records to SQLite and caches introspection responses in memory. Both programs used SQLite for identity and credential data. Go also starts legacy components in its normal server process.",
        f"- {len(trials['go'])} trials per server with alternating server order and rotating read workload order. Each workload used {http['connections']} persistent HTTP/1.1 connections on loopback. Each connection had one outstanding request. Warm-up lasted {http['warmup_ms']/1000:g} s. Measurement lasted {http['measure_ms']/1000:g} s plus drain time.",
        "- Status and DID reads used the public listener. The internal listener received RFC 7662 introspection of a real DPoP-bound service token and verification of two locally issued organization credentials. Credential checks used the node's own DID and no status list. No external network or TLS cost is included.",
        "- The final workload in each trial requested a new DPoP-bound token with `Cache-Control: no-cache`. Two local subjects acted as the client and authorization server. The flow includes HTTP metadata and policy lookup subject to caching, wallet selection, a signed JWT presentation, verification, nonce storage and issuance. The client parsed each grant and checked that every access token was distinct, including during warm-up.",
        f"- Time covers writing the request through reading and checking the body. Histograms round up to one microsecond. There were {slow:,} samples at or above the one-second bucket. An out-of-range p99 stops the client.",
        "- This closed-loop load includes client costs. It measures latency under fixed concurrency and can understate queuing delays under sustained overload. These figures cannot predict performance on a remote network, a PostgreSQL deployment or another machine.",
        "", "## Reproduction", "",
        "From the repository root, build the pinned Go program and Rust release. The microbenchmark needs a Rust toolchain. The HTTP harness also needs Python 3.11 or later and Go. Raw trials, binary SHA-256 digests and Criterion estimates are in [measurements.json](benchmarks/measurements.json). To regenerate this document from those measurements alone, run `python3 scripts/bench_report.py --replay`.",
        "", "```sh",
        "scripts/oracle.sh",
        "cargo build --locked --release -p nuts-node",
        "cargo bench --locked -p nuts-auth --bench hot_paths -- --noplot",
        "python3 scripts/benchmark.py",
        "python3 scripts/bench_report.py",
        "```"])
    return "\n".join(rows)+"\n"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--http",type=Path,default=ROOT/"bench-results/http.json")
    parser.add_argument("--replay",action="store_true",help="render only from the saved measurements")
    parser.add_argument("--root",type=Path,default=ROOT)
    options=parser.parse_args()
    saved=options.root/"benchmarks/measurements.json"
    if options.replay:
        data=json.loads(saved.read_text())
    else:
        data={"http":json.loads(options.http.read_text()),"criterion_ns":criterion()}
    text=report(data)
    saved.parent.mkdir(parents=True,exist_ok=True)
    if not options.replay:
        saved.write_text(json.dumps(data,indent=2)+"\n")
    (options.root/"BENCHMARKS.md").write_text(text)

if __name__=="__main__":
    main()
