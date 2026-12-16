"""Control for the warm HTTP workload. Verify distinct documents, then repeat."""
import argparse
from http.client import HTTPConnection
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from benchmark import GO, Node, digest, order, source_digest
from vcr import B, issue


def verify_batch(client, bodies):
    latency = []
    start = perf_counter_ns()
    for body in bodies:
        before = perf_counter_ns()
        client.request("POST", B+"/verifier/vc", body, {"Content-Type": "application/json"})
        response = client.getresponse()
        valid = json.loads(response.read())["validity"]
        if response.status != 200 or response.will_close or valid is not True:
            raise RuntimeError("expected successful verification on a persistent connection")
        latency.append(perf_counter_ns()-before)
    elapsed = (perf_counter_ns()-start)/1e9
    latency.sort()
    return {"rps": len(bodies)/elapsed, "count": len(bodies), "seconds": elapsed,
            "p50_us": latency[math.ceil(0.50*len(bodies))-1]/1000,
            "p99_us": latency[math.ceil(0.99*len(bodies))-1]/1000}


def trial(label, binary, count):
    node = Node("go" if label == "go" else "rust")
    node.binary = binary
    with TemporaryDirectory() as work:
        with node.run(workdir=work, discard_log=True):
            did = node.create("clinic")[1]["id"]
            documents = [issue(node, did, did, status=False) for _ in range(count+32)]
            if len({doc["id"] for doc in documents}) != len(documents):
                raise RuntimeError("credential IDs must be unique")
            bodies = [json.dumps({"verifiableCredential": doc}, separators=(",", ":")).encode()
                      for doc in documents]
        # Restart to remove all in-process state from issuance. The warm-up
        # port, issuer and key are shared, but its documents are disjoint.
        with node.run(workdir=work, discard_log=True):
            client = HTTPConnection("127.0.0.1", node.api_port, timeout=10)
            try:
                verify_batch(client, bodies[:32])
                first = verify_batch(client, bodies[32:])
                repeat = verify_batch(client, bodies[32:])
            finally:
                client.close()
        if node.process.returncode != 0:
            raise RuntimeError(f"{label} exited with {node.process.returncode}")
    return {"first": first, "repeat": repeat}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("r1", "r2", "out"):
        parser.add_argument("--"+flag, type=Path, required=True)
    args = parser.parse_args()
    binaries = {"go": GO, "r1": args.r1.resolve(), "r2": args.r2.resolve()}
    result = {"sha256": {k: digest(v) for k, v in binaries.items()},
              "source_sha256": source_digest(), "connections": 1, "warmup": 32,
              "runs": {k: [] for k in binaries}}
    for i in range(5):
        for label in order(list(binaries), i):
            sample = trial(label, binaries[label], 512)
            result["runs"][label].append(sample)
            print(label, i+1, "distinct and repeated JSON-LD", round(sample["first"]["rps"]),
                  round(sample["repeat"]["rps"]), "req/s", flush=True)
    args.out.write_text(json.dumps(result, indent=2)+"\n")


if __name__ == "__main__":
    main()
