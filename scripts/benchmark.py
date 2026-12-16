#!/usr/bin/env python3
"""Measure a fresh v6.2.23 Go build and a Rust release binary on the same host.

The loopback-only client verifies every response. Results contain no request
bodies, tokens, keys, identifiers, connection strings or absolute file paths.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
from urllib.parse import urlencode

from harness import GO, REF, ROOT, RUST, Node, call
from iam import A, F, introspect, organization, policy
from vcr import B, issue, verify

PIN = "9c3bc8e0a2ada88973399f3066d63590df229c6e"
RELEASE = Path(os.environ.get("RUST_NODE", RUST.parent.parent/"release/nuts-node"))

def text(*args, cwd=ROOT):
    return subprocess.check_output(args,cwd=cwd,text=True).strip()

def rss(node):
    """Resident set of the server process only, in KiB."""
    return int(text("ps","-o","rss=","-p",str(node.process.pid)))

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def workloads(node):
    node.create("as")
    _,did=organization(node,"app")
    vc=issue(node,did,did,"jwt_vc",False)
    verify(node,"vc",vc)
    ld=node.internal(B+"/holder/app/vc")[0]
    verify(node,"vc",ld)
    service=A+"app/request-service-access-token"
    grant={"authorization_server":node.identity+"/oauth2/as","scope":"jwt"}
    result=node.internal(service,"POST",grant)
    token=result["access_token"]
    active=introspect(node,token)
    assert active["active"] and active["scope"]=="jwt" and "cnf" in active
    endpoint=node.api+B+"/verifier/vc"
    def body(credential):
        return json.dumps({"verifiableCredential":credential},separators=(",",":"))
    return {
        "status":(node.pub+"/status","GET","","","OK"),
        "did_web":(node.pub+"/iam/"+did.rsplit(":",1)[1]+"/did.json","GET","","",did),
        "introspect":(node.api+A+"accesstoken/introspect","POST",urlencode({"token":token}),
                      F["Content-Type"],'"active":true'),
        "jwt_vc":(endpoint,"POST",body(vc),"application/json",'"validity":true'),
        "ldp_vc":(endpoint,"POST",body(ld),"application/json",'"validity":true'),
        "s2s":(node.api+service,"POST",json.dumps(grant,separators=(",",":")),"application/json",'"token_type":"DPoP"'),
    }

def measure(loader,work,args):
    url,method,body,ct,expected=work
    fresh=url.endswith("/request-service-access-token")
    headers={"Content-Type":ct} if ct else {}
    if fresh:
        headers["Cache-Control"]="no-cache"
    status,_,data=call(url,method,body or None,headers,raw=True)
    assert status==200 and expected.encode() in data
    cfg={"URL":url,"Method":method,"Body":body,"ContentType":ct,"Expected":expected,"FreshToken":fresh,
         "Connections":args.connections,"WarmupMS":args.warmup_ms,"MeasureMS":args.measure_ms}
    res=subprocess.run([loader],input=json.dumps(cfg),text=True,capture_output=True,
                       timeout=(args.measure_ms+args.warmup_ms)/1000+15)
    if res.returncode:
        raise RuntimeError("load client failed: "+res.stderr[-512:])
    sample=json.loads(res.stdout)
    sample["response_bytes"]=len(data)
    sample["request_body_bytes"]=len(body.encode())
    return sample

def order(i):
    return ("go","rust") if i%2==0 else ("rust","go")

def run(args,dest):
    assert text("git","rev-parse","HEAD",cwd=REF)==PIN
    assert text("git","rev-parse","v6.2.23^{commit}",cwd=REF)==PIN
    assert not text("git","--no-optional-locks","status","--porcelain",cwd=REF)
    loader=dest/"load"
    subprocess.run(["go","build","-o",loader,ROOT/"scripts/load/main.go"],check=True)
    binaries={"go":dest/"nuts-go","rust":dest/"nuts-rust"}
    for kind,src in (("go",GO),("rust",RELEASE)):
        shutil.copy2(src,binaries[kind])
    result={
        "spec":"v6.2.23","go_commit":PIN,"rust_commit":text("git","rev-parse","HEAD"),
        "go_version":text("go","version"),"rust_version":text("rustc","-V"),
        "platform":platform.system()+" "+(platform.mac_ver()[0] or platform.release())+" "+platform.machine(),
        "logical_cpu":os.cpu_count(),
        "sha256":{k:digest(v) for k,v in binaries.items()},
        "connections":args.connections,"warmup_ms":args.warmup_ms,"measure_ms":args.measure_ms,
        "startup":{k:[] for k in binaries},"runs":{k:[] for k in binaries},
    }
    if platform.system()=="Darwin":
        result["cpu"]=text("sysctl","-n","machdep.cpu.brand_string")
        result["memory_bytes"]=int(text("sysctl","-n","hw.memsize"))
    def start(kind):
        node=Node(kind)
        node.binary=binaries[kind]
        return node.run(prepare=policy,discard_log=True)
    # Prime executable and library caches. Each measured launch still gets
    # fresh directories, a new SQL database and its own loopback ports.
    for kind in binaries:
        with start(kind) as node:
            assert node.internal("/status/diagnostics")["status"]["software_version"]=="v6.2.23"
    for i in range(args.startups):
        for kind in order(i):
            with start(kind) as node:
                result["startup"][kind].append({"ms":round(node.start_ms,3),"rss_kib":rss(node)})
    for i in range(args.trials):
        for kind in order(i):
            with start(kind) as node:
                work=workloads(node)
                # Run the write-heavy grant scenario last. Its token and
                # nonce rows must not carry over to the read measurements.
                sequence=[name for name in work if name!="s2s"]
                sequence=sequence[i%len(sequence):]+sequence[:i%len(sequence)]+["s2s"]
                samples={}
                for name in sequence:
                    test=measure(loader,work[name],args)
                    test["rss_kib"]=rss(node)
                    samples[name]=test
                    print(kind,i+1,name,test["rps"],"req/s",test["p50_us"],test["p99_us"],"us",flush=True)
                result["runs"][kind].append(samples)
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--connections",type=int,default=12)
    parser.add_argument("--trials",type=int,default=5)
    parser.add_argument("--startups",type=int,default=21)
    parser.add_argument("--measure-ms",type=int,default=5000)
    parser.add_argument("--warmup-ms",type=int,default=1000)
    parser.add_argument("--out",type=Path,default=ROOT/"bench-results/http.json")
    args=parser.parse_args()
    if not (1<=args.connections<=64 and 1<=args.trials<=100 and 1<=args.startups<=100
            and 100<=args.measure_ms<=60000 and 0<=args.warmup_ms<=30000):
        parser.error("invalid sample settings")
    with tempfile.TemporaryDirectory(prefix="nuts-benchmark-") as tmp:
        result=run(args,Path(tmp))
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(result,indent=2)+"\n")

if __name__=="__main__":
    main()
