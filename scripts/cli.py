"""CLI and configuration checks. Keep the environment and home directory isolated."""
from pathlib import Path
import json
import os
import subprocess
import tempfile
import yaml
from harness import GO, RUST, Node
from vcr import KIND, ORG, verify


def cli(binary, *args, env=None, ok=True):
    with tempfile.TemporaryDirectory() as work:
        result=subprocess.run([binary,*args], cwd=work,timeout=10,capture_output=True,text=True,
                              env={"HOME":work,"PATH":os.environ["PATH"],**(env or {})})
    assert (result.returncode==0)==ok,(binary.name,args[0],result.returncode)
    if ok:
        assert not result.stdout.startswith("Error:"),(binary.name,args[0])
    return result.stdout


def config(binary, *args, env=None):
    text=cli(binary,"config",*args,env=env)
    return dict(line.split(" -> ",1) for line in text.splitlines() if " -> " in line)


def layers():
    assert "create-did" in cli(RUST,"help","vdr")
    a,b=config(GO),config(RUST)
    assert len(a)==105 and len(b)==46
    assert b.keys()-a.keys()=={"storage.sql.maxconnections","policy.url"}
    for key in b.keys() & a.keys():
        if key=="didmethods":
            assert a[key]=="[web nuts]" and b[key]=="web"
        elif key=="jsonld.contexts.localmapping":
            assert a[key].startswith("map[") and b[key]==""
        elif key=="discovery.client.refreshinterval":
            assert a[key]=="10m0s" and b[key]=="10m"
        elif a[key].startswith("["):
            assert ",".join(a[key][1:-1].split())==b[key],key
        else:
            assert a[key]==b[key],key
    with tempfile.TemporaryDirectory() as work:
        path=Path(work)/"nuts.yaml"
        source={"strictmode":False,"url":"http://localhost:9000","didmethods":["web"],
                "http":{"internal":{"address":"file"},"public":{"address":"file"}},
                "auth":{"authorizationendpoint":{"enabled":True}},
                "pki":{"softfail":False},"vcr":{"openid4vci":{"enabled":False}}}
        path.write_text(yaml.safe_dump(source))
        env={"NUTS_CONFIGFILE":str(path),"NUTS_HTTP_INTERNAL_ADDRESS":"env","NUTS_HTTP_PUBLIC_ADDRESS":"env"}
        for binary in (GO,RUST):
            options=config(binary,"--http.public.address=cli",env=env)
            assert options["strictmode"]=="false"
            assert options["didmethods"].strip("[]")=="web"
            assert options["url"]==source["url"]
            assert options["http.internal.address"]=="env" and options["http.public.address"]=="cli"
            assert options["auth.authorizationendpoint.enabled"]=="true"
            assert options["pki.softfail"]==options["vcr.openid4vci.enabled"]=="false"
        for reverse in [True,False]:
            options={"refreshinterval":"3s","refresh_interval":"7s"}
            if reverse:
                options=dict(reversed(list(options.items())))
            path.write_text(yaml.safe_dump({**source,"discovery":{"client":options}},sort_keys=False))
            for binary in (GO,RUST):
                cfg=config(binary,env=env)
                for key,value in options.items():
                    assert cfg["discovery.client."+key]==value,(key,cfg["discovery.client."+key])
                cfg=config(binary,"--discovery.client.refresh_interval=2s",env={**env,"NUTS_DISCOVERY_CLIENT_REFRESHINTERVAL":"0s"})
                assert cfg["discovery.client.refreshinterval"]=="0s"
                assert cfg["discovery.client.refresh_interval"]=="2s"
        env["NUTS_STORAGE_SQL_CONNECTION"]="postgresql://test:do-not-print@example.test/db"
        for url_key in ("URL","POLICY_URL","PKI_DENYLIST_URL","TRACING_ENDPOINT"):
            env["NUTS_"+url_key]="https://test:do-not-print@example.test?token=do-not-print"
        assert "do-not-print" not in cli(RUST,"config",env=env)
        cli(RUST,"server","--configfile="+str(path),"--http.internal.auth.type=token",ok=False)
        cli(RUST,"server","--configfile="+str(path),"--strictmode=true",ok=False)
    print("PASS  CLI defaults and layers, redaction, strict mode and legacy auth rejection")


def clients(server):
    with Node(server).run() as node:
        for i,binary in enumerate((GO,RUST)):
            name="subject-"+str(i)
            def run(*args):
                return cli(binary,*args,"--address",node.api)
            docs=json.loads(run("vdr","create-did",name,"--v2"))
            assert len(docs)==1
            did=docs[0]["id"]
            resolved=node.resolve(did)
            assert resolved["document"]==docs[0]
            assert node.internal("/internal/vdr/v2/subject/"+name)==[did]
            assert run("vcr","trust","Claim",did).strip()==f"{did} is now trusted as issuer of Claim"
            assert run("vcr","list-trusted","Claim").strip()==did
            assert run("vcr","untrust","Claim",did).strip()==f"{did} is no longer trusted as issuer of Claim"
            assert not run("vcr","list-trusted","Claim").strip()
            assert not run("vcr","list-untrusted","Claim").strip()
            assert yaml.safe_load(run("status"))["status"]["software_version"]=="v6.2.23"
            if binary==RUST:
                assert json.loads(run("vdr","resolve",did,"--document"))==docs[0]
                assert json.loads(run("vdr","resolve",did,"--metadata"))==resolved["documentMetadata"]
                both=run("vdr","resolve",did)
                first,index=json.JSONDecoder().raw_decode(both)
                assert first==docs[0] and json.loads(both[index:])==resolved["documentMetadata"]
                assert json.loads(cli(RUST,"vdr","create-did","--v2",env={"NUTS_ADDRESS":node.api}))[0]["id"]
                subject=json.dumps({"id":did,"organization":ORG})
                issue=("vcr","issue","https://nuts.nl/credentials/v1",KIND,did,subject)
                vc=json.loads(run(*issue,"--publish=false"))
                assert "credentialStatus" in vc
                verify(node,"vc",vc)
                bounded=json.loads(run(*issue,"-p=false","-e","2090-01-01T00:00:00Z"))
                assert bounded["expirationDate"].startswith("2090-01-01")
                verify(node,"vc",bounded)
                cli(RUST,*issue,"--address",node.api,"--publish",ok=False)
                cli(RUST,"vdr","create-did","--address",node.api,"--v2=false",ok=False)
    print("PASS  Go and Rust CLI ->",server,"vdr create-did --v2, status, trust, and Rust v2 resolution and issuance")


if __name__=="__main__":
    layers()
    for server in ("go","rust"):
        clients(server)
