"""Differential JSON-LD expansion, registration, trust and search checks."""
from contextlib import ExitStack
from pathlib import Path
import os
import sqlite3
import tempfile

from harness import Node,tls_nodes
from issuance import deliver,provision,identity_flags,rust_offer
from postgres import database
from vcr import B,KIND,ORG

CREDENTIAL_SUBJECT="https://www.w3.org/2018/credentials#credentialSubject"
ORG_IRI="http://schema.org/organization"
NAME_IRI="http://schema.org/legalname"
CONTEXT=["https://www.w3.org/2018/credentials/v1","https://nuts.nl/credentials/v1"]


def filters(a,b,vc):
    base={"@context":CONTEXT,"type":["VerifiableCredential",KIND]}
    name=ORG["name"]
    match=[
        {},base,{"@context":CONTEXT,"type":[KIND]},
        base|{"id":vc["id"]},base|{"issuer":a.did},base|{"issuer":"did:web:*"},base|{"issuer":"*"},
        base|{"credentialSubject":{"id":b.did}},base|{"credentialSubject":{"id":"*"}},
        base|{"credentialSubject":{"id":"did:web:*"}},
        base|{"credentialSubject":[{"id":b.did,"organization":ORG}]},
        base|{"credentialSubject":{"organization":{"name":name[:3]+"*","city":"Care*"}}},
        base|{"credentialSubject":{"organization":{"name":"*"}}},
        base|{"credentialSubject":{"organization":{"name":"Karesoft"}}},
        base|{"credentialSubject":{"organization":{"name":"Càresoft B.V."}}},
        base|{"credentialSubject":{"organization":{"name":"B.V."}}},
        base|{"credentialSubject":{"organization":{"name":"C_re*"}}},
        base|{"credentialSubject":{"organization":{"name":"care*"}}},
        base|{"credentialSubject":{"organization":{"name":"care*","city":"care*"}}},
        {CREDENTIAL_SUBJECT:{"@id":b.did}},
        {CREDENTIAL_SUBJECT:{ORG_IRI:{NAME_IRI:name}}},
        base|{"credentialSubject":{ORG_IRI:{NAME_IRI:name}}},
        # registry.go flattenMap visits @id and @value only. @type is used to
        # select the term vocabulary but never contributes a scalar itself.
        base|{"type":["VerifiableCredential","NutsEmployeeCredential"]},
    ]
    miss=[
        base|{"id":"did:other:123"},base|{"issuer":"did:other:123"},
        base|{"credentialSubject":{"id":"did:other:123"}},
        base|{"credentialSubject":{"organization":{"name":"wrong"}}},
        base|{"credentialSubject":{"organization":{"name":"Care%"}}},
        base|{"credentialSubject":{"id":b.did,"organization":{"name":"care*"}}},
        base|{"issuer":a.did,"credentialSubject":{"organization":{"name":"care*"}}},
        base|{"credentialSubject":{"organization":{"city":"care*"}}},
        base|{"credentialSubject":{"organization":{"name":"Caresoft Wrong"}}},
        {CREDENTIAL_SUBJECT:{ORG_IRI:{"http://schema.org/name":name}}},
    ]
    bad=[
        base|{"newkey":"unknown"},
        base|{"credentialSubject":[{"id":b.did},{"id":a.did}]},
        {"type":"VerifiableCredential"},
    ]
    return [(v,True,200) for v in match]+[(v,False,200) for v in miss]+[(v,False,400) for v in bad]


def trust_types(a,b):
    # The pinned Untrusted method reads every registry issuer. This type
    # has no credentials, but does have its own trust list.
    kind="OtherCredential"
    path=B+"/verifier/"+kind+"/"
    trust=B+"/verifier/trust"
    def change(did, op="POST"):
        b.internal(trust,op,{"issuer":did,"credentialType":kind},status=204)
    assert b.internal(path+"untrusted")==[a.did]
    ordered=["did:web:z.example.org","did:web:b.example.org",a.did]
    for did in ordered+[ordered[0]]:
        change(did)
    assert b.internal(path+"trusted")==ordered
    assert b.internal(path+"untrusted")==[]
    change(ordered[0],"DELETE")
    change(ordered[0])
    assert b.internal(path+"trusted")==ordered[1:]+ordered[:1]
    for did in ordered:
        change(did,"DELETE")
    assert b.internal(path+"untrusted")==[a.did]
    bad={"issuer":a.did,"credentialType":"kind%G0"}
    b.internal(trust,"POST",bad,status=400)
    if b.kind=="rust":
        for did in ("did:bad","did:web:bad%G0","did:foo:bar#key","issuer"):
            b.internal(trust,"POST",{"issuer":did,"credentialType":kind},status=400)
        b.internal(B+"/verifier/kind%25G0/trusted",status=400)
    assert b.internal(path+"trusted")==[]


def contract(a,b,vc):
    trust_types(a,b)
    def search(query,untrusted=False,status=200):
        result=b.internal(B+"/search","POST",
                          {"query":query,"searchOptions":{"allowUntrustedIssuer":untrusted}},status=status)
        if status==200:
            return [r["verifiableCredential"] for r in result["verifiableCredentials"]]
        return []
    req={"issuer":a.did,"credentialType":KIND}
    trust=B+"/verifier/trust"
    listing=B+"/verifier/"+KIND+"/"
    assert b.internal(listing+"untrusted")==[a.did]
    assert b.internal(listing+"trusted")==[]
    assert not search({})
    cases=filters(a,b,vc)
    for allowed in (True,False):
        if not allowed:
            b.internal(trust,"POST",req,status=204)
            assert b.internal(listing+"untrusted")==[]
            assert b.internal(listing+"trusted")==[a.did]
        for index,(query,match,code) in enumerate(cases):
            result=search(query,allowed,code)
            assert result==([vc] if match else []), (a.kind,b.kind,index,len(result))
    b.internal(trust,"DELETE",req,status=204)
    assert b.internal(listing+"untrusted")==[a.did]
    assert not search({}) and search({},True)==[vc]
    return len(cases)


def exercise(issuer,holder,postgres=False):
    a,b=Node(issuer),Node(holder)
    with ExitStack() as stack:
        stack.enter_context(tls_nodes(a,b))
        for node in [a,b]:
            node.workspace=stack.enter_context(tempfile.TemporaryDirectory())
            node.storage_args=[]
            if postgres and node is b:
                node.storage_args.append("--storage.sql.connection="+stack.enter_context(database()))
            if node.kind=="go":
                node.storage_args.extend(identity_flags(node)+["--tls.truststorefile="+str(node.ca)])
        stack.enter_context(a.run(*a.storage_args,workdir=a.workspace,issuer_driver=issuer=="go"))
        provision(a)
        with b.run(*b.storage_args,workdir=b.workspace):
            provision(b)
            vc=deliver(a,b,a.workspace,True)
            count=contract(a,b,vc)
        if holder=="rust" and not postgres:
            # Exercise the migration on an existing registry. Only modify the
            # isolated snapshot, after the database writer has stopped.
            db=sqlite3.connect(Path(b.workspace)/"data/sqlite.db")
            try:
                assert db.execute("SELECT COUNT(*) FROM nuts_registry_term").fetchone()[0]>0
                db.execute("DELETE FROM nuts_registry_term")
                db.commit()
            finally:
                db.close()
            with b.run(*b.storage_args,workdir=b.workspace):
                contract(a,b,vc)
    print("PASS  registry",issuer,"->",holder,"PostgreSQL" if postgres else "SQLite",
          count,"JSON-LD queries, cross-type trust, ordering and repeat grants")


def pages():
    a,b=Node("rust"),Node("rust")
    with tempfile.TemporaryDirectory() as work,tls_nodes(a,b),a.run(workdir=work),b.run():
        provision(a)
        provision(b)
        local={"set":True,"version":3,"content":["value",1],"inner":{"field":"value"}}
        resource={"path":"/org/foo","operations":["read","create"]}
        subject={"id":b.did,"subject":"urn:oid:2.16.840.1.113883.2.4.6.3:123456780",
                 "resources":[resource],"purposeOfUse":"example","localParameters":local}
        kind="NutsAuthorizationCredential"
        ids=set()
        for i in range(17):
            subject["resources"][0]["path"]="/org/"+str(i)
            request={"type":kind,"issuer":a.did,"credentialSubject":subject,"withStatusList2021Revocation":False}
            vc=a.internal(B+"/issuer/vc","POST",request)
            rust_offer("send",a,work,vc["id"])
            ids.add(vc["id"])
        def find(q,status=200):
            query={"@context":CONTEXT,"type":["VerifiableCredential",kind],"credentialSubject":q}
            body={"query":query,"searchOptions":{"allowUntrustedIssuer":True}}
            res=b.internal(B+"/search","POST",body,status=status)
            if status==200:
                return [item["verifiableCredential"]["id"] for item in res["verifiableCredentials"]]
        assert find({"resources":[{"path":"/org/*"}]})==sorted(ids)
        assert len(find({"resources":[{"path":"/org/1*"}]}))==8
        assert find({"resources":[{"path":"/org/_*"}]})==[]
        assert find({"localParameters":dict(reversed(list(local.items())))})==sorted(ids)
        assert find({"localParameters":{"set":True}})==[]
        assert find({"purposeOfUse":"' OR true --"})==[]
        find({"resources":[{"path":"/"+str(i)} for i in range(33)]},400)
        assert b.internal(B+"/holder/site/vc")==[]
    print("PASS  paged registry, nested resource filters, JSON values, SQL literals and filter limits")


if __name__=="__main__":
    pages()
    exercise("rust","go")
    exercise("go","rust")
    if os.getenv("NUTS_TEST_DATABASE") and os.getenv("NUTS_TEST_PG_TOOLS"):
        exercise("go","rust",True)
