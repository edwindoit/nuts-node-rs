-- Distribution is distinct from a local issuer copy and a private wallet.
create table nuts_registry (
    credential_id varchar(415) primary key references credential(id) on delete cascade
);
create index credential_kind_issuer on credential(type,issuer);
