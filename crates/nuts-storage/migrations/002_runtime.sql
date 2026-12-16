-- Runtime-only additions. OAuth tokens and nonces use SHA-256 lookup keys.
create table nuts_session (
    namespace text not null,
    name text not null,
    payload text not null,
    expires_at bigint not null,
    primary key(namespace, name)
);
create index session_expiry on nuts_session(expires_at);
create table nuts_kv (
    namespace text not null,
    name text not null,
    payload text not null,
    revision bigint not null default 1,
    primary key(namespace, name)
);
create table nuts_key (
    name text primary key,
    ciphertext text not null
);
create unique index wallet_credential_unique on wallet_credential(holder_did,credential_id);
create index credential_subject_type on credential(subject_id,type);
create index credential_issuer_type on credential(issuer,type);
create index credential_properties on credential_prop(path);
create index discovery_delta on discovery_presentation(service_id,lamport_timestamp);
create unique index status_page on status_list(issuer,page);
create index revoked_credential on status_list_entry(credential_id);
create table nuts_trust (
    credential_type text not null,
    issuer text not null,
    trusted smallint not null,
    primary key(credential_type,issuer)
);
