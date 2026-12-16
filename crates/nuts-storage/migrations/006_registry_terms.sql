-- Expanded JSON-LD search terms. The full value stays out of B-tree keys
-- because an individual signed string can exceed PostgreSQL's index limit.
create table nuts_registry_term (
    credential_id varchar(415) not null references nuts_registry(credential_id) on delete cascade,
    iri_path varchar(43) not null,
    exact_hash varchar(43) not null,
    search_value text not null,
    primary key(credential_id,iri_path,exact_hash)
);
create index registry_term_lookup on nuts_registry_term(iri_path,exact_hash,credential_id);
