-- Existing rows keep the previous alphabetical order at position zero.
-- Serialize additions per credential type, including across replicas.
alter table nuts_trust add column sort_position bigint not null default 0;
create index nuts_trust_list on nuts_trust(credential_type, trusted, sort_position);
create table nuts_trust_sequence (
    credential_type text primary key,
    last_position bigint not null
);
