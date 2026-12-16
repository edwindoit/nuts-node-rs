-- Local projections are derived only from an authenticated presentation.
create table nuts_discovery_details (
    id varchar(36) primary key references discovery_presentation(id) on delete cascade,
    retracted smallint not null,
    fields text not null,
    parameters text not null
);

-- Retain the replay key even after a replacement or a retraction.
create table nuts_discovery_seen (
    service_id varchar(200) not null references discovery_service(id) on delete cascade,
    holder varchar(370) not null,
    jti varchar(415) not null,
    expires bigint not null,
    primary key(service_id, holder, jti)
);
create index discovery_replay_expiry on nuts_discovery_seen(expires);
create index discovery_credential_by_presentation on discovery_credential(presentation_id);
create index discovery_credential_by_id on discovery_credential(credential_id);
create index discovery_props on credential_prop(path, credential_id);
create table nuts_discovery_import (
    id varchar(415) primary key references credential(id) on delete cascade
);
