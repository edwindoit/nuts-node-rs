-- Consolidated Up migrations 001 through 011, Nuts community, GPL-3.0-or-later.
-- See COPYING and SPEC_MATRIX.md for the pinned provenance.

-- 001_credential.sql
create table credential
(
    id         varchar(415) not null primary key,
    issuer     varchar(370) not null,
    subject_id varchar(370) not null,
    raw        text   not null,
    -- for now, credentials with at most 2 types are supported.
    -- The type stored in the type column will be the 'other' type, not being 'VerifiableCredential'.
    -- When credentials with 3 or more types appear, we could have to use a separate table for the types.
    type       varchar(100)
);

-- credential_prop contains the credentialSubject properties of a credential.
-- It is to search for credentials.
create table credential_prop
(
    credential_id varchar(415) not null,
    path          varchar(100) not null,
    value         text,
    PRIMARY KEY (credential_id, path),
    -- cascading delete: if the presentation gets deleted, the properties get deleted as well
    constraint fk_discovery_credential_id foreign key (credential_id) references credential (id) on delete cascade
);

-- 002_discoveryservice.sql
-- discovery contains the known discovery services and the associated timestamp.
create table discovery_service
(
    -- id is the unique identifier for the service. It comes from the service definition.
    id varchar(200)  not null primary key,
    -- last_lamport_timestamp is the latest lamport_timestamp pointing to the last presentation registered on the service.
    last_lamport_timestamp   integer  not null
);

-- discovery_presentation contains the presentations of the discovery services
create table discovery_presentation
(
    id                      varchar(36)  not null primary key,
    service_id              varchar(200) not null,
    lamport_timestamp       integer      not null,
    credential_subject_id   varchar(370) not null,
    presentation_id         varchar(415) not null,
    presentation_raw        text   not null,
    presentation_expiration integer      not null,
    unique (service_id, credential_subject_id),
    constraint fk_discovery_presentation_service_id foreign key (service_id) references discovery_service (id) on delete cascade
);
-- index for the presentation_expiration column, used by prune()
create index idx_discovery_presentation_expiration on discovery_presentation (presentation_expiration);

-- discovery_credential is a credential in a presentation of the discovery service.
-- We could do without the table, but having it allows to have a normalized index for credential properties that appear on every credential.
-- Then we don't need rows in the properties table for them (having a column for those is faster than having a row in the properties table which needs to be joined).
create table discovery_credential
(
    id                    varchar(36)  not null primary key,
    -- presentation_id is NOT the ID of the presentation (VerifiablePresentation.ID), but refers to the presentation record in the discovery_presentation table.
    presentation_id       varchar(36)  not null,
    credential_id         varchar(415) not null,
    constraint fk_discovery_credential_presentation foreign key (presentation_id) references discovery_presentation (id) on delete cascade,
    constraint fk_discovery_credential foreign key (credential_id) references credential (id)
);

-- 003_did.sql
-- this table is used to store locally managed DIDs
create table did
(
    -- id is the fully qualified DID
    id varchar(370) not null,
    subject varchar(370) not null,
    primary key (id)
);

create index did_subject_idx on did (subject);

create table did_document_version
(
    -- id is v4 uuid
    id varchar(36) not null primary key,
    did varchar(370) not null,
    created_at integer not null,
    updated_at integer not null,
    version int not null,
    raw text not null,
    unique (did, version),
    foreign key (did) references did (id) on delete cascade
);

-- this table is used for the poor-mans 2-phase commit
create table did_change_log
(
    did_document_version_id varchar(36) not null primary key,
    transaction_id varchar(36) not null,
    type varchar(32) not null,
    foreign key (did_document_version_id) references did_document_version (id) on delete cascade
);

create index did_change_log_transaction_idx on did_change_log (transaction_id);

-- key_references store the private key information from the secure backend.
-- this is needed because verificationMethod IDs have specific requirements that the backend doesn't support.
create table key_reference
(
    -- kid is the key ID and matches the verification method ID
    kid varchar(415) primary key,
    -- key_name is the primary identifier for the key in the secure backend
    key_name varchar(255) not null,
    -- version is the version of the key in the secure backend, for backends that do not support key rotation, this is always "1"
    version varchar(255) not null
);

-- this table is used to store the verification methods for locally managed DIDs
create table did_verification_method
(
    -- id is the unique id of the verification method as it appears in the DID document using the fully qualified representation.
    id varchar(415) not null primary key,
    -- key_types is a base64 encoded bitmask of the key types supported by the verification method.
    -- 0x01 - AssertionMethod
    -- 0x02 - Authentication
    -- 0x04 - CapabilityDelegation
    -- 0x08 - CapabilityInvocation
    -- 0x10 - KeyAgreement
    key_types SMALLINT not null,
    -- weight is the weight of the verification method. The weight is used to determine the order of the verification methods.
    -- can also be derived from version of the backend storage.
    weight SMALLINT default 0,
    -- data is a JSON object containing the verification method data, e.g. the public key.
    -- When producing the verificationMethod, data is used as JSON base object and the id and type are added.
    data text   not null
);

-- this table is used to link unique verification methods to all DID document versions they are used in
create table did_document_to_verification_method
(
    -- did_document_id references the DID document version
    did_document_id  varchar(36) not null,
    -- verification_method_id references the verification method
    verification_method_id  varchar(415) not null,
    primary key (did_document_id,verification_method_id),
    foreign key (did_document_id) references did_document_version (id) on delete cascade,
    foreign key (verification_method_id) references did_verification_method (id) on delete cascade
);

-- this table is used to store the services for locally managed DIDs
create table did_service
(
    -- id is the unique id of the service as it appears in the DID document using the shorthand representation.
    id   varchar(254) not null primary key,
    -- data is a JSON object containing the service data, e.g. the serviceEndpoint.
    -- When producing the service, data is used as JSON base object and the id and type are added.
    data text   not null
);

-- this table is used to link unique services to all DID document versions they are used in
create table did_document_to_service
(
    -- did_document_id references the DID document version
    did_document_id  varchar(36) not null,
    -- service_id references the DID service
    service_id  varchar(254) not null,
    primary key (did_document_id,service_id),
    foreign key (did_document_id) references did_document_version (id) on delete cascade,
    foreign key (service_id) references did_service (id) on delete cascade
);

-- 004_discoveryservice_client_registration.sql
-- discovery_did_registration contains the DIDs that should be registered on the specified Discovery Service(s).
create table discovery_presentation_refresh
(
    -- service_id is the ID of the Discover Service that the DID should be registered on.
    -- It comes from the service definition.
    service_id   varchar(200) not null,
    -- subject_id is the subject that should be registered on the Discovery Service.
    subject_id   varchar(370) not null,
    -- parameters contains the registration parameters passed at activation.
    -- It is a JSON object that maps to map[string]interface{}
    parameters text,
    -- next_refresh is the timestamp (seconds since Unix epoch) when the registration on the
    -- Discovery Service should be refreshed.
    next_refresh integer      not null,
    primary key (service_id, subject_id),
    constraint fk_discovery_presentation_refresh_service foreign key (service_id) references discovery_service (id) on delete cascade
);
-- index for the next_registration column, used when checking which registrations need to be refreshed
create index idx_discovery_presentation_refresh on discovery_presentation_refresh (next_refresh);

-- 005_statuslist.sql
-- status_list_credential: latest version of known credentials.
create table status_list_credential
(
    -- id: VC.credentialSubject.ID; URL where this status list credential can be downloaded.
    -- the credential served at this URL may change over time, so we only keep the latest
    subject_id      varchar(500)    not null    primary key,
    -- StatusPurpose is the purpose listed in the StatusList2021Credential.credentialSubject
    status_purpose  varchar(25)     not null,
    -- bitstring contains the compressed StatusList2021 bitstring
    bitstring       text      not null,
    -- created is the seconds since Unix Epoch when this credentialRecord was generated
    created_at      integer         not null,
    -- expires is the seconds since Unix Epoch when the credential expires, only present if set.
    expires         integer         null,
    -- raw credential, either base64 (jwt) or json.
    raw             text      not null
);

-- status_list: keeps track of all status list credentials issued by an issuer, and the highest status list index issued for each credential.
create table status_list
(
    -- subject_id: VC.credentialSubject.ID; URL where this status list credential can be downloaded.
    subject_id          varchar(500)    not null    primary key,
    -- issuer: the DID of the issuer of this statusListCredential.
    issuer              varchar(370)    not null,
    -- page: the n-th StatusList2021Credential issued by this issuer.
    --      Used to find the credential statusList2021Entries are being issued to. Could require an index in the future.
    page                integer         not null,
    -- last_issued_index: the highest status_list_index issued for this page. Should not be incremented above the max statusListIndex.
    last_issued_index   integer         not null,
    -- Ties status list credentials to DID management.
    constraint fk_issuer_did foreign key (issuer) references did (id) on delete cascade
);

-- status_list_entry: lists all status list entries for which the status bit is set to true. (revocation table)
create table status_list_entry
(
    -- status_list_credential: URL where the status list credential can be resolved; as referenced in the status list entry.
    status_list_credential  varchar(500)    not null,
    -- status_list_index: index in the status list bitstring; as referenced in the status list entry.
    status_list_index       integer         not null,
    -- credential_id: id of the credential that lists this status.
    --      Could be present more than once if the credential's credentialStatus contains multiple status list entries.
    credential_id           varchar(415)    not null,
    -- created_at: timestamp the status was registered (status bit set). Measured in seconds since UNIX epoch.
    created_at              integer         not null,
    -- status_list_entry_id: unique identifier of a status list entry
    constraint status_list_entry_id primary key (status_list_credential, status_list_index),
    -- Ties the status_list_credential to an issuer (did) via the status_list_issuer table
    constraint fk_status_list_credential foreign key (status_list_credential) references status_list (subject_id) on delete cascade
);

-- 006_wallet.sql
create table wallet_credential
(
    credential_id varchar(415) not null,
    holder_did    varchar(370) not null,
    constraint fk_wallet_credential foreign key (credential_id) references credential (id)
);

create index idx_wallet_holder_did on wallet_credential (holder_did);

-- 007_issued_credential.sql
create table issued_credential
(
    id varchar(415) not null primary key,
    constraint fk_issued_credential foreign key (id) references credential (id)
);

-- 008_discoveryservice_client_error.sql
-- discovery_presentation_error contains errors for activated registrations that once succeeded but fail to refresh.
create table discovery_presentation_error
(
    -- service_id is the ID of the Discover Service that the DID should be registered on.
    -- It comes from the service definition.
    service_id   varchar(200) not null,
    -- subject_id is the subject that should be registered on the Discovery Service.
    subject_id   varchar(370) not null,
    -- reason contains the error message that caused the registration to fail.
    error text,
    -- last_occurrence is the timestamp (seconds since Unix epoch) when the registration last failed.
    last_occurrence integer      not null,
    primary key (service_id, subject_id),
    constraint fk_discovery_presentation_error_service foreign key (service_id, subject_id) references discovery_presentation_refresh (service_id, subject_id) on delete cascade
);

-- 009_discoveryservice_seed.sql
-- discovery_service: add seed column
alter table discovery_service add seed varchar(36);

-- 010_discoverypresentation_validation.sql
-- discovery_presentation: add validated column
alter table discovery_presentation add validated SMALLINT NOT NULL DEFAULT 0;
