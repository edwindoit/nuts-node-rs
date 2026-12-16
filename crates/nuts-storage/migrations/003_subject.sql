-- The only managed method in this release is did:web. A subject owns one
-- such DID. Enforce uniqueness even for concurrent subject creation.
create unique index did_native_subject on did(subject);
