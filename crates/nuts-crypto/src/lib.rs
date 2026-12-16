#![forbid(unsafe_code)]
//! JOSE, DPoP, and private key persistence. Keys never implement Debug or Serialize.
mod dpop;
mod jose;
mod jwe;
mod key;
mod store;

/// Asymmetric algorithms advertised for v6 IAM. Key type and curve must also
/// match the algorithm at verification time.
pub const IAM_ALGORITHMS: [&str; 7] = [
    "ES256", "EdDSA", "ES384", "ES512", "PS256", "PS384", "PS512",
];

pub use dpop::{Dpop, ProofTarget};
pub use jose::{Compact, audience, check_times, check_times_at};
pub use jwe::{EncryptedMessage, decrypt, encrypt, jwe_header};
pub use key::{Algorithm, PrivateKey, PublicKey};
pub use nuts_core::strict_json;
pub use store::{Filesystem, KeyBackend, KeyStore, SqlBackend, open_sealed, seal};
