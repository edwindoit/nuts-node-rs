//! Confidential browser records. We generate the 256-bit handles and return
//! them on the protocol's existing channels. SQL stores a lookup hash and
//! authenticated ciphertext. Never use user-selected or low-entropy keys here.
use super::Auth;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nuts_core::{Error, Result};
use nuts_crypto::{open_sealed, seal};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
pub(super) struct Sealed(String);

pub(super) fn secret(handle: &str) -> Result<Zeroizing<[u8; 32]>> {
    let bad = || Error::invalid("invalid session");
    let mut key = Zeroizing::new([0; 32]);
    if handle.len() != 43
        || URL_SAFE_NO_PAD
            .decode_slice(handle, key.as_mut())
            .map_err(|_| bad())?
            != 32
    {
        return Err(bad());
    }
    Ok(key)
}

impl Sealed {
    pub(super) fn new<T: Serialize>(space: &str, handle: &str, data: &T) -> Result<Self> {
        let bytes = Zeroizing::new(serde_json::to_vec(data)?);
        Ok(Self(seal(&bytes, &*secret(handle)?, space)?))
    }

    pub(super) fn open<T: DeserializeOwned>(&self, space: &str, handle: &str) -> Result<T> {
        let bytes = open_sealed(&self.0, &*secret(handle)?, space)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::internal())
    }
}

impl Auth {
    pub(super) async fn save_sealed<T: Serialize>(
        &self,
        space: &str,
        handle: &str,
        data: &T,
        expires: i64,
    ) -> Result<bool> {
        self.0
            .db
            .claim(space, handle, &Sealed::new(space, handle, data)?, expires)
            .await
    }

    pub(super) async fn take_sealed<T: DeserializeOwned>(
        &self,
        space: &str,
        handle: &str,
    ) -> Result<Option<T>> {
        self.0
            .db
            .take::<Sealed>(space, handle)
            .await?
            .map(|v| v.open(space, handle))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuts_core::random_token;
    #[test]
    fn encrypted_records_require_the_original_handle_and_protocol() {
        let id = random_token();
        let data = random_token();
        let sealed = Sealed::new("one", &id, &data).unwrap();
        assert_ne!(sealed.0, data);
        assert_eq!(sealed.open::<String>("one", &id).unwrap(), data);
        assert!(sealed.open::<String>("one", &random_token()).is_err());
        assert!(sealed.open::<String>("two", &id).is_err());
        assert!(secret("short").is_err());
        assert!(secret(&"A".repeat(44)).is_err());
    }
}
