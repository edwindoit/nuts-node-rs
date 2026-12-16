//! RFC 7518 section 5. All authentication, including the truncated CBC MAC,
//! is checked before any plaintext can be returned or padding inspected.
use super::invalid;
use aes_gcm::{
    Aes128Gcm, Aes256Gcm, AesGcm, KeyInit,
    aead::{
        AeadInPlace,
        consts::{U12, U16},
    },
};
use aws_lc_rs::{cipher, hmac, iv::FixedLength};
use nuts_core::{Result, b64};
use rand::{RngCore, rngs::OsRng};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type Aes192Gcm = AesGcm<aes::Aes192, U12>;

#[derive(Clone, Copy)]
pub(super) enum Encryption {
    Gcm128,
    Gcm192,
    Gcm256,
    Cbc128,
    Cbc192,
    Cbc256,
}

impl Encryption {
    pub(super) fn parse(enc: &str) -> Result<Self> {
        match enc {
            "A128GCM" => Ok(Self::Gcm128),
            "A192GCM" => Ok(Self::Gcm192),
            "A256GCM" => Ok(Self::Gcm256),
            "A128CBC-HS256" => Ok(Self::Cbc128),
            "A192CBC-HS384" => Ok(Self::Cbc192),
            "A256CBC-HS512" => Ok(Self::Cbc256),
            _ => Err(invalid()),
        }
    }

    pub(super) fn key_size(self) -> usize {
        match self {
            Self::Gcm128 => 16,
            Self::Gcm192 => 24,
            Self::Gcm256 | Self::Cbc128 => 32,
            Self::Cbc192 => 48,
            Self::Cbc256 => 64,
        }
    }

    fn cbc(self, cek: &[u8]) -> Result<(hmac::Key, cipher::UnboundCipherKey)> {
        let (mac, aes) = match self {
            Self::Cbc128 => (hmac::HMAC_SHA256, &cipher::AES_128),
            Self::Cbc192 => (hmac::HMAC_SHA384, &cipher::AES_192),
            Self::Cbc256 => (hmac::HMAC_SHA512, &cipher::AES_256),
            _ => return Err(invalid()),
        };
        let (mac_key, enc_key) = cek.split_at(cek.len() / 2);
        Ok((
            hmac::Key::new(mac, mac_key),
            cipher::UnboundCipherKey::new(aes, enc_key).map_err(|_| invalid())?,
        ))
    }

    pub(super) fn encrypt(self, key: &[u8], aad: &[u8], msg: &[u8]) -> Result<String> {
        match self {
            Self::Gcm128 => gcm_seal::<Aes128Gcm>(key, aad, msg),
            Self::Gcm192 => gcm_seal::<Aes192Gcm>(key, aad, msg),
            Self::Gcm256 => gcm_seal::<Aes256Gcm>(key, aad, msg),
            _ => {
                let (mac, aes) = self.cbc(key)?;
                let key =
                    cipher::PaddedBlockEncryptingKey::cbc_pkcs7(aes).map_err(|_| invalid())?;
                let mut ct = Zeroizing::new(Vec::with_capacity(msg.len() + 16));
                ct.extend_from_slice(msg);
                let ctx = key.encrypt(&mut *ct).map_err(|_| invalid())?;
                let iv: &[u8] = (&ctx).try_into().map_err(|_| invalid())?;
                let tag = cbc_tag(&mac, aad, iv, &ct);
                Ok(format!(
                    "{}.{}.{}",
                    b64(iv),
                    b64(ct.as_slice()),
                    b64(&tag.as_ref()[..self.key_size() / 2])
                ))
            }
        }
    }

    pub(super) fn decrypt(
        self,
        key: &[u8],
        aad: &[u8],
        iv: &[u8],
        tag: &[u8],
        ct: &mut Vec<u8>,
    ) -> Result<()> {
        match self {
            Self::Gcm128 => gcm_open::<Aes128Gcm>(key, aad, iv, tag, ct),
            Self::Gcm192 => gcm_open::<Aes192Gcm>(key, aad, iv, tag, ct),
            Self::Gcm256 => gcm_open::<Aes256Gcm>(key, aad, iv, tag, ct),
            _ => {
                let (mac, aes) = self.cbc(key)?;
                let iv: [u8; 16] = iv.try_into().map_err(|_| invalid())?;
                let expected = cbc_tag(&mac, aad, &iv, ct);
                if !bool::from(expected.as_ref()[..self.key_size() / 2].ct_eq(tag)) {
                    return Err(invalid());
                }
                let key =
                    cipher::PaddedBlockDecryptingKey::cbc_pkcs7(aes).map_err(|_| invalid())?;
                let ctx = cipher::DecryptionContext::Iv128(FixedLength::from(iv));
                let size = key.decrypt(ct, ctx).map_err(|_| invalid())?.len();
                ct.truncate(size);
                Ok(())
            }
        }
    }
}

fn cbc_tag(mac: &hmac::Key, aad: &[u8], iv: &[u8], ct: &[u8]) -> hmac::Tag {
    let mut ctx = hmac::Context::with_key(mac);
    ctx.update(aad);
    ctx.update(iv);
    ctx.update(ct);
    ctx.update(&((aad.len() as u64) * 8).to_be_bytes());
    ctx.sign()
}

fn gcm_seal<G>(key: &[u8], aad: &[u8], msg: &[u8]) -> Result<String>
where
    G: AeadInPlace<NonceSize = U12, TagSize = U16> + KeyInit,
{
    let cipher = G::new_from_slice(key).map_err(|_| invalid())?;
    let mut iv = [0; 12];
    OsRng.fill_bytes(&mut iv);
    let mut ct = Zeroizing::new(msg.to_vec());
    let tag = cipher
        .encrypt_in_place_detached((&iv).into(), aad, &mut ct)
        .map_err(|_| invalid())?;
    Ok(format!("{}.{}.{}", b64(iv), b64(ct.as_slice()), b64(tag)))
}
fn gcm_open<G>(key: &[u8], aad: &[u8], iv: &[u8], tag: &[u8], ct: &mut [u8]) -> Result<()>
where
    G: AeadInPlace<NonceSize = U12, TagSize = U16> + KeyInit,
{
    let cipher = G::new_from_slice(key).map_err(|_| invalid())?;
    let iv: &[u8; 12] = iv.try_into().map_err(|_| invalid())?;
    let tag: &[u8; 16] = tag.try_into().map_err(|_| invalid())?;
    cipher
        .decrypt_in_place_detached(iv.into(), aad, ct, tag.into())
        .map_err(|_| invalid())
}
