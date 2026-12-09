use std::ops::Deref;

use aws_lc_rs::{
    agreement::{self, agree, Algorithm, ParsedPublicKey, PrivateKey, UnparsedPublicKey},
    encoding::{AsBigEndian, Curve25519SeedBin, EcPrivateKeyBin},
};
use mls_rs_core::crypto::{CipherSuite, HpkePublicKey, HpkeSecretKey};
use mls_rs_crypto_traits::{Curve, SamplingMethod};
use zeroize::Zeroizing;

use crate::{ec::SUPPORTED_NIST_CURVES, AwsLcCryptoError};

#[derive(Clone, Copy)]
pub struct Ecdh {
    curve: Curve,
    sampling_method: SamplingMethod,
}

impl Ecdh {
    pub fn new(cipher_suite: CipherSuite) -> Option<Self> {
        let curve = Curve::from_ciphersuite(cipher_suite, false)?;

        (SUPPORTED_NIST_CURVES.contains(&curve) || curve == Curve::X25519).then_some(Self {
            curve,
            sampling_method: curve.hpke_sampling_method(),
        })
    }

    pub fn with_sampling_method(self, sampling_method: SamplingMethod) -> Self {
        Self {
            sampling_method,
            ..self
        }
    }

    fn algorithm(&self) -> Result<&'static Algorithm, AwsLcCryptoError> {
        match self.curve {
            Curve::X25519 => Ok(&agreement::X25519),
            Curve::P256 => Ok(&agreement::ECDH_P256),
            Curve::P384 => Ok(&agreement::ECDH_P384),
            Curve::P521 => Ok(&agreement::ECDH_P521),
            _ => Err(AwsLcCryptoError::UnsupportedCipherSuite),
        }
    }
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(all(target_arch = "wasm32", mls_build_async), maybe_async::must_be_async(?Send))]
#[cfg_attr(
    all(not(target_arch = "wasm32"), mls_build_async),
    maybe_async::must_be_async
)]
impl mls_rs_crypto_traits::DhType for Ecdh {
    type Error = AwsLcCryptoError;

    async fn dh(
        &self,
        secret_key: &HpkeSecretKey,
        public_key: &HpkePublicKey,
    ) -> Result<Vec<u8>, Self::Error> {
        check_public_key_size(public_key, self.curve)?;
        let algo = self.algorithm()?;

        agree(
            &PrivateKey::from_private_key(algo, &pad_secret_key(secret_key, self.curve)?)?,
            UnparsedPublicKey::new(algo, public_key),
            AwsLcCryptoError::CryptoError,
            |bytes| Ok(bytes.to_vec()),
        )
    }

    async fn generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        let private_key = PrivateKey::generate(self.algorithm()?)?;
        let public_key = private_key.compute_public_key()?.as_ref().to_vec();

        let secret_key = if self.curve == Curve::X25519 {
            be_bytes::<Curve25519SeedBin>(&private_key)?
        } else {
            be_bytes::<EcPrivateKeyBin>(&private_key)?
        };

        Ok((secret_key.into(), public_key.into()))
    }

    async fn to_public(&self, secret_key: &HpkeSecretKey) -> Result<HpkePublicKey, Self::Error> {
        Ok(PrivateKey::from_private_key(
            self.algorithm()?,
            &pad_secret_key(secret_key, self.curve)?,
        )?
        .compute_public_key()?
        .as_ref()
        .to_vec()
        .into())
    }

    fn bitmask_for_rejection_sampling(&self) -> SamplingMethod {
        self.sampling_method
    }

    fn secret_key_size(&self) -> usize {
        self.curve.secret_key_size()
    }

    fn public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        check_public_key_size(key, self.curve)?;

        if self.curve != Curve::X25519 {
            ParsedPublicKey::try_from(UnparsedPublicKey::new(self.algorithm()?, key))?;
        }

        Ok(())
    }

    fn public_key_size(&self) -> usize {
        self.curve.public_key_size()
    }
}

fn be_bytes<T: Deref>(key: &PrivateKey) -> Result<Vec<u8>, AwsLcCryptoError>
where
    PrivateKey: AsBigEndian<T>,
    T::Target: AsRef<[u8]>,
{
    Ok(key.as_be_bytes()?.as_ref().to_vec())
}

// RFC 9180 §7.1.1: DeserializePublicKey takes exactly Npk bytes (uncompressed
// point / raw X25519). aws-lc-rs would also accept DER SPKI, which other
// providers reject.
fn check_public_key_size(key: &HpkePublicKey, curve: Curve) -> Result<(), AwsLcCryptoError> {
    (key.len() == curve.public_key_size())
        .then_some(())
        .ok_or(AwsLcCryptoError::InvalidKeyData)
}

// Accepts keys stored without leading zeros, as `EcPrivateKey::to_vec` emits;
// aws-lc-rs requires exactly Nsk bytes.
fn pad_secret_key(
    secret_key: &HpkeSecretKey,
    curve: Curve,
) -> Result<Zeroizing<Vec<u8>>, AwsLcCryptoError> {
    let key_size = curve.secret_key_size();
    let padding = key_size
        .checked_sub(secret_key.len())
        .ok_or(AwsLcCryptoError::InvalidKeyData)?;
    let mut padded_secret_key = Zeroizing::new(vec![0u8; key_size]);
    padded_secret_key[padding..].copy_from_slice(secret_key);

    Ok(padded_secret_key)
}
