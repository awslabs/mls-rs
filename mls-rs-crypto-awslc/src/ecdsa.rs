// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// Copyright by contributors to this project.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

use std::{ffi::c_void, mem::MaybeUninit, ops::Deref, ptr::null_mut};

use aws_lc_rs::{
    digest,
    encoding::{AsBigEndian, Curve25519SeedBin, EcPrivateKeyBin},
    error::Unspecified,
    signature::{
        self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, UnparsedPublicKey,
        ED25519_PUBLIC_KEY_LEN,
    },
};

use crate::aws_lc_sys_impl::{
    point_conversion_form_t, BN_bin2bn, BN_free, EC_GROUP_free, EC_GROUP_new_by_curve_name,
    EC_KEY_free, EC_KEY_get0_group, EC_KEY_get0_private_key, EC_KEY_get0_public_key,
    EC_KEY_new_by_curve_name, EC_KEY_set_private_key, EC_KEY_set_public_key, EC_POINT_copy,
    EC_POINT_free, EC_POINT_mul, EC_POINT_new, EC_POINT_oct2point, EC_POINT_point2oct,
    EVP_PKEY_free, EVP_PKEY_new, EVP_PKEY_set1_EC_KEY, NID_X9_62_prime256v1, NID_secp384r1,
    NID_secp521r1, EC_POINT, EVP_PKEY,
};
use crate::aws_lc_sys_impl::{
    ECDSA_SIG_free, ECDSA_SIG_to_bytes, ECDSA_do_sign, ED25519_sign, EVP_PKEY_new_raw_private_key,
    EVP_PKEY_new_raw_public_key, OPENSSL_free, ED25519_PRIVATE_KEY_LEN, ED25519_SIGNATURE_LEN,
    EVP_PKEY_ED25519,
};
use mls_rs_core::crypto::{CipherSuite, SignaturePublicKey, SignatureSecretKey};
use mls_rs_crypto_traits::Curve;

use crate::{check_non_null, ec::SUPPORTED_NIST_CURVES, AwsLcCryptoError};

#[derive(Clone)]
pub struct AwsLcEcdsa(pub(crate) Curve);

impl Deref for AwsLcEcdsa {
    type Target = Curve;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AwsLcEcdsa {
    pub fn new(cipher_suite: CipherSuite) -> Option<Self> {
        let curve = Curve::from_ciphersuite(cipher_suite, true)?;
        (SUPPORTED_NIST_CURVES.contains(&curve) || curve == Curve::Ed25519).then_some(Self(curve))
    }

    pub fn import_ec_der_private_key(
        &self,
        bytes: &[u8],
    ) -> Result<SignatureSecretKey, AwsLcCryptoError> {
        let key_pair = EcdsaKeyPair::from_private_key_der(ecdsa_algorithm(self.0)?, bytes)
            .map_err(|_| AwsLcCryptoError::InvalidKeyData)?;

        Ok(ec_secret_key_bytes(&key_pair)?.into())
    }

    pub fn import_ec_der_public_key(
        &self,
        bytes: &[u8],
    ) -> Result<SignaturePublicKey, AwsLcCryptoError> {
        Ok(EcPublicKey::from_bytes(bytes, self.0)
            .map_err(|_| AwsLcCryptoError::InvalidKeyData)?
            .to_vec()?
            .into())
    }

    pub fn signature_key_generate(
        &self,
    ) -> Result<(SignatureSecretKey, SignaturePublicKey), AwsLcCryptoError> {
        let (secret, public) = if self.0 == Curve::Ed25519 {
            ed25519_generate()
        } else {
            ec_generate(self.0)
        }?;

        Ok((secret.into(), public.into()))
    }

    pub(crate) fn evp_public_key(
        &self,
        key: &SignaturePublicKey,
    ) -> Result<EvpPkey, AwsLcCryptoError> {
        if self.0 == Curve::Ed25519 {
            if key.len() != ED25519_PUBLIC_KEY_LEN {
                return Err(AwsLcCryptoError::InvalidKeyData);
            }

            unsafe {
                check_non_null(EVP_PKEY_new_raw_public_key(
                    EVP_PKEY_ED25519,
                    null_mut(),
                    key.as_ptr(),
                    key.len(),
                ))
                .map(EvpPkey)
            }
        } else {
            EcPublicKey::from_bytes(key, self.0)?
                .try_into()
                .map_err(Into::into)
        }
    }

    pub(crate) fn evp_private_key(
        &self,
        key: &SignatureSecretKey,
    ) -> Result<EvpPkey, AwsLcCryptoError> {
        if self.0 == Curve::Ed25519 {
            if key.len() != ED25519_PUBLIC_KEY_LEN * 2 {
                return Err(AwsLcCryptoError::InvalidKeyData);
            }

            unsafe {
                check_non_null(EVP_PKEY_new_raw_private_key(
                    EVP_PKEY_ED25519,
                    null_mut(),
                    key.as_ptr(),
                    key.len() / 2,
                ))
                .map(EvpPkey)
            }
        } else {
            EcPrivateKey::from_bytes(key, self.0)?
                .try_into()
                .map_err(Into::into)
        }
    }

    pub fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, AwsLcCryptoError> {
        let public = if self.0 == Curve::Ed25519 {
            ed25519_public_key(secret_key)?
        } else {
            EcPrivateKey::from_bytes(secret_key, self.0)?
                .public_key()?
                .to_vec()?
        };

        Ok(public.into())
    }

    pub fn sign(
        &self,
        secret_key: &SignatureSecretKey,
        data: &[u8],
    ) -> Result<Vec<u8>, AwsLcCryptoError> {
        if self.0 == Curve::Ed25519 {
            ed25519_sign(secret_key, data)
        } else {
            self.ecdsa_sign(secret_key, data)
        }
    }

    pub fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), AwsLcCryptoError> {
        let public_key = match self.0 {
            Curve::Ed25519 => UnparsedPublicKey::new(&signature::ED25519, public_key.as_ref()),
            Curve::P256 => {
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, public_key.as_ref())
            }
            Curve::P384 => {
                UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_ASN1, public_key.as_ref())
            }
            Curve::P521 => {
                UnparsedPublicKey::new(&signature::ECDSA_P521_SHA512_ASN1, public_key.as_ref())
            }
            _ => return Err(AwsLcCryptoError::UnsupportedCipherSuite),
        };

        public_key
            .verify(data, signature)
            .map_err(|_| AwsLcCryptoError::InvalidSignature)
    }

    fn hash(&self, data: &[u8]) -> Result<Vec<u8>, AwsLcCryptoError> {
        match self.0 {
            Curve::P256 => Ok(digest::digest(&digest::SHA256, data).as_ref().to_vec()),
            Curve::P384 => Ok(digest::digest(&digest::SHA384, data).as_ref().to_vec()),
            Curve::P521 => Ok(digest::digest(&digest::SHA512, data).as_ref().to_vec()),
            _ => Err(AwsLcCryptoError::UnsupportedCipherSuite),
        }
    }

    fn ecdsa_sign(
        &self,
        secret_key: &SignatureSecretKey,
        data: &[u8],
    ) -> Result<Vec<u8>, AwsLcCryptoError> {
        let private_key = EcPrivateKey::from_bytes(secret_key, self.0)?;
        let hash = self.hash(data)?;

        let signature = unsafe { ECDSA_do_sign(hash.as_ptr(), hash.len(), private_key.inner) };

        if signature.is_null() {
            return Err(Unspecified.into());
        }

        let mut out_bytes = MaybeUninit::<*mut u8>::uninit();
        let mut out_len = MaybeUninit::<usize>::uninit();

        unsafe {
            if 1 != ECDSA_SIG_to_bytes(out_bytes.as_mut_ptr(), out_len.as_mut_ptr(), signature) {
                ECDSA_SIG_free(signature);
                return Err(Unspecified.into());
            }

            ECDSA_SIG_free(signature);

            let ret = core::slice::from_raw_parts(out_bytes.assume_init(), out_len.assume_init())
                .to_vec();

            OPENSSL_free(out_bytes.assume_init() as *mut c_void);

            Ok(ret)
        }
    }
}

fn ed25519_sign(secret_key: &SignatureSecretKey, data: &[u8]) -> Result<Vec<u8>, AwsLcCryptoError> {
    (secret_key.len() == ED25519_PRIVATE_KEY_LEN as usize)
        .then_some(())
        .ok_or(AwsLcCryptoError::InvalidKeyData)?;

    let mut signature = vec![0u8; ED25519_SIGNATURE_LEN as usize];

    // returns one on success or zero on allocation failure
    let res = unsafe {
        ED25519_sign(
            signature.as_mut_ptr(),
            data.as_ptr(),
            data.len(),
            secret_key.as_ptr(),
        )
    };

    (res == 1).then_some(signature).ok_or(Unspecified.into())
}

fn ed25519_generate() -> Result<(Vec<u8>, Vec<u8>), AwsLcCryptoError> {
    let key_pair = Ed25519KeyPair::generate()?;
    let seed: Curve25519SeedBin = key_pair.seed()?.as_be_bytes()?;
    let public_key = key_pair.public_key().as_ref().to_vec();

    Ok(([seed.as_ref(), &public_key].concat(), public_key))
}

fn ed25519_public_key(secret_key: &SignatureSecretKey) -> Result<Vec<u8>, AwsLcCryptoError> {
    (secret_key.len() == 2 * ED25519_PUBLIC_KEY_LEN)
        .then_some(secret_key[ED25519_PUBLIC_KEY_LEN..].to_vec())
        .ok_or(AwsLcCryptoError::InvalidKeyData)
}

pub fn ec_generate(curve: Curve) -> Result<(Vec<u8>, Vec<u8>), AwsLcCryptoError> {
    let key_pair = EcdsaKeyPair::generate(ecdsa_algorithm(curve)?)?;
    let public_key = key_pair.public_key().as_ref().to_vec();

    Ok((ec_secret_key_bytes(&key_pair)?, public_key))
}

fn ec_secret_key_bytes(key_pair: &EcdsaKeyPair) -> Result<Vec<u8>, AwsLcCryptoError> {
    let secret_key: EcPrivateKeyBin = key_pair.private_key().as_be_bytes()?;
    Ok(secret_key.as_ref().to_vec())
}

fn ecdsa_algorithm(curve: Curve) -> Result<&'static EcdsaSigningAlgorithm, AwsLcCryptoError> {
    match curve {
        Curve::P256 => Ok(&signature::ECDSA_P256_SHA256_ASN1_SIGNING),
        Curve::P384 => Ok(&signature::ECDSA_P384_SHA384_ASN1_SIGNING),
        Curve::P521 => Ok(&signature::ECDSA_P521_SHA512_ASN1_SIGNING),
        _ => Err(AwsLcCryptoError::UnsupportedCipherSuite),
    }
}

struct EcPrivateKey {
    pub(crate) inner: *mut crate::aws_lc_sys_impl::ec_key_st,
    curve: Curve,
}

impl EcPrivateKey {
    pub fn from_bytes(bytes: &[u8], curve: Curve) -> Result<Self, Unspecified> {
        let bn = unsafe { BN_bin2bn(bytes.as_ptr(), bytes.len(), null_mut()) };

        if bn.is_null() {
            return Err(Unspecified);
        }

        let key = unsafe {
            let key = nid(curve).map(|n| EC_KEY_new_by_curve_name(n));

            match key {
                Some(key) if !key.is_null() => key,
                _ => {
                    BN_free(bn);
                    return Err(Unspecified);
                }
            }
        };

        unsafe {
            if 1 != EC_KEY_set_private_key(key, bn) {
                EC_KEY_free(key);
                BN_free(bn);
                return Err(Unspecified);
            }

            BN_free(bn);
        }

        Ok(Self { inner: key, curve })
    }

    pub fn public_key(&self) -> Result<EcPublicKey, Unspecified> {
        let group = unsafe { EC_KEY_get0_group(self.inner) };
        let pub_key = unsafe { EC_POINT_new(group) };

        unsafe {
            if EC_KEY_get0_public_key(self.inner).is_null() {
                let bn = EC_KEY_get0_private_key(self.inner);

                if 1 != EC_POINT_mul(group, pub_key, bn, null_mut(), null_mut(), null_mut()) {
                    EC_POINT_free(pub_key);
                    return Err(Unspecified);
                }

                if 1 != EC_KEY_set_public_key(self.inner, pub_key) {
                    EC_POINT_free(pub_key);
                    return Err(Unspecified);
                }
            } else if 1 != EC_POINT_copy(pub_key, EC_KEY_get0_public_key(self.inner)) {
                EC_POINT_free(pub_key);
                return Err(Unspecified);
            }
        }

        Ok(EcPublicKey {
            inner: pub_key,
            curve: self.curve,
        })
    }
}

impl Drop for EcPrivateKey {
    fn drop(&mut self) {
        unsafe { crate::aws_lc_sys_impl::EC_KEY_free(self.inner) }
    }
}

impl TryInto<EvpPkey> for EcPrivateKey {
    type Error = Unspecified;

    fn try_into(self) -> Result<EvpPkey, Unspecified> {
        unsafe {
            let key = EVP_PKEY_new();

            if key.is_null() {
                return Err(Unspecified);
            }

            if 1 != EVP_PKEY_set1_EC_KEY(key, self.inner) {
                return Err(Unspecified);
            }

            Ok(EvpPkey(key))
        }
    }
}

struct EcPublicKey {
    pub(crate) inner: *mut EC_POINT,
    curve: Curve,
}

impl EcPublicKey {
    pub fn from_bytes(bytes: &[u8], curve: Curve) -> Result<Self, Unspecified> {
        let nid = nid(curve).ok_or(Unspecified)?;

        unsafe {
            let group = EC_GROUP_new_by_curve_name(nid);

            let point = EC_POINT_new(group);

            if 1 != EC_POINT_oct2point(group, point, bytes.as_ptr(), bytes.len(), null_mut()) {
                EC_GROUP_free(group);
                EC_POINT_free(point);
                return Err(Unspecified);
            }

            EC_GROUP_free(group);

            Ok(Self {
                inner: point,
                curve,
            })
        }
    }

    pub fn to_vec(&self) -> Result<Vec<u8>, Unspecified> {
        let mut pub_key_data = vec![0u8; self.curve.public_key_size()];
        let nid = nid(self.curve).ok_or(Unspecified)?;

        let out_len = unsafe {
            let group = EC_GROUP_new_by_curve_name(nid);

            let out_len = EC_POINT_point2oct(
                group,
                self.inner,
                point_conversion_form_t::POINT_CONVERSION_UNCOMPRESSED,
                pub_key_data.as_mut_ptr(),
                self.curve.public_key_size(),
                null_mut(),
            );

            EC_GROUP_free(group);

            out_len
        };

        (out_len == pub_key_data.len())
            .then_some(pub_key_data)
            .ok_or(Unspecified)
    }
}

pub struct EvpPkey(pub(crate) *mut EVP_PKEY);

impl Drop for EvpPkey {
    fn drop(&mut self) {
        unsafe { EVP_PKEY_free(self.0) }
    }
}

impl TryInto<EvpPkey> for EcPublicKey {
    type Error = Unspecified;

    fn try_into(self) -> Result<EvpPkey, Unspecified> {
        unsafe {
            let nid = nid(self.curve).ok_or(Unspecified)?;
            let ec_key = EC_KEY_new_by_curve_name(nid);

            if ec_key.is_null() {
                return Err(Unspecified);
            }

            if 1 != EC_KEY_set_public_key(ec_key, self.inner) {
                EC_KEY_free(ec_key);
                return Err(Unspecified);
            }

            let key = EVP_PKEY_new();

            if key.is_null() {
                EC_KEY_free(ec_key);
                return Err(Unspecified);
            }

            let res = EVP_PKEY_set1_EC_KEY(key, ec_key);
            EC_KEY_free(ec_key);

            if res != 1 {
                return Err(Unspecified);
            }

            Ok(EvpPkey(key))
        }
    }
}

impl Drop for EcPublicKey {
    fn drop(&mut self) {
        unsafe { EC_POINT_free(self.inner) }
    }
}

fn nid(curve: Curve) -> Option<i32> {
    match curve {
        Curve::P256 => Some(NID_X9_62_prime256v1),
        Curve::P384 => Some(NID_secp384r1),
        Curve::P521 => Some(NID_secp521r1),
        _ => None,
    }
}
