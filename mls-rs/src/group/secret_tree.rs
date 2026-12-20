// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// Copyright by contributors to this project.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

use alloc::vec;
use alloc::vec::Vec;
use core::{
    fmt::{self, Debug},
    ops::{Deref, DerefMut},
};

use zeroize::Zeroizing;

use crate::{client::MlsError, map::LargeMap, tree_kem::math::TreeIndex, CipherSuiteProvider};

use mls_rs_codec::{MlsDecode, MlsEncode, MlsSize};
use mls_rs_core::error::IntoAnyError;

use super::key_schedule::kdf_expand_with_label;

#[derive(Clone, Debug, PartialEq, MlsSize, MlsEncode, MlsDecode)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u8)]
enum SecretTreeNode {
    Secret(TreeSecret) = 0u8,
    Ratchet(SecretRatchets) = 1u8,
}

#[derive(Clone, PartialEq, MlsEncode, MlsDecode, MlsSize)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
struct TreeSecret(
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    #[cfg_attr(feature = "serde", serde(with = "mls_rs_core::zeroizing_serde"))]
    Zeroizing<Vec<u8>>,
);

impl Debug for TreeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TreeSecret").finish()
    }
}

impl Deref for TreeSecret {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for TreeSecret {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl AsRef<[u8]> for TreeSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for TreeSecret {
    fn from(vec: Vec<u8>) -> Self {
        TreeSecret(Zeroizing::new(vec))
    }
}

impl From<Zeroizing<Vec<u8>>> for TreeSecret {
    fn from(vec: Zeroizing<Vec<u8>>) -> Self {
        TreeSecret(vec)
    }
}

#[derive(Clone, Debug, PartialEq, MlsEncode, MlsDecode, MlsSize, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
struct TreeSecretsVec<T: TreeIndex> {
    inner: LargeMap<T, SecretTreeNode>,
}

impl<T: TreeIndex> TreeSecretsVec<T> {
    fn set_node(&mut self, index: T, value: SecretTreeNode) {
        self.inner.insert(index, value);
    }

    fn take_node(&mut self, index: &T) -> Option<SecretTreeNode> {
        self.inner.remove(index)
    }

    fn get_node(&self, index: &T) -> Option<&SecretTreeNode> {
        self.inner.get(index)
    }
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SecretTree<T: TreeIndex> {
    known_secrets: TreeSecretsVec<T>,
    leaf_count: T,
    /// Tree updates staged by a derivation that hasn't been committed yet. Never
    /// persisted.
    #[cfg_attr(feature = "serde", serde(skip))]
    pending: NodeUpdates<T>,
}

// Implement MLS codec, skipping `pending`
impl<T: TreeIndex> MlsSize for SecretTree<T> {
    fn mls_encoded_len(&self) -> usize {
        self.known_secrets.mls_encoded_len() + self.leaf_count.mls_encoded_len()
    }
}

// Implement MLS codec, skipping `pending`
impl<T: TreeIndex> MlsEncode for SecretTree<T> {
    fn mls_encode(&self, writer: &mut Vec<u8>) -> Result<(), mls_rs_codec::Error> {
        self.known_secrets.mls_encode(writer)?;
        self.leaf_count.mls_encode(writer)
    }
}

// Implement MLS codec, skipping `pending`
impl<T: TreeIndex> MlsDecode for SecretTree<T> {
    fn mls_decode(reader: &mut &[u8]) -> Result<Self, mls_rs_codec::Error> {
        Ok(Self {
            known_secrets: TreeSecretsVec::mls_decode(reader)?,
            leaf_count: T::mls_decode(reader)?,
            pending: Default::default(),
        })
    }
}

impl<T: TreeIndex> SecretTree<T> {
    pub(crate) fn empty() -> SecretTree<T> {
        SecretTree {
            known_secrets: Default::default(),
            leaf_count: T::zero(),
            pending: Default::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, MlsSize, MlsEncode, MlsDecode)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SecretRatchets {
    pub application: SecretKeyRatchet,
    pub handshake: SecretKeyRatchet,
}

impl SecretRatchets {
    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    async fn new<P: CipherSuiteProvider>(
        cipher_suite: &P,
        secret: &[u8],
    ) -> Result<Self, MlsError> {
        Ok(Self {
            application: SecretKeyRatchet::new(cipher_suite, secret, KeyType::Application).await?,
            handshake: SecretKeyRatchet::new(cipher_suite, secret, KeyType::Handshake).await?,
        })
    }

    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    pub async fn message_key_generation<P: CipherSuiteProvider>(
        &mut self,
        cipher_suite_provider: &P,
        generation: u32,
        key_type: KeyType,
        max_ratchet_back_history: u32,
    ) -> Result<MessageKeyData, MlsError> {
        match key_type {
            KeyType::Handshake => {
                self.handshake
                    .get_message_key(cipher_suite_provider, generation, max_ratchet_back_history)
                    .await
            }
            KeyType::Application => {
                self.application
                    .get_message_key(cipher_suite_provider, generation, max_ratchet_back_history)
                    .await
            }
        }
    }

    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    pub async fn next_message_key<P: CipherSuiteProvider>(
        &mut self,
        cipher_suite: &P,
        key_type: KeyType,
    ) -> Result<MessageKeyData, MlsError> {
        match key_type {
            KeyType::Handshake => self.handshake.next_message_key(cipher_suite).await,
            KeyType::Application => self.application.next_message_key(cipher_suite).await,
        }
    }

    /// Peeks at the next key generation for `key_type`, but does not increment the
    /// generation nor derive keys.
    #[cfg(feature = "export_key_generation")]
    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync, allow(dead_code))]
    async fn peek_next_key_generation(&self, key_type: KeyType) -> u32 {
        match key_type {
            KeyType::Handshake => self.handshake.peek_next_key_generation().await,
            KeyType::Application => self.application.peek_next_key_generation().await,
        }
    }
}

impl<T: TreeIndex> SecretTree<T> {
    pub fn new(leaf_count: T, encryption_secret: Zeroizing<Vec<u8>>) -> SecretTree<T> {
        let mut known_secrets = TreeSecretsVec::default();

        let root_secret = SecretTreeNode::Secret(TreeSecret::from(encryption_secret));
        known_secrets.set_node(leaf_count.root(), root_secret);

        Self {
            known_secrets,
            leaf_count,
            pending: Default::default(),
        }
    }

    /// Derives `leaf_index`'s ratchets without touching the tree, reporting the nodes the
    /// tree needs to store once the result is committed.
    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    async fn leaf_ratchet<P: CipherSuiteProvider>(
        &self,
        cipher_suite: &P,
        leaf_index: &T,
    ) -> Result<LeafRatchet<T>, MlsError> {
        if !self.pending.is_empty() {
            return Err(MlsError::TransactionInProgress);
        }

        // If the leaf's secret is known, return its ratchet.
        if let Some(node) = self.known_secrets.get_node(leaf_index) {
            let ratchet = match node {
                // An earlier derivation for this leaf left its ratchets behind.
                SecretTreeNode::Ratchet(ratchet) => ratchet.clone(),
                // Expanding another leaf's path, or a one-member tree, leaves a leaf secret.
                SecretTreeNode::Secret(secret) => SecretRatchets::new(cipher_suite, secret).await?,
            };

            return Ok(LeafRatchet {
                ratchet,
                updates: vec![],
            });
        }

        // Else, find the first known secret above the leaf.
        let copath = leaf_index.direct_copath(&self.leaf_count);

        let (depth, node) = copath
            .iter()
            .enumerate()
            .find_map(|(depth, node)| {
                self.known_secrets
                    .get_node(&node.path)
                    .map(|node| (depth, node))
            })
            .ok_or(MlsError::InvalidLeafConsumption)?;

        // The secret of a parent node should never be a ratchet.
        let SecretTreeNode::Secret(secret) = node else {
            return Err(MlsError::InvalidLeafConsumption);
        };

        let mut updates = vec![(copath[depth].path.clone(), None)];
        let mut secret = secret.clone();

        for node in copath[..=depth].iter().rev() {
            let left = kdf_expand_with_label(cipher_suite, &secret, b"tree", b"left", None).await?;

            let right =
                kdf_expand_with_label(cipher_suite, &secret, b"tree", b"right", None).await?;

            let (path_secret, copath_secret) = if node.copath == node.path.left_unchecked() {
                (right, left)
            } else {
                (left, right)
            };

            updates.push((
                node.copath.clone(),
                Some(SecretTreeNode::Secret(copath_secret.into())),
            ));

            secret = path_secret.into();
        }

        Ok(LeafRatchet {
            ratchet: SecretRatchets::new(cipher_suite, &secret).await?,
            updates,
        })
    }

    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    pub async fn next_message_key<P: CipherSuiteProvider>(
        &mut self,
        cipher_suite: &P,
        leaf_index: T,
        key_type: KeyType,
    ) -> Result<MessageKeyData, MlsError> {
        let LeafRatchet {
            mut ratchet,
            updates,
        } = self.leaf_ratchet(cipher_suite, &leaf_index).await?;

        self.pending = updates;
        self.commit_pending();
        let res = ratchet.next_message_key(cipher_suite, key_type).await?;

        self.known_secrets
            .set_node(leaf_index, SecretTreeNode::Ratchet(ratchet));

        Ok(res)
    }

    /// Derives the key of `generation` and stages the resulting tree update without
    /// applying it, so a ciphertext that fails to decrypt leaves the key available
    /// for another attempt. Call [`Self::commit_pending`] once the derived key is
    /// accepted; a later call to this method without an intervening commit simply
    /// re-derives and overwrites the still-pending update.
    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    pub async fn message_key_generation<P: CipherSuiteProvider>(
        &mut self,
        cipher_suite: &P,
        leaf_index: T,
        key_type: KeyType,
        generation: u32,
        max_ratchet_back_history: u32,
    ) -> Result<MessageKeyData, MlsError> {
        let LeafRatchet {
            mut ratchet,
            mut updates,
        } = self.leaf_ratchet(cipher_suite, &leaf_index).await?;

        let message_key_data = ratchet
            .message_key_generation(cipher_suite, generation, key_type, max_ratchet_back_history)
            .await?;

        updates.push((leaf_index, Some(SecretTreeNode::Ratchet(ratchet))));
        self.pending = updates;

        Ok(message_key_data)
    }

    /// Applies the tree update staged by the most recent [`Self::message_key_generation`]
    /// call. A no-op if there is no pending update.
    pub fn commit_pending(&mut self) {
        for (index, node) in self.pending.drain(..) {
            match node {
                Some(node) => self.known_secrets.set_node(index, node),
                None => {
                    self.known_secrets.take_node(&index);
                }
            }
        }
    }

    pub fn clear_pending(&mut self) {
        self.pending = vec![];
    }

    /// Peeks at the next key generation, but does not increment the generation nor
    /// derive keys.
    ///
    /// Called by [`Group::peek_next_key_generation`], which is used by clients to
    /// authenticate the generation to defend against in-group forgery attacks described
    /// in https://eprint.iacr.org/2025/554
    #[cfg(feature = "export_key_generation")]
    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync, allow(dead_code))]
    pub async fn peek_next_key_generation<P: CipherSuiteProvider>(
        &self,
        cipher_suite: &P,
        leaf_index: T,
        key_type: KeyType,
    ) -> Result<u32, MlsError> {
        Ok(self
            .leaf_ratchet(cipher_suite, &leaf_index)
            .await?
            .ratchet
            .peek_next_key_generation(key_type)
            .await)
    }
}

struct LeafRatchet<T: TreeIndex> {
    ratchet: SecretRatchets,
    /// Node writes needed to commit this derivation: `None` to delete the consumed
    /// ancestor's secret, `Some` to store each newly derived copath secret. Not yet
    /// applied to the tree — the caller applies them once the derivation is accepted.
    updates: NodeUpdates<T>,
}

/// Nodes a derivation needs to write, where `None` removes a consumed node.
type NodeUpdates<T> = Vec<(T, Option<SecretTreeNode>)>;

#[derive(Clone, Copy)]
pub enum KeyType {
    Handshake,
    Application,
}

#[derive(Clone, PartialEq, Eq, MlsEncode, MlsDecode, MlsSize)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
/// AEAD key derived by the MLS secret tree.
pub struct MessageKeyData {
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    #[cfg_attr(feature = "serde", serde(with = "mls_rs_core::zeroizing_serde"))]
    pub(crate) nonce: Zeroizing<Vec<u8>>,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    #[cfg_attr(feature = "serde", serde(with = "mls_rs_core::zeroizing_serde"))]
    pub(crate) key: Zeroizing<Vec<u8>>,
    pub(crate) generation: u32,
}

impl Debug for MessageKeyData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageKeyData")
            .field("generation", &self.generation)
            .finish()
    }
}

impl MessageKeyData {
    /// AEAD nonce.
    #[cfg_attr(not(feature = "secret_tree_access"), allow(dead_code))]
    pub fn nonce(&self) -> &[u8] {
        &self.nonce
    }

    /// AEAD key.
    #[cfg_attr(not(feature = "secret_tree_access"), allow(dead_code))]
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Generation of this key within the key schedule.
    #[cfg_attr(not(feature = "secret_tree_access"), allow(dead_code))]
    pub fn generation(&self) -> u32 {
        self.generation
    }
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SecretKeyRatchet {
    secret: TreeSecret,
    generation: u32,
    #[cfg(feature = "out_of_order")]
    history: LargeMap<u32, MessageKeyData>,
}

impl MlsSize for SecretKeyRatchet {
    fn mls_encoded_len(&self) -> usize {
        let len = mls_rs_codec::byte_vec::mls_encoded_len(&self.secret)
            + self.generation.mls_encoded_len();

        #[cfg(feature = "out_of_order")]
        return len + mls_rs_codec::iter::mls_encoded_len(self.history.values());
        #[cfg(not(feature = "out_of_order"))]
        return len;
    }
}

#[cfg(feature = "out_of_order")]
impl MlsEncode for SecretKeyRatchet {
    fn mls_encode(&self, writer: &mut Vec<u8>) -> Result<(), mls_rs_codec::Error> {
        mls_rs_codec::byte_vec::mls_encode(&self.secret, writer)?;
        self.generation.mls_encode(writer)?;
        mls_rs_codec::iter::mls_encode(self.history.values(), writer)
    }
}

#[cfg(not(feature = "out_of_order"))]
impl MlsEncode for SecretKeyRatchet {
    fn mls_encode(&self, writer: &mut Vec<u8>) -> Result<(), mls_rs_codec::Error> {
        mls_rs_codec::byte_vec::mls_encode(&self.secret, writer)?;
        self.generation.mls_encode(writer)
    }
}

impl MlsDecode for SecretKeyRatchet {
    fn mls_decode(reader: &mut &[u8]) -> Result<Self, mls_rs_codec::Error> {
        Ok(Self {
            secret: mls_rs_codec::byte_vec::mls_decode(reader)?,
            generation: u32::mls_decode(reader)?,
            #[cfg(feature = "out_of_order")]
            history: mls_rs_codec::iter::mls_decode_collection(reader, |data| {
                let mut items = LargeMap::default();

                while !data.is_empty() {
                    let item = MessageKeyData::mls_decode(data)?;
                    items.insert(item.generation, item);
                }

                Ok(items)
            })?,
        })
    }
}

impl SecretKeyRatchet {
    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    async fn new<P: CipherSuiteProvider>(
        cipher_suite_provider: &P,
        secret: &[u8],
        key_type: KeyType,
    ) -> Result<Self, MlsError> {
        let label = match key_type {
            KeyType::Handshake => b"handshake".as_slice(),
            KeyType::Application => b"application".as_slice(),
        };

        let secret = kdf_expand_with_label(cipher_suite_provider, secret, label, &[], None)
            .await
            .map_err(|e| MlsError::CryptoProviderError(e.into_any_error()))?;

        Ok(Self {
            secret: TreeSecret::from(secret),
            generation: 0,
            #[cfg(feature = "out_of_order")]
            history: Default::default(),
        })
    }

    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    async fn get_message_key<P: CipherSuiteProvider>(
        &mut self,
        cipher_suite_provider: &P,
        generation: u32,
        max_ratchet_back_history: u32,
    ) -> Result<MessageKeyData, MlsError> {
        #[cfg(feature = "out_of_order")]
        if generation < self.generation {
            return self
                .history
                .remove(&generation)
                .ok_or(MlsError::KeyMissing(generation));
        }

        #[cfg(not(feature = "out_of_order"))]
        if generation < self.generation {
            return Err(MlsError::KeyMissing(generation));
        }

        let max_generation_allowed = self.generation.saturating_add(max_ratchet_back_history);

        if generation > max_generation_allowed {
            return Err(MlsError::InvalidFutureGeneration(generation));
        }

        #[cfg(not(feature = "out_of_order"))]
        while self.generation < generation {
            self.next_message_key(cipher_suite_provider).await?;
        }

        #[cfg(feature = "out_of_order")]
        {
            let oldest_retained = generation.saturating_sub(max_ratchet_back_history);
            self.history.retain(|g, _| *g >= oldest_retained);

            if self.generation < generation {
                #[cfg(feature = "std")]
                let _ = self
                    .history
                    .try_reserve((generation - self.generation) as usize);

                while self.generation < generation {
                    let key_data = self.next_message_key(cipher_suite_provider).await?;
                    self.history.insert(key_data.generation, key_data);
                }
            }
        }

        self.next_message_key(cipher_suite_provider).await
    }

    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    async fn next_message_key<P: CipherSuiteProvider>(
        &mut self,
        cipher_suite_provider: &P,
    ) -> Result<MessageKeyData, MlsError> {
        let generation = self.generation;

        let key = MessageKeyData {
            nonce: self
                .derive_secret(
                    cipher_suite_provider,
                    b"nonce",
                    cipher_suite_provider.aead_nonce_size(),
                )
                .await?,
            key: self
                .derive_secret(
                    cipher_suite_provider,
                    b"key",
                    cipher_suite_provider.aead_key_size(),
                )
                .await?,
            generation,
        };

        self.secret = self
            .derive_secret(
                cipher_suite_provider,
                b"secret",
                cipher_suite_provider.kdf_extract_size(),
            )
            .await?
            .into();

        self.generation = generation + 1;

        Ok(key)
    }

    /// Peeks at the next key generation, but does not increment the generation nor
    /// derive keys.
    #[cfg(feature = "export_key_generation")]
    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync, allow(dead_code))]
    async fn peek_next_key_generation(&self) -> u32 {
        self.generation
    }

    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    async fn derive_secret<P: CipherSuiteProvider>(
        &self,
        cipher_suite_provider: &P,
        label: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, MlsError> {
        kdf_expand_with_label(
            cipher_suite_provider,
            self.secret.as_ref(),
            label,
            &self.generation.to_be_bytes(),
            Some(len),
        )
        .await
        .map_err(|e| MlsError::CryptoProviderError(e.into_any_error()))
    }
}

#[cfg(test)]
pub(crate) mod test_utils {
    use alloc::{string::String, vec::Vec};
    use mls_rs_core::crypto::CipherSuiteProvider;
    use zeroize::Zeroizing;

    use crate::{
        crypto::test_utils::try_test_cipher_suite_provider, group::secret_tree::SecretTreeNode,
        tree_kem::math::TreeIndex,
    };

    use super::{KeyType, SecretKeyRatchet, SecretTree};

    pub(crate) fn get_test_tree<T: TreeIndex>(secret: Vec<u8>, leaf_count: T) -> SecretTree<T> {
        SecretTree::new(leaf_count, Zeroizing::new(secret))
    }

    impl SecretTree<u32> {
        pub(crate) fn get_root_secret(&self) -> Vec<u8> {
            match self
                .known_secrets
                .clone()
                .take_node(&self.leaf_count.root())
                .unwrap()
            {
                SecretTreeNode::Secret(s) => s.to_vec(),
                _ => panic!("ratchet instead of secret"),
            }
        }
    }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    pub struct RatchetInteropTestCase {
        #[serde(with = "hex::serde")]
        secret: Vec<u8>,
        label: String,
        generation: u32,
        length: usize,
        #[serde(with = "hex::serde")]
        out: Vec<u8>,
    }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    pub struct InteropTestCase {
        cipher_suite: u16,
        derive_tree_secret: RatchetInteropTestCase,
    }

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn test_basic_crypto_test_vectors() {
        let test_cases: Vec<InteropTestCase> =
            load_test_case_json!(basic_crypto, Vec::<InteropTestCase>::new());

        for test_case in test_cases {
            if let Some(cs) = try_test_cipher_suite_provider(test_case.cipher_suite) {
                test_case.derive_tree_secret.verify(&cs).await
            }
        }
    }

    impl RatchetInteropTestCase {
        #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
        pub async fn verify<P: CipherSuiteProvider>(&self, cs: &P) {
            let mut ratchet = SecretKeyRatchet::new(cs, &self.secret, KeyType::Application)
                .await
                .unwrap();

            ratchet.secret = self.secret.clone().into();
            ratchet.generation = self.generation;

            let computed = ratchet
                .derive_secret(cs, self.label.as_bytes(), self.length)
                .await
                .unwrap();

            assert_eq!(&computed.to_vec(), &self.out);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::group::mls_rules::DEFAULT_MAX_RATCHET_BACK_HISTORY;
    use alloc::vec;

    use crate::{
        cipher_suite::CipherSuite,
        client::test_utils::TEST_CIPHER_SUITE,
        crypto::test_utils::{
            test_cipher_suite_provider, try_test_cipher_suite_provider, TestCryptoProvider,
        },
        tree_kem::node::NodeIndex,
    };

    #[cfg(not(mls_build_async))]
    use crate::group::test_utils::random_bytes;

    use super::{test_utils::get_test_tree, *};

    use assert_matches::assert_matches;

    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn test_secret_tree() {
        test_secret_tree_custom(16u32, (0..16).map(|i| 2 * i).collect(), true).await;
        test_secret_tree_custom(1u64 << 62, (1..62).map(|i| 1u64 << i).collect(), false).await;
    }

    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    async fn test_secret_tree_custom<T: TreeIndex>(
        leaf_count: T,
        leaves_to_check: Vec<T>,
        all_deleted: bool,
    ) {
        for cipher_suite in TestCryptoProvider::all_supported_cipher_suites() {
            let cs_provider = test_cipher_suite_provider(cipher_suite);

            let test_secret = vec![0u8; cs_provider.kdf_extract_size()];
            let mut test_tree = get_test_tree(test_secret, leaf_count.clone());

            let mut secrets = Vec::<SecretRatchets>::new();

            for i in &leaves_to_check {
                let leaf_ratchet = test_tree
                    .leaf_ratchet(&test_cipher_suite_provider(cipher_suite), i)
                    .await
                    .unwrap();

                test_tree.pending = leaf_ratchet.updates;
                test_tree.commit_pending();
                test_tree.known_secrets.take_node(i);
                secrets.push(leaf_ratchet.ratchet);
            }

            // Verify the tree is now completely empty
            assert!(!all_deleted || test_tree.known_secrets.inner.is_empty());

            // Verify that all the secrets are unique
            let count = secrets.len();
            secrets.dedup();
            assert_eq!(count, secrets.len());
        }
    }

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn test_secret_key_ratchet() {
        for cipher_suite in TestCryptoProvider::all_supported_cipher_suites() {
            let provider = test_cipher_suite_provider(cipher_suite);

            let mut app_ratchet = SecretKeyRatchet::new(
                &provider,
                &vec![0u8; provider.kdf_extract_size()],
                KeyType::Application,
            )
            .await
            .unwrap();

            let mut handshake_ratchet = SecretKeyRatchet::new(
                &provider,
                &vec![0u8; provider.kdf_extract_size()],
                KeyType::Handshake,
            )
            .await
            .unwrap();

            let app_key_one = app_ratchet.next_message_key(&provider).await.unwrap();
            let app_key_two = app_ratchet.next_message_key(&provider).await.unwrap();
            let app_keys = vec![app_key_one, app_key_two];

            let handshake_key_one = handshake_ratchet.next_message_key(&provider).await.unwrap();
            let handshake_key_two = handshake_ratchet.next_message_key(&provider).await.unwrap();
            let handshake_keys = vec![handshake_key_one, handshake_key_two];

            // Verify that the keys have different outcomes due to their different labels
            assert_ne!(app_keys, handshake_keys);

            // Verify that the keys at each generation are different
            assert_ne!(handshake_keys[0], handshake_keys[1]);
        }
    }

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn test_get_key() {
        for cipher_suite in TestCryptoProvider::all_supported_cipher_suites() {
            let provider = test_cipher_suite_provider(cipher_suite);

            let mut ratchet = SecretKeyRatchet::new(
                &test_cipher_suite_provider(cipher_suite),
                &vec![0u8; provider.kdf_extract_size()],
                KeyType::Application,
            )
            .await
            .unwrap();

            let mut ratchet_clone = ratchet.clone();

            // This will generate keys 0 and 1 in ratchet_clone
            let _ = ratchet_clone.next_message_key(&provider).await.unwrap();
            let clone_2 = ratchet_clone.next_message_key(&provider).await.unwrap();

            // Going back in time should result in an error
            let res = ratchet_clone
                .get_message_key(&provider, 0, DEFAULT_MAX_RATCHET_BACK_HISTORY)
                .await;
            assert!(res.is_err());

            // Calling get key should be the same as calling next until hitting the desired generation
            let second_key = ratchet
                .get_message_key(
                    &provider,
                    ratchet_clone.generation - 1,
                    DEFAULT_MAX_RATCHET_BACK_HISTORY,
                )
                .await
                .unwrap();

            assert_eq!(clone_2, second_key)
        }
    }

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn test_secret_ratchet() {
        for cipher_suite in TestCryptoProvider::all_supported_cipher_suites() {
            let provider = test_cipher_suite_provider(cipher_suite);

            let mut ratchet = SecretKeyRatchet::new(
                &provider,
                &vec![0u8; provider.kdf_extract_size()],
                KeyType::Application,
            )
            .await
            .unwrap();

            let original_secret = ratchet.secret.clone();
            let _ = ratchet.next_message_key(&provider).await.unwrap();
            let new_secret = ratchet.secret;
            assert_ne!(original_secret, new_secret)
        }
    }

    #[cfg(feature = "out_of_order")]
    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn test_out_of_order_keys() {
        let cipher_suite = TEST_CIPHER_SUITE;
        let provider = test_cipher_suite_provider(cipher_suite);

        let mut ratchet = SecretKeyRatchet::new(&provider, &[0u8; 32], KeyType::Handshake)
            .await
            .unwrap();
        let mut ratchet_clone = ratchet.clone();

        // Ask for all the keys in order from the original ratchet
        let mut ordered_keys = Vec::<MessageKeyData>::new();

        for i in 0..=DEFAULT_MAX_RATCHET_BACK_HISTORY {
            ordered_keys.push(
                ratchet
                    .get_message_key(&provider, i, DEFAULT_MAX_RATCHET_BACK_HISTORY)
                    .await
                    .unwrap(),
            );
        }

        // Ask for a key at index DEFAULT_MAX_RATCHET_BACK_HISTORY in the clone
        let last_key = ratchet_clone
            .get_message_key(
                &provider,
                DEFAULT_MAX_RATCHET_BACK_HISTORY,
                DEFAULT_MAX_RATCHET_BACK_HISTORY,
            )
            .await
            .unwrap();

        assert_eq!(last_key, ordered_keys[ordered_keys.len() - 1]);

        // Get all the other keys
        let mut back_history_keys = Vec::<MessageKeyData>::new();

        for i in 0..DEFAULT_MAX_RATCHET_BACK_HISTORY - 1 {
            back_history_keys.push(
                ratchet_clone
                    .get_message_key(&provider, i, DEFAULT_MAX_RATCHET_BACK_HISTORY)
                    .await
                    .unwrap(),
            );
        }

        assert_eq!(
            back_history_keys,
            ordered_keys[..(DEFAULT_MAX_RATCHET_BACK_HISTORY as usize) - 1]
        );
    }

    #[cfg(not(feature = "out_of_order"))]
    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn out_of_order_keys_should_throw_error() {
        let cipher_suite = TEST_CIPHER_SUITE;
        let provider = test_cipher_suite_provider(cipher_suite);

        let mut ratchet = SecretKeyRatchet::new(&provider, &[0u8; 32], KeyType::Handshake)
            .await
            .unwrap();

        ratchet
            .get_message_key(&provider, 10, DEFAULT_MAX_RATCHET_BACK_HISTORY)
            .await
            .unwrap();
        let res = ratchet
            .get_message_key(&provider, 9, DEFAULT_MAX_RATCHET_BACK_HISTORY)
            .await;
        assert_matches!(res, Err(MlsError::KeyMissing(9)))
    }

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn test_too_out_of_order() {
        let cipher_suite = TEST_CIPHER_SUITE;
        let provider = test_cipher_suite_provider(cipher_suite);

        let mut ratchet = SecretKeyRatchet::new(&provider, &[0u8; 32], KeyType::Handshake)
            .await
            .unwrap();

        let res = ratchet
            .get_message_key(
                &provider,
                DEFAULT_MAX_RATCHET_BACK_HISTORY + 1,
                DEFAULT_MAX_RATCHET_BACK_HISTORY,
            )
            .await;

        let invalid_generation = DEFAULT_MAX_RATCHET_BACK_HISTORY + 1;

        assert_matches!(
            res,
            Err(MlsError::InvalidFutureGeneration(invalid))
            if invalid == invalid_generation
        )
    }

    #[cfg(feature = "out_of_order")]
    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn history_is_bounded_by_max_ratchet_back_history() {
        let provider = test_cipher_suite_provider(TEST_CIPHER_SUITE);
        let max_ratchet_back_history = 10;

        let mut ratchet = SecretKeyRatchet::new(&provider, &[0u8; 32], KeyType::Handshake)
            .await
            .unwrap();

        // Repeatedly skip as many generations as allowed
        for _ in 0..20 {
            let generation = ratchet.generation + max_ratchet_back_history;

            ratchet
                .get_message_key(&provider, generation, max_ratchet_back_history)
                .await
                .unwrap();

            assert!(ratchet.history.len() <= max_ratchet_back_history as usize);
        }

        // Keys older than the window were pruned
        let res = ratchet
            .get_message_key(&provider, 0, max_ratchet_back_history)
            .await;

        assert_matches!(res, Err(MlsError::KeyMissing(0)));

        // Keys within the window are still available
        let generation = ratchet.generation - 2;

        ratchet
            .get_message_key(&provider, generation, max_ratchet_back_history)
            .await
            .unwrap();
    }

    #[cfg(feature = "out_of_order")]
    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn history_is_pruned_on_in_order_advancement() {
        let provider = test_cipher_suite_provider(TEST_CIPHER_SUITE);
        let max_ratchet_back_history = 10;

        let mut ratchet = SecretKeyRatchet::new(&provider, &[0u8; 32], KeyType::Handshake)
            .await
            .unwrap();

        // A generation gap: generation 10 arrives while the ratchet is still at 0,
        // so keys for generations 0..10 are retained in history.
        ratchet
            .get_message_key(
                &provider,
                max_ratchet_back_history,
                max_ratchet_back_history,
            )
            .await
            .unwrap();

        assert_eq!(ratchet.history.len(), max_ratchet_back_history as usize);
        assert!(ratchet.history.contains_key(&0));

        // The next message arrives in order. Generation 0 falls outside the window and
        // must be pruned, even though there is no forward jump.
        ratchet
            .get_message_key(
                &provider,
                max_ratchet_back_history + 1,
                max_ratchet_back_history,
            )
            .await
            .unwrap();

        assert!(!ratchet.history.contains_key(&0));
        assert_eq!(ratchet.history.len(), max_ratchet_back_history as usize - 1);

        let res = ratchet
            .get_message_key(&provider, 0, max_ratchet_back_history)
            .await;
        assert_matches!(res, Err(MlsError::KeyMissing(0)));

        // Keys still inside the window remain available
        ratchet
            .get_message_key(&provider, 1, max_ratchet_back_history)
            .await
            .unwrap();
        ratchet
            .get_message_key(
                &provider,
                max_ratchet_back_history - 1,
                max_ratchet_back_history,
            )
            .await
            .unwrap();
    }

    #[cfg(feature = "out_of_order")]
    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn history_keeps_keys_within_max_ratchet_back_history() {
        let provider = test_cipher_suite_provider(TEST_CIPHER_SUITE);
        let max_ratchet_back_history = 10;

        let mut ratchet = SecretKeyRatchet::new(&provider, &[0u8; 32], KeyType::Handshake)
            .await
            .unwrap();

        // Skips generations 0..10, all within the window
        ratchet
            .get_message_key(&provider, 10, max_ratchet_back_history)
            .await
            .unwrap();

        assert_eq!(ratchet.history.len(), 10);

        // Skips generations 11..15, which pushes generations 0..5 out of the window
        ratchet
            .get_message_key(&provider, 15, max_ratchet_back_history)
            .await
            .unwrap();

        let mut retained = ratchet.history.keys().copied().collect::<Vec<_>>();
        retained.sort();

        assert_eq!(retained, [5, 6, 7, 8, 9, 11, 12, 13, 14]);
    }

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn custom_max_ratchet_back_history_is_enforced() {
        let provider = test_cipher_suite_provider(TEST_CIPHER_SUITE);
        let max_ratchet_back_history = 10;

        let mut ratchet = SecretKeyRatchet::new(&provider, &[0u8; 32], KeyType::Handshake)
            .await
            .unwrap();

        let res = ratchet
            .get_message_key(
                &provider,
                max_ratchet_back_history + 1,
                max_ratchet_back_history,
            )
            .await;

        assert_matches!(res, Err(MlsError::InvalidFutureGeneration(11)));

        ratchet
            .get_message_key(
                &provider,
                max_ratchet_back_history,
                max_ratchet_back_history,
            )
            .await
            .unwrap();
    }

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn double_hit_leaves_epoch_intact() {
        let cs = test_cipher_suite_provider(TEST_CIPHER_SUITE);
        let test_secret = vec![0u8; cs.kdf_extract_size()];
        let mut test_tree = get_test_tree(test_secret, 4u32);
        let key_type = KeyType::Application;

        // We receive a ciphertext from leaf 2 (node 4) that fails to decrypt
        test_tree
            .message_key_generation(&cs, 4, key_type, 0, DEFAULT_MAX_RATCHET_BACK_HISTORY)
            .await
            .unwrap();

        test_tree.clear_pending();

        // The key of the rejected ciphertext is still available
        test_tree
            .message_key_generation(&cs, 4, key_type, 0, DEFAULT_MAX_RATCHET_BACK_HISTORY)
            .await
            .unwrap();

        test_tree.commit_pending();

        // Due to a double hit we receive that ciphertext again
        let res = test_tree
            .message_key_generation(&cs, 4, key_type, 0, DEFAULT_MAX_RATCHET_BACK_HISTORY)
            .await;
        assert_matches!(res, Err(MlsError::KeyMissing(0)));

        // We receive another ciphertext from leaf 2
        test_tree
            .message_key_generation(&cs, 4, key_type, 1, DEFAULT_MAX_RATCHET_BACK_HISTORY)
            .await
            .unwrap();

        test_tree.commit_pending();
    }

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn second_derivation_errors_while_one_is_pending() {
        let cs = test_cipher_suite_provider(TEST_CIPHER_SUITE);
        let test_secret = vec![0u8; cs.kdf_extract_size()];
        let mut test_tree = get_test_tree(test_secret, 4u32);
        let key_type = KeyType::Application;

        // Derive a key but don't commit or discard it yet.
        test_tree
            .message_key_generation(&cs, 4, key_type, 0, DEFAULT_MAX_RATCHET_BACK_HISTORY)
            .await
            .unwrap();

        // A second derivation, even for a different leaf, must not proceed while
        // the first one is still uncommitted.
        let res = test_tree
            .message_key_generation(&cs, 6, key_type, 0, DEFAULT_MAX_RATCHET_BACK_HISTORY)
            .await;
        assert_matches!(res, Err(MlsError::TransactionInProgress));

        // Committing clears the pending state so derivation can proceed again.
        test_tree.commit_pending();

        test_tree
            .message_key_generation(&cs, 6, key_type, 0, DEFAULT_MAX_RATCHET_BACK_HISTORY)
            .await
            .unwrap();

        test_tree.commit_pending();
    }

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct Ratchet {
        application_keys: Vec<Vec<u8>>,
        handshake_keys: Vec<Vec<u8>>,
    }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct TestCase {
        cipher_suite: u16,
        #[serde(with = "hex::serde")]
        encryption_secret: Vec<u8>,
        ratchets: Vec<Ratchet>,
    }

    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    async fn get_ratchet_data(
        secret_tree: &mut SecretTree<NodeIndex>,
        cipher_suite: CipherSuite,
    ) -> Vec<Ratchet> {
        let provider = test_cipher_suite_provider(cipher_suite);
        let mut ratchet_data = Vec::new();

        for index in 0..16 {
            let mut ratchets = secret_tree
                .leaf_ratchet(&provider, &(index * 2))
                .await
                .unwrap()
                .ratchet;

            let mut application_keys = Vec::new();

            for _ in 0..20 {
                let key = ratchets
                    .handshake
                    .next_message_key(&provider)
                    .await
                    .unwrap()
                    .mls_encode_to_vec()
                    .unwrap();

                application_keys.push(key);
            }

            let mut handshake_keys = Vec::new();

            for _ in 0..20 {
                let key = ratchets
                    .handshake
                    .next_message_key(&provider)
                    .await
                    .unwrap()
                    .mls_encode_to_vec()
                    .unwrap();

                handshake_keys.push(key);
            }

            ratchet_data.push(Ratchet {
                application_keys,
                handshake_keys,
            });
        }

        ratchet_data
    }

    #[cfg(not(mls_build_async))]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn generate_test_vector() -> Vec<TestCase> {
        CipherSuite::all()
            .map(|cipher_suite| {
                let provider = test_cipher_suite_provider(cipher_suite);
                let encryption_secret = random_bytes(provider.kdf_extract_size());

                let mut secret_tree =
                    SecretTree::new(16, Zeroizing::new(encryption_secret.clone()));

                TestCase {
                    cipher_suite: cipher_suite.into(),
                    encryption_secret,
                    ratchets: get_ratchet_data(&mut secret_tree, cipher_suite),
                }
            })
            .collect()
    }

    #[cfg(mls_build_async)]
    fn generate_test_vector() -> Vec<TestCase> {
        panic!("Tests cannot be generated in async mode");
    }

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn test_secret_tree_test_vectors() {
        let test_cases: Vec<TestCase> = load_test_case_json!(secret_tree, generate_test_vector());

        for case in test_cases {
            let Some(cs_provider) = try_test_cipher_suite_provider(case.cipher_suite) else {
                continue;
            };

            let mut secret_tree = SecretTree::new(16, Zeroizing::new(case.encryption_secret));
            let ratchet_data = get_ratchet_data(&mut secret_tree, cs_provider.cipher_suite()).await;

            assert_eq!(ratchet_data, case.ratchets);
        }
    }

    #[cfg(feature = "export_key_generation")]
    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn peek_next_key_generation() {
        for cipher_suite in TestCryptoProvider::all_supported_cipher_suites() {
            let provider = test_cipher_suite_provider(cipher_suite);

            let app_ratchet = SecretKeyRatchet::new(
                &provider,
                &vec![0u8; provider.kdf_extract_size()],
                KeyType::Application,
            )
            .await
            .unwrap();

            let handshake_ratchet = SecretKeyRatchet::new(
                &provider,
                &vec![0u8; provider.kdf_extract_size()],
                KeyType::Handshake,
            )
            .await
            .unwrap();

            for mut ratchet in [app_ratchet, handshake_ratchet] {
                assert_eq!(ratchet.peek_next_key_generation(), 0);
                assert_eq!(ratchet.peek_next_key_generation(), 0);

                let key_zero = ratchet.next_message_key(&provider).await.unwrap();
                assert_eq!(key_zero.generation, 0);

                assert_eq!(ratchet.peek_next_key_generation(), 1);
                let _key_one = ratchet.next_message_key(&provider).await.unwrap();

                let key_two = ratchet.next_message_key(&provider).await.unwrap();
                assert_eq!(key_two.generation, 2);

                assert_eq!(ratchet.peek_next_key_generation(), 3);
            }
        }
    }
}

#[cfg(all(test, feature = "rfc_compliant", feature = "std"))]
mod interop_tests {
    #[cfg(not(mls_build_async))]
    use mls_rs_core::crypto::{CipherSuite, CipherSuiteProvider};
    use zeroize::Zeroizing;

    use crate::{
        crypto::test_utils::try_test_cipher_suite_provider,
        group::{ciphertext_processor::InteropSenderData, secret_tree::KeyType},
    };

    use super::SecretTree;
    use crate::group::mls_rules::DEFAULT_MAX_RATCHET_BACK_HISTORY;

    #[maybe_async::test(not(mls_build_async), async(mls_build_async, crate::futures_test))]
    async fn interop_test_vector() {
        // The test vector can be found here https://github.com/mlswg/mls-implementations/blob/main/test-vectors/secret-tree.json
        let test_cases = load_interop_test_cases();

        for case in test_cases {
            let Some(cs) = try_test_cipher_suite_provider(case.cipher_suite) else {
                continue;
            };

            case.sender_data.verify(&cs).await;

            let mut tree = SecretTree::new(
                case.leaves.len() as u32,
                Zeroizing::new(case.encryption_secret),
            );

            for (index, leaves) in case.leaves.iter().enumerate() {
                for leaf in leaves.iter() {
                    let key = tree
                        .message_key_generation(
                            &cs,
                            (index as u32) * 2,
                            KeyType::Application,
                            leaf.generation,
                            DEFAULT_MAX_RATCHET_BACK_HISTORY,
                        )
                        .await
                        .unwrap();

                    tree.commit_pending();

                    assert_eq!(key.key.to_vec(), leaf.application_key);
                    assert_eq!(key.nonce.to_vec(), leaf.application_nonce);

                    let key = tree
                        .message_key_generation(
                            &cs,
                            (index as u32) * 2,
                            KeyType::Handshake,
                            leaf.generation,
                            DEFAULT_MAX_RATCHET_BACK_HISTORY,
                        )
                        .await
                        .unwrap();

                    tree.commit_pending();

                    assert_eq!(key.key.to_vec(), leaf.handshake_key);
                    assert_eq!(key.nonce.to_vec(), leaf.handshake_nonce);
                }
            }
        }
    }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct InteropTestCase {
        cipher_suite: u16,
        #[serde(with = "hex::serde")]
        encryption_secret: Vec<u8>,
        sender_data: InteropSenderData,
        leaves: Vec<Vec<InteropLeaf>>,
    }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct InteropLeaf {
        generation: u32,
        #[serde(with = "hex::serde")]
        application_key: Vec<u8>,
        #[serde(with = "hex::serde")]
        application_nonce: Vec<u8>,
        #[serde(with = "hex::serde")]
        handshake_key: Vec<u8>,
        #[serde(with = "hex::serde")]
        handshake_nonce: Vec<u8>,
    }

    fn load_interop_test_cases() -> Vec<InteropTestCase> {
        load_test_case_json!(secret_tree_interop, generate_test_vector())
    }

    #[cfg(not(mls_build_async))]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn generate_test_vector() -> Vec<InteropTestCase> {
        let mut test_cases = vec![];

        for cs in CipherSuite::all() {
            let Some(cs) = try_test_cipher_suite_provider(*cs) else {
                continue;
            };

            let gens = [0, 15];
            let tree_sizes = [1, 8, 32];

            for n_leaves in tree_sizes {
                let encryption_secret = cs.random_bytes_vec(cs.kdf_extract_size()).unwrap();

                let mut tree = SecretTree::new(n_leaves, Zeroizing::new(encryption_secret.clone()));

                let leaves = (0..n_leaves)
                    .map(|leaf| {
                        gens.into_iter()
                            .map(|gen| {
                                let index = leaf * 2u32;

                                let handshake_key = tree
                                    .message_key_generation(
                                        &cs,
                                        index,
                                        KeyType::Handshake,
                                        gen,
                                        DEFAULT_MAX_RATCHET_BACK_HISTORY,
                                    )
                                    .unwrap();

                                tree.commit_pending();

                                let app_key = tree
                                    .message_key_generation(
                                        &cs,
                                        index,
                                        KeyType::Application,
                                        gen,
                                        DEFAULT_MAX_RATCHET_BACK_HISTORY,
                                    )
                                    .unwrap();

                                tree.commit_pending();

                                InteropLeaf {
                                    generation: gen,
                                    application_key: app_key.key.to_vec(),
                                    application_nonce: app_key.nonce.to_vec(),
                                    handshake_key: handshake_key.key.to_vec(),
                                    handshake_nonce: handshake_key.nonce.to_vec(),
                                }
                            })
                            .collect()
                    })
                    .collect();

                let case = InteropTestCase {
                    cipher_suite: *cs.cipher_suite(),
                    encryption_secret,
                    sender_data: InteropSenderData::new(&cs),
                    leaves,
                };

                test_cases.push(case);
            }
        }

        test_cases
    }

    #[cfg(mls_build_async)]
    fn generate_test_vector() -> Vec<InteropTestCase> {
        panic!("Tests cannot be generated in async mode");
    }
}
