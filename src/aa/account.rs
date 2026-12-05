//! The choice of account implementation.
//!
//! ERC-4337 fixes how an account is *called* and nothing about how it is deployed or which
//! validator a nonce selects, so each implementation answers those itself. [`Account`] is what
//! the rest of the wallet needs from any of them; [`Implementation`] is the list a user picks
//! from.
//!
//! The choice is made once, at creation: the address is derived from the implementation's
//! factory, so the same key gives a different account under each.
//!
//! Everything else is shared by the implementations here and so is not on the trait: calls are
//! ERC-7579 ([`super::erc7579`]) and signatures are the security-key validator's
//! ([`super::zerodev`]).
//!
//! Message signatures (ERC-1271, [`super::message`]) are the exception: each contract hands the
//! validator a different hash and frames its signature differently, so both are on the trait.

use alloy::primitives::aliases::U192;
use alloy::primitives::{Address, B256, Bytes, U256};

use super::kernel::{self, KernelAccount};
use super::nexus::{self, NexusAccount};
use super::userop::Factory;
use super::zerodev::WebAuthnKey;
use super::{AaError, EntryPoint};

/// One account, under one implementation.
pub trait Account: std::fmt::Debug + Send + Sync {
    fn implementation(&self) -> Implementation;
    /// The only `EntryPoint` the account accepts operations from.
    fn entry_point(&self) -> EntryPoint;
    /// The account's address, deployed or not.
    fn address(&self) -> Address;
    /// The factory fields for the first operation, which deploys the account.
    fn factory(&self) -> Factory;
    /// The nonce key under which the account's security-key validator is used.
    fn nonce_key(&self) -> U192;
    /// The security key the account belongs to.
    fn key(&self) -> &WebAuthnKey;
    /// What the key signs so that the account's `isValidSignature(digest, …)` accepts on
    /// `chain_id`: the hash the contract hands its validator, which is not always `digest`.
    fn message_challenge(&self, digest: B256, chain_id: u64) -> B256;
    /// The `signature` argument of `isValidSignature`: the validator's own signature, framed
    /// the way this contract picks a validator.
    fn message_signature(&self, validator_signature: &[u8]) -> Bytes;
}

/// The account implementations a user can choose between.
///
/// Stored in the wallet file as postcard, which numbers variants by position: append new ones,
/// never reorder or remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Implementation {
    /// ZeroDev Kernel v3.3.
    Kernel,
    /// Biconomy Nexus 1.3.3.
    Nexus,
}

impl Implementation {
    pub const ALL: [Self; 2] = [Self::Kernel, Self::Nexus];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Kernel => "ZeroDev Kernel v3.3",
            Self::Nexus => "Biconomy Nexus 1.3.3",
        }
    }

    /// The contract's own name, for places too narrow for [`Self::label`].
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Kernel => "Kernel",
            Self::Nexus => "Nexus",
        }
    }

    /// Who wrote the contract, and its version.
    pub const fn maker(self) -> &'static str {
        match self {
            Self::Kernel => "ZeroDev · v3.3",
            Self::Nexus => "Biconomy · v1.3.3",
        }
    }

    /// Whether Kao signs messages (ERC-1271) from an account under this implementation.
    ///
    /// Both contracts can produce one ([`super::message`]). Only Kernel ties it to the account:
    /// it has the key sign the digest wrapped under the account's own EIP-712 domain. Nexus has
    /// the key sign the bare digest, so its signature is good for every Nexus account the same
    /// key owns, at any index and on any chain, deployed or not (see
    /// [`super::nexus::NexusAccount::message_challenge`]). Rather than rest on Kao never making
    /// a second such account, a Nexus account signs no messages at all.
    pub const fn signs_messages(self) -> bool {
        match self {
            Self::Kernel => true,
            Self::Nexus => false,
        }
    }

    /// What choosing this implementation costs, as a heading and a sentence or two, for the
    /// screen where the choice is made. `None` when there is nothing to warn about.
    pub const fn limitation(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Kernel => None,
            Self::Nexus => Some((
                "A Nexus account can't sign messages",
                "Signing in to a dapp, permits and other typed data will be refused. \
                 Transactions work. Choose Kernel if you need those: the contract can't be \
                 changed later.",
            )),
        }
    }

    /// The account `key` owns under this implementation. `index` distinguishes several accounts
    /// on the same key; `0` is the first.
    pub fn account(self, key: WebAuthnKey, index: U256) -> Result<Box<dyn Account>, AaError> {
        Ok(match self {
            Self::Kernel => Box::new(KernelAccount::new(key, index)?),
            Self::Nexus => Box::new(NexusAccount::new(key, index)?),
        })
    }
}

impl Account for KernelAccount {
    fn implementation(&self) -> Implementation {
        Implementation::Kernel
    }
    fn entry_point(&self) -> EntryPoint {
        kernel::ENTRY_POINT
    }
    fn address(&self) -> Address {
        KernelAccount::address(self)
    }
    fn factory(&self) -> Factory {
        KernelAccount::factory(self)
    }
    fn nonce_key(&self) -> U192 {
        KernelAccount::nonce_key(self)
    }
    fn key(&self) -> &WebAuthnKey {
        KernelAccount::key(self)
    }
    fn message_challenge(&self, digest: B256, chain_id: u64) -> B256 {
        KernelAccount::message_challenge(self, digest, chain_id)
    }
    fn message_signature(&self, validator_signature: &[u8]) -> Bytes {
        KernelAccount::message_signature(self, validator_signature)
    }
}

impl Account for NexusAccount {
    fn implementation(&self) -> Implementation {
        Implementation::Nexus
    }
    fn entry_point(&self) -> EntryPoint {
        nexus::ENTRY_POINT
    }
    fn address(&self) -> Address {
        NexusAccount::address(self)
    }
    fn factory(&self) -> Factory {
        NexusAccount::factory(self)
    }
    fn nonce_key(&self) -> U192 {
        NexusAccount::nonce_key(self)
    }
    fn key(&self) -> &WebAuthnKey {
        NexusAccount::key(self)
    }
    fn message_challenge(&self, digest: B256, chain_id: u64) -> B256 {
        NexusAccount::message_challenge(self, digest, chain_id)
    }
    fn message_signature(&self, validator_signature: &[u8]) -> Bytes {
        NexusAccount::message_signature(self, validator_signature)
    }
}

#[cfg(test)]
mod tests {
    use super::super::zerodev::tests::fork_key;
    use super::*;
    use alloy::primitives::address;

    /// The addresses of the two mainnet-fork runs: one key, two implementations, two accounts.
    #[test]
    fn each_implementation_gives_the_same_key_its_own_account() {
        let expected = [
            (
                Implementation::Kernel,
                address!("0x5fD897f9C689885D3e21b812Dda1BcE23f41Ebf3"),
            ),
            (
                Implementation::Nexus,
                address!("0xD85cd3198598ddaADD34d3c78F0D18a7C3B072C2"),
            ),
        ];
        for (implementation, address) in expected {
            let account = implementation.account(fork_key(), U256::ZERO).unwrap();
            assert_eq!(account.implementation(), implementation);
            assert_eq!(account.address(), address);
            assert_eq!(account.entry_point(), EntryPoint::V07);
            assert_eq!(account.key(), &fork_key());
            assert_eq!(account.factory().data.len() % 32, 4);
        }
    }

    #[test]
    fn implementations_use_different_factories_and_nonce_lanes() {
        let [kernel, nexus] =
            Implementation::ALL.map(|i| i.account(fork_key(), U256::ZERO).unwrap());
        assert_ne!(kernel.factory().address, nexus.factory().address);
        assert_ne!(kernel.nonce_key(), nexus.nonce_key());
        assert_ne!(
            Implementation::Kernel.label(),
            Implementation::Nexus.label()
        );
    }

    /// The mainnet fork accepted one Nexus account's message signature on a second Nexus
    /// account of the same key; Kernel refused the same replay.
    #[test]
    fn only_the_contract_that_binds_a_message_signature_signs_messages() {
        assert!(Implementation::Kernel.signs_messages());
        assert!(!Implementation::Nexus.signs_messages());
        // Whoever can't is told so where the choice is made.
        for implementation in Implementation::ALL {
            assert_eq!(
                implementation.limitation().is_none(),
                implementation.signs_messages()
            );
        }
    }

    #[test]
    fn an_invalid_key_is_refused_by_every_implementation() {
        let mut key = fork_key();
        key.y = U256::ZERO;
        for implementation in Implementation::ALL {
            assert!(matches!(
                implementation.account(key.clone(), U256::ZERO),
                Err(AaError::Unsupported(_))
            ));
        }
    }
}
