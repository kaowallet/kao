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

use alloy::primitives::aliases::U192;
use alloy::primitives::{Address, U256};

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
