//! Biconomy Nexus 1.3.3 owned by a security key: an ERC-4337 account whose only installed
//! validator is ZeroDev's `WebAuthnValidator` 0.0.3 ([`super::zerodev`]).
//!
//! How the pieces fit:
//! - The account is a `NexusProxy` to the Nexus implementation, CREATE2-deployed by the Nexus
//!   account factory. Its address is fixed by the initialization data and an index
//!   ([`NexusAccount::address`]).
//! - Initialization goes through the Nexus bootstrap contract, which the new account
//!   delegatecalls: `initNexusWithSingleValidatorNoRegistry(validator, installData)`. One
//!   validator, no executor, no hook, no module registry.
//! - Calls go through ERC-7579 `execute` ([`super::erc7579`]).
//! - The operation's nonce names the validator ([`NexusAccount::nonce_key`]); the signature is
//!   then that validator's own format.
//! - A message signature (ERC-1271) is `validator address ‖ validator signature`. Nexus hands
//!   the validator the dapp's digest **as it is** and leaves binding it to the account to the
//!   validator, which this one doesn't do. See [`NexusAccount::message_challenge`] for what
//!   that allows, and why Kao therefore signs no messages from a Nexus account.
//!
//! Nexus also has a *default validator* built into the implementation, Biconomy's K1 (secp256k1)
//! validator, used when the nonce names no validator. This account never initializes it, so it
//! has no owner there; on a mainnet fork that lane rejected every signature tried against it
//! (empty, zeroed, arbitrary, and a valid WebAuthn one). It stays unusable unless the account
//! itself later installs an owner for it.
//!
//! Versions before 1.3.3 have a re-initialization bug and must never be used for a new account.
//!
//! Addresses are deterministic deployments. They and every layout here were checked against the
//! deployed contracts: a full deploy-and-execute run (single call, then a batch) through
//! `EntryPoint` v0.7 on a mainnet fork, whose values are the vectors in the tests below.

use alloy::primitives::aliases::U192;
use alloy::primitives::{Address, B256, Bytes, U256, address, hex, keccak256};
use alloy::sol;
use alloy::sol_types::{SolCall, SolValue};

use super::owner::Owner;
use super::userop::Factory;
use super::{AaError, EntryPoint};

sol! {
    interface INexus {
        function initializeAccount(bytes initData) external payable;
    }

    interface INexusBootstrap {
        function initNexusWithSingleValidatorNoRegistry(address validator, bytes data)
            external
            payable;
    }

    interface INexusAccountFactory {
        function createAccount(bytes initData, bytes32 salt) external payable returns (address);
    }
}

/// Nexus 1.3.3 is built for `EntryPoint` v0.7.
pub const ENTRY_POINT: EntryPoint = EntryPoint::V07;

/// The Nexus 1.3.3 implementation (`accountId() == "biconomy.nexus.1.3.3"`).
pub const IMPLEMENTATION: Address = address!("0x0000B1c01cB3b5770D8806f0D214d50131a08a5B");
/// The account factory: the `factory` a deploying operation names, and the CREATE2 deployer.
pub const FACTORY: Address = address!("0x0000b1C08f1418dA76B5E99c1Bf5718486cf8c53");
/// The bootstrap (v1.3.0) a new account delegatecalls to install its first modules.
pub const BOOTSTRAP: Address = address!("0x0000B1c0A80cb7DD166a15e7390b8A4Ced4500C6");

/// Creation code of `NexusProxy` as [`FACTORY`] deploys it, without constructor arguments.
/// Taken from the CREATE2 in the fork run's deployment trace; needed to compute an account's
/// address without asking a node.
const PROXY_CREATION_CODE: [u8; 671] = hex!(
    "608060405261029f803803806100148161018c565b92833981016040828203126101885781516001"
    "600160a01b03811692909190838303610188576020810151906001600160401b0382116101885701"
    "9281601f8501121561018857835161006e610069826101c5565b61018c565b948186526020860193"
    "6020838301011161018857815f926020809301865e8601015260017f90b772c2cb8a51aa7a8a65fc"
    "23543c6d022d5b3f8e2b92eed79fba7eef8293005d823b15610176577f360894a13ba1a3210667c8"
    "28492db98dca3e2076cc3735a920a3ca505d382bbc80546001600160a01b031916821790557fbc7c"
    "d75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b5f80a282511561015e57"
    "5f8091610146945190845af43d15610156573d91610137610069846101c5565b9283523d5f602085"
    "013e6101e0565b505b6040516060908161023f8239f35b6060916101e0565b505050341561014857"
    "63b398979f60e01b5f5260045ffd5b634c9c8ce360e01b5f5260045260245ffd5b5f80fd5b604051"
    "9190601f01601f191682016001600160401b038111838210176101b157604052565b634e487b7160"
    "e01b5f52604160045260245ffd5b6001600160401b0381116101b157601f01601f19166020019056"
    "5b9061020457508051156101f557805190602001fd5b630a12f52160e11b5f5260045ffd5b815115"
    "80610235575b610215575090565b639996b31560e01b5f9081526001600160a01b03919091166004"
    "52602490fd5b50803b1561020d56fe608060405236156051577f360894a13ba1a3210667c828492d"
    "b98dca3e2076cc3735a920a3ca505d382bbc545f9081906001600160a01b0316368280378136915a"
    "f43d5f803e15604d573d5ff35b3d5ffd5b00fea164736f6c634300081b000a"
);

/// A Nexus 1.3.3 account whose one validator holds one [`Owner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NexusAccount {
    owner: Owner,
    index: U256,
}

impl NexusAccount {
    /// `index` distinguishes several accounts on the same key; `0` is the first.
    pub fn new(owner: impl Into<Owner>, index: U256) -> Result<Self, AaError> {
        let owner = owner.into();
        owner.validate()?;
        Ok(Self { owner, index })
    }

    pub fn owner(&self) -> &Owner {
        &self.owner
    }

    /// `abi.encode(bootstrap, bootstrapCall)`: what `initializeAccount` takes.
    fn init_data(&self) -> Bytes {
        let bootstrap_call = INexusBootstrap::initNexusWithSingleValidatorNoRegistryCall {
            validator: self.owner.validator(),
            data: self.owner.install_data(),
        }
        .abi_encode();
        (BOOTSTRAP, Bytes::from(bootstrap_call))
            .abi_encode_params()
            .into()
    }

    fn salt(&self) -> B256 {
        B256::from(self.index)
    }

    /// The factory fields for the account's first operation, which deploys it.
    pub fn factory(&self) -> Factory {
        Factory {
            address: FACTORY,
            data: INexusAccountFactory::createAccountCall {
                initData: self.init_data(),
                salt: self.salt(),
            }
            .abi_encode()
            .into(),
        }
    }

    /// The account's address, deployed or not.
    ///
    /// Computed locally as the factory's `computeAccountAddress` does: CREATE2 of the proxy
    /// creation code with its constructor arguments `(implementation, initializeAccount(...))`.
    /// Before funds are sent to a new account, compare this with what
    /// `EntryPoint.getSenderAddress` reports for [`Self::factory`]
    /// ([`super::entrypoint::decode_sender_address`]): that asks the chain's real factory.
    pub fn address(&self) -> Address {
        let initialize = INexus::initializeAccountCall {
            initData: self.init_data(),
        }
        .abi_encode();
        let constructor_args = (IMPLEMENTATION, Bytes::from(initialize)).abi_encode_params();
        let init_code_hash = keccak256([&PROXY_CREATION_CODE[..], &constructor_args].concat());
        FACTORY.create2(self.salt(), init_code_hash)
    }

    /// What the key signs for a message digest: the digest itself.
    ///
    /// Nexus passes `isValidSignature`'s hash to the validator untouched, expecting the
    /// validator to tie it to the account (ERC-7739). ZeroDev's `WebAuthnValidator` checks the
    /// assertion against exactly the hash it is given, so nothing in the signed data names the
    /// account or the chain. On a mainnet fork one signature was accepted by two Nexus accounts
    /// installed with the same key (indices 0 and 1). A message signature from a Nexus account
    /// is therefore good for *every* Nexus account that key owns, at any index and on every
    /// chain, wherever the message itself doesn't say which account it is for. That includes
    /// accounts never deployed: ERC-6492 lets anyone attach another index's deployment.
    ///
    /// For that reason Kao signs no messages from a Nexus account
    /// ([`super::account::Implementation::signs_messages`]). This and
    /// [`Self::message_signature`] record what the contract accepts; [`super::message::sign`]
    /// never asks a key for it.
    pub fn message_challenge(&self, digest: B256, _chain_id: u64) -> B256 {
        digest
    }

    /// `isValidSignature`'s `signature`: the validator's address, then its own signature. The
    /// validator must be named: a zero address would select the built-in default (K1) one.
    pub fn message_signature(&self, validator_signature: &[u8]) -> Bytes {
        [self.owner.validator().as_slice(), validator_signature]
            .concat()
            .into()
    }

    /// The nonce key naming the validator, for `EntryPoint.getNonce(sender, key)`.
    ///
    /// Nexus reads a nonce as `unused (3) ‖ mode (1) ‖ validator (20) ‖ sequence (8)`. Mode zero
    /// is plain validation. The validator must be named: a zero validator field would select
    /// the built-in default (K1) validator instead.
    pub fn nonce_key(&self) -> U192 {
        let mut key = [0u8; 24];
        key[4..].copy_from_slice(self.owner.validator().as_slice());
        U192::from_be_bytes(key)
    }
}

#[cfg(test)]
mod tests {
    use super::super::erc7579::{encode_execute, tests::transfer};
    use super::super::userop::UserOp;
    use super::super::zerodev::WEBAUTHN_VALIDATOR;
    use super::super::zerodev::tests::fork_key;
    use super::*;
    use alloy::primitives::b256;

    fn fork_account() -> NexusAccount {
        NexusAccount::new(fork_key(), U256::ZERO).unwrap()
    }

    #[test]
    fn proxy_creation_code_is_the_one_the_factory_deployed() {
        assert_eq!(
            keccak256(PROXY_CREATION_CODE),
            b256!("0x93d35ea3523018e993569892574d937ab65573719484783eee1a37b981e96b0c")
        );
    }

    /// `abi.encode(bootstrap, call)` and `createAccount` calldata as `cast` encoded them for the
    /// fork run, where the factory deployed a working account from them.
    #[test]
    fn factory_data_is_what_deployed_an_account_on_the_fork() {
        let account = fork_account();
        assert_eq!(
            keccak256(account.init_data()),
            b256!("0x9c0de14de52000896c0dce568481dad27e00ae75de3057daed1f4f5a32442c6c")
        );
        let factory = account.factory();
        assert_eq!(factory.address, FACTORY);
        assert_eq!(factory.data.len(), 420);
        assert_eq!(
            keccak256(&factory.data),
            b256!("0x0b9ed19ae12dbf61edbdc02c19b71d80587d98f152be4bd7f97a17d64ff8d7f7")
        );
    }

    /// The address both the factory's `computeAccountAddress` and mainnet's
    /// `EntryPoint.getSenderAddress` reported, and where the account was then deployed.
    #[test]
    fn address_matches_the_factory_and_get_sender_address() {
        assert_eq!(
            fork_account().address(),
            address!("0xD85cd3198598ddaADD34d3c78F0D18a7C3B072C2")
        );
    }

    #[test]
    fn address_depends_on_key_credential_and_index() {
        let base = fork_account();
        let mut other_key = fork_key();
        other_key.y += U256::from(1u8);
        let mut other_credential = fork_key();
        other_credential.credential_id = Bytes::from_static(&[0]);
        let variants = [
            NexusAccount::new(other_key, U256::ZERO).unwrap(),
            NexusAccount::new(other_credential, U256::ZERO).unwrap(),
            NexusAccount::new(fork_key(), U256::from(1u8)).unwrap(),
        ];
        for variant in variants {
            assert_ne!(variant.address(), base.address());
        }
    }

    #[test]
    fn a_zero_coordinate_is_refused() {
        let mut key = fork_key();
        key.x = U256::ZERO;
        assert!(matches!(
            NexusAccount::new(key, U256::ZERO),
            Err(AaError::Unsupported(_))
        ));
    }

    /// The key `getNonce` was called with on the fork, and the nonce it returned for the
    /// account's first operation.
    #[test]
    fn nonce_key_names_the_validator_and_never_the_default_lane() {
        let key = fork_account().nonce_key();
        assert_eq!(
            key.to_string(),
            "700453858205553789875377673374869155989782699625"
        );
        let first_nonce: U256 = U256::from(key) << 64;
        assert_eq!(
            first_nonce.to_string(),
            "12921093057760289956089496056745396177158495046286514466632761344000"
        );
        // The validator field (20 bytes above the 8-byte sequence) is the WebAuthn validator.
        let nonce_bytes = first_nonce.to_be_bytes::<32>();
        assert_eq!(nonce_bytes[..4], [0; 4]);
        assert_eq!(nonce_bytes[4..24], WEBAUTHN_VALIDATOR[..]);
    }

    /// The layout the fork accepted: the validator's address, then its signature. A zero
    /// address there selected the default lane, which refused.
    #[test]
    fn message_signature_names_the_validator() {
        let account = fork_account();
        let signature = account.message_signature(&[0xde, 0xad]);
        assert_eq!(signature.len(), 22);
        assert_eq!(signature[..20], WEBAUTHN_VALIDATOR[..]);
        assert_eq!(signature[20..], [0xde, 0xad]);
        assert_ne!(signature[..20], [0u8; 20]);
    }

    /// Nothing about the account or the chain goes into what a Nexus key would sign, which is
    /// why Kao signs no messages from one.
    #[test]
    fn message_challenge_binds_neither_account_nor_chain() {
        let digest = b256!("0xc4528d5dd71a841f504c57396eba42fc59d9708d6a77dd1e94383e03617c0a18");
        let first = fork_account();
        let second = NexusAccount::new(fork_key(), U256::from(1u8)).unwrap();
        assert_ne!(first.address(), second.address());
        for chain_id in [1, 10, 8453] {
            assert_eq!(first.message_challenge(digest, chain_id), digest);
            assert_eq!(second.message_challenge(digest, chain_id), digest);
        }
        assert!(!super::super::account::Implementation::Nexus.signs_messages());
    }

    /// The whole first operation of the fork run, assembled from this module: its hash is the
    /// one mainnet's `EntryPoint` computed, and the one the key signed.
    #[test]
    fn the_fork_operation_reassembles_to_the_hash_that_was_signed() {
        let account = fork_account();
        let op = UserOp {
            sender: account.address(),
            nonce: U256::from(account.nonce_key()) << 64,
            factory: Some(account.factory()),
            call_data: encode_execute(&[transfer()]).unwrap(),
            call_gas_limit: 300_000,
            verification_gas_limit: 2_000_000,
            pre_verification_gas: U256::from(100_000u64),
            max_fee_per_gas: 100_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            paymaster: None,
            signature: Bytes::new(),
        };
        assert_eq!(
            op.hash(ENTRY_POINT, 1).unwrap(),
            b256!("0x080e8c2741579b7e56794003c7edc219bc9c023fb83d4632eac7ac1b34c4f80e")
        );
    }
}
