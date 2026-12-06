//! ZeroDev Kernel v3.3 owned by a security key: an ERC-4337 account whose only authority is a
//! P-256 WebAuthn credential, checked by ZeroDev's `WebAuthnValidator` 0.0.3 ([`super::zerodev`]).
//!
//! How the pieces fit:
//! - The account is a minimal proxy to the Kernel implementation, deployed through ZeroDev's
//!   meta factory. Its address is a CREATE2 of the initialization data and an index, so it is
//!   fixed by the credential's public key before anything is on-chain ([`KernelAccount::address`]).
//! - Initialization names the validator as the account's *root validator* and hands it the
//!   public key. No hook, no executor, no other module.
//! - Calls go through ERC-7579 `execute` ([`super::erc7579`]).
//! - The operation's nonce key tells Kernel which validator to use ([`KernelAccount::nonce_key`]);
//!   the signature is then that validator's own format ([`KernelAccount::signature`]).
//! - A message signature (ERC-1271) is `0x00 ‖ validator signature`, the zero byte meaning the
//!   root validator. Kernel does not hand the validator the dapp's digest but its own EIP-712
//!   wrapping of it, `Kernel(bytes32 hash)` under the account's domain
//!   ([`KernelAccount::message_challenge`]), so a signature is good for one account on one chain.
//!
//! Addresses are deterministic deployments, identical on every chain. They and every layout here
//! were checked against the deployed contracts: bytecode compared on mainnet, Base and Optimism,
//! and a full deploy-and-execute run through `EntryPoint` v0.7 on a mainnet fork, whose values
//! are the vectors in the tests below.
//!
//! One limit to design around: the validator stores exactly **one** public key per account, and
//! a FIDO2 credential can't be exported. A lost or broken key is a lost account unless a second
//! way in (another validator) was installed while the key still worked.

use alloy::primitives::aliases::U192;
use alloy::primitives::{Address, B256, Bytes, FixedBytes, U256, address, b256, keccak256};
use alloy::sol;
use alloy::sol_types::{SolCall, SolValue, eip712_domain};

use super::erc7579::{Call, encode_execute};
use super::owner::Owner;
use super::userop::Factory;
use super::webauthn::Assertion;
use super::zerodev;
use super::{AaError, EntryPoint};

sol! {
    interface IKernel {
        function initialize(
            bytes21 rootValidator,
            address hook,
            bytes validatorData,
            bytes hookData,
            bytes[] initConfig
        ) external;
    }

    interface IKernelMetaFactory {
        function deployWithFactory(address factory, bytes createData, bytes32 salt)
            external
            payable
            returns (address);
    }
}

/// Kernel v3.3 is built for `EntryPoint` v0.7 and accepts operations from no other.
pub const ENTRY_POINT: EntryPoint = EntryPoint::V07;

/// The Kernel v3.3 implementation (`accountId() == "kernel.advanced.v0.3.3"`).
pub const IMPLEMENTATION: Address = address!("0xd6CEDDe84be40893d153Be9d467CD6aD37875b28");
/// The factory that clones [`IMPLEMENTATION`]. Accounts are CREATE2-deployed *by* this address.
pub const FACTORY: Address = address!("0x2577507b78c2008Ff367261CB6285d44ba5eF2E9");
/// ZeroDev's meta factory: the `factory` a deploying operation names. It forwards to an approved
/// factory and holds the `EntryPoint` stake bundlers require of a factory.
pub const META_FACTORY: Address = address!("0xd703aaE79538628d27099B8c4f621bE4CCd142d5");
/// `keccak256` of the proxy creation code [`FACTORY`] deploys, for the CREATE2 address.
pub const INIT_CODE_HASH: B256 =
    b256!("0xc452397f1e7518f8cea0566ac057e243bb1643f6298aba8eec8cdee78ee3b3dd");
/// Kernel `ValidationType` for a validator module, the first byte of a root validator id.
const VALIDATION_TYPE_VALIDATOR: u8 = 0x01;
/// Kernel `ValidationType` for "whatever the root validator is", the first byte of a message
/// signature.
const VALIDATION_TYPE_ROOT: u8 = 0x00;
/// `keccak256("Kernel(bytes32 hash)")`: the struct Kernel wraps a message digest in before its
/// validator sees it.
const WRAPPER_TYPE_HASH: B256 =
    b256!("0x1547321c374afde8a591d972a084b071c594c275e36724931ff96c25f2999c83");

/// A Kernel v3.3 account rooted in one [`Owner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelAccount {
    owner: Owner,
    index: U256,
}

impl KernelAccount {
    /// `index` distinguishes several accounts on the same key; `0` is the first.
    ///
    /// Refuses an owner the validator rejects at install (a zero coordinate, a missing
    /// validator): such an account could be given an address but never deployed.
    pub fn new(owner: impl Into<Owner>, index: U256) -> Result<Self, AaError> {
        let owner = owner.into();
        owner.validate()?;
        Ok(Self { owner, index })
    }

    pub fn owner(&self) -> &Owner {
        &self.owner
    }

    /// `Kernel.initialize(...)`: root validator = the owner's validator, installed with its key.
    fn init_data(&self) -> Bytes {
        let mut root = [0u8; 21];
        root[0] = VALIDATION_TYPE_VALIDATOR;
        root[1..].copy_from_slice(self.owner.validator().as_slice());
        IKernel::initializeCall {
            rootValidator: FixedBytes(root),
            hook: Address::ZERO,
            validatorData: self.owner.install_data(),
            hookData: Bytes::new(),
            initConfig: Vec::new(),
        }
        .abi_encode()
        .into()
    }

    fn salt(&self) -> B256 {
        B256::from(self.index)
    }

    /// The factory fields for the account's first operation, which deploys it.
    pub fn factory(&self) -> Factory {
        Factory {
            address: META_FACTORY,
            data: IKernelMetaFactory::deployWithFactoryCall {
                factory: FACTORY,
                createData: self.init_data(),
                salt: self.salt(),
            }
            .abi_encode()
            .into(),
        }
    }

    /// The account's address, deployed or not.
    ///
    /// Computed locally as the factory does (a deterministic ERC-1967 clone salted with
    /// `keccak256(initData ‖ salt)`). Before funds are sent to a new account, compare this with
    /// what `EntryPoint.getSenderAddress` reports for [`Self::factory`]
    /// ([`super::entrypoint::decode_sender_address`]): that asks the chain's real factory.
    pub fn address(&self) -> Address {
        let salt = keccak256([&self.init_data()[..], self.salt().as_slice()].concat());
        FACTORY.create2(salt, INIT_CODE_HASH)
    }

    /// The nonce key selecting the root validator, for `EntryPoint.getNonce(sender, key)`.
    ///
    /// Kernel reads the key as `mode (1) ‖ type (1) ‖ validator (20) ‖ lane (2)`. Mode and type
    /// zero mean "validate with the root validator"; lane 0 is the single default sequence.
    pub fn nonce_key(&self) -> U192 {
        let mut key = [0u8; 24];
        key[2..22].copy_from_slice(self.owner.validator().as_slice());
        U192::from_be_bytes(key)
    }

    /// What the key signs for a message digest: `Kernel(bytes32 hash)` under the account's
    /// EIP-712 domain (`Kernel`, `0.3.3`, the chain, the account), as `isValidSignature`
    /// computes it before asking the validator.
    pub fn message_challenge(&self, digest: B256, chain_id: u64) -> B256 {
        let domain = eip712_domain! {
            name: "Kernel",
            version: "0.3.3",
            chain_id: chain_id,
            verifying_contract: self.address(),
        };
        let struct_hash = keccak256((WRAPPER_TYPE_HASH, digest).abi_encode());
        keccak256(
            [
                &[0x19, 0x01][..],
                domain.separator().as_slice(),
                struct_hash.as_slice(),
            ]
            .concat(),
        )
    }

    /// `isValidSignature`'s `signature`: the root-validator byte, then the validator's own.
    pub fn message_signature(&self, validator_signature: &[u8]) -> Bytes {
        [&[VALIDATION_TYPE_ROOT][..], validator_signature]
            .concat()
            .into()
    }

    /// `call_data` for an operation making `calls`.
    pub fn call_data(&self, calls: &[Call]) -> Result<Bytes, AaError> {
        encode_execute(calls)
    }

    /// The `clientDataJSON` to have the key sign for an operation hash.
    pub fn client_data(&self, user_op_hash: B256) -> Result<String, AaError> {
        zerodev::client_data(user_op_hash)
    }

    /// The operation's `signature` from the key's assertion over [`Self::client_data`].
    pub fn signature(
        &self,
        assertion: &Assertion,
        user_op_hash: B256,
        chain_id: u64,
    ) -> Result<Bytes, AaError> {
        zerodev::signature(assertion, user_op_hash, chain_id)
    }

    /// A placeholder with the size and shape of a real signature, for gas estimation.
    pub fn dummy_signature(&self, chain_id: u64) -> Bytes {
        self.owner.dummy_signature(chain_id)
    }
}

#[cfg(test)]
mod tests {
    use super::super::erc7579::tests::transfer;
    use super::super::userop::UserOp;
    use super::super::webauthn::tests::{FORK_HASH, FORK_ORIGIN, fork_assertion};
    use super::super::webauthn::{P256_HALF_N, P256_N};
    use super::super::zerodev::{ORIGIN, WebAuthnKey};
    use super::*;
    use alloy::primitives::{bytes, uint};

    /// The openssl-generated key and made-up credential id of the mainnet-fork run.
    fn fork_account() -> KernelAccount {
        KernelAccount::new(
            WebAuthnKey {
                x: uint!(0x1a95ef719e7507b81bc314e69a400069e66af53c7e5f9088ad044848317926b0_U256),
                y: uint!(0xd45de53b172da38834ac9c8e0b60e5762559e552142549f237f4baea6c855908_U256),
                credential_id: bytes!(
                    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                ),
            },
            U256::ZERO,
        )
        .unwrap()
    }

    /// `initialize` and `deployWithFactory` calldata as `cast calldata` encoded them for the
    /// fork run, where the meta factory deployed a working account from them.
    #[test]
    fn factory_data_is_what_deployed_an_account_on_the_fork() {
        let account = fork_account();
        assert_eq!(
            keccak256(account.init_data()),
            b256!("0x974e5cf7df335df675b58c08d000c9dc6e0e900fb317b8e1a54fb3e1c5227bd3")
        );
        let factory = account.factory();
        assert_eq!(factory.address, META_FACTORY);
        assert_eq!(factory.data.len(), 516);
        assert_eq!(factory.data[..4], [0xc5, 0x26, 0x5d, 0x5d]);
        assert_eq!(
            keccak256(&factory.data),
            b256!("0x1b164a83f3452e04679fe0a9337ffde5ec4652331b8dfb705d9b138fe70736f7")
        );
    }

    /// The address mainnet's `EntryPoint.getSenderAddress` reported for that factory data, and
    /// where the account was then deployed.
    #[test]
    fn address_matches_get_sender_address() {
        assert_eq!(
            fork_account().address(),
            address!("0x5fD897f9C689885D3e21b812Dda1BcE23f41Ebf3")
        );
    }

    #[test]
    fn address_depends_on_key_credential_and_index() {
        let base = fork_account();
        let key = base.owner().security_key().unwrap().clone();
        let mut other_key = key.clone();
        other_key.x += U256::from(1u8);
        let mut other_credential = key.clone();
        other_credential.credential_id = bytes!("00");
        let variants = [
            KernelAccount::new(other_key, U256::ZERO).unwrap(),
            KernelAccount::new(other_credential, U256::ZERO).unwrap(),
            KernelAccount::new(key, U256::from(1u8)).unwrap(),
        ];
        for variant in variants {
            assert_ne!(variant.address(), base.address());
        }
    }

    #[test]
    fn a_zero_coordinate_is_refused() {
        for (x, y) in [(U256::ZERO, U256::from(1u8)), (U256::from(1u8), U256::ZERO)] {
            let key = WebAuthnKey {
                x,
                y,
                credential_id: Bytes::new(),
            };
            assert!(matches!(
                KernelAccount::new(key, U256::ZERO),
                Err(AaError::Unsupported(_))
            ));
        }
    }

    #[test]
    fn wrapper_type_hash_is_the_kernel_struct() {
        assert_eq!(WRAPPER_TYPE_HASH, keccak256("Kernel(bytes32 hash)"));
    }

    /// The hand-assembled challenge against alloy's own EIP-712 hashing of the same struct
    /// under the same domain: two derivations, one hash.
    #[test]
    fn message_challenge_is_the_eip712_hash_of_the_kernel_wrapper() {
        use alloy::sol_types::SolStruct;
        alloy::sol! {
            struct Kernel {
                bytes32 hash;
            }
        }
        let account = fork_account();
        for (digest, chain_id) in [
            (B256::ZERO, 1u64),
            (B256::repeat_byte(0xab), 1),
            (FORK_HASH, 10),
            (B256::repeat_byte(0xff), 8453),
        ] {
            let domain = eip712_domain! {
                name: "Kernel",
                version: "0.3.3",
                chain_id: chain_id,
                verifying_contract: account.address(),
            };
            assert_eq!(
                account.message_challenge(digest, chain_id),
                Kernel { hash: digest }.eip712_signing_hash(&domain),
                "{digest} on {chain_id}"
            );
        }
    }

    /// One byte ahead of the validator's signature, and it is the root-validator byte: the
    /// fork refused the signature without it, and accepted `0x01 ‖ validator ‖ …` too, which
    /// this never produces.
    #[test]
    fn message_signature_prefixes_the_root_validator_byte() {
        let account = fork_account();
        let inner = bytes!("deadbeef");
        assert_eq!(account.message_signature(&inner), bytes!("00deadbeef"));
        assert_eq!(account.message_signature(&[]), bytes!("00"));
    }

    /// A message challenge is never an operation hash and the other way round: the same key
    /// signs both, and one must not stand in for the other.
    #[test]
    fn a_message_challenge_differs_from_the_digest_it_wraps() {
        let account = fork_account();
        for digest in [B256::ZERO, FORK_HASH, B256::repeat_byte(0x11)] {
            assert_ne!(account.message_challenge(digest, 1), digest);
        }
        // Distinct digests, distinct challenges.
        assert_ne!(
            account.message_challenge(B256::ZERO, 1),
            account.message_challenge(B256::repeat_byte(0x01), 1)
        );
    }

    /// The key `getNonce` was called with on the fork, and the nonce it returned for the
    /// account's first operation (sequence 0).
    #[test]
    fn nonce_key_selects_the_root_validator() {
        let key = fork_account().nonce_key();
        assert_eq!(
            key.to_string(),
            "45904944051359173173272751202295425006946399002624000"
        );
        let first_nonce: U256 = U256::from(key) << 64;
        assert_eq!(
            first_nonce.to_string(),
            "846796754633378362562281213574866283866259131353433012085244647440384000"
        );
    }

    /// The signature `handleOps` accepted on the fork, by hash of `cast abi-encode`'s output.
    #[test]
    fn signature_is_what_the_validator_accepted() {
        let signature = fork_account()
            .signature(&fork_assertion(), FORK_HASH, 1)
            .unwrap();
        // The fork run's client data used its own origin; the layout doesn't depend on it.
        assert_ne!(FORK_ORIGIN, ORIGIN);
        assert_eq!(signature.len(), 480);
        assert_eq!(
            keccak256(&signature),
            b256!("0xc051d9246c179bd3f30cfe0c15d89fa08508ac071910fc6e9c0dc0d5e2a8273a")
        );
        // Sixth head word: usePrecompiled. True on mainnet, false on a chain without the
        // precompile, and nothing else differs.
        assert_eq!(signature[191], 1);
        let elsewhere = fork_account()
            .signature(&fork_assertion(), FORK_HASH, 100)
            .unwrap();
        assert_eq!(elsewhere[191], 0);
        assert_eq!(elsewhere[..191], signature[..191]);
        assert_eq!(elsewhere[192..], signature[192..]);
    }

    #[test]
    fn signature_refuses_an_assertion_for_another_operation() {
        let other = B256::repeat_byte(0x42);
        assert!(matches!(
            fork_account().signature(&fork_assertion(), other, 1),
            Err(AaError::Signer(_))
        ));
    }

    #[test]
    fn dummy_signature_has_the_shape_of_a_real_one() {
        let account = fork_account();
        let hash = B256::repeat_byte(0x77);
        let real = Assertion {
            authenticator_data: Bytes::from([&[0xaau8; 32][..], &[0x05, 0, 0, 0, 9]].concat()),
            client_data_json: account.client_data(hash).unwrap(),
            r: U256::from(1u8),
            s: U256::from(1u8),
        };
        let real = account.signature(&real, hash, 1).unwrap();
        let dummy = account.dummy_signature(1);
        assert_eq!(dummy.len(), real.len());
        // Same head: offsets, type location and the precompile flag.
        assert_eq!(dummy[..64], real[..64]);
        assert_eq!(dummy[64..96], real[64..96]);
        assert_eq!(dummy[160..192], real[160..192]);

        // Valid scalars, low s: the verifier does full work on it.
        let r = U256::from_be_slice(&dummy[96..128]);
        let s = U256::from_be_slice(&dummy[128..160]);
        assert!(!r.is_zero() && r < P256_N);
        assert!(!s.is_zero() && s <= P256_HALF_N);

        assert_eq!(account.dummy_signature(100)[191], 0);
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
            call_data: account.call_data(&[transfer()]).unwrap(),
            call_gas_limit: 300_000,
            verification_gas_limit: 2_000_000,
            pre_verification_gas: U256::from(100_000u64),
            max_fee_per_gas: 100_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            paymaster: None,
            signature: Bytes::new(),
        };
        assert_eq!(op.hash(ENTRY_POINT, 1).unwrap(), FORK_HASH);
    }
}
