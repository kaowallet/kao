//! ZeroDev Kernel v3.3 owned by a security key: an ERC-4337 account whose only authority is a
//! P-256 WebAuthn credential, checked by ZeroDev's `WebAuthnValidator` 0.0.3.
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
use alloy::primitives::{Address, B256, Bytes, FixedBytes, U256, address, b256, keccak256, uint};
use alloy::sol;
use alloy::sol_types::{SolCall, SolValue};

use super::erc7579::{Call, encode_execute};
use super::userop::Factory;
use super::webauthn::{Assertion, client_data_json};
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

    struct WebAuthnValidatorData {
        uint256 pubKeyX;
        uint256 pubKeyY;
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
/// ZeroDev `WebAuthnValidator` 0.0.3. The two earlier versions are marked unpatched by ZeroDev
/// and must never be used for a new account.
pub const WEBAUTHN_VALIDATOR: Address = address!("0x7ab16Ff354AcB328452F1D445b3Ddee9a91e9e69");

/// Kernel `ValidationType` for a validator module, the first byte of a root validator id.
const VALIDATION_TYPE_VALIDATOR: u8 = 0x01;

/// Where Kao says a signing request comes from, in the client data a key signs. The validator
/// doesn't check it; it only has to be the same shape in real and placeholder signatures.
pub const ORIGIN: &str = "https://kaowallet.com";

/// Whether `chain_id` has the P-256 precompile (RIP-7212 / EIP-7951, address `0x100`).
///
/// A signature tells the validator which verifier to call. The precompile is far cheaper; the
/// fallback is Daimo's Solidity verifier. Only chains where the precompile was seen returning a
/// correct result are listed. Elsewhere the fallback is used, which is only right if that
/// verifier is deployed there, so an unlisted chain needs checking before an account is offered.
pub fn has_p256_precompile(chain_id: u64) -> bool {
    matches!(chain_id, 1 | 10 | 8453)
}

/// A FIDO2 credential's public half: what an account is created from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnKey {
    /// P-256 public key coordinates.
    pub x: U256,
    pub y: U256,
    /// The credential id the key returned at creation. Needed again to ask the key to sign.
    /// Its hash is part of the account's initialization, and so of its address.
    pub credential_id: Bytes,
}

/// A Kernel v3.3 account rooted in one [`WebAuthnKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelAccount {
    key: WebAuthnKey,
    index: U256,
}

impl KernelAccount {
    /// `index` distinguishes several accounts on the same key; `0` is the first.
    ///
    /// Refuses a zero coordinate, which the validator rejects at install: such an account could
    /// be given an address but never deployed.
    pub fn new(key: WebAuthnKey, index: U256) -> Result<Self, AaError> {
        if key.x.is_zero() || key.y.is_zero() {
            return Err(AaError::Unsupported(
                "security key returned an invalid public key".into(),
            ));
        }
        Ok(Self { key, index })
    }

    pub fn key(&self) -> &WebAuthnKey {
        &self.key
    }

    /// `Kernel.initialize(...)`: root validator = the WebAuthn validator, installed with this key.
    fn init_data(&self) -> Bytes {
        let mut root = [0u8; 21];
        root[0] = VALIDATION_TYPE_VALIDATOR;
        root[1..].copy_from_slice(WEBAUTHN_VALIDATOR.as_slice());
        let validator_data = (
            WebAuthnValidatorData {
                pubKeyX: self.key.x,
                pubKeyY: self.key.y,
            },
            keccak256(&self.key.credential_id),
        )
            .abi_encode_params();
        IKernel::initializeCall {
            rootValidator: FixedBytes(root),
            hook: Address::ZERO,
            validatorData: validator_data.into(),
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
        key[2..22].copy_from_slice(WEBAUTHN_VALIDATOR.as_slice());
        U192::from_be_bytes(key)
    }

    /// `call_data` for an operation making `calls`.
    pub fn call_data(&self, calls: &[Call]) -> Result<Bytes, AaError> {
        encode_execute(calls)
    }

    /// The `clientDataJSON` to have the key sign for an operation hash.
    pub fn client_data(&self, user_op_hash: B256) -> Result<String, AaError> {
        client_data_json(user_op_hash, ORIGIN)
    }

    /// The operation's `signature` from the key's assertion over [`Self::client_data`].
    ///
    /// The assertion is checked first against `user_op_hash`, so a response the validator would
    /// reject fails here with its reason.
    pub fn signature(
        &self,
        assertion: &Assertion,
        user_op_hash: B256,
        chain_id: u64,
    ) -> Result<Bytes, AaError> {
        assertion.check(user_op_hash)?;
        Ok(encode_signature(assertion, has_p256_precompile(chain_id)))
    }

    /// A placeholder with the size and shape of a real signature, for gas estimation. It fails
    /// validation (as an estimate expects) after doing the same work: `r` and `s` are valid
    /// scalars, so the P-256 verifier runs in full rather than bailing out early.
    pub fn dummy_signature(&self, chain_id: u64) -> Bytes {
        let assertion = Assertion {
            // rpIdHash, flags UP|UV, signCount: the 37 bytes a hardware key returns.
            authenticator_data: [&[0x11u8; 32][..], &[0x05, 0, 0, 0, 1]].concat().into(),
            client_data_json: client_data_json(B256::repeat_byte(0x11), ORIGIN)
                .expect("ORIGIN is plain ASCII"),
            r: uint!(0x635bc6d0f68ff895cae8a288ecf7542a6a9cd555df784b73e1e2ea7e9104b1db_U256),
            s: uint!(0x15e9015d280cb19527881c625fee43fd3a405d5b0d199a8c8e6589a7381209e4_U256),
        };
        encode_signature(&assertion, has_p256_precompile(chain_id))
    }
}

/// `abi.encode(authenticatorData, clientDataJSON, responseTypeLocation, r, s, usePrecompiled)`,
/// the layout `WebAuthnValidator` decodes.
fn encode_signature(assertion: &Assertion, use_precompile: bool) -> Bytes {
    (
        assertion.authenticator_data.clone(),
        assertion.client_data_json.clone(),
        U256::from(super::webauthn::TYPE_LOCATION),
        assertion.r,
        assertion.s,
        use_precompile,
    )
        .abi_encode_params()
        .into()
}

#[cfg(test)]
mod tests {
    use super::super::erc7579::tests::transfer;
    use super::super::userop::UserOp;
    use super::super::webauthn::tests::{FORK_HASH, FORK_ORIGIN, fork_assertion};
    use super::super::webauthn::{P256_HALF_N, P256_N};
    use super::*;
    use alloy::primitives::bytes;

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
        let mut other_key = base.key().clone();
        other_key.x += U256::from(1u8);
        let mut other_credential = base.key().clone();
        other_credential.credential_id = bytes!("00");
        let variants = [
            KernelAccount::new(other_key, U256::ZERO).unwrap(),
            KernelAccount::new(other_credential, U256::ZERO).unwrap(),
            KernelAccount::new(base.key().clone(), U256::from(1u8)).unwrap(),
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
