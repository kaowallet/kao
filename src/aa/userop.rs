//! The user operation: what an ERC-4337 account signs in place of a transaction.
//!
//! [`UserOp`] is the unpacked form the bundler RPC speaks. On-chain the `EntryPoint` takes a
//! packed form that concatenates several fields; the packing matters here only because the hash
//! an account signs is defined over it.

use alloy::primitives::{Address, B256, Bytes, U256, keccak256};
use alloy::sol;
use alloy::sol_types::{SolStruct, SolValue, eip712_domain};
use serde_json::{Map, Value, json};

use super::{AaError, EntryPoint};

sol! {
    /// The EIP-712 struct `EntryPoint` v0.8+ hashes: the packed operation without its signature.
    struct PackedUserOperation {
        address sender;
        uint256 nonce;
        bytes initCode;
        bytes callData;
        bytes32 accountGasLimits;
        uint256 preVerificationGas;
        bytes32 gasFees;
        bytes paymasterAndData;
    }
}

/// `initCode` beginning with this 20-byte value tells `EntryPoint` v0.8+ the sender is an
/// EIP-7702 delegated EOA rather than a factory deployment.
const EIP7702_INIT_MARKER: Address = {
    let mut bytes = [0u8; 20];
    bytes[0] = 0x77;
    bytes[1] = 0x02;
    Address::new(bytes)
};

/// `paymasterAndData` ending with these 8 bytes carries a v0.9 paymaster signature, which the
/// `EntryPoint` leaves out of the operation hash (`keccak256("PaymasterSignature")[..8]`).
const PAYMASTER_SIG_MAGIC: [u8; 8] = [0x22, 0xe3, 0x25, 0xa2, 0x97, 0x43, 0x96, 0x56];

/// Deploys the account in the same operation that first uses it. Present only until the account
/// has code; the bundler rejects an operation that carries one for a deployed account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Factory {
    pub address: Address,
    /// Calldata for the factory, e.g. `createAccount(publicKey, salt)`.
    pub data: Bytes,
}

/// A contract that pays the operation's gas in the account's place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paymaster {
    pub address: Address,
    pub verification_gas_limit: u128,
    pub post_op_gas_limit: u128,
    pub data: Bytes,
}

/// One operation of an ERC-4337 account (`EntryPoint` v0.7 and later).
///
/// Gas limits and fees are `u128` because the packed form gives each a 16-byte slot; holding
/// them at that width makes packing infallible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserOp {
    /// The account. Also the address the operation is charged to unless a paymaster is set.
    pub sender: Address,
    /// `key << 64 | sequence`, as `EntryPoint.getNonce(sender, key)` returns it.
    pub nonce: U256,
    pub factory: Option<Factory>,
    /// The call the account makes on itself, e.g. its `execute(to, value, data)`.
    pub call_data: Bytes,
    /// Gas for `call_data`.
    pub call_gas_limit: u128,
    /// Gas for deployment (if `factory` is set) plus `validateUserOp`. On-chain verification of
    /// a post-quantum signature is what makes this large.
    pub verification_gas_limit: u128,
    /// Gas the bundler is paid for what can't be metered on-chain: the operation's share of the
    /// bundle transaction's base cost and its calldata.
    pub pre_verification_gas: U256,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub paymaster: Option<Paymaster>,
    /// Opaque to everything but the account's `validateUserOp`. Not covered by the hash.
    pub signature: Bytes,
}

impl UserOp {
    /// `factory ‖ factoryData`, or empty.
    pub fn init_code(&self) -> Bytes {
        match &self.factory {
            Some(f) => [f.address.as_slice(), &f.data].concat().into(),
            None => Bytes::new(),
        }
    }

    /// `verificationGasLimit ‖ callGasLimit`, 16 bytes each.
    pub fn account_gas_limits(&self) -> B256 {
        pack_halves(self.verification_gas_limit, self.call_gas_limit)
    }

    /// `maxPriorityFeePerGas ‖ maxFeePerGas`, 16 bytes each.
    pub fn gas_fees(&self) -> B256 {
        pack_halves(self.max_priority_fee_per_gas, self.max_fee_per_gas)
    }

    /// `paymaster ‖ verificationGasLimit ‖ postOpGasLimit ‖ data`, or empty.
    pub fn paymaster_and_data(&self) -> Bytes {
        match &self.paymaster {
            Some(p) => [
                p.address.as_slice(),
                &p.verification_gas_limit.to_be_bytes(),
                &p.post_op_gas_limit.to_be_bytes(),
                &p.data,
            ]
            .concat()
            .into(),
            None => Bytes::new(),
        }
    }

    /// The hash the account signs, exactly as `entry_point.getUserOpHash` computes it.
    ///
    /// It commits to every field except `signature`, plus the `EntryPoint` address and the chain
    /// id, so a signature can't be replayed on another chain or through another `EntryPoint`.
    /// v0.7 uses a plain nested keccak; v0.8 and v0.9 use an EIP-712 digest (domain `ERC4337`,
    /// version `1`).
    ///
    /// Refuses the two cases where a newer `EntryPoint` hashes something other than the bytes
    /// given, since signing a hash computed the plain way would produce an invalid operation:
    /// an EIP-7702 `initCode` (v0.8+), and a paymaster signature suffix (v0.9).
    pub fn hash(&self, entry_point: EntryPoint, chain_id: u64) -> Result<B256, AaError> {
        let init_code = self.init_code();
        let paymaster_and_data = self.paymaster_and_data();
        if entry_point != EntryPoint::V07
            && self
                .factory
                .as_ref()
                .is_some_and(|f| f.address == EIP7702_INIT_MARKER)
        {
            return Err(AaError::Unsupported(
                "EIP-7702 accounts are not supported as ERC-4337 senders".into(),
            ));
        }
        if entry_point == EntryPoint::V09 && paymaster_and_data.ends_with(&PAYMASTER_SIG_MAGIC) {
            return Err(AaError::Unsupported(
                "paymaster signatures (EntryPoint v0.9) are not supported".into(),
            ));
        }

        Ok(match entry_point {
            EntryPoint::V07 => {
                let inner = keccak256(
                    (
                        self.sender,
                        self.nonce,
                        keccak256(&init_code),
                        keccak256(&self.call_data),
                        self.account_gas_limits(),
                        self.pre_verification_gas,
                        self.gas_fees(),
                        keccak256(&paymaster_and_data),
                    )
                        .abi_encode(),
                );
                keccak256((inner, entry_point.address(), U256::from(chain_id)).abi_encode())
            }
            EntryPoint::V08 | EntryPoint::V09 => {
                let domain = eip712_domain! {
                    name: "ERC4337",
                    version: "1",
                    chain_id: chain_id,
                    verifying_contract: entry_point.address(),
                };
                PackedUserOperation {
                    sender: self.sender,
                    nonce: self.nonce,
                    initCode: init_code,
                    callData: self.call_data.clone(),
                    accountGasLimits: self.account_gas_limits(),
                    preVerificationGas: self.pre_verification_gas,
                    gasFees: self.gas_fees(),
                    paymasterAndData: paymaster_and_data,
                }
                .eip712_signing_hash(&domain)
            }
        })
    }

    /// The most the operation can cost, in wei: every gas limit at `max_fee_per_gas`. This is
    /// what the `EntryPoint` requires up front from the account's deposit and balance (or from
    /// the paymaster's deposit); the unused part is refunded.
    pub fn max_cost(&self) -> U256 {
        let (pm_verification, pm_post_op) = self
            .paymaster
            .as_ref()
            .map_or((0, 0), |p| (p.verification_gas_limit, p.post_op_gas_limit));
        [
            self.verification_gas_limit,
            self.call_gas_limit,
            pm_verification,
            pm_post_op,
        ]
        .into_iter()
        .fold(self.pre_verification_gas, |gas, limit| {
            gas.saturating_add(U256::from(limit))
        })
        .saturating_mul(U256::from(self.max_fee_per_gas))
    }

    /// The JSON object bundlers take in `eth_sendUserOperation` and
    /// `eth_estimateUserOperationGas`. Factory and paymaster fields are omitted when unset.
    pub fn to_rpc(&self) -> Value {
        let quantity = |v: u128| json!(U256::from(v));
        let mut op = Map::new();
        op.insert("sender".into(), json!(self.sender));
        op.insert("nonce".into(), json!(self.nonce));
        if let Some(f) = &self.factory {
            op.insert("factory".into(), json!(f.address));
            op.insert("factoryData".into(), json!(f.data));
        }
        op.insert("callData".into(), json!(self.call_data));
        op.insert("callGasLimit".into(), quantity(self.call_gas_limit));
        op.insert(
            "verificationGasLimit".into(),
            quantity(self.verification_gas_limit),
        );
        op.insert(
            "preVerificationGas".into(),
            json!(self.pre_verification_gas),
        );
        op.insert("maxFeePerGas".into(), quantity(self.max_fee_per_gas));
        op.insert(
            "maxPriorityFeePerGas".into(),
            quantity(self.max_priority_fee_per_gas),
        );
        if let Some(p) = &self.paymaster {
            op.insert("paymaster".into(), json!(p.address));
            op.insert(
                "paymasterVerificationGasLimit".into(),
                quantity(p.verification_gas_limit),
            );
            op.insert(
                "paymasterPostOpGasLimit".into(),
                quantity(p.post_op_gas_limit),
            );
            op.insert("paymasterData".into(), json!(p.data));
        }
        op.insert("signature".into(), json!(self.signature));
        Value::Object(op)
    }
}

fn pack_halves(high: u128, low: u128) -> B256 {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&high.to_be_bytes());
    out[16..].copy_from_slice(&low.to_be_bytes());
    B256::new(out)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use alloy::primitives::{b256, bytes, hex};

    /// A bare operation: deployed account, no paymaster, unsigned.
    pub(in crate::aa) fn minimal() -> UserOp {
        UserOp {
            sender: Address::repeat_byte(0x11),
            nonce: U256::ZERO,
            factory: None,
            call_data: bytes!("deadbeef"),
            call_gas_limit: 100_000,
            verification_gas_limit: 150_000,
            pre_verification_gas: U256::from(50_000u64),
            max_fee_per_gas: 30_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            paymaster: None,
            signature: Bytes::new(),
        }
    }

    /// Every optional part set: a deploying operation on nonce key 7, sequence 5, sponsored.
    pub(in crate::aa) fn full() -> UserOp {
        UserOp {
            sender: Address::repeat_byte(0x22),
            nonce: (U256::from(7u8) << 64) | U256::from(5u8),
            factory: Some(Factory {
                address: Address::repeat_byte(0x33),
                data: bytes!("aabbccdd01"),
            }),
            call_data: bytes!(
                "b61d27f6000000000000000000000000000000000000000000000000000000000000002a"
            ),
            call_gas_limit: 0x89abcd,
            verification_gas_limit: 0x1234567,
            pre_verification_gas: U256::from(0xfedcbau64),
            max_fee_per_gas: 0x6fc23ac00,
            max_priority_fee_per_gas: 0x3b9aca01,
            paymaster: Some(Paymaster {
                address: Address::repeat_byte(0x44),
                verification_gas_limit: 0x11111,
                post_op_gas_limit: 0x22222,
                data: bytes!("0102030405"),
            }),
            signature: bytes!("ff"),
        }
    }

    #[test]
    fn packs_fields_as_the_entry_point_lays_them_out() {
        let op = full();
        assert_eq!(
            op.init_code(),
            bytes!("3333333333333333333333333333333333333333aabbccdd01")
        );
        assert_eq!(
            op.account_gas_limits(),
            b256!("0x000000000000000000000000012345670000000000000000000000000089abcd")
        );
        assert_eq!(
            op.gas_fees(),
            b256!("0x0000000000000000000000003b9aca01000000000000000000000006fc23ac00")
        );
        assert_eq!(
            op.paymaster_and_data(),
            Bytes::from(hex!(
                "4444444444444444444444444444444444444444"
                "00000000000000000000000000011111"
                "00000000000000000000000000022222"
                "0102030405"
            ))
        );
        let bare = minimal();
        assert!(bare.init_code().is_empty());
        assert!(bare.paymaster_and_data().is_empty());
    }

    /// Hashes returned by `getUserOpHash` on the three mainnet `EntryPoint` deployments
    /// (`cast call`, chain id 1) for exactly these two operations.
    #[test]
    fn hash_matches_the_deployed_entry_points() {
        let cases = [
            (
                EntryPoint::V07,
                b256!("0x97429b0b9f3406ed2f3433e85765cc850f2e61b7ae8a896ab2c74b4f7aead0b0"),
                b256!("0x26c2ffb06fef7ab3f0548d6612ebe03676cb1b7fda7430fb1cf8139000ba1ac6"),
            ),
            (
                EntryPoint::V08,
                b256!("0x7bbdc0ea95e70c29332dc0bb79baf3874ba158d25cf71399567757e2c901e514"),
                b256!("0x09a5a1e08cc2486c10cbdffa1b8079eb58327d9c2fc0f127be3979416ca444ee"),
            ),
            (
                EntryPoint::V09,
                b256!("0xf09ea3560e85af9c38d188201e0cd8df84d0724bbeb218f9ddb07b714bac29b0"),
                b256!("0xd96bb5a5e270ffc15de8a25df8927d473ef5aa92dc9b2954247f1a4dd1433483"),
            ),
        ];
        for (entry_point, bare, sponsored) in cases {
            assert_eq!(
                minimal().hash(entry_point, 1).unwrap(),
                bare,
                "{entry_point:?}"
            );
            assert_eq!(
                full().hash(entry_point, 1).unwrap(),
                sponsored,
                "{entry_point:?}"
            );
        }
    }

    /// `getPackedUserOpTypeHash()` and `getDomainSeparatorV4()` as mainnet's v0.8 returns them.
    #[test]
    fn eip712_type_and_domain_match_v08() {
        assert_eq!(
            PackedUserOperation::eip712_type_hash(&PackedUserOperation {
                sender: Address::ZERO,
                nonce: U256::ZERO,
                initCode: Bytes::new(),
                callData: Bytes::new(),
                accountGasLimits: B256::ZERO,
                preVerificationGas: U256::ZERO,
                gasFees: B256::ZERO,
                paymasterAndData: Bytes::new(),
            }),
            b256!("0x29a0bca4af4be3421398da00295e58e6d7de38cb492214754cb6a47507dd6f8e")
        );
        let domain = eip712_domain! {
            name: "ERC4337",
            version: "1",
            chain_id: 1,
            verifying_contract: EntryPoint::V08.address(),
        };
        assert_eq!(
            domain.separator(),
            b256!("0x1cb06c861549b538545a86964847e07ba0bcd7699008fe569947aabf7d4dc16a")
        );
    }

    #[test]
    fn hash_ignores_the_signature_and_binds_everything_else() {
        for entry_point in EntryPoint::ALL {
            let base = full();
            let hash = base.hash(entry_point, 1).unwrap();

            let mut signed = base.clone();
            signed.signature = bytes!("0123456789");
            assert_eq!(signed.hash(entry_point, 1).unwrap(), hash);

            assert_ne!(base.hash(entry_point, 10).unwrap(), hash, "chain id");

            let mutations: [fn(&mut UserOp); 12] = [
                |o| o.sender = Address::repeat_byte(0x99),
                |o| o.nonce += U256::from(1u8),
                |o| o.factory.as_mut().unwrap().data = bytes!("aabbccdd02"),
                |o| o.factory = None,
                |o| o.call_data = bytes!("00"),
                |o| o.call_gas_limit += 1,
                |o| o.verification_gas_limit += 1,
                |o| o.pre_verification_gas += U256::from(1u8),
                |o| o.max_fee_per_gas += 1,
                |o| o.max_priority_fee_per_gas += 1,
                |o| o.paymaster.as_mut().unwrap().post_op_gas_limit += 1,
                |o| o.paymaster = None,
            ];
            for (i, mutate) in mutations.into_iter().enumerate() {
                let mut op = base.clone();
                mutate(&mut op);
                assert_ne!(
                    op.hash(entry_point, 1).unwrap(),
                    hash,
                    "{entry_point:?} mutation {i}"
                );
            }
        }
    }

    #[test]
    fn hash_refuses_what_newer_entry_points_hash_differently() {
        let mut delegated = minimal();
        delegated.factory = Some(Factory {
            address: EIP7702_INIT_MARKER,
            data: Bytes::new(),
        });
        assert_eq!(
            EIP7702_INIT_MARKER.to_string().to_lowercase(),
            "0x7702000000000000000000000000000000000000"
        );
        // v0.7 predates 7702 and hashes the bytes as given.
        assert!(delegated.hash(EntryPoint::V07, 1).is_ok());
        for entry_point in [EntryPoint::V08, EntryPoint::V09] {
            assert!(matches!(
                delegated.hash(entry_point, 1),
                Err(AaError::Unsupported(_))
            ));
        }

        let mut pm_signed = full();
        pm_signed.paymaster.as_mut().unwrap().data =
            Bytes::from([&hex!("aa0001")[..], &PAYMASTER_SIG_MAGIC].concat());
        assert_eq!(
            PAYMASTER_SIG_MAGIC,
            keccak256("PaymasterSignature")[..8],
            "magic is the hash prefix v0.9 defines"
        );
        assert!(pm_signed.hash(EntryPoint::V07, 1).is_ok());
        assert!(pm_signed.hash(EntryPoint::V08, 1).is_ok());
        assert!(matches!(
            pm_signed.hash(EntryPoint::V09, 1),
            Err(AaError::Unsupported(_))
        ));
    }

    #[test]
    fn max_cost_sums_every_limit_at_the_fee_cap() {
        let bare = minimal();
        assert_eq!(
            bare.max_cost(),
            U256::from((150_000u128 + 100_000 + 50_000) * 30_000_000_000)
        );
        let op = full();
        assert_eq!(
            op.max_cost(),
            U256::from((0x1234567u128 + 0x89abcd + 0x11111 + 0x22222 + 0xfedcba) * 0x6fc23ac00)
        );
        let mut huge = minimal();
        huge.pre_verification_gas = U256::MAX;
        assert_eq!(huge.max_cost(), U256::MAX);
    }

    #[test]
    fn rpc_form_uses_hex_quantities_and_omits_unset_parts() {
        let bare = minimal().to_rpc();
        assert_eq!(
            bare,
            json!({
                "sender": "0x1111111111111111111111111111111111111111",
                "nonce": "0x0",
                "callData": "0xdeadbeef",
                "callGasLimit": "0x186a0",
                "verificationGasLimit": "0x249f0",
                "preVerificationGas": "0xc350",
                "maxFeePerGas": "0x6fc23ac00",
                "maxPriorityFeePerGas": "0x3b9aca00",
                "signature": "0x",
            })
        );

        let op = full().to_rpc();
        assert_eq!(op["nonce"], "0x70000000000000005");
        assert_eq!(op["factory"], "0x3333333333333333333333333333333333333333");
        assert_eq!(op["factoryData"], "0xaabbccdd01");
        assert_eq!(
            op["paymaster"],
            "0x4444444444444444444444444444444444444444"
        );
        assert_eq!(op["paymasterVerificationGasLimit"], "0x11111");
        assert_eq!(op["paymasterPostOpGasLimit"], "0x22222");
        assert_eq!(op["paymasterData"], "0x0102030405");
        assert_eq!(op["signature"], "0xff");
    }
}
