//! Edge-case tests for the EIP-712 `UserOp::hash` path (EntryPoint v0.8 and v0.9).
//!
//! Expected digests are rebuilt outside `UserOp::hash`: once from the `sol!`-generated
//! `PackedUserOperation` plus `eip712_domain!`, and once with a hand-written EIP-712 encoder.

use alloy::primitives::{Address, B256, Bytes, U256, keccak256};
use alloy::sol_types::{Eip712Domain, SolStruct, eip712_domain};

use crate::aa::userop::tests::{full, minimal};
use crate::aa::userop::{Factory, PackedUserOperation, Paymaster};
use crate::aa::{EntryPoint, UserOp};

/// The exact EIP-712 type string EntryPoint v0.8+ hashes for a packed operation.
const PACKED_USER_OP_TYPE: &str = "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)";

fn packed(op: &UserOp) -> PackedUserOperation {
    PackedUserOperation {
        sender: op.sender,
        nonce: op.nonce,
        initCode: op.init_code(),
        callData: op.call_data.clone(),
        accountGasLimits: op.account_gas_limits(),
        preVerificationGas: op.pre_verification_gas,
        gasFees: op.gas_fees(),
        paymasterAndData: op.paymaster_and_data(),
    }
}

fn domain(entry_point: EntryPoint, chain_id: u64) -> Eip712Domain {
    eip712_domain! {
        name: "ERC4337",
        version: "1",
        chain_id: chain_id,
        verifying_contract: entry_point.address(),
    }
}

fn hashed(op: &UserOp, entry_point: EntryPoint, chain_id: u64) -> B256 {
    op.hash(entry_point, chain_id)
        .expect("these operations are all hashable")
}

fn assert_all_distinct(hashes: &[B256], what: &str) {
    for (i, a) in hashes.iter().enumerate() {
        for b in &hashes[i + 1..] {
            assert_ne!(*a, *b, "{what}");
        }
    }
}

fn manual_domain_separator(entry_point: EntryPoint, chain_id: u64) -> B256 {
    let domain_type_hash = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let mut preimage = Vec::with_capacity(5 * 32);
    preimage.extend_from_slice(domain_type_hash.as_slice());
    preimage.extend_from_slice(keccak256("ERC4337").as_slice());
    preimage.extend_from_slice(keccak256("1").as_slice());
    preimage.extend_from_slice(&U256::from(chain_id).to_be_bytes::<32>());

    let mut address_word = [0u8; 32];
    address_word[12..].copy_from_slice(entry_point.address().as_slice());
    preimage.extend_from_slice(&address_word);

    keccak256(preimage)
}

fn manual_signing_hash(op: &UserOp, entry_point: EntryPoint, chain_id: u64) -> B256 {
    let packed = packed(op);

    let mut encode_data = Vec::with_capacity(8 * 32);
    let mut sender_word = [0u8; 32];
    sender_word[12..].copy_from_slice(packed.sender.as_slice());
    encode_data.extend_from_slice(&sender_word);
    encode_data.extend_from_slice(&packed.nonce.to_be_bytes::<32>());
    encode_data.extend_from_slice(keccak256(&packed.initCode).as_slice());
    encode_data.extend_from_slice(keccak256(&packed.callData).as_slice());
    encode_data.extend_from_slice(packed.accountGasLimits.as_slice());
    encode_data.extend_from_slice(&packed.preVerificationGas.to_be_bytes::<32>());
    encode_data.extend_from_slice(packed.gasFees.as_slice());
    encode_data.extend_from_slice(keccak256(&packed.paymasterAndData).as_slice());

    let mut struct_preimage = Vec::with_capacity(9 * 32);
    struct_preimage.extend_from_slice(keccak256(PACKED_USER_OP_TYPE).as_slice());
    struct_preimage.extend_from_slice(&encode_data);
    let struct_hash = keccak256(struct_preimage);

    // `0x1901` prefixes the final digest, not the domain separator itself.
    let mut digest_input = Vec::with_capacity(2 + 32 + 32);
    digest_input.extend_from_slice(&[0x19, 0x01]);
    digest_input.extend_from_slice(manual_domain_separator(entry_point, chain_id).as_slice());
    digest_input.extend_from_slice(struct_hash.as_slice());
    keccak256(digest_input)
}

#[test]
fn hash_matches_the_sol_generated_eip712_signing_hash() {
    let ops = [minimal(), full()];
    for entry_point in [EntryPoint::V08, EntryPoint::V09] {
        for chain_id in [0u64, 1, 8453, u64::MAX] {
            for op in &ops {
                let expected = packed(op).eip712_signing_hash(&domain(entry_point, chain_id));
                assert_eq!(
                    hashed(op, entry_point, chain_id),
                    expected,
                    "{entry_point:?} chain {chain_id}"
                );
            }
        }
    }
}

#[test]
fn domain_separator_and_signing_digest_match_a_manual_encoder() {
    for (entry_point, chain_id) in [(EntryPoint::V09, 1u64), (EntryPoint::V08, 8453u64)] {
        assert_eq!(
            domain(entry_point, chain_id).separator(),
            manual_domain_separator(entry_point, chain_id),
            "{entry_point:?} chain {chain_id}"
        );

        let op = full();
        assert_eq!(
            hashed(&op, entry_point, chain_id),
            manual_signing_hash(&op, entry_point, chain_id),
            "{entry_point:?} chain {chain_id}"
        );
    }
}

#[test]
fn packed_operation_type_hash_is_the_canonical_type_string() {
    let packed = packed(&full());
    assert_eq!(
        &*PackedUserOperation::eip712_encode_type(),
        PACKED_USER_OP_TYPE
    );
    assert_eq!(
        PackedUserOperation::eip712_type_hash(&packed),
        keccak256(PACKED_USER_OP_TYPE)
    );
}

#[test]
fn v08_and_v09_hashes_differ_and_each_binds_the_chain_id() {
    let op = full();
    let chains = [0u64, 1, 8453, u64::MAX];
    for entry_point in [EntryPoint::V08, EntryPoint::V09] {
        let hashes = chains.map(|chain_id| hashed(&op, entry_point, chain_id));
        assert_all_distinct(&hashes, &format!("{entry_point:?} across chain ids"));
    }
    for chain_id in chains {
        assert_ne!(
            hashed(&op, EntryPoint::V08, chain_id),
            hashed(&op, EntryPoint::V09, chain_id),
            "the verifying contract differs (chain {chain_id})"
        );
    }
}

#[test]
fn signature_bytes_are_not_covered_by_the_hash() {
    for entry_point in [EntryPoint::V08, EntryPoint::V09] {
        let mut op = full();
        op.signature = Bytes::new();
        let unsigned = hashed(&op, entry_point, 1);

        for signature in [
            Bytes::from(vec![0x01]),
            Bytes::from(vec![0xff; 32]),
            Bytes::from(vec![0xab; 4096]),
        ] {
            let len = signature.len();
            op.signature = signature;
            assert_eq!(
                hashed(&op, entry_point, 1),
                unsigned,
                "{entry_point:?} signature of {len} bytes"
            );
        }

        op.signature = Bytes::from(vec![0xcd; 4096]);
        assert_eq!(
            hashed(&op, entry_point, 1),
            unsigned,
            "{entry_point:?} same-length signature with other contents"
        );
    }
}

#[test]
fn degenerate_operations_hash_by_the_spec() {
    let empty = UserOp {
        sender: Address::repeat_byte(0x11),
        nonce: U256::ZERO,
        factory: None,
        call_data: Bytes::new(),
        call_gas_limit: 0,
        verification_gas_limit: 0,
        pre_verification_gas: U256::ZERO,
        max_fee_per_gas: 0,
        max_priority_fee_per_gas: 0,
        paymaster: None,
        signature: Bytes::new(),
    };
    let zero = UserOp {
        sender: Address::ZERO,
        ..empty.clone()
    };
    let maxed = UserOp {
        sender: Address::repeat_byte(0xff),
        nonce: (U256::from(7u8) << 64) | U256::from(5u8),
        call_data: Bytes::from(vec![0xff; 33]),
        call_gas_limit: u128::MAX,
        verification_gas_limit: u128::MAX,
        pre_verification_gas: U256::MAX,
        max_fee_per_gas: u128::MAX,
        max_priority_fee_per_gas: u128::MAX,
        ..empty.clone()
    };
    assert_eq!(maxed.account_gas_limits(), B256::repeat_byte(0xff));
    assert_eq!(maxed.gas_fees(), B256::repeat_byte(0xff));

    for entry_point in [EntryPoint::V08, EntryPoint::V09] {
        for chain_id in [0u64, 1, u64::MAX] {
            for op in [&empty, &zero, &maxed] {
                assert_eq!(
                    hashed(op, entry_point, chain_id),
                    packed(op).eip712_signing_hash(&domain(entry_point, chain_id)),
                    "{entry_point:?} chain {chain_id}"
                );
                assert_eq!(
                    hashed(op, entry_point, chain_id),
                    manual_signing_hash(op, entry_point, chain_id),
                    "{entry_point:?} chain {chain_id}"
                );
            }
        }
        let hashes = [
            hashed(&empty, entry_point, 1),
            hashed(&zero, entry_point, 1),
            hashed(&maxed, entry_point, 1),
        ];
        assert_all_distinct(&hashes, &format!("{entry_point:?} degenerate operations"));
    }
}

#[test]
fn factory_and_paymaster_fields_are_bound_into_the_hash() {
    let base = full();
    type Mutation = fn(&mut UserOp);
    let mutations: [(&str, Mutation); 4] = [
        ("factory address", |op| {
            op.factory.as_mut().unwrap().address = Address::repeat_byte(0x35);
        }),
        ("paymaster address", |op| {
            op.paymaster.as_mut().unwrap().address = Address::repeat_byte(0x45);
        }),
        ("paymaster verification gas", |op| {
            op.paymaster.as_mut().unwrap().verification_gas_limit += 1;
        }),
        ("paymaster data", |op| {
            op.paymaster.as_mut().unwrap().data = Bytes::from(vec![1, 2, 3, 4, 6]);
        }),
    ];

    for entry_point in [EntryPoint::V08, EntryPoint::V09] {
        let baseline = hashed(&base, entry_point, 1);
        let mut hashes = vec![baseline];
        for (what, mutate) in mutations {
            let mut op = base.clone();
            mutate(&mut op);
            let mutated = hashed(&op, entry_point, 1);
            assert_ne!(mutated, baseline, "{entry_point:?}: {what}");
            hashes.push(mutated);
        }
        assert_all_distinct(
            &hashes,
            &format!("{entry_point:?}: factory/paymaster fields"),
        );
    }
}

#[test]
fn dynamic_bytes_are_length_and_field_bound() {
    for entry_point in [EntryPoint::V08, EntryPoint::V09] {
        // The same repeated byte at 0, 1, 32 and 33 bytes must give four different hashes.
        let mut length_hashes = Vec::new();
        for len in [0usize, 1, 32, 33] {
            let mut op = minimal();
            op.call_data = Bytes::from(vec![0xaa; len]);
            length_hashes.push(hashed(&op, entry_point, 1));
        }
        assert_all_distinct(
            &length_hashes,
            &format!("{entry_point:?}: callData lengths 0/1/32/33"),
        );

        // Empty dynamic contents still differ when the optional field is present at all: the
        // 20-byte factory prefix and the 52-byte paymaster prefix are part of the struct.
        let mut bare = minimal();
        bare.call_data = Bytes::new();
        let mut empty_factory = bare.clone();
        empty_factory.factory = Some(Factory {
            address: Address::repeat_byte(0x33),
            data: Bytes::new(),
        });
        let mut empty_paymaster = bare.clone();
        empty_paymaster.paymaster = Some(Paymaster {
            address: Address::repeat_byte(0x44),
            verification_gas_limit: 1,
            post_op_gas_limit: 2,
            data: Bytes::new(),
        });
        let hashes = [
            hashed(&bare, entry_point, 1),
            hashed(&empty_factory, entry_point, 1),
            hashed(&empty_paymaster, entry_point, 1),
        ];
        assert_all_distinct(&hashes, &format!("{entry_point:?}: empty dynamic fields"));

        // The same non-empty payload in callData, factory data or paymaster data never aliases.
        for len in [1usize, 32, 33] {
            let payload = Bytes::from(vec![0xbb; len]);
            let mut in_call = full();
            in_call.call_data = payload.clone();
            in_call.factory.as_mut().unwrap().data = Bytes::new();
            in_call.paymaster.as_mut().unwrap().data = Bytes::new();

            let mut in_factory = full();
            in_factory.call_data = Bytes::new();
            in_factory.factory.as_mut().unwrap().data = payload.clone();
            in_factory.paymaster.as_mut().unwrap().data = Bytes::new();

            let mut in_paymaster = full();
            in_paymaster.call_data = Bytes::new();
            in_paymaster.factory.as_mut().unwrap().data = Bytes::new();
            in_paymaster.paymaster.as_mut().unwrap().data = payload.clone();

            let hashes = [
                hashed(&in_call, entry_point, 1),
                hashed(&in_factory, entry_point, 1),
                hashed(&in_paymaster, entry_point, 1),
            ];
            assert_all_distinct(
                &hashes,
                &format!("{entry_point:?}: {len}-byte payload moved between dynamic fields"),
            );
        }

        // Keeping 33 bytes whole in callData differs from splitting them across two fields.
        let payload = Bytes::from(vec![0xcc; 33]);
        let mut whole = full();
        whole.call_data = payload.clone();
        whole.factory.as_mut().unwrap().data = Bytes::new();
        whole.paymaster.as_mut().unwrap().data = Bytes::new();

        let mut split = full();
        split.call_data = payload.slice(..1);
        split.factory.as_mut().unwrap().data = Bytes::new();
        split.paymaster.as_mut().unwrap().data = payload.slice(1..);

        assert_ne!(
            hashed(&whole, entry_point, 1),
            hashed(&split, entry_point, 1),
            "{entry_point:?}: 33 bytes whole vs split 1/32"
        );
    }
}
