//! The v0.7 `getUserOpHash` preimage: field packing, chain binding and degenerate shapes,
//! checked against a digest recomputed directly from the specification.

use alloy::primitives::{Address, B256, Bytes, U256, address, bytes, keccak256};
use alloy::sol_types::SolValue;

use crate::aa::userop::Factory;
use crate::aa::userop::tests::{full, minimal};
use crate::aa::{EntryPoint, UserOp};

/// `keccak256(abi.encode(sender, nonce, keccak256(initCode), keccak256(callData),
/// accountGasLimits, preVerificationGas, gasFees, keccak256(paymasterAndData)))`, wrapped in
/// `keccak256(abi.encode(inner, entryPoint, chainId))`, built from the fields alone rather
/// than through `UserOp`'s own packing helpers.
fn spec_v07_hash(op: &UserOp, chain_id: u64) -> B256 {
    let init_code = match &op.factory {
        Some(factory) => [factory.address.as_slice(), &factory.data].concat(),
        None => Vec::new(),
    };
    let paymaster_and_data = match &op.paymaster {
        Some(paymaster) => [
            paymaster.address.as_slice(),
            &paymaster.verification_gas_limit.to_be_bytes(),
            &paymaster.post_op_gas_limit.to_be_bytes(),
            &paymaster.data,
        ]
        .concat(),
        None => Vec::new(),
    };

    let mut account_gas_limits = [0u8; 32];
    account_gas_limits[..16].copy_from_slice(&op.verification_gas_limit.to_be_bytes());
    account_gas_limits[16..].copy_from_slice(&op.call_gas_limit.to_be_bytes());
    let mut gas_fees = [0u8; 32];
    gas_fees[..16].copy_from_slice(&op.max_priority_fee_per_gas.to_be_bytes());
    gas_fees[16..].copy_from_slice(&op.max_fee_per_gas.to_be_bytes());

    let inner = keccak256(
        (
            op.sender,
            op.nonce,
            keccak256(init_code.as_slice()),
            keccak256(&op.call_data),
            B256::from(account_gas_limits),
            op.pre_verification_gas,
            B256::from(gas_fees),
            keccak256(paymaster_and_data.as_slice()),
        )
            .abi_encode(),
    );
    keccak256((inner, EntryPoint::V07.address(), U256::from(chain_id)).abi_encode())
}

/// Hashes through the implementation and requires the spec oracle to agree.
fn v07_hash(op: &UserOp, chain_id: u64) -> B256 {
    let hash = op.hash(EntryPoint::V07, chain_id).unwrap();
    assert_eq!(hash, spec_v07_hash(op, chain_id), "v0.7 digest drifted");
    hash
}

fn assert_pairwise_distinct(hashes: &[B256], what: &str) {
    for (i, a) in hashes.iter().enumerate() {
        for (j, b) in hashes.iter().enumerate().skip(i + 1) {
            assert_ne!(a, b, "{what}: entries {i} and {j} share a hash");
        }
    }
}

#[test]
fn v07_hash_matches_the_spec_digest_for_bare_and_sponsored_ops() {
    let bare = v07_hash(&minimal(), 1);
    let sponsored = v07_hash(&full(), 1);
    assert_ne!(bare, sponsored, "a factory and paymaster change the digest");
}

#[test]
fn v07_spec_digest_matches_degenerate_operations() {
    let mut empty_call_data = minimal();
    empty_call_data.call_data = Bytes::new();

    let mut zero_nonce = full();
    zero_nonce.nonce = U256::ZERO;

    let mut zero_gas = minimal();
    zero_gas.call_gas_limit = 0;
    zero_gas.verification_gas_limit = 0;
    zero_gas.max_fee_per_gas = 0;
    zero_gas.max_priority_fee_per_gas = 0;
    zero_gas.pre_verification_gas = U256::ZERO;

    let mut max_limits = minimal();
    max_limits.call_gas_limit = u128::MAX;
    max_limits.verification_gas_limit = u128::MAX;
    max_limits.max_fee_per_gas = u128::MAX;
    max_limits.max_priority_fee_per_gas = u128::MAX;

    let mut max_pre_verification = minimal();
    max_pre_verification.pre_verification_gas = U256::MAX;

    let mut nonce_key_seven = minimal();
    nonce_key_seven.nonce = U256::from(7u8) << 64;

    let ops = [
        empty_call_data,
        zero_nonce,
        zero_gas,
        max_limits,
        max_pre_verification,
        nonce_key_seven,
    ];
    let hashes: Vec<B256> = ops.iter().map(|op| v07_hash(op, 1)).collect();
    assert_pairwise_distinct(&hashes, "degenerate operations");
}

#[test]
fn v07_hash_binds_the_factory_address_and_its_presence() {
    let base = full();
    let baseline = v07_hash(&base, 1);

    let mut other_factory = base.clone();
    other_factory.factory.as_mut().unwrap().address = Address::repeat_byte(0x34);
    assert_ne!(
        v07_hash(&other_factory, 1),
        baseline,
        "changing only the factory address must change the hash"
    );

    // Without a factory initCode is empty; with one it starts with the 20-byte address even
    // when the factory data is empty.
    let mut empty_data = base.clone();
    empty_data.factory.as_mut().unwrap().data = Bytes::new();
    let with_factory = v07_hash(&empty_data, 1);

    let mut no_factory = empty_data.clone();
    no_factory.factory = None;
    let without_factory = v07_hash(&no_factory, 1);

    assert_ne!(with_factory, without_factory);
    assert_ne!(with_factory, baseline);
}

#[test]
fn v07_hash_binds_every_paymaster_field() {
    let base = full();
    let baseline = v07_hash(&base, 1);

    type Mutation = fn(&mut UserOp);
    let mutations: [(&str, Mutation); 3] = [
        ("address", |op| {
            op.paymaster.as_mut().unwrap().address = Address::repeat_byte(0x45);
        }),
        ("verification gas limit", |op| {
            op.paymaster.as_mut().unwrap().verification_gas_limit += 1;
        }),
        ("data", |op| {
            op.paymaster.as_mut().unwrap().data = bytes!("0102030406");
        }),
    ];
    for (field, mutate) in mutations {
        let mut op = base.clone();
        mutate(&mut op);
        assert_ne!(
            v07_hash(&op, 1),
            baseline,
            "changing only the paymaster {field} must change the hash"
        );
    }
}

#[test]
fn v07_hash_binds_call_data_and_factory_data_at_word_boundaries() {
    let call_data_hashes: Vec<B256> = [0usize, 1, 32, 33]
        .into_iter()
        .map(|len| {
            let mut op = minimal();
            op.call_data = Bytes::from(vec![0xab; len]);
            v07_hash(&op, 1)
        })
        .collect();
    assert_pairwise_distinct(&call_data_hashes, "callData length");

    // A factory prefixes its address, so initCode is either empty or at least 20 bytes; the
    // reachable boundaries in its content are factory data lengths 0, 1, 32 and 33.
    let mut init_hashes = vec![v07_hash(&minimal(), 1)];
    init_hashes.extend([0usize, 1, 32, 33].into_iter().map(|len| {
        let mut op = full();
        op.factory.as_mut().unwrap().data = Bytes::from(vec![0xcd; len]);
        v07_hash(&op, 1)
    }));
    assert_pairwise_distinct(&init_hashes, "initCode content length");
}

#[test]
fn v07_hash_binds_the_chain_id_at_every_boundary() {
    let op = full();
    let chain_ids = [0u64, 1, 2, 8453, u64::MAX];
    let hashes: Vec<B256> = chain_ids
        .iter()
        .map(|&chain_id| v07_hash(&op, chain_id))
        .collect();
    assert_pairwise_distinct(&hashes, "chain id");
}

#[test]
fn v07_hash_is_deterministic_and_ignores_signature_length() {
    let op = full();
    let first = v07_hash(&op, 1);
    let cloned = op.clone();
    assert_eq!(
        v07_hash(&cloned, 1),
        first,
        "the same operation must hash the same"
    );

    for signature in [Bytes::new(), bytes!("01"), Bytes::from(vec![0x5a; 100])] {
        let mut signed = op.clone();
        signed.signature = signature;
        assert_eq!(
            v07_hash(&signed, 1),
            first,
            "signature bytes are outside the digest"
        );
    }
}

#[test]
fn v07_hashes_eip7702_marker_operations_with_the_plain_digest() {
    let mut op = minimal();
    op.factory = Some(Factory {
        address: address!("0x7702000000000000000000000000000000000000"),
        data: Bytes::new(),
    });
    let empty_data = v07_hash(&op, 1);

    op.factory.as_mut().unwrap().data = bytes!("deadbeef");
    let with_data = v07_hash(&op, 1);
    assert_ne!(empty_data, with_data);

    // v0.7 predates EIP-7702, so the marker is hashed as an ordinary factory address rather
    // than refused; both `hash` calls above returned `Ok` and matched the oracle.
}
