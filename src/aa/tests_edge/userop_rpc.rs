//! Exact JSON shape and hex encoding of `UserOp::to_rpc`.

use std::collections::BTreeSet;

use alloy::primitives::{Address, Bytes, U256, address, bytes};

use crate::aa::userop::tests::{full, minimal};
use crate::aa::userop::{Factory, Paymaster, UserOp};

fn rpc_keys(op: &UserOp) -> BTreeSet<String> {
    op.to_rpc()
        .as_object()
        .expect("RPC form is a JSON object")
        .keys()
        .cloned()
        .collect()
}

fn key_names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn rpc_minimal_has_exactly_the_nine_required_keys() {
    assert_eq!(
        rpc_keys(&minimal()),
        key_names(&[
            "sender",
            "nonce",
            "callData",
            "callGasLimit",
            "verificationGasLimit",
            "preVerificationGas",
            "maxFeePerGas",
            "maxPriorityFeePerGas",
            "signature",
        ])
    );
}

#[test]
fn rpc_full_has_exactly_the_six_optional_keys_on_top() {
    let keys = rpc_keys(&full());
    assert_eq!(keys.len(), 15, "nine required plus six optional");
    assert_eq!(
        keys,
        key_names(&[
            "sender",
            "nonce",
            "factory",
            "factoryData",
            "callData",
            "callGasLimit",
            "verificationGasLimit",
            "preVerificationGas",
            "maxFeePerGas",
            "maxPriorityFeePerGas",
            "paymaster",
            "paymasterVerificationGasLimit",
            "paymasterPostOpGasLimit",
            "paymasterData",
            "signature",
        ])
    );
}

#[test]
fn rpc_omits_factory_and_factory_data_together() {
    let rpc = minimal().to_rpc();
    for key in ["factory", "factoryData"] {
        assert!(
            rpc.get(key).is_none(),
            "{key} must be absent without a factory"
        );
    }

    let mut deploying = minimal();
    deploying.factory = Some(Factory {
        address: Address::repeat_byte(0x33),
        data: Bytes::new(),
    });
    let rpc = deploying.to_rpc();
    assert_eq!(rpc["factory"], "0x3333333333333333333333333333333333333333");
    assert_eq!(rpc["factoryData"], "0x");
}

#[test]
fn rpc_omits_all_paymaster_keys_and_keeps_zero_limits() {
    let rpc = minimal().to_rpc();
    for key in [
        "paymaster",
        "paymasterVerificationGasLimit",
        "paymasterPostOpGasLimit",
        "paymasterData",
    ] {
        assert!(
            rpc.get(key).is_none(),
            "{key} must be absent without a paymaster"
        );
    }

    let mut sponsored = minimal();
    sponsored.paymaster = Some(Paymaster {
        address: Address::repeat_byte(0x44),
        verification_gas_limit: 0,
        post_op_gas_limit: 0,
        data: Bytes::new(),
    });
    let rpc = sponsored.to_rpc();
    assert_eq!(
        rpc["paymaster"],
        "0x4444444444444444444444444444444444444444"
    );
    assert_eq!(rpc["paymasterVerificationGasLimit"], "0x0");
    assert_eq!(rpc["paymasterPostOpGasLimit"], "0x0");
    assert_eq!(rpc["paymasterData"], "0x");
}

#[test]
fn rpc_u128_quantities_cover_zero_one_and_max() {
    let max = format!("0x{}", "f".repeat(32));
    let mut op = minimal();
    op.paymaster = Some(Paymaster {
        address: Address::repeat_byte(0x44),
        verification_gas_limit: 0,
        post_op_gas_limit: 0,
        data: Bytes::new(),
    });
    type SetField = fn(&mut UserOp, u128);
    let fields: [(&str, SetField); 6] = [
        ("callGasLimit", |op, v| op.call_gas_limit = v),
        ("verificationGasLimit", |op, v| {
            op.verification_gas_limit = v;
        }),
        ("maxFeePerGas", |op, v| op.max_fee_per_gas = v),
        ("maxPriorityFeePerGas", |op, v| {
            op.max_priority_fee_per_gas = v;
        }),
        ("paymasterVerificationGasLimit", |op, v| {
            op.paymaster.as_mut().unwrap().verification_gas_limit = v;
        }),
        ("paymasterPostOpGasLimit", |op, v| {
            op.paymaster.as_mut().unwrap().post_op_gas_limit = v;
        }),
    ];
    for (key, set) in fields {
        for (value, expected) in [(0u128, "0x0"), (1u128, "0x1")] {
            set(&mut op, value);
            assert_eq!(op.to_rpc()[key], expected, "{key} = {value}");
        }
        set(&mut op, u128::MAX);
        assert_eq!(op.to_rpc()[key], max.as_str(), "{key} = u128::MAX");
    }
}

#[test]
fn rpc_nonce_is_minimal_hex_at_its_boundaries() {
    let mut op = minimal();
    assert_eq!(op.to_rpc()["nonce"], "0x0");

    op.nonce = U256::from(1u8);
    assert_eq!(op.to_rpc()["nonce"], "0x1");

    op.nonce = (U256::from(7u8) << 64) | U256::from(5u8);
    assert_eq!(op.to_rpc()["nonce"], "0x70000000000000005");

    op.nonce = U256::MAX;
    assert_eq!(
        op.to_rpc()["nonce"],
        format!("0x{}", "f".repeat(64)).as_str()
    );
}

#[test]
fn rpc_byte_strings_preserve_leading_zero_bytes() {
    let mut op = minimal();

    op.call_data = Bytes::new();
    assert_eq!(op.to_rpc()["callData"], "0x");

    op.call_data = Bytes::from_static(&[0]);
    assert_eq!(op.to_rpc()["callData"], "0x00", "a zero byte is two digits");

    op.call_data = Bytes::from_static(&[0u8; 32]);
    assert_eq!(
        op.to_rpc()["callData"],
        format!("0x{}", "0".repeat(64)).as_str()
    );

    op.call_data = bytes!("00ff0001");
    op.factory = Some(Factory {
        address: Address::repeat_byte(0x33),
        data: bytes!("00010200"),
    });
    let rpc = op.to_rpc();
    assert_eq!(rpc["callData"], "0x00ff0001");
    assert_eq!(rpc["factoryData"], "0x00010200");
}

#[test]
fn rpc_addresses_are_lowercase_and_parse_back() {
    const MIXED: &str = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
    const LOWER: &str = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045";
    let account = address!("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045");
    assert_eq!(account.to_checksum(None), MIXED, "an address with letters");

    let mut op = minimal();
    op.sender = account;
    op.factory = Some(Factory {
        address: account,
        data: Bytes::new(),
    });
    op.paymaster = Some(Paymaster {
        address: account,
        verification_gas_limit: 0,
        post_op_gas_limit: 0,
        data: Bytes::new(),
    });

    let rpc = op.to_rpc();
    for key in ["sender", "factory", "paymaster"] {
        let encoded = rpc[key].as_str().expect("address is a JSON string");
        assert_eq!(encoded, LOWER, "{key} is lower-case");
        assert_eq!(
            encoded.parse::<Address>().expect("encoded address parses"),
            account,
            "{key} round-trips"
        );
    }
}

#[test]
fn rpc_is_pure_and_repeatable() {
    let op = full();
    let before = op.clone();
    let first = op.to_rpc();
    let second = op.to_rpc();

    assert_eq!(first, second, "two calls agree");
    assert_eq!(op, before, "to_rpc does not mutate the operation");
}

#[test]
fn rpc_signature_is_empty_or_preserved_verbatim() {
    let mut op = minimal();
    assert_eq!(op.to_rpc()["signature"], "0x");

    op.signature = bytes!("0001020300");
    assert_eq!(op.to_rpc()["signature"], "0x0001020300");
}
