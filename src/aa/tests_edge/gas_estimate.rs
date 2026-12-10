//! Edge-case tests for [`GasEstimate`]: serde shape, limit mapping, and atomic refusal.
//!
//! The in-module tests cover the common estimate/apply path. These pin down the optional
//! paymaster fields, the 16-byte slot boundaries, and the guarantee that a refused estimate
//! leaves the operation exactly as it was.

use alloy::primitives::U256;
use serde_json::json;

use crate::aa::AaError;
use crate::aa::bundler::GasEstimate;
use crate::aa::userop::tests::{full, minimal};

/// `2^256 - 1`, the largest value a `U256` field accepts.
const MAX_QUANTITY: &str = "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

#[test]
fn parses_an_estimate_with_all_five_fields() {
    let estimate: GasEstimate = serde_json::from_value(json!({
        "preVerificationGas": "0xb000",
        "verificationGasLimit": "0x30000",
        "callGasLimit": "0x20000",
        "paymasterVerificationGasLimit": "0x5000",
        "paymasterPostOpGasLimit": "0x6000",
    }))
    .unwrap();
    assert_eq!(
        estimate,
        GasEstimate {
            pre_verification_gas: U256::from(0xb000u64),
            verification_gas_limit: U256::from(0x30000u64),
            call_gas_limit: U256::from(0x20000u64),
            paymaster_verification_gas_limit: Some(U256::from(0x5000u64)),
            paymaster_post_op_gas_limit: Some(U256::from(0x6000u64)),
        }
    );
}

#[test]
fn absent_and_explicitly_null_paymaster_fields_both_mean_none() {
    let absent: GasEstimate = serde_json::from_value(json!({
        "preVerificationGas": "0x1",
        "verificationGasLimit": "0x2",
        "callGasLimit": "0x3",
    }))
    .unwrap();
    assert!(absent.paymaster_verification_gas_limit.is_none());
    assert!(absent.paymaster_post_op_gas_limit.is_none());

    let null: GasEstimate = serde_json::from_value(json!({
        "preVerificationGas": "0x1",
        "verificationGasLimit": "0x2",
        "callGasLimit": "0x3",
        "paymasterVerificationGasLimit": null,
        "paymasterPostOpGasLimit": null,
    }))
    .unwrap();
    assert_eq!(null, absent);

    // A null on one side does not swallow a value on the other.
    let half: GasEstimate = serde_json::from_value(json!({
        "preVerificationGas": "0x1",
        "verificationGasLimit": "0x2",
        "callGasLimit": "0x3",
        "paymasterVerificationGasLimit": "0x5",
        "paymasterPostOpGasLimit": null,
    }))
    .unwrap();
    assert_eq!(half.paymaster_verification_gas_limit, Some(U256::from(5u8)));
    assert!(half.paymaster_post_op_gas_limit.is_none());
}

#[test]
fn unknown_extra_fields_are_ignored() {
    let estimate: GasEstimate = serde_json::from_value(json!({
        "preVerificationGas": "0x1",
        "verificationGasLimit": "0x2",
        "callGasLimit": "0x3",
        "paymasterVerificationGasLimit": "0x4",
        "paymasterPostOpGasLimit": "0x5",
        "chainId": "0x1",
        "maxFeePerGas": "0xffff",
        "preVerificationGasLimit": "0xdead",
        "vendor": {"nested": [true, null, "x"]},
    }))
    .unwrap();
    assert_eq!(estimate.pre_verification_gas, U256::from(1u8));
    assert_eq!(estimate.verification_gas_limit, U256::from(2u8));
    assert_eq!(estimate.call_gas_limit, U256::from(3u8));
    assert_eq!(
        estimate.paymaster_verification_gas_limit,
        Some(U256::from(4u8))
    );
    assert_eq!(estimate.paymaster_post_op_gas_limit, Some(U256::from(5u8)));
}

#[test]
fn each_missing_required_field_is_an_error() {
    let complete = json!({
        "preVerificationGas": "0x1",
        "verificationGasLimit": "0x2",
        "callGasLimit": "0x3",
    });
    for field in ["preVerificationGas", "verificationGasLimit", "callGasLimit"] {
        let mut missing = complete.clone();
        missing.as_object_mut().unwrap().remove(field);
        let err = serde_json::from_value::<GasEstimate>(missing).unwrap_err();
        assert!(
            err.to_string().contains(field),
            "a missing {field} should name it: {err}"
        );
    }
}

#[test]
fn zero_and_maximum_quantities_parse() {
    let zero: GasEstimate = serde_json::from_value(json!({
        "preVerificationGas": "0x0",
        "verificationGasLimit": "0x0",
        "callGasLimit": "0x0",
        "paymasterVerificationGasLimit": "0x0",
        "paymasterPostOpGasLimit": "0x0",
    }))
    .unwrap();
    assert_eq!(
        zero,
        GasEstimate {
            pre_verification_gas: U256::ZERO,
            verification_gas_limit: U256::ZERO,
            call_gas_limit: U256::ZERO,
            paymaster_verification_gas_limit: Some(U256::ZERO),
            paymaster_post_op_gas_limit: Some(U256::ZERO),
        }
    );

    let max: GasEstimate = serde_json::from_value(json!({
        "preVerificationGas": MAX_QUANTITY,
        "verificationGasLimit": MAX_QUANTITY,
        "callGasLimit": MAX_QUANTITY,
        "paymasterVerificationGasLimit": MAX_QUANTITY,
        "paymasterPostOpGasLimit": MAX_QUANTITY,
    }))
    .unwrap();
    assert_eq!(
        max,
        GasEstimate {
            pre_verification_gas: U256::MAX,
            verification_gas_limit: U256::MAX,
            call_gas_limit: U256::MAX,
            paymaster_verification_gas_limit: Some(U256::MAX),
            paymaster_post_op_gas_limit: Some(U256::MAX),
        }
    );
}

#[test]
fn apply_without_a_paymaster_sets_three_limits_and_ignores_paymaster_fields() {
    let mut op = full();
    op.paymaster = None;
    // Comparing against the whole pre-call operation pins the untouched fees, signature,
    // factory and callData too.
    let mut expected = op.clone();
    let estimate = GasEstimate {
        pre_verification_gas: U256::from(0xabcdu64),
        verification_gas_limit: U256::from(0x1234u64),
        call_gas_limit: U256::from(0x5678u64),
        // The bundler answered for a sponsored operation, but this one isn't.
        paymaster_verification_gas_limit: Some(U256::from(0x9999u64)),
        paymaster_post_op_gas_limit: Some(U256::from(0x7777u64)),
    };
    estimate.apply(&mut op).unwrap();

    expected.pre_verification_gas = U256::from(0xabcdu64);
    expected.verification_gas_limit = 0x1234;
    expected.call_gas_limit = 0x5678;
    assert_eq!(op, expected);
    assert!(op.paymaster.is_none());
}

#[test]
fn apply_to_a_sponsored_op_sets_both_paymaster_limits_and_keeps_address_and_data() {
    let mut op = full();
    let mut expected = op.clone();
    let estimate = GasEstimate {
        pre_verification_gas: U256::from(0x1111u64),
        verification_gas_limit: U256::from(0x2222u64),
        call_gas_limit: U256::from(0x3333u64),
        paymaster_verification_gas_limit: Some(U256::from(0x4444u64)),
        paymaster_post_op_gas_limit: Some(U256::from(0x5555u64)),
    };
    estimate.apply(&mut op).unwrap();

    expected.pre_verification_gas = U256::from(0x1111u64);
    expected.verification_gas_limit = 0x2222;
    expected.call_gas_limit = 0x3333;
    let paymaster = expected.paymaster.as_mut().unwrap();
    paymaster.verification_gas_limit = 0x4444;
    paymaster.post_op_gas_limit = 0x5555;
    // Address and data are not part of the estimate and survive the whole-op comparison.
    assert_eq!(op, expected);
}

#[test]
fn a_paymaster_verification_limit_without_post_op_sets_post_op_to_zero() {
    let mut op = full();
    let mut expected = op.clone();
    let estimate = GasEstimate {
        pre_verification_gas: U256::from(0x1000u64),
        verification_gas_limit: U256::from(0x2000u64),
        call_gas_limit: U256::from(0x3000u64),
        paymaster_verification_gas_limit: Some(U256::from(0x4000u64)),
        paymaster_post_op_gas_limit: None,
    };
    estimate.apply(&mut op).unwrap();

    expected.pre_verification_gas = U256::from(0x1000u64);
    expected.verification_gas_limit = 0x2000;
    expected.call_gas_limit = 0x3000;
    let paymaster = expected.paymaster.as_mut().unwrap();
    paymaster.verification_gas_limit = 0x4000;
    paymaster.post_op_gas_limit = 0;
    assert_eq!(op, expected);
    assert_eq!(op.paymaster.as_ref().unwrap().post_op_gas_limit, 0);
}

#[test]
fn without_a_paymaster_verification_limit_both_existing_paymaster_limits_are_kept() {
    let account = GasEstimate {
        pre_verification_gas: U256::from(0xa000u64),
        verification_gas_limit: U256::from(0xb000u64),
        call_gas_limit: U256::from(0xc000u64),
        paymaster_verification_gas_limit: None,
        paymaster_post_op_gas_limit: None,
    };
    // The paymaster branch needs a verification limit, so a post-op limit alone is inert too.
    for estimate in [
        GasEstimate {
            paymaster_post_op_gas_limit: Some(U256::from(0xd000u64)),
            ..account.clone()
        },
        account,
    ] {
        let mut op = full();
        let mut expected = op.clone();
        estimate.apply(&mut op).unwrap();

        expected.pre_verification_gas = U256::from(0xa000u64);
        expected.verification_gas_limit = 0xb000;
        expected.call_gas_limit = 0xc000;
        assert_eq!(op, expected);
        let paymaster = op.paymaster.as_ref().unwrap();
        assert_eq!(paymaster.verification_gas_limit, 0x11111);
        assert_eq!(paymaster.post_op_gas_limit, 0x22222);
    }
}

#[test]
fn limit_slots_hold_u128_max_exactly_and_refuse_one_more_atomically() {
    let too_big = U256::from(u128::MAX) + U256::from(1u8);
    let base = GasEstimate {
        pre_verification_gas: U256::from(0x1111u64),
        verification_gas_limit: U256::from(0x2222u64),
        call_gas_limit: U256::from(0x3333u64),
        paymaster_verification_gas_limit: Some(U256::from(0x4444u64)),
        paymaster_post_op_gas_limit: Some(U256::from(0x5555u64)),
    };

    // u128::MAX is the largest value each 16-byte slot can hold, and it applies.
    let largest = GasEstimate {
        verification_gas_limit: U256::from(u128::MAX),
        call_gas_limit: U256::from(u128::MAX),
        paymaster_verification_gas_limit: Some(U256::from(u128::MAX)),
        paymaster_post_op_gas_limit: Some(U256::from(u128::MAX)),
        ..base.clone()
    };
    let mut op = full();
    largest.apply(&mut op).unwrap();
    assert_eq!(op.verification_gas_limit, u128::MAX);
    assert_eq!(op.call_gas_limit, u128::MAX);
    let paymaster = op.paymaster.as_ref().unwrap();
    assert_eq!(paymaster.verification_gas_limit, u128::MAX);
    assert_eq!(paymaster.post_op_gas_limit, u128::MAX);

    let cases = [
        (
            GasEstimate {
                verification_gas_limit: too_big,
                ..base.clone()
            },
            "verification gas limit",
        ),
        (
            GasEstimate {
                call_gas_limit: too_big,
                ..base.clone()
            },
            "call gas limit",
        ),
        (
            GasEstimate {
                paymaster_verification_gas_limit: Some(too_big),
                ..base.clone()
            },
            "paymaster verification gas limit",
        ),
        (
            GasEstimate {
                paymaster_post_op_gas_limit: Some(too_big),
                ..base
            },
            "paymaster post-op gas limit",
        ),
    ];
    for (estimate, field) in cases {
        let mut op = full();
        let expected = op.clone();
        let err = estimate.apply(&mut op).unwrap_err();
        let message = match err {
            AaError::Mismatch(message) => message,
            other => panic!("a {field} above u128 should be a mismatch, got {other:?}"),
        };
        assert!(
            message.contains(field),
            "a refused {field} should name it: {message}"
        );
        assert_eq!(
            op, expected,
            "a refused {field} must not be partially applied"
        );
    }
}

#[test]
fn pre_verification_gas_is_a_u256_so_its_maximum_applies() {
    let mut op = minimal();
    let mut expected = op.clone();
    let estimate = GasEstimate {
        pre_verification_gas: U256::MAX,
        // Equal to the op's own limits, so only pre-verification gas moves.
        verification_gas_limit: U256::from(op.verification_gas_limit),
        call_gas_limit: U256::from(op.call_gas_limit),
        paymaster_verification_gas_limit: None,
        paymaster_post_op_gas_limit: None,
    };
    estimate.apply(&mut op).unwrap();

    expected.pre_verification_gas = U256::MAX;
    assert_eq!(op, expected);
    assert_eq!(op.pre_verification_gas, U256::MAX);
}

#[test]
fn applying_the_same_estimate_twice_is_idempotent() {
    let estimate = GasEstimate {
        pre_verification_gas: U256::from(0xdeadbeefu64),
        verification_gas_limit: U256::from(0x1234u64),
        call_gas_limit: U256::from(0x5678u64),
        paymaster_verification_gas_limit: Some(U256::from(0x9abcu64)),
        paymaster_post_op_gas_limit: Some(U256::from(0xdef0u64)),
    };
    let mut op = full();
    estimate.apply(&mut op).unwrap();
    let once = op.clone();
    estimate.apply(&mut op).unwrap();
    assert_eq!(op, once);
    assert_eq!(op.pre_verification_gas, U256::from(0xdeadbeefu64));
    assert_eq!(op.paymaster.as_ref().unwrap().post_op_gas_limit, 0xdef0);
}
