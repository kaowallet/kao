//! Edge cases for `UserOp::max_cost`: the saturating gas-sum and multiplication boundaries,
//! paymaster semantics, and which fields deliberately do not enter the price.

use alloy::primitives::{Address, Bytes, U256, bytes};

use crate::aa::userop::tests::{full, minimal};
use crate::aa::userop::{Factory, Paymaster, UserOp};

fn op_with_gas(
    pre_verification_gas: U256,
    verification_gas_limit: u128,
    call_gas_limit: u128,
    paymaster: Option<Paymaster>,
    max_fee_per_gas: u128,
) -> UserOp {
    UserOp {
        sender: Address::ZERO,
        nonce: U256::ZERO,
        factory: None,
        call_data: Bytes::new(),
        call_gas_limit,
        verification_gas_limit,
        pre_verification_gas,
        max_fee_per_gas,
        max_priority_fee_per_gas: 0,
        paymaster,
        signature: Bytes::new(),
    }
}

fn paymaster(verification_gas_limit: u128, post_op_gas_limit: u128) -> Paymaster {
    Paymaster {
        address: Address::repeat_byte(0xaa),
        verification_gas_limit,
        post_op_gas_limit,
        data: Bytes::new(),
    }
}

#[test]
fn an_all_zero_operation_costs_nothing() {
    let op = op_with_gas(U256::ZERO, 0, 0, None, 0);
    assert_eq!(op.max_cost(), U256::ZERO);

    // A zero fee erases even gas limits at their widest.
    let mut free = op_with_gas(
        U256::MAX,
        u128::MAX,
        u128::MAX,
        Some(paymaster(u128::MAX, u128::MAX)),
        0,
    );
    assert_eq!(free.max_cost(), U256::ZERO);

    // Conversely, zero gas erases the widest fee.
    free.pre_verification_gas = U256::ZERO;
    free.verification_gas_limit = 0;
    free.call_gas_limit = 0;
    free.paymaster = None;
    free.max_fee_per_gas = u128::MAX;
    assert_eq!(free.max_cost(), U256::ZERO);
}

#[test]
fn each_u128_max_limit_contributes_its_full_width_at_fee_one() {
    let expected = U256::from(u128::MAX);

    let verification = op_with_gas(U256::ZERO, u128::MAX, 0, None, 1);
    assert_eq!(verification.max_cost(), expected, "verification");

    let call = op_with_gas(U256::ZERO, 0, u128::MAX, None, 1);
    assert_eq!(call.max_cost(), expected, "call");

    let pm_verification = op_with_gas(U256::ZERO, 0, 0, Some(paymaster(u128::MAX, 0)), 1);
    assert_eq!(
        pm_verification.max_cost(),
        expected,
        "paymaster verification"
    );

    let pm_post_op = op_with_gas(U256::ZERO, 0, 0, Some(paymaster(0, u128::MAX)), 1);
    assert_eq!(pm_post_op.max_cost(), expected, "paymaster post-op");
}

#[test]
fn four_u128_max_limits_sum_exactly_and_double_at_fee_two() {
    let op = op_with_gas(
        U256::ZERO,
        u128::MAX,
        u128::MAX,
        Some(paymaster(u128::MAX, u128::MAX)),
        1,
    );
    let expected = U256::from(u128::MAX) * U256::from(4u8);
    assert_eq!(op.max_cost(), expected);
    assert_eq!(
        expected,
        (U256::from(1u8) << 130) - U256::from(4u8),
        "4 * (2^128 - 1)"
    );

    let mut doubled = op;
    doubled.max_fee_per_gas = 2;
    assert_eq!(doubled.max_cost(), expected * U256::from(2u8));
    assert!(doubled.max_cost() < U256::MAX, "fee 2 still fits");
}

#[test]
fn a_gas_sum_exactly_at_the_cap_is_not_clamped() {
    // MAX - 5 pre-verification gas plus four gas at one wei each is MAX - 1.
    let mut op = op_with_gas(U256::MAX - U256::from(5u8), 1, 1, Some(paymaster(1, 1)), 1);
    assert_eq!(op.max_cost(), U256::MAX - U256::from(1u8));

    // One more wei of pre-verification gas lands exactly on the cap.
    op.pre_verification_gas += U256::from(1u8);
    assert_eq!(op.max_cost(), U256::MAX);
}

#[test]
fn a_gas_sum_past_the_cap_saturates_instead_of_wrapping() {
    let op = op_with_gas(U256::MAX - U256::from(3u8), 1, 1, Some(paymaster(1, 1)), 1);
    assert_eq!(op.max_cost(), U256::MAX);

    let mut fee_two = op;
    fee_two.max_fee_per_gas = 2;
    assert_eq!(fee_two.max_cost(), U256::MAX);

    // Adding gas to an already maximal pre-verification charge also stays at the cap.
    let at_cap = op_with_gas(U256::MAX, 1, 0, None, 1);
    assert_eq!(at_cap.max_cost(), U256::MAX);
}

#[test]
fn multiplication_saturates_at_the_u256_cap() {
    // One gas at the widest representable fee is exact, not saturated.
    let one_gas = op_with_gas(U256::ZERO, 1, 0, None, u128::MAX);
    assert_eq!(one_gas.max_cost(), U256::from(u128::MAX));

    // 2^255 gas at 2 wei is 2^256, one past U256::MAX.
    let half_range = op_with_gas(U256::from(1u8) << 255, 0, 0, None, 2);
    assert_eq!(half_range.max_cost(), U256::MAX);

    // A maximal gas sum is free at fee zero ...
    let all_gas = op_with_gas(
        U256::MAX,
        u128::MAX,
        u128::MAX,
        Some(paymaster(u128::MAX, u128::MAX)),
        0,
    );
    assert_eq!(all_gas.max_cost(), U256::ZERO);

    // ... and saturates at fee one.
    let mut one_wei = all_gas;
    one_wei.max_fee_per_gas = 1;
    assert_eq!(one_wei.max_cost(), U256::MAX);
}

#[test]
fn a_zero_limit_paymaster_costs_the_same_as_none() {
    let without = minimal();
    let mut with = without.clone();
    with.paymaster = Some(paymaster(0, 0));
    assert_eq!(with.max_cost(), without.max_cost());

    // The paymaster address and data are metadata, not gas.
    let p = with.paymaster.as_mut().unwrap();
    p.address = Address::repeat_byte(0xfe);
    p.data = bytes!("deadbeef");
    assert_eq!(with.max_cost(), without.max_cost());
}

#[test]
fn a_nonzero_paymaster_adds_only_its_limits_at_the_fee() {
    let without = minimal();
    let mut with = without.clone();
    with.paymaster = Some(paymaster(0x11111, 0x22222));
    let added = U256::from(0x11111u128 + 0x22222) * U256::from(without.max_fee_per_gas);
    assert_eq!(with.max_cost(), without.max_cost() + added);

    let p = with.paymaster.as_mut().unwrap();
    p.address = Address::repeat_byte(0xfe);
    p.data = bytes!("c0ffee");
    assert_eq!(with.max_cost(), without.max_cost() + added);
}

#[test]
fn non_gas_fields_leave_the_cost_unchanged() {
    let base = full();
    let cost = base.max_cost();
    let mutations: [fn(&mut UserOp); 8] = [
        |o| o.sender = Address::repeat_byte(0x99),
        |o| o.nonce = U256::MAX,
        |o| o.call_data = bytes!("00"),
        |o| o.factory = None,
        |o| {
            o.factory = Some(Factory {
                address: Address::repeat_byte(0x77),
                data: bytes!("c0ffee"),
            });
        },
        |o| o.signature = bytes!("deadbeef"),
        |o| o.paymaster.as_mut().unwrap().data = bytes!("0102030405"),
        |o| o.max_priority_fee_per_gas = u128::MAX,
    ];
    for (i, mutate) in mutations.into_iter().enumerate() {
        let mut op = base.clone();
        mutate(&mut op);
        assert_eq!(op.max_cost(), cost, "mutation {i}");
    }

    // Deployment gas lives inside verificationGasLimit, so adding a factory is free here.
    let bare = minimal();
    let mut deploying = bare.clone();
    deploying.factory = Some(Factory {
        address: Address::repeat_byte(0x55),
        data: bytes!("aabbccdd"),
    });
    assert_eq!(deploying.max_cost(), bare.max_cost());
}

#[test]
fn a_maximal_operation_saturates_without_panicking() {
    let mut op = full();
    op.verification_gas_limit = u128::MAX;
    op.call_gas_limit = u128::MAX;
    op.pre_verification_gas = U256::MAX;
    op.max_fee_per_gas = u128::MAX;
    op.max_priority_fee_per_gas = u128::MAX;
    let p = op.paymaster.as_mut().unwrap();
    p.verification_gas_limit = u128::MAX;
    p.post_op_gas_limit = u128::MAX;
    assert_eq!(op.max_cost(), U256::MAX);
}
