//! Edge-case tests: the packed `UserOp` fields the `EntryPoint` hash commits to.
//!
//! `initCode`, `accountGasLimits`, `gasFees` and `paymasterAndData` concatenate fields of
//! different widths; these tests pin each boundary and slot order at the byte level.

use alloy::primitives::{Address, B256, Bytes, b256, bytes, hex};

use crate::aa::userop::{Factory, Paymaster, tests::minimal};

#[test]
fn init_code_without_a_factory_is_empty_and_a_bare_factory_is_only_its_address() {
    let mut op = minimal();
    assert!(op.init_code().is_empty());

    let address = Address::repeat_byte(0x33);
    op.factory = Some(Factory {
        address,
        data: Bytes::new(),
    });
    let packed = op.init_code();
    assert_eq!(packed.len(), 20);
    assert_eq!(&packed[..], address.as_slice());
    // An empty-data factory still deploys; it is not the same as no factory at all.
    assert_ne!(packed, minimal().init_code());
}

#[test]
fn init_code_appends_long_factory_data_up_to_its_final_zero_byte() {
    let address = Address::repeat_byte(0xab);
    let data: Bytes = [vec![0xa5u8; 96], vec![0u8; 4]].concat().into();
    let mut op = minimal();
    op.factory = Some(Factory {
        address,
        data: data.clone(),
    });

    let packed = op.init_code();
    assert_eq!(packed.len(), 20 + 100);
    assert_eq!(&packed[..20], address.as_slice());
    assert_eq!(&packed[20..], &data[..]);
    assert_eq!(packed[119], 0, "trailing factory-data zero is kept");
}

#[test]
fn init_code_changes_with_the_factory_address_or_its_data() {
    let address = Address::repeat_byte(0x33);
    let data = bytes!("aabbccdd");
    let mut op = minimal();
    op.factory = Some(Factory {
        address,
        data: data.clone(),
    });
    let packed = op.init_code();

    let mut address_changed = op.clone();
    address_changed.factory.as_mut().unwrap().address = Address::repeat_byte(0x34);
    let got = address_changed.init_code();
    assert_ne!(got, packed);
    assert_eq!(&got[..20], Address::repeat_byte(0x34).as_slice());
    assert_eq!(&got[20..], &data[..]);

    let other_data = bytes!("aabbccde");
    let mut data_changed = op.clone();
    data_changed.factory.as_mut().unwrap().data = other_data.clone();
    let got = data_changed.init_code();
    assert_ne!(got, packed);
    assert_eq!(&got[..20], address.as_slice());
    assert_eq!(&got[20..], &other_data[..]);
}

#[test]
fn account_gas_limits_orders_verification_high_and_call_low() {
    let mut op = minimal();
    op.verification_gas_limit = 0x1111_1111_1111_1111_1111_1111_1111_1111;
    op.call_gas_limit = 0x2222_2222_2222_2222_2222_2222_2222_2222;
    assert_eq!(
        op.account_gas_limits(),
        b256!("0x1111111111111111111111111111111122222222222222222222222222222222")
    );

    // One on opposite sides: a packer that swapped the halves would return the other word.
    op.verification_gas_limit = 1;
    op.call_gas_limit = 0;
    let high_one = op.account_gas_limits();
    assert_eq!(
        high_one,
        b256!("0x0000000000000000000000000000000100000000000000000000000000000000")
    );

    op.verification_gas_limit = 0;
    op.call_gas_limit = 1;
    let low_one = op.account_gas_limits();
    assert_eq!(
        low_one,
        b256!("0x0000000000000000000000000000000000000000000000000000000000000001")
    );
    assert_ne!(high_one, low_one);
}

#[test]
fn account_gas_limits_pins_zero_and_u128_max_to_their_slots() {
    let mut op = minimal();
    op.verification_gas_limit = 0;
    op.call_gas_limit = 0;
    assert_eq!(op.account_gas_limits(), B256::ZERO);

    op.verification_gas_limit = u128::MAX;
    op.call_gas_limit = u128::MAX;
    assert_eq!(
        op.account_gas_limits(),
        b256!("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
    );

    op.verification_gas_limit = u128::MAX;
    op.call_gas_limit = 0;
    assert_eq!(
        op.account_gas_limits(),
        b256!("0xffffffffffffffffffffffffffffffff00000000000000000000000000000000")
    );

    op.verification_gas_limit = 0;
    op.call_gas_limit = u128::MAX;
    assert_eq!(
        op.account_gas_limits(),
        b256!("0x00000000000000000000000000000000ffffffffffffffffffffffffffffffff")
    );
}

#[test]
fn gas_fees_orders_priority_fee_high_and_max_fee_low() {
    let mut op = minimal();
    op.max_priority_fee_per_gas = 0x1111_1111_1111_1111_1111_1111_1111_1111;
    op.max_fee_per_gas = 0x2222_2222_2222_2222_2222_2222_2222_2222;
    assert_eq!(
        op.gas_fees(),
        b256!("0x1111111111111111111111111111111122222222222222222222222222222222")
    );

    // One on opposite sides: a packer that swapped the halves would return the other word.
    op.max_priority_fee_per_gas = 1;
    op.max_fee_per_gas = 0;
    let priority_one = op.gas_fees();
    assert_eq!(
        priority_one,
        b256!("0x0000000000000000000000000000000100000000000000000000000000000000")
    );

    op.max_priority_fee_per_gas = 0;
    op.max_fee_per_gas = 1;
    let max_fee_one = op.gas_fees();
    assert_eq!(
        max_fee_one,
        b256!("0x0000000000000000000000000000000000000000000000000000000000000001")
    );
    assert_ne!(priority_one, max_fee_one);
}

#[test]
fn gas_fees_pins_zero_and_u128_max_to_their_slots() {
    let mut op = minimal();
    op.max_priority_fee_per_gas = 0;
    op.max_fee_per_gas = 0;
    assert_eq!(op.gas_fees(), B256::ZERO);

    op.max_priority_fee_per_gas = u128::MAX;
    op.max_fee_per_gas = u128::MAX;
    assert_eq!(
        op.gas_fees(),
        b256!("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
    );

    op.max_fee_per_gas = 0;
    assert_eq!(
        op.gas_fees(),
        b256!("0xffffffffffffffffffffffffffffffff00000000000000000000000000000000")
    );

    op.max_priority_fee_per_gas = 0;
    op.max_fee_per_gas = u128::MAX;
    assert_eq!(
        op.gas_fees(),
        b256!("0x00000000000000000000000000000000ffffffffffffffffffffffffffffffff")
    );
}

#[test]
fn paymaster_and_data_with_zero_limits_is_exactly_fifty_two_bytes() {
    let mut op = minimal();
    assert!(op.paymaster_and_data().is_empty());

    let address = Address::repeat_byte(0x44);
    op.paymaster = Some(Paymaster {
        address,
        verification_gas_limit: 0,
        post_op_gas_limit: 0,
        data: Bytes::new(),
    });
    let packed = op.paymaster_and_data();
    assert_eq!(packed.len(), 52);
    assert_eq!(
        packed,
        Bytes::from(hex!(
            "4444444444444444444444444444444444444444"
            "00000000000000000000000000000000"
            "00000000000000000000000000000000"
        ))
    );
    assert_eq!(&packed[..20], address.as_slice());
    assert_eq!(&packed[20..], [0u8; 32].as_slice());
}

#[test]
fn paymaster_and_data_packs_u128_max_limits_and_long_data_after_them() {
    let mut op = minimal();
    let address = Address::repeat_byte(0x44);
    op.paymaster = Some(Paymaster {
        address,
        verification_gas_limit: u128::MAX,
        post_op_gas_limit: u128::MAX,
        data: Bytes::new(),
    });
    assert_eq!(
        op.paymaster_and_data(),
        Bytes::from(hex!(
            "4444444444444444444444444444444444444444"
            "ffffffffffffffffffffffffffffffff"
            "ffffffffffffffffffffffffffffffff"
        ))
    );

    // 40 bytes: longer than a bytes32 slot, and ending in zeros so truncation would show.
    let data: Bytes = [vec![0x5au8; 36], vec![0u8; 4]].concat().into();
    let paymaster = op.paymaster.as_mut().unwrap();
    paymaster.verification_gas_limit = 1;
    paymaster.post_op_gas_limit = 2;
    paymaster.data = data.clone();
    let packed = op.paymaster_and_data();
    assert_eq!(packed.len(), 52 + 40);
    assert_eq!(&packed[..20], address.as_slice());
    assert_eq!(&packed[20..36], 1u128.to_be_bytes().as_slice());
    assert_eq!(&packed[36..52], 2u128.to_be_bytes().as_slice());
    assert_eq!(&packed[52..], &data[..]);
}

#[test]
fn paymaster_and_data_changes_with_any_component() {
    let mut op = minimal();
    op.paymaster = Some(Paymaster {
        address: Address::repeat_byte(0x44),
        verification_gas_limit: 0x1111_1111_1111_1111_1111_1111_1111_1111,
        post_op_gas_limit: 0x2222_2222_2222_2222_2222_2222_2222_2222,
        data: bytes!("deadbeef"),
    });
    let packed = op.paymaster_and_data();

    let mutations: [fn(&mut Paymaster); 4] = [
        |p| p.address = Address::repeat_byte(0x45),
        |p| p.verification_gas_limit += 1,
        |p| p.post_op_gas_limit += 1,
        |p| p.data = bytes!("deadbeee"),
    ];
    for (i, mutate) in mutations.into_iter().enumerate() {
        let mut changed = op.clone();
        mutate(changed.paymaster.as_mut().unwrap());
        let got = changed.paymaster_and_data();
        assert_ne!(got, packed, "mutation {i}");
        assert_eq!(got.len(), packed.len(), "mutation {i}");
    }

    // The verification limit owns bytes 20..36 and must not disturb the address or data.
    let mut verification_changed = op.clone();
    verification_changed
        .paymaster
        .as_mut()
        .unwrap()
        .verification_gas_limit = u128::MAX;
    let got = verification_changed.paymaster_and_data();
    assert_eq!(&got[20..36], u128::MAX.to_be_bytes().as_slice());
    assert_eq!(&got[..20], &packed[..20]);
    assert_eq!(&got[36..], &packed[36..]);
}
