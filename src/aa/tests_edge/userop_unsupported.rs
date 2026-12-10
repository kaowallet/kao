//! Edge cases for the two `UserOp::hash` refusals: an EIP-7702 `initCode` marker, which
//! EntryPoint v0.8+ reads as a delegated EOA, and a v0.9 paymaster-signature suffix.

use alloy::primitives::{Address, Bytes, address, bytes, keccak256};

use crate::aa::userop::tests::{full, minimal};
use crate::aa::userop::{Factory, Paymaster};
use crate::aa::{AaError, EntryPoint, UserOp};

/// The 20-byte marker EntryPoint v0.8+ looks for at the start of `initCode`: 0x7702 + zeroes.
const EIP7702_MARKER: Address = address!("0x7702000000000000000000000000000000000000");

/// The v0.9 paymaster-signature suffix is the first 8 bytes of `keccak256("PaymasterSignature")`.
fn paymaster_magic() -> [u8; 8] {
    keccak256("PaymasterSignature")[..8]
        .try_into()
        .expect("keccak256 output is 32 bytes")
}

fn deploying(address: Address, data: Bytes) -> UserOp {
    let mut op = minimal();
    op.factory = Some(Factory { address, data });
    op
}

fn sponsored(data: Bytes) -> UserOp {
    let mut op = minimal();
    op.paymaster = Some(Paymaster {
        address: Address::repeat_byte(0x44),
        verification_gas_limit: 0x1111,
        post_op_gas_limit: 0x2222,
        data,
    });
    op
}

/// Asserts the operation is hashed for `entry_point` rather than refused as unsupported.
fn assert_hashed(op: &UserOp, entry_point: EntryPoint) {
    if let Err(err) = op.hash(entry_point, 1) {
        panic!("{entry_point:?}: expected Ok, got {err:?}");
    }
}

/// Asserts the refusal is `Unsupported` and returns its Display text.
fn unsupported_message(op: &UserOp, entry_point: EntryPoint) -> String {
    match op.hash(entry_point, 1) {
        Err(err @ AaError::Unsupported(_)) => err.to_string(),
        Err(other) => panic!("{entry_point:?}: expected Unsupported, got {other:?}"),
        Ok(hash) => panic!("{entry_point:?}: expected Unsupported, got Ok({hash:?})"),
    }
}

fn assert_unsupported(op: &UserOp, entry_point: EntryPoint, needle: &str) {
    let message = unsupported_message(op, entry_point);
    assert!(
        message.contains(needle),
        "{entry_point:?}: expected {needle:?} in {message:?}"
    );
}

#[test]
fn eip7702_marker_factory_is_hashed_on_v07_but_refused_by_v08_and_v09() {
    for data in [Bytes::new(), bytes!("00"), bytes!("deadbeef")] {
        let op = deploying(EIP7702_MARKER, data);
        assert_hashed(&op, EntryPoint::V07);
        for entry_point in [EntryPoint::V08, EntryPoint::V09] {
            assert_unsupported(&op, entry_point, "EIP-7702");
        }
    }
}

#[test]
fn eip7702_marker_near_misses_are_hashed_on_v08() {
    let mut wrong_first = EIP7702_MARKER.0;
    wrong_first[0] = 0x76;
    let mut wrong_second = EIP7702_MARKER.0;
    wrong_second[1] = 0x03;
    let mut shifted = [0u8; 20];
    shifted[1] = 0x77;
    shifted[2] = 0x02;

    let cases = [
        (
            "first marker byte 0x76",
            Address::from_slice(wrong_first.as_slice()),
        ),
        (
            "second marker byte 0x03",
            Address::from_slice(wrong_second.as_slice()),
        ),
        ("marker shifted one byte later", Address::new(shifted)),
        ("zero address", Address::ZERO),
        ("all-ff address", Address::repeat_byte(0xff)),
    ];
    for (label, factory_address) in cases {
        let op = deploying(factory_address, Bytes::new());
        if let Err(err) = op.hash(EntryPoint::V08, 1) {
            panic!("{label}: expected Ok, got {err:?}");
        }
    }
}

#[test]
fn marker_bytes_in_factory_data_are_not_the_eip7702_guard() {
    let factory = Address::repeat_byte(0x33);
    let mut data = EIP7702_MARKER.as_slice().to_vec();
    data.push(0x01);
    let op = deploying(factory, Bytes::from(data));

    let mut expected = factory.as_slice().to_vec();
    expected.extend_from_slice(EIP7702_MARKER.as_slice());
    expected.push(0x01);
    assert_eq!(op.init_code(), Bytes::from(expected));

    for entry_point in [EntryPoint::V08, EntryPoint::V09] {
        assert_hashed(&op, entry_point);
    }
}

#[test]
fn marker_as_sender_or_paymaster_does_not_trigger_the_factory_guard() {
    let mut sender_is_marker = minimal();
    sender_is_marker.sender = EIP7702_MARKER;

    let mut paymaster_is_marker = full();
    paymaster_is_marker.paymaster.as_mut().unwrap().address = EIP7702_MARKER;

    let mut both = paymaster_is_marker.clone();
    both.sender = EIP7702_MARKER;

    for op in [sender_is_marker, paymaster_is_marker, both] {
        for entry_point in [EntryPoint::V08, EntryPoint::V09] {
            assert_hashed(&op, entry_point);
        }
    }
}

#[test]
fn paymaster_signature_suffix_is_refused_only_by_v09() {
    let magic = paymaster_magic();
    let mut short_prefix = vec![0xaa, 0xbb, 0xcc, 0xdd];
    short_prefix.extend_from_slice(&magic);
    let mut long_prefix = vec![0x5a; 100];
    long_prefix.extend_from_slice(&magic);

    let cases = [
        ("exactly the magic", magic.to_vec()),
        ("four bytes then the magic", short_prefix),
        ("100 bytes then the magic", long_prefix),
    ];
    for (label, data) in cases {
        let op = sponsored(Bytes::from(data));
        assert!(
            op.paymaster_and_data().ends_with(&magic),
            "{label}: fixture does not end in the magic"
        );
        assert_hashed(&op, EntryPoint::V07);
        assert_hashed(&op, EntryPoint::V08);
        assert_unsupported(&op, EntryPoint::V09, "paymaster signature");
    }
}

#[test]
fn paymaster_magic_that_is_not_the_final_suffix_is_hashed_on_v09() {
    let magic = paymaster_magic();
    let mut then_one_byte = magic.to_vec();
    then_one_byte.push(0x00);
    let mut in_the_middle = vec![0xaa];
    in_the_middle.extend_from_slice(&magic);
    in_the_middle.push(0xbb);
    let mut twice_then_one_byte = magic.to_vec();
    twice_then_one_byte.extend_from_slice(&magic);
    twice_then_one_byte.push(0x00);

    let cases = [
        ("magic then one byte", then_one_byte),
        ("magic in the middle", in_the_middle),
        ("magic twice then one byte", twice_then_one_byte),
    ];
    for (label, data) in cases {
        let op = sponsored(Bytes::from(data));
        assert!(
            !op.paymaster_and_data().ends_with(&magic),
            "{label}: fixture ends in the magic"
        );
        assert_hashed(&op, EntryPoint::V09);
    }
}

#[test]
fn paymaster_magic_in_call_data_or_factory_data_is_hashed_on_v09() {
    let magic = paymaster_magic();

    let mut in_call_data = sponsored(bytes!("0102"));
    in_call_data.call_data = Bytes::copy_from_slice(&magic);

    let mut in_factory_data = sponsored(bytes!("0102"));
    in_factory_data.factory = Some(Factory {
        address: Address::repeat_byte(0x33),
        data: Bytes::copy_from_slice(&magic),
    });

    for op in [in_call_data, in_factory_data] {
        assert_hashed(&op, EntryPoint::V09);
    }
}

#[test]
fn operations_without_a_paymaster_signature_are_hashed_on_v09() {
    for entry_point in EntryPoint::ALL {
        assert_hashed(&minimal(), entry_point);
    }

    // A paymaster with empty data ends in its post-op gas limit, not the magic.
    assert_hashed(&sponsored(Bytes::new()), EntryPoint::V09);

    // Seven of the eight magic bytes is not a suffix.
    let magic = paymaster_magic();
    assert_hashed(
        &sponsored(Bytes::copy_from_slice(&magic[..7])),
        EntryPoint::V09,
    );
}

#[test]
fn magic_split_across_the_paymaster_gas_field_and_data_is_refused_on_v09() {
    let magic = paymaster_magic();

    // The guard inspects the packed bytes, so the suffix's front half can be the low bytes of
    // postOpGasLimit and its back half the start of paymasterData.
    let mut gas = [0u8; 16];
    gas[12..].copy_from_slice(&magic[..4]);
    let mut split = sponsored(Bytes::copy_from_slice(&magic[4..]));
    split.paymaster.as_mut().unwrap().post_op_gas_limit = u128::from_be_bytes(gas);

    // With no paymaster data at all, the gas field alone supplies all eight bytes.
    let mut gas_only = sponsored(Bytes::new());
    let mut full_gas = [0u8; 16];
    full_gas[8..].copy_from_slice(&magic);
    gas_only.paymaster.as_mut().unwrap().post_op_gas_limit = u128::from_be_bytes(full_gas);

    for op in [split, gas_only] {
        assert!(op.paymaster_and_data().ends_with(&magic));
        assert_hashed(&op, EntryPoint::V07);
        assert_hashed(&op, EntryPoint::V08);
        assert_unsupported(&op, EntryPoint::V09, "paymaster signature");
    }
}

#[test]
fn both_refusals_at_once_report_the_eip7702_guard_first() {
    let magic = paymaster_magic();

    let mut op = full();
    op.factory = Some(Factory {
        address: EIP7702_MARKER,
        data: bytes!("01"),
    });
    op.paymaster.as_mut().unwrap().data = Bytes::copy_from_slice(&magic);

    let message = unsupported_message(&op, EntryPoint::V09);
    assert!(message.contains("EIP-7702"), "got {message:?}");
    assert!(
        !message.to_lowercase().contains("paymaster signature"),
        "the EIP-7702 guard runs first, got {message:?}"
    );

    // v0.8 has only the 7702 guard, so the same operation reports that one.
    assert_unsupported(&op, EntryPoint::V08, "EIP-7702");

    // v0.7 has neither guard and hashes the bytes as given.
    assert_hashed(&op, EntryPoint::V07);
}
