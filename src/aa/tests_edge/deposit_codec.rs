//! Edge-case tests for the `balanceOf` calldata and return codec.
//!
//! The in-module test covers the selector and one decoded value. These pin the exact calldata
//! layout, the address alignment and zero padding, the 32-byte big-endian word boundaries,
//! short-return rejection, and a full encode/decode round trip. `deposit_call` takes only the
//! account, so a decoded balance can never influence the calldata.

use alloy::primitives::{Address, U256, address, hex};

use crate::aa::AaError;
use crate::aa::entrypoint::{decode_deposit, deposit_call};

/// The message `decode_deposit` gives for data that cannot be a single return word.
fn decode_error(ret: &[u8]) -> String {
    match decode_deposit(ret) {
        Err(AaError::Decode(message)) => message,
        other => panic!("expected a balanceOf decode error, got {other:?}"),
    }
}

#[test]
fn deposit_call_is_the_selector_and_one_right_aligned_word() {
    let call = deposit_call(Address::repeat_byte(0x22));

    assert_eq!(call.len(), 36);
    assert_eq!(&call[..4], &hex!("70a08231")[..]);
    assert_eq!(&call[4..16], &[0u8; 12][..]);
    assert_eq!(&call[16..], &[0x22; 20][..]);
}

#[test]
fn deposit_call_matches_full_calldata_for_fixed_addresses() {
    let cases: [(Address, [u8; 36]); 4] = [
        (
            Address::ZERO,
            hex!("70a082310000000000000000000000000000000000000000000000000000000000000000"),
        ),
        (
            Address::repeat_byte(0x11),
            hex!("70a082310000000000000000000000001111111111111111111111111111111111111111"),
        ),
        (
            address!("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"),
            hex!("70a08231000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045"),
        ),
        (
            Address::repeat_byte(0xff),
            hex!("70a08231000000000000000000000000ffffffffffffffffffffffffffffffffffffffff"),
        ),
    ];

    for (account, expected) in cases {
        assert_eq!(&deposit_call(account)[..], &expected[..], "{account}");
    }
}

#[test]
fn deposit_call_differs_only_in_the_address_word_and_repeats_exactly() {
    let first = Address::repeat_byte(0x11);
    let second = Address::repeat_byte(0x22);

    let first_call = deposit_call(first);
    let second_call = deposit_call(second);

    assert_eq!(first_call.len(), second_call.len());
    // Selector plus the 12 zero bytes that right-align an address in its word.
    assert_eq!(&first_call[..16], &second_call[..16]);
    assert_ne!(&first_call[16..], &second_call[16..]);
    assert_eq!(first_call, deposit_call(first));
    assert_eq!(second_call, deposit_call(second));
}

#[test]
fn decode_deposit_reads_boundary_words_exactly() {
    for value in [
        U256::ZERO,
        U256::from(1u8),
        U256::from(123_456u64),
        U256::from(u64::MAX),
        U256::MAX,
    ] {
        let ret = value.to_be_bytes::<32>();
        assert_eq!(decode_deposit(&ret).unwrap(), value);
    }
}

#[test]
fn decode_deposit_reads_a_distinctive_word_big_endian() {
    let word: [u8; 32] = hex!("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    let decoded = decode_deposit(&word).unwrap();

    assert_eq!(decoded, U256::from_be_slice(&word));
    assert_eq!(decoded.to_be_bytes::<32>(), word);
    // A byte-reversed decode would agree with the little-endian reading instead.
    assert_ne!(decoded, U256::from_le_slice(&word));
}

#[test]
fn decode_deposit_rejects_short_return_data() {
    // A balance read returns exactly one 32-byte word; a truncated word must not
    // decode as zero.
    for len in [0usize, 1, 31] {
        let ret = vec![0x2a; len];
        let message = decode_error(&ret);
        assert!(
            message.starts_with("balanceOf returned unexpected data"),
            "{len}-byte return: {message}"
        );
    }
}

#[test]
fn decode_deposit_reads_the_leading_word_when_extra_bytes_follow() {
    // alloy's generated `abi_decode_returns` uses the default non-strict decoder, so trailing
    // bytes are ignored rather than rejected. This checks the value is still the leading word
    // (not zero and not shifted); rejecting trailing bytes would need strict decoding here.
    let value = U256::from(0x0123_4567_89ab_cdefu64);
    let word = value.to_be_bytes::<32>();

    let mut one_extra = word.to_vec();
    one_extra.push(0xff);
    assert_eq!(decode_deposit(&one_extra).unwrap(), value);

    let mut a_whole_word_extra = word.to_vec();
    a_whole_word_extra.extend([0xff; 32]);
    assert_eq!(decode_deposit(&a_whole_word_extra).unwrap(), value);
}

#[test]
fn arbitrary_balances_round_trip_through_one_word() {
    let values = [
        U256::from(1u8) << 255,
        (U256::from(0xDEAD_BEEFu64) << 128) | U256::from(0xFEED_FACEu64),
        U256::MAX - U256::from(1u8),
    ];

    for value in values {
        let encoded = value.to_be_bytes::<32>();
        let decoded = decode_deposit(&encoded).unwrap();
        assert_eq!(decoded, value);
        assert_eq!(decoded.to_be_bytes::<32>(), encoded);
    }
}
