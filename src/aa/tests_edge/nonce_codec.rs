//! Edge-case tests: `getNonce` calldata and return decoding.
//!
//! `getNonce(address,uint192)` has two static words, so the whole call is 68 bytes with no
//! offsets. The return is one `uint256` word holding `key << 64 | sequence`; these tests pin
//! both directions at the boundaries of the two fields.

use alloy::primitives::aliases::U192;
use alloy::primitives::{Address, U256, address, hex};

use crate::aa::AaError;
use crate::aa::entrypoint::{decode_nonce, get_nonce_call};

/// `getNonce(address,uint192)` as `cast sig` prints it.
const SELECTOR: [u8; 4] = [0x35, 0x56, 0x7e, 0x1a];

/// The ABI word a real `EntryPoint` returns for `(key, sequence)`.
fn nonce_word(key: U192, sequence: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[..24].copy_from_slice(&key.to_be_bytes::<24>());
    word[24..].copy_from_slice(&sequence.to_be_bytes());
    word
}

#[test]
fn nonce_call_matches_the_exact_hex_for_a_small_key() {
    let call = get_nonce_call(Address::repeat_byte(0x11), U192::from(7u8));
    assert_eq!(
        &call[..],
        &hex!(
            "35567e1a\
             000000000000000000000000\
             1111111111111111111111111111111111111111\
             0000000000000000\
             000000000000000000000000000000000000000000000007"
        )[..]
    );
}

#[test]
fn nonce_call_max_key_puts_ff_in_the_24_key_bytes() {
    let sender = address!("0xd8da6bf26964af9d7eed9e03e53415d37aa96045");
    let call = get_nonce_call(sender, U192::MAX);
    assert_eq!(
        &call[..],
        &hex!(
            "35567e1a\
             000000000000000000000000\
             d8da6bf26964af9d7eed9e03e53415d37aa96045\
             0000000000000000\
             ffffffffffffffffffffffffffffffffffffffffffffffff"
        )[..]
    );
}

#[test]
fn nonce_call_boundary_keys_are_right_aligned_in_the_key_word() {
    let sender = Address::repeat_byte(0x22);
    for key in [
        U192::ZERO,
        U192::from(1u8),
        U192::from(1u8) << 191,
        U192::MAX,
    ] {
        let call = get_nonce_call(sender, key);
        assert_eq!(call.len(), 68);
        assert_eq!(&call[..4], &SELECTOR[..]);
        // The sender's 20 bytes are the low bytes of the first word.
        assert_eq!(&call[4..16], &[0u8; 12][..]);
        assert_eq!(&call[16..36], sender.as_slice());
        // The key's word starts at byte 36; the 192-bit value is right-aligned, so its eight
        // leading bytes are zero padding, not an ABI offset.
        assert_eq!(&call[36..44], &[0u8; 8][..]);
        assert_eq!(&call[44..68], &key.to_be_bytes::<24>()[..]);
    }
}

#[test]
fn nonce_call_handles_zero_ff_and_a_real_sender() {
    let key = U192::from(7u8);
    for sender in [
        Address::ZERO,
        Address::repeat_byte(0xff),
        address!("0xd8da6bf26964af9d7eed9e03e53415d37aa96045"),
    ] {
        let call = get_nonce_call(sender, key);
        assert_eq!(call.len(), 68);
        assert_eq!(&call[..4], &SELECTOR[..]);
        assert_eq!(&call[4..16], &[0u8; 12][..]);
        assert_eq!(&call[16..36], sender.as_slice());
        assert_eq!(&call[36..44], &[0u8; 8][..]);
        assert_eq!(&call[44..68], &key.to_be_bytes::<24>()[..]);
    }
}

#[test]
fn nonce_call_sender_changes_only_the_sender_region() {
    let key = U192::from(7u8);
    let zero = get_nonce_call(Address::ZERO, key);
    let ff = get_nonce_call(Address::repeat_byte(0xff), key);

    assert_eq!(zero.len(), ff.len());
    assert_eq!(&zero[..16], &ff[..16]);
    assert_eq!(&zero[36..], &ff[36..]);
    assert_ne!(&zero[16..36], &ff[16..36]);
}

#[test]
fn nonce_call_key_changes_only_the_key_region() {
    let sender = Address::repeat_byte(0x22);
    let zero = get_nonce_call(sender, U192::ZERO);
    let max = get_nonce_call(sender, U192::MAX);

    assert_eq!(&zero[..36], &max[..36]);
    assert_ne!(&zero[36..], &max[36..]);
    assert_eq!(&zero[36..68], &[0u8; 32][..]);
    assert_eq!(&max[36..44], &[0u8; 8][..]);
    assert_eq!(&max[44..68], &[0xffu8; 24][..]);
}

#[test]
fn nonce_decode_returns_exact_words_unchanged() {
    let cases = [
        (U256::ZERO, U256::ZERO.to_be_bytes::<32>()),
        (U256::from(1u8), U256::from(1u8).to_be_bytes::<32>()),
        (
            U256::from(u64::MAX),
            U256::from(u64::MAX).to_be_bytes::<32>(),
        ),
        (
            (U256::from(7u8) << 64) | U256::from(5u64),
            nonce_word(U192::from(7u8), 5),
        ),
        (U256::MAX, U256::MAX.to_be_bytes::<32>()),
    ];
    for (expected, word) in cases {
        assert_eq!(decode_nonce(&word).unwrap(), expected);
    }
}

#[test]
fn nonce_decode_composes_the_key_and_sequence_fields() {
    // `key << 64 | sequence`: the key is the high 192 bits, the sequence the low 64.
    let cases = [
        (U192::ZERO, 0u64, U256::ZERO),
        (U192::ZERO, u64::MAX, U256::from(u64::MAX)),
        (
            U192::from(7u8),
            5,
            (U256::from(7u8) << 64) | U256::from(5u64),
        ),
        (
            U192::from(1u8) << 191,
            3,
            (U256::from(1u8) << 255) | U256::from(3u64),
        ),
        (U192::MAX, u64::MAX, U256::MAX),
    ];
    for (key, sequence, expected) in cases {
        assert_eq!(decode_nonce(&nonce_word(key, sequence)).unwrap(), expected);
    }
}

#[test]
fn nonce_decode_rejects_short_words_with_a_decode_error() {
    let inputs: [&[u8]; 4] = [&[], &[0u8], &[1u8, 2, 3], &[0u8; 31]];
    for input in inputs {
        match decode_nonce(input) {
            Err(AaError::Decode(message)) => assert!(
                message.starts_with("getNonce returned unexpected data"),
                "unexpected decode message: {message}"
            ),
            other => {
                let len = input.len();
                panic!("expected Decode for {len} bytes, got {other:?}");
            }
        }
    }
}
