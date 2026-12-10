//! Edge-case tests: `getSenderAddress` calldata and revert decoding.
//!
//! `getSenderAddress(bytes)` is the one `EntryPoint` read answered through a revert:
//! `SenderAddressResult(address)`. Its only argument is dynamic, so the calldata is a fixed
//! header (selector, offset `0x20`, length) followed by the zero-padded initCode. Decoding is
//! the reverse: the leading selector must match and the single address word must be clean.

use alloy::primitives::{Address, Bytes, address, hex};

use crate::aa::AaError;
use crate::aa::entrypoint::{decode_sender_address, get_sender_address_call};

/// `SenderAddressResult(address)` as `cast sig` prints it.
const SENDER_ADDRESS_RESULT: [u8; 4] = hex!("6ca7b806");

/// The selector Solidity's `revert(string)` uses.
const ERROR_STRING: [u8; 4] = hex!("08c379a0");

/// A 32-byte big-endian ABI word for a small value (an offset or a length).
fn word(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn address_word(sender: Address) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(sender.as_slice());
    word
}

fn sender_address_revert(sender: Address) -> Vec<u8> {
    let mut data = SENDER_ADDRESS_RESULT.to_vec();
    data.extend_from_slice(&address_word(sender));
    data
}

/// A well-formed `Error(string)` revert. Decoding must never mine a result out of one.
fn error_string_revert(message: &[u8]) -> Vec<u8> {
    let padded = message.len().next_multiple_of(32);
    let mut data = Vec::with_capacity(68 + padded);
    data.extend_from_slice(&ERROR_STRING);
    data.extend_from_slice(&word(0x20));
    data.extend_from_slice(&word(message.len() as u64));
    data.extend_from_slice(message);
    data.resize(68 + padded, 0);
    data
}

/// The shared failure shape: `AaError::Decode`, whose `Display` is exactly its message.
fn decode_err(data: &[u8]) -> String {
    match decode_sender_address(data) {
        Err(AaError::Decode(message)) => {
            assert_eq!(AaError::Decode(message.clone()).to_string(), message);
            message
        }
        other => panic!("expected AaError::Decode, got {other:?}"),
    }
}

#[test]
fn sender_address_call_encodes_empty_init_code_as_a_header_only() {
    let call = get_sender_address_call(Bytes::new());
    assert_eq!(
        &call[..],
        &hex!(
            "9b249f69\
             0000000000000000000000000000000000000000000000000000000000000020\
             0000000000000000000000000000000000000000000000000000000000000000"
        )[..]
    );
    assert_eq!(call.len(), 68);
}

#[test]
fn sender_address_call_pads_a_one_byte_init_code_to_one_word() {
    let call = get_sender_address_call(Bytes::from_static(&[0xaa]));
    assert_eq!(
        &call[..],
        &hex!(
            "9b249f69\
             0000000000000000000000000000000000000000000000000000000000000020\
             0000000000000000000000000000000000000000000000000000000000000001\
             aa00000000000000000000000000000000000000000000000000000000000000"
        )[..]
    );
    assert_eq!(call.len(), 100);
}

#[test]
fn sender_address_call_spans_two_words_for_a_33_byte_init_code() {
    let mut init = vec![0x11u8; 32];
    init.push(0xcc);

    let call = get_sender_address_call(Bytes::from(init));
    assert_eq!(
        &call[..],
        &hex!(
            "9b249f69\
             0000000000000000000000000000000000000000000000000000000000000020\
             0000000000000000000000000000000000000000000000000000000000000021\
             1111111111111111111111111111111111111111111111111111111111111111\
             cc00000000000000000000000000000000000000000000000000000000000000"
        )[..]
    );
    assert_eq!(call.len(), 132);
}

#[test]
fn sender_address_call_length_is_header_plus_padded_init_code() {
    for len in [0usize, 1, 31, 32, 33, 64, 65] {
        let init = vec![0x5au8; len];
        let call = get_sender_address_call(Bytes::copy_from_slice(&init));
        let padded = len.next_multiple_of(32);

        assert_eq!(call.len(), 68 + padded, "initCode of {len} bytes");
        assert_eq!(&call[..4], &hex!("9b249f69")[..]);
        assert_eq!(&call[4..36], &word(0x20)[..]);
        assert_eq!(&call[36..68], &word(len as u64)[..]);
        assert_eq!(&call[68..68 + len], &init[..]);
        assert!(
            call[68 + len..].iter().all(|&b| b == 0),
            "padding of a {len}-byte initCode"
        );
    }
}

#[test]
fn sender_address_call_keeps_the_header_when_only_init_code_bytes_change() {
    let mut first = vec![0x11u8; 32];
    first.push(0xcc);
    let mut second = vec![0x22u8; 32];
    second.push(0xdd);
    let first = get_sender_address_call(Bytes::from(first));
    let second = get_sender_address_call(Bytes::from(second));

    // Same length: selector, offset and length stay put; only the data words move.
    assert_eq!(first.len(), second.len());
    assert_eq!(&first[..68], &second[..68]);
    assert_ne!(&first[68..100], &second[68..100]);
    assert_eq!(first[100], 0xcc);
    assert_eq!(second[100], 0xdd);
    assert_eq!(&first[101..], &second[101..]);
}

#[test]
fn sender_address_decodes_nonzero_address_words() {
    // The revert is self-contained: `decode_sender_address` never sees the initCode, so the
    // same word decodes the same whichever call provoked it.
    for sender in [
        address!("0x0000000000000000000000000000000000000001"),
        address!("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
        Address::repeat_byte(0xff),
    ] {
        let revert = sender_address_revert(sender);
        assert_eq!(revert.len(), 36);
        assert_eq!(decode_sender_address(&revert).unwrap(), sender);
    }
}

#[test]
fn sender_address_rejects_empty_selector_only_and_truncated_revert_data() {
    let mut truncated = SENDER_ADDRESS_RESULT.to_vec();
    truncated.extend_from_slice(&address_word(Address::repeat_byte(0x42))[..31]);
    assert_eq!(truncated.len(), 35);

    let cases: [&[u8]; 3] = [&[], &SENDER_ADDRESS_RESULT, &truncated];
    for data in cases {
        let message = decode_err(data);
        assert!(
            message.starts_with("getSenderAddress did not return an address: "),
            "unexpected message: {message}"
        );
    }
}

#[test]
fn sender_address_rejects_a_wrong_selector_even_with_a_valid_address_word() {
    let word = address_word(address!("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"));
    // One selector is unrelated; the other differs from the real one in its last byte.
    for selector in [hex!("deadbeef"), hex!("6ca7b807")] {
        let mut data = selector.to_vec();
        data.extend_from_slice(&word);

        let message = decode_err(&data);
        assert!(
            message.starts_with("getSenderAddress did not return an address: "),
            "unexpected message: {message}"
        );
    }
}

#[test]
fn sender_address_rejects_dirty_high_bytes_in_the_address_word() {
    // `address` ABI encoding requires the first 12 bytes of the word to be zero. Accepting a
    // dirty word would silently map two different encodings to the same 20-byte address.
    let mut dirty = [0xffu8; 32];
    dirty[12..].copy_from_slice(Address::repeat_byte(0x42).as_slice());
    let mut data = SENDER_ADDRESS_RESULT.to_vec();
    data.extend_from_slice(&dirty);

    let message = decode_err(&data);
    assert!(
        message.starts_with("getSenderAddress did not return an address: "),
        "unexpected message: {message}"
    );
}

#[test]
fn sender_address_never_mines_an_address_from_an_error_string_revert() {
    let embedded = sender_address_revert(Address::repeat_byte(0xaa));
    let data = error_string_revert(&embedded);

    // A valid `SenderAddressResult` payload really is present later in the data...
    assert_eq!(&data[36..68], &word(embedded.len() as u64)[..]);
    assert_eq!(&data[68..68 + embedded.len()], &embedded[..]);
    assert_eq!(&data[68..72], &SENDER_ADDRESS_RESULT[..]);

    // ...but the leading `Error(string)` selector decides, so it must not be mined.
    let message = decode_err(&data);
    assert!(
        message.starts_with("getSenderAddress did not return an address: "),
        "unexpected message: {message}"
    );
}

#[test]
fn sender_address_zero_reports_that_the_factory_failed() {
    let data = sender_address_revert(Address::ZERO);
    let message = decode_err(&data);
    assert_eq!(message, "the account factory failed to produce an address");
}
