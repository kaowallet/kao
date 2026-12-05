//! Tests for `candidates` and `credential_name`: which account contracts the add-back flow
//! offers for the names stored beside the credentials on a security key.
//!
//! This module is a sibling of `mod tests` (it is included with `#[path]` at the bottom of the
//! parent module), so `use super::*` reaches the screen's private items but not the helpers
//! inside `mod tests`. The few helpers needed here are copied from there.

use super::*;

use alloy::primitives::{address, bytes, uint};

/// The key of the mainnet-fork runs in `crate::aa`.
fn fork_key() -> WebAuthnKey {
    WebAuthnKey {
        x: uint!(0x1a95ef719e7507b81bc314e69a400069e66af53c7e5f9088ad044848317926b0_U256),
        y: uint!(0xd45de53b172da38834ac9c8e0b60e5762559e552142549f237f4baea6c855908_U256),
        credential_id: bytes!("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
    }
}

/// A second key, so two credentials don't collide on one address.
fn other_key() -> WebAuthnKey {
    WebAuthnKey {
        credential_id: bytes!("aabbccddeeff00112233445566778899"),
        ..fork_key()
    }
}

/// A key with coordinates distinct from [`fork_key`], so a candidate's x and y can be traced
/// back to the credential it came from rather than to whichever key was cloned last.
fn third_key() -> WebAuthnKey {
    WebAuthnKey {
        x: uint!(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296_U256),
        y: uint!(0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5_U256),
        credential_id: bytes!("00112233445566778899aabbccddeeff"),
    }
}

fn stored(name: &str, key: WebAuthnKey) -> StoredCredential {
    StoredCredential {
        key,
        name: name.into(),
    }
}

/// The address the production derivation gives `implementation` for `key` at index 0: what a
/// candidate must match, computed independently of `candidates`.
fn oracle_address(implementation: Implementation, key: &WebAuthnKey) -> Address {
    let account = wallet::security_key_account(implementation, 0, key.clone()).expect("account");
    wallet::account_address(&account).expect("address")
}

/// A name is written from the implementation's short label and read back to it: the exact
/// string stored at creation is exactly what listing offers, for every contract.
#[test]
fn credential_names_round_trip_to_exactly_one_candidate_each() {
    assert_eq!(credential_name(Implementation::Kernel), "Kao (Kernel)");
    assert_eq!(credential_name(Implementation::Nexus), "Kao (Nexus)");

    let key = fork_key();
    for implementation in Implementation::ALL {
        let name = credential_name(implementation);
        assert_eq!(name, format!("Kao ({})", implementation.short_label()));
        assert_ne!(
            name,
            format!("Kao ({})", implementation.label()),
            "the long label must not be written, or listing would not recognize it"
        );

        let found = candidates(vec![stored(&name, key.clone())]);
        assert_eq!(found.len(), 1, "{name:?} should offer one account");
        assert_eq!(found[0].implementation, implementation, "{name:?}");
        assert_eq!(
            found[0].address,
            oracle_address(implementation, &key),
            "{name:?}"
        );
    }
}

/// Only the exact stored name is recognized. Anything else, including a different case, a
/// trailing or leading space, or the long label, says nothing about the contract and so both
/// are offered, in `Implementation::ALL` order.
#[test]
fn only_the_exact_stored_name_is_recognized() {
    let key = fork_key();
    for name in [
        "Kao manual test",
        "kao (Kernel)",
        "KAO (KERNEL)",
        "Kao (Kernel) ",
        " Kao (Kernel)",
        "Kao (ZeroDev Kernel v3.3)",
        "",
    ] {
        let found = candidates(vec![stored(name, key.clone())]);
        let offered: Vec<_> = found.iter().map(|c| c.implementation).collect();
        assert_eq!(
            offered,
            Implementation::ALL,
            "{name:?} should offer both contracts in order"
        );
        for candidate in &found {
            assert_eq!(candidate.key, key, "{name:?}");
            assert_eq!(
                candidate.address,
                oracle_address(candidate.implementation, &key),
                "{name:?}"
            );
        }
        assert_ne!(
            found[0].address, found[1].address,
            "{name:?}: the contracts derive different addresses"
        );
    }
}

/// A named credential offers only its contract, at the address derived from its key, including
/// the known fork addresses other account tests rely on.
#[test]
fn a_named_credential_offers_only_its_contract_at_the_derived_address() {
    let cases = [
        (
            Implementation::Kernel,
            "Kao (Kernel)",
            address!("0x5fD897f9C689885D3e21b812Dda1BcE23f41Ebf3"),
        ),
        (
            Implementation::Nexus,
            "Kao (Nexus)",
            address!("0xD85cd3198598ddaADD34d3c78F0D18a7C3B072C2"),
        ),
    ];
    let key = fork_key();
    for (implementation, name, known) in cases {
        let found = candidates(vec![stored(name, key.clone())]);
        assert_eq!(found.len(), 1, "{name:?} should offer one account");
        assert_eq!(found[0].implementation, implementation, "{name:?}");
        assert_eq!(found[0].address, known, "{name:?}: known fork address");
        assert_eq!(
            found[0].address,
            oracle_address(implementation, &key),
            "{name:?}: oracle address"
        );
    }
}

/// Credentials are offered in the order the key listed them, each expanded in place: a named
/// one to one candidate, an unrecognized one to two. Every candidate carries a full clone of
/// the key of its own credential, because that key is what the key is later asked to sign with.
#[test]
fn credentials_keep_their_order_and_carry_their_own_key() {
    let credentials = vec![
        stored("Kao (Kernel)", fork_key()),
        stored("Kao manual test", third_key()),
        stored("Kao (Nexus)", other_key()),
    ];
    let found = candidates(credentials.clone());

    let expected = [
        (Implementation::Kernel, 0usize),
        (Implementation::Kernel, 1),
        (Implementation::Nexus, 1),
        (Implementation::Nexus, 2),
    ];
    assert_eq!(found.len(), expected.len(), "1 + 2 + 1 candidates");
    for (candidate, (implementation, source)) in found.iter().zip(expected) {
        assert_eq!(candidate.implementation, implementation);
        let key = &credentials[source].key;
        assert_eq!(candidate.key, *key, "the whole key is cloned");
        assert_eq!(candidate.key.x, key.x);
        assert_eq!(candidate.key.y, key.y);
        assert_eq!(candidate.key.credential_id, key.credential_id);
        assert_eq!(
            candidate.address,
            oracle_address(implementation, key),
            "address for credential {source}"
        );
    }
    // The two credentials on different keys must not be confused, even for one contract.
    assert_eq!(found[0].key, fork_key());
    assert_eq!(found[1].key, third_key());
    assert_eq!(found[2].key, third_key());
    assert_eq!(found[3].key, other_key());
}

/// Nothing on the key means nothing to offer.
#[test]
fn no_credentials_offer_no_candidates() {
    assert!(candidates(Vec::new()).is_empty());
}
