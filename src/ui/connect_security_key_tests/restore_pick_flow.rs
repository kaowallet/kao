//! Tests for adding a security-key account back: picking one of the accounts found on the key,
//! proving the key still signs for it, and handing over exactly that account.

// The screen's `update` returns tasks that only the iced runtime would run.
#![allow(unused_must_use)]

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

fn found(label: &str, retries: u32) -> Found {
    Found {
        device: Device::fake(label),
        retries: Some(retries),
    }
}

fn screen() -> ConnectSecurityKeyScreen {
    ConnectSecurityKeyScreen {
        stage: Stage::Looking,
        scanning: true,
        network: None,
        checks: None,
    }
}

/// A screen at the form with `pin` typed.
fn at_form(pin: &str) -> ConnectSecurityKeyScreen {
    let mut s = screen();
    s.update(Message::Scanned(vec![found("YubiKey OTP+FIDO+CCID", 8)]));
    s.update(Message::PinInput(pin.into()));
    s
}

fn form(s: &ConnectSecurityKeyScreen) -> &Form {
    match &s.stage {
        Stage::Form(form) => form,
        other => panic!("not at the form: {}", other.name()),
    }
}

/// The form wherever it is carried: on its own, or inside finding/choosing/proving.
fn any_form(s: &ConnectSecurityKeyScreen) -> &Form {
    match &s.stage {
        Stage::Form(form)
        | Stage::Creating(form)
        | Stage::Finding(form)
        | Stage::Choosing { form, .. }
        | Stage::Proving { form, .. }
        | Stage::ProofFailed { form, .. } => form,
        Stage::Looking | Stage::Picking(_) | Stage::Bundler { .. } | Stage::Done { .. } => {
            panic!("no form in stage {}", s.stage.name())
        }
    }
}

fn failure(message: &str, retries: u32) -> Failure {
    Failure {
        message: message.into(),
        retries: Some(retries),
    }
}

fn stored(name: &str, key: WebAuthnKey) -> StoredCredential {
    StoredCredential {
        key,
        name: name.into(),
    }
}

/// A screen that has listed `found` on the key.
fn at_choosing(found: Vec<StoredCredential>) -> ConnectSecurityKeyScreen {
    let mut s = at_form("123456");
    s.update(Message::FindExisting);
    assert!(matches!(s.stage, Stage::Finding(_)));
    s.update(Message::Listed(Ok(found)));
    assert!(
        matches!(s.stage, Stage::Choosing { .. }),
        "not choosing: {}",
        s.stage.name()
    );
    s
}

/// The candidates the screen is offering, in list order.
fn listed(s: &ConnectSecurityKeyScreen) -> Vec<Candidate> {
    match &s.stage {
        Stage::Choosing { found, .. } => found.clone(),
        other => panic!("not choosing: {}", other.name()),
    }
}

fn proving(s: &ConnectSecurityKeyScreen) -> (&Form, &WebAuthnKey) {
    match &s.stage {
        Stage::Proving { form, key } => (form, key),
        other => panic!("not proving: {}", other.name()),
    }
}

fn done(s: &ConnectSecurityKeyScreen) -> (Address, Implementation, bool) {
    match &s.stage {
        Stage::Done {
            address,
            implementation,
            restored,
            ..
        } => (*address, *implementation, *restored),
        other => panic!("not done: {}", other.name()),
    }
}

/// The descriptor `wallet` builds from `key` under `implementation`, as the oracle.
fn expected_account(implementation: Implementation, key: &WebAuthnKey) -> AccountDescriptor {
    wallet::security_key_account(implementation, 0, key.clone()).expect("known key derives")
}

/// Asserts `account` is exactly the security-key account `key` builds under `implementation`:
/// same contract, credential, public key, stored address and derived address. Returns its address.
fn assert_account(
    account: &AccountDescriptor,
    implementation: Implementation,
    key: &WebAuthnKey,
) -> Address {
    let expected = expected_account(implementation, key);
    let expected_address = wallet::account_address(&expected).expect("known key derives");
    let AccountDescriptor::SecurityKey {
        implementation: got_implementation,
        index,
        public_key_x,
        public_key_y,
        credential_id,
        address: stored_address,
        ..
    } = account
    else {
        panic!("not a security-key account: {account:?}");
    };
    let AccountDescriptor::SecurityKey {
        implementation: want_implementation,
        index: want_index,
        public_key_x: want_x,
        public_key_y: want_y,
        credential_id: want_credential_id,
        address: want_address,
        ..
    } = expected
    else {
        unreachable!("security_key_account builds a security key");
    };

    assert_eq!(*got_implementation, implementation);
    assert_eq!(*got_implementation, want_implementation);
    assert_eq!(*index, 0);
    assert_eq!(*index, want_index);
    assert_eq!(*public_key_x, key.x.to_be_bytes());
    assert_eq!(*public_key_x, want_x);
    assert_eq!(*public_key_y, key.y.to_be_bytes());
    assert_eq!(*public_key_y, want_y);
    assert_eq!(credential_id.as_slice(), key.credential_id.as_ref());
    assert_eq!(credential_id, &want_credential_id);

    let derived = wallet::account_address(account).expect("security key addresses derive");
    assert_eq!(derived, Address::from(*stored_address));
    assert_eq!(Address::from(*stored_address), Address::from(want_address));
    assert_eq!(expected_address, derived);
    assert!(
        wallet::security_key_account_of(account)
            .expect("a security-key descriptor")
            .is_ok(),
        "the key no longer derives the stored address"
    );
    derived
}

#[test]
fn picking_a_candidate_proves_with_its_key_and_marks_the_form_restoring() {
    let mut s = at_choosing(vec![
        stored("Kao (Kernel)", fork_key()),
        stored("Kao (Nexus)", other_key()),
    ]);
    let offered = listed(&s);
    assert_eq!(offered.len(), 2);
    let wanted = offered[1].clone();
    assert_eq!(wanted.implementation, Implementation::Nexus);
    assert_eq!(wanted.key, other_key());

    let (_, outcome) = s.update(Message::PickAccount(1));
    assert!(outcome.is_none(), "picking emits no outcome");

    let (form, key) = proving(&s);
    assert_eq!(form.implementation, wanted.implementation);
    assert!(form.restoring, "a picked account is being added back");
    assert_eq!(form.pin.as_str(), "123456", "the typed PIN is kept");
    assert_eq!(form.retries, Some(8), "the last known attempts are kept");
    assert_eq!(form.device.label, "YubiKey OTP+FIDO+CCID");
    assert_eq!(form.error, None);
    assert_eq!(key, &wanted.key, "the proof is for the picked credential");

    // Nothing can be handed over until the touch has proved the key signs for it.
    assert!(s.update(Message::Continue).1.is_none());
}

#[test]
fn an_out_of_range_pick_changes_nothing_and_a_later_pick_still_works() {
    let mut s = at_choosing(vec![
        stored("Kao (Kernel)", fork_key()),
        stored("Kao (Nexus)", other_key()),
    ]);
    let before = listed(&s);
    assert_eq!(any_form(&s).implementation, Implementation::Kernel);
    assert!(!any_form(&s).restoring);

    for i in [before.len(), usize::MAX] {
        let (_, outcome) = s.update(Message::PickAccount(i));
        assert!(outcome.is_none());
        assert_eq!(listed(&s), before, "the list is untouched");
        assert_eq!(any_form(&s).pin.as_str(), "123456");
        assert_eq!(any_form(&s).implementation, Implementation::Kernel);
        assert!(!any_form(&s).restoring);
    }

    // A valid pick after the misses still works.
    s.update(Message::PickAccount(0));
    let (form, key) = proving(&s);
    assert_eq!(form.implementation, Implementation::Kernel);
    assert!(form.restoring);
    assert_eq!(form.pin.as_str(), "123456");
    assert_eq!(key, &before[0].key);
}

#[test]
fn picking_outside_the_choosing_list_is_ignored() {
    // At the form: only listing accounts may move it.
    let mut s = at_form("123456");
    let (_, outcome) = s.update(Message::PickAccount(0));
    assert!(outcome.is_none());
    assert!(matches!(s.stage, Stage::Form(_)));
    assert_eq!(form(&s).pin.as_str(), "123456");
    assert_eq!(form(&s).implementation, Implementation::Kernel);
    assert!(!form(&s).restoring);

    // While the key is being listed.
    let mut s = at_form("123456");
    s.update(Message::FindExisting);
    assert!(matches!(s.stage, Stage::Finding(_)));
    let (_, outcome) = s.update(Message::PickAccount(0));
    assert!(outcome.is_none());
    assert!(matches!(s.stage, Stage::Finding(_)));
    assert_eq!(any_form(&s).pin.as_str(), "123456");
    assert!(!any_form(&s).restoring);

    // While a newly created account is being proved.
    let mut s = at_form("123456");
    s.update(Message::Submit);
    s.update(Message::Created(Ok(fork_key())));
    assert!(matches!(s.stage, Stage::Proving { .. }));
    let (_, outcome) = s.update(Message::PickAccount(0));
    assert!(outcome.is_none());
    let (form, key) = proving(&s);
    assert_eq!(key, &fork_key());
    assert!(
        !form.restoring,
        "a pick must not turn a creation into a restore"
    );
    assert_eq!(form.implementation, Implementation::Kernel);

    // Once the account is done.
    s.update(Message::Proved(Ok(())));
    s.update(Message::ConfirmBundler);
    let before = done(&s);
    let (_, outcome) = s.update(Message::PickAccount(0));
    assert!(outcome.is_none());
    assert_eq!(done(&s), before);
    assert!(matches!(s.stage, Stage::Done { .. }));
}

#[test]
fn a_picked_account_is_rebuilt_as_the_candidates_security_key_account() {
    let mut s = at_choosing(vec![stored("Kao (Nexus)", fork_key())]);
    let offered = listed(&s);
    assert_eq!(offered.len(), 1);
    let wanted = offered[0].clone();
    // The form starts on Kernel; the pick must override it with the candidate's contract.
    assert_eq!(any_form(&s).implementation, Implementation::Kernel);

    s.update(Message::PickAccount(0));
    assert_eq!(proving(&s).0.implementation, Implementation::Nexus);
    s.update(Message::Proved(Ok(())));
    s.update(Message::ConfirmBundler);

    let (address, implementation, restored) = done(&s);
    assert!(restored);
    assert_eq!(implementation, Implementation::Nexus);
    assert_eq!(address, wanted.address);
    assert_eq!(
        address,
        wallet::account_address(&expected_account(Implementation::Nexus, &wanted.key)).unwrap()
    );
    assert_ne!(
        address,
        wallet::account_address(&expected_account(Implementation::Kernel, &wanted.key)).unwrap(),
        "the Nexus account is not the form's default Kernel one"
    );

    let (_, outcome) = s.update(Message::Continue);
    let Some(Outcome::SetupComplete { account, .. }) = outcome else {
        panic!("expected the rebuilt account");
    };
    assert_eq!(
        assert_account(&account, Implementation::Nexus, &wanted.key),
        address
    );
}

#[test]
fn a_failed_proof_keeps_the_restore_intent_and_retry_reaches_the_same_account() {
    let mut s = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
    let wanted = listed(&s)[0].clone();
    s.update(Message::PickAccount(0));

    let (_, outcome) = s.update(Message::Proved(Err(failure("not touched in time", 4))));
    assert!(outcome.is_none());
    let Stage::ProofFailed { form, key, message } = &s.stage else {
        panic!("not proof failed: {}", s.stage.name());
    };
    assert!(form.restoring, "the account is still being added back");
    assert_eq!(form.retries, Some(4), "the failed attempt's count is shown");
    assert_eq!(form.pin.as_str(), "123456");
    assert_eq!(key, &wanted.key);
    assert_eq!(message, "Not touched in time");
    assert!(s.update(Message::Continue).1.is_none());

    // Retrying is still a restore, and only needs another touch.
    let (_, outcome) = s.update(Message::RetryProof);
    assert!(outcome.is_none());
    let (form, key) = proving(&s);
    assert!(form.restoring);
    assert_eq!(form.pin.as_str(), "123456");
    assert_eq!(key, &wanted.key);

    s.update(Message::Proved(Ok(())));
    s.update(Message::ConfirmBundler);
    let (address, implementation, restored) = done(&s);
    assert!(restored, "a retry that succeeds still adds back");
    assert_eq!(implementation, wanted.implementation);
    assert_eq!(address, wanted.address);
    let (_, outcome) = s.update(Message::Continue);
    let Some(Outcome::SetupComplete { account, .. }) = outcome else {
        panic!("expected the restored account");
    };
    assert_eq!(
        assert_account(&account, wanted.implementation, &wanted.key),
        address
    );
}

#[test]
fn an_unrecognized_stored_name_offered_under_nexus_restores_nexus_not_kernel() {
    // The key alone can't say which contract this credential was made for, so both are offered.
    let mut s = at_choosing(vec![stored("Kao manual test", fork_key())]);
    let offered = listed(&s);
    assert_eq!(offered.len(), 2);
    let index = offered
        .iter()
        .position(|c| c.implementation == Implementation::Nexus)
        .expect("Nexus is offered");
    let nexus = offered[index].clone();
    assert_eq!(
        nexus.address,
        address!("0xD85cd3198598ddaADD34d3c78F0D18a7C3B072C2")
    );
    // The form still says Kernel: only the pick can select the Nexus candidate.
    assert_eq!(any_form(&s).implementation, Implementation::Kernel);

    s.update(Message::PickAccount(index));
    assert_eq!(proving(&s).0.implementation, Implementation::Nexus);
    s.update(Message::Proved(Ok(())));
    s.update(Message::ConfirmBundler);

    let (address, implementation, restored) = done(&s);
    assert!(restored);
    assert_eq!(implementation, Implementation::Nexus);
    assert_eq!(address, nexus.address);

    let kernel = expected_account(Implementation::Kernel, &fork_key());
    assert_ne!(
        address,
        wallet::account_address(&kernel).unwrap(),
        "the Nexus address was used, not the form's default Kernel one"
    );

    let (_, outcome) = s.update(Message::Continue);
    let Some(Outcome::SetupComplete { account, .. }) = outcome else {
        panic!("expected the restored account");
    };
    assert_eq!(
        assert_account(&account, Implementation::Nexus, &fork_key()),
        nexus.address
    );
}

#[test]
fn two_candidates_on_one_key_restore_each_implementations_address() {
    let mut restored = Vec::new();
    for implementation in Implementation::ALL {
        let mut s = at_choosing(vec![stored("Kao manual test", fork_key())]);
        let offered = listed(&s);
        let index = offered
            .iter()
            .position(|c| c.implementation == implementation)
            .unwrap_or_else(|| panic!("{implementation:?} is offered"));
        let wanted = offered[index].clone();
        assert_eq!(
            wanted.key,
            fork_key(),
            "both candidates share the credential"
        );
        assert_eq!(wanted.address, {
            let account = expected_account(implementation, &fork_key());
            wallet::account_address(&account).unwrap()
        });

        s.update(Message::PickAccount(index));
        assert_eq!(proving(&s).0.implementation, implementation);
        s.update(Message::Proved(Ok(())));
        s.update(Message::ConfirmBundler);

        let (address, got_implementation, restored_flag) = done(&s);
        assert!(restored_flag);
        assert_eq!(got_implementation, implementation);
        assert_eq!(address, wanted.address);

        let (_, outcome) = s.update(Message::Continue);
        let Some(Outcome::SetupComplete { account, .. }) = outcome else {
            panic!("expected the restored {implementation:?} account");
        };
        assert_eq!(
            assert_account(&account, implementation, &fork_key()),
            address
        );
        restored.push(address);
    }
    assert_eq!(restored.len(), 2);
    assert_ne!(
        restored[0], restored[1],
        "the same key is a different address under each contract"
    );
}
