//! State-machine tests for adding an account back from a security key.
//!
//! Finding and listing are a small machine of their own: the form asks the key for its
//! credentials, the result either offers accounts or returns to the form, and a result for
//! any other stage is stale. Rendering is covered by the parent module's tests.

#![allow(unused_must_use)]

use super::*;
use alloy::primitives::{bytes, uint};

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

/// A scan result for a key that is never really opened.
fn found(label: &str, retries: u32) -> Found {
    Found {
        device: Device::fake(label),
        retries: Some(retries),
    }
}

/// A screen with nothing scanned yet.
fn screen() -> ConnectSecurityKeyScreen {
    ConnectSecurityKeyScreen {
        stage: Stage::Looking,
        scanning: true,
        network: None,
        checks: None,
    }
}

/// A screen at the form with `pin` typed and eight attempts reported by the key.
fn at_form(pin: &str) -> ConnectSecurityKeyScreen {
    let mut s = screen();
    s.update(Message::Scanned(vec![found("YubiKey OTP+FIDO+CCID", 8)]));
    s.update(Message::PinInput(pin.into()));
    s
}

/// The form carried by every stage that still has one open.
fn form_of(s: &ConnectSecurityKeyScreen) -> &Form {
    match &s.stage {
        Stage::Form(form)
        | Stage::Creating(form)
        | Stage::Finding(form)
        | Stage::Proving { form, .. }
        | Stage::ProofFailed { form, .. }
        | Stage::Choosing { form, .. } => form,
        other => panic!("no form at {}", other.name()),
    }
}

/// A failed key step that reports the attempts left.
fn failure(message: &str, retries: u32) -> Failure {
    Failure {
        message: message.into(),
        retries: Some(retries),
    }
}

/// A credential as the key lists it.
fn stored(name: &str, key: WebAuthnKey) -> StoredCredential {
    StoredCredential {
        key,
        name: name.into(),
    }
}

/// The Escape key.
fn escape() -> Message {
    Message::KeyboardEvent(keyboard::Event::KeyPressed {
        key: keyboard::Key::Named(keyboard::key::Named::Escape),
        modified_key: keyboard::Key::Named(keyboard::key::Named::Escape),
        physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Escape),
        location: keyboard::Location::Standard,
        modifiers: keyboard::Modifiers::default(),
        text: None,
        repeat: false,
    })
}

#[test]
fn find_existing_without_a_pin_asks_for_it_and_stays_on_the_form() {
    let mut s = at_form("");
    let (_, outcome) = s.update(Message::FindExisting);
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Form");
    let f = form_of(&s);
    assert_eq!(
        f.error.as_deref(),
        Some("enter the key's PIN to look for accounts on it")
    );
    assert_eq!(f.pin.as_str(), "");
    assert_eq!(f.retries, Some(8));

    // Typing clears the complaint; it does not start the listing by itself.
    s.update(Message::PinInput("123456".into()));
    assert_eq!(s.stage.name(), "Form");
    assert_eq!(form_of(&s).error, None);
    assert_eq!(form_of(&s).pin.as_str(), "123456");
    assert_eq!(form_of(&s).implementation, Implementation::Kernel);
}

#[test]
fn find_existing_with_a_pin_clears_a_previous_error_and_starts_finding() {
    // A failed creation leaves the form with an error, a lower attempt count, and the choices
    // the user made. Asking for the key's accounts must keep all of that.
    let mut s = at_form("123456");
    s.update(Message::Choose(Implementation::Nexus));
    s.update(Message::Submit);
    s.update(Message::Created(Err(failure("wrong security key PIN", 7))));
    assert_eq!(s.stage.name(), "Form");
    assert_eq!(form_of(&s).error.as_deref(), Some("wrong security key PIN"));

    let (_, outcome) = s.update(Message::FindExisting);
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Finding");
    let f = form_of(&s);
    assert_eq!(f.error, None);
    assert_eq!(f.pin.as_str(), "123456");
    assert_eq!(f.device.label, "YubiKey OTP+FIDO+CCID");
    assert_eq!(f.implementation, Implementation::Nexus);
    assert_eq!(f.retries, Some(7));
}

#[test]
fn a_listing_with_accounts_moves_to_choosing_with_the_form_kept() {
    let mut s = at_form("123456");
    s.update(Message::Choose(Implementation::Nexus));
    let (_, outcome) = s.update(Message::FindExisting);
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Finding");

    let credentials = vec![
        stored("Kao (Kernel)", fork_key()),
        stored("Kao manual test", other_key()),
    ];
    let expected = candidates(credentials.clone());
    let (_, outcome) = s.update(Message::Listed(Ok(credentials)));
    assert!(outcome.is_none());
    let Stage::Choosing { form, found } = &s.stage else {
        panic!("not choosing: {}", s.stage.name());
    };
    // Same credentials: one named Kernel, one unnamed offered under both contracts.
    assert_eq!(found, &expected);
    assert_eq!(found.len(), 3);
    assert_eq!(form.pin.as_str(), "123456");
    assert_eq!(form.device.label, "YubiKey OTP+FIDO+CCID");
    assert_eq!(form.implementation, Implementation::Nexus);
    assert_eq!(form.retries, Some(8));
    assert_eq!(form.error, None);
}

#[test]
fn an_empty_listing_returns_to_the_form_and_keeps_the_pin() {
    let mut s = at_form("123456");
    s.update(Message::Choose(Implementation::Nexus));
    s.update(Message::FindExisting);
    assert_eq!(s.stage.name(), "Finding");

    let (_, outcome) = s.update(Message::Listed(Ok(Vec::new())));
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Form");
    let f = form_of(&s);
    assert_eq!(
        f.error.as_deref(),
        Some("no Kao accounts are stored on this key")
    );
    assert_eq!(f.pin.as_str(), "123456");
    assert_eq!(f.device.label, "YubiKey OTP+FIDO+CCID");
    assert_eq!(f.implementation, Implementation::Nexus);
    assert_eq!(f.retries, Some(8));
}

#[test]
fn a_failed_listing_uses_the_keys_attempt_count_or_keeps_the_forms() {
    // The key reporting attempts after the failure overrides what the form knew.
    let mut s = at_form("123456");
    s.update(Message::FindExisting);
    let (_, outcome) = s.update(Message::Listed(Err(failure("wrong security key PIN", 3))));
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Form");
    assert_eq!(form_of(&s).error.as_deref(), Some("wrong security key PIN"));
    assert_eq!(form_of(&s).retries, Some(3));
    assert_eq!(form_of(&s).pin.as_str(), "123456");

    // A failure that could not read the count leaves the form's own count alone.
    let mut s = at_form("123456");
    assert_eq!(form_of(&s).retries, Some(8));
    s.update(Message::FindExisting);
    s.update(Message::Listed(Err(Failure {
        message: "the security key request stopped unexpectedly".into(),
        retries: None,
    })));
    assert_eq!(s.stage.name(), "Form");
    assert_eq!(
        form_of(&s).error.as_deref(),
        Some("the security key request stopped unexpectedly")
    );
    assert_eq!(form_of(&s).retries, Some(8));
    assert_eq!(form_of(&s).pin.as_str(), "123456");
}

#[test]
fn a_listing_is_ignored_unless_the_stage_is_finding() {
    let listing = || Message::Listed(Ok(vec![stored("Kao (Kernel)", fork_key())]));

    // At the form, a listing must not pop open a Choosing screen.
    let mut s = at_form("123456");
    let (_, outcome) = s.update(listing());
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Form");
    assert_eq!(form_of(&s).pin.as_str(), "123456");
    assert_eq!(form_of(&s).error, None);
    assert_eq!(form_of(&s).retries, Some(8));

    // While the key is creating the credential.
    let mut s = at_form("123456");
    s.update(Message::Submit);
    assert_eq!(s.stage.name(), "Creating");
    let (_, outcome) = s.update(listing());
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Creating");
    assert_eq!(form_of(&s).pin.as_str(), "123456");
    assert_eq!(form_of(&s).error, None);

    // While the key is proving it.
    let mut s = at_form("123456");
    s.update(Message::Submit);
    s.update(Message::Created(Ok(fork_key())));
    assert_eq!(s.stage.name(), "Proving");
    let (_, outcome) = s.update(listing());
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Proving");
    assert_eq!(form_of(&s).pin.as_str(), "123456");
    assert_eq!(form_of(&s).error, None);

    // After the account is ready.
    let mut s = at_form("123456");
    s.update(Message::Submit);
    s.update(Message::Created(Ok(fork_key())));
    s.update(Message::Proved(Ok(())));
    s.update(Message::ConfirmBundler);
    assert_eq!(s.stage.name(), "Done");
    let before = match &s.stage {
        Stage::Done {
            address,
            implementation,
            restored,
            ..
        } => (*address, *implementation, *restored),
        other => panic!("not done: {}", other.name()),
    };
    let (_, outcome) = s.update(listing());
    assert!(outcome.is_none());
    let after = match &s.stage {
        Stage::Done {
            address,
            implementation,
            restored,
            ..
        } => (*address, *implementation, *restored),
        other => panic!("not done: {}", other.name()),
    };
    assert_eq!(before, after);
}

#[test]
fn find_existing_is_ignored_outside_the_form() {
    // Creating.
    let mut s = at_form("123456");
    s.update(Message::Submit);
    assert_eq!(s.stage.name(), "Creating");
    let (_, outcome) = s.update(Message::FindExisting);
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Creating");
    assert_eq!(form_of(&s).pin.as_str(), "123456");

    // Proving.
    let mut s = at_form("123456");
    s.update(Message::Submit);
    s.update(Message::Created(Ok(fork_key())));
    assert_eq!(s.stage.name(), "Proving");
    let (_, outcome) = s.update(Message::FindExisting);
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Proving");
    assert_eq!(form_of(&s).pin.as_str(), "123456");

    // ProofFailed, including its message.
    let mut s = at_form("123456");
    s.update(Message::Submit);
    s.update(Message::Created(Ok(fork_key())));
    s.update(Message::Proved(Err(failure("not touched in time", 8))));
    assert_eq!(s.stage.name(), "ProofFailed");
    let (_, outcome) = s.update(Message::FindExisting);
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "ProofFailed");
    let Stage::ProofFailed { form, message, .. } = &s.stage else {
        panic!("not proof failed: {}", s.stage.name());
    };
    assert_eq!(form.pin.as_str(), "123456");
    assert_eq!(message, "Not touched in time");

    // Done.
    let mut s = at_form("123456");
    s.update(Message::Submit);
    s.update(Message::Created(Ok(fork_key())));
    s.update(Message::Proved(Ok(())));
    s.update(Message::ConfirmBundler);
    assert_eq!(s.stage.name(), "Done");
    let (_, outcome) = s.update(Message::FindExisting);
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Done");

    // Choosing: clicking "add it back" again must not start a second listing.
    let mut s = at_form("123456");
    s.update(Message::FindExisting);
    s.update(Message::Listed(Ok(vec![stored(
        "Kao (Kernel)",
        fork_key(),
    )])));
    assert_eq!(s.stage.name(), "Choosing");
    let Stage::Choosing { found, .. } = &s.stage else {
        panic!("not choosing: {}", s.stage.name());
    };
    let accounts = found.to_vec();
    let (_, outcome) = s.update(Message::FindExisting);
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Choosing");
    let Stage::Choosing { form, found } = &s.stage else {
        panic!("not choosing: {}", s.stage.name());
    };
    assert_eq!(found, &accounts);
    assert_eq!(form.pin.as_str(), "123456");
    assert_eq!(form.error, None);
}

#[test]
fn a_stale_listing_cannot_revive_choosing_after_the_empty_key_return() {
    let mut s = at_form("123456");
    s.update(Message::FindExisting);
    s.update(Message::Listed(Ok(Vec::new())));
    assert_eq!(s.stage.name(), "Form");
    let error = form_of(&s).error.clone();
    assert!(error.is_some());

    let (_, outcome) = s.update(Message::Listed(Ok(vec![stored(
        "Kao (Kernel)",
        fork_key(),
    )])));
    assert!(outcome.is_none());
    assert_eq!(s.stage.name(), "Form");
    let f = form_of(&s);
    assert_eq!(f.error, error);
    assert_eq!(f.pin.as_str(), "123456");
    assert_eq!(f.retries, Some(8));

    // Really a form, not a hidden Choosing: from Choosing Escape returns to the form without
    // an outcome, whereas from here it leaves the screen.
    assert!(matches!(s.update(escape()).1, Some(Outcome::Back)));
    assert_eq!(s.stage.name(), "Form");
}
