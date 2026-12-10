//! View and interaction tests for adding an account back from its key.
//!
//! The restoring flow takes one touch and must not look like the two-touch creation of a new
//! account, and its failure must say that nothing was added rather than that a credential was
//! made. These tests contrast those screens with their new-account counterparts.

use super::*;
use alloy::primitives::{address, bytes, uint};
use iced_test::simulator;

/// The key of the mainnet-fork runs in `crate::aa`.
fn fork_key() -> WebAuthnKey {
    WebAuthnKey {
        x: uint!(0x1a95ef719e7507b81bc314e69a400069e66af53c7e5f9088ad044848317926b0_U256),
        y: uint!(0xd45de53b172da38834ac9c8e0b60e5762559e552142549f237f4baea6c855908_U256),
        credential_id: bytes!("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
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
    press(
        &mut s,
        Message::Scanned(vec![found("YubiKey OTP+FIDO+CCID", 8)]),
    );
    press(&mut s, Message::PinInput(pin.into()));
    s
}

fn failure(message: &str, retries: u32) -> Failure {
    Failure {
        message: message.into(),
        retries: Some(retries),
    }
}

fn stored(name: &str, key: WebAuthnKey) -> StoredCredential {
    StoredCredential {
        name: name.into(),
        key,
    }
}

/// A screen that has listed `found` on the key.
fn at_choosing(found: Vec<StoredCredential>) -> ConnectSecurityKeyScreen {
    let mut s = at_form("123456");
    press(&mut s, Message::FindExisting);
    assert!(matches!(s.stage, Stage::Finding(_)));
    press(&mut s, Message::Listed(Ok(found)));
    s
}

fn press(s: &mut ConnectSecurityKeyScreen, message: Message) {
    let _ = s.update(message);
}

fn shows(s: &ConnectSecurityKeyScreen, text: &str) -> bool {
    simulator(s.view()).find(text).is_ok()
}

fn assert_shows(s: &ConnectSecurityKeyScreen, text: &str) {
    assert!(
        shows(s, text),
        "expected {text:?} on the {} screen",
        s.stage.name()
    );
}

fn assert_hides(s: &ConnectSecurityKeyScreen, text: &str) {
    assert!(
        !shows(s, text),
        "did not expect {text:?} on the {} screen",
        s.stage.name()
    );
}

#[test]
fn restoring_a_known_account_asks_for_one_touch_without_step_pills() {
    let mut s = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
    press(&mut s, Message::PickAccount(0));
    assert!(matches!(&s.stage, Stage::Proving { form, .. } if form.restoring));

    assert_shows(&s, "Touch your security key");
    assert_shows(
        &s,
        "Checking it still signs for this account before adding it back.",
    );
    assert_shows(&s, "…waiting for YubiKey OTP+FIDO+CCID");
    assert_hides(&s, "Create");
    assert_hides(&s, "Verify");
    assert_hides(&s, "Touch it once more");
}

#[test]
fn a_new_account_proving_still_counts_both_touches() {
    let mut s = at_form("123456");
    press(&mut s, Message::Submit);
    press(&mut s, Message::Created(Ok(fork_key())));
    assert!(matches!(&s.stage, Stage::Proving { form, .. } if !form.restoring));

    assert_shows(&s, "Touch it once more");
    assert_shows(&s, "Create");
    assert_shows(&s, "Verify");
    assert_shows(
        &s,
        "Checking the new credential can sign before you get an address.",
    );
    assert_hides(
        &s,
        "Checking it still signs for this account before adding it back.",
    );
}

#[test]
fn creating_the_credential_still_shows_the_first_step() {
    let mut s = at_form("123456");
    press(&mut s, Message::Submit);
    assert!(matches!(s.stage, Stage::Creating(_)));

    assert_shows(&s, "Create");
    assert_shows(&s, "Verify");
    assert_shows(&s, "Touch your security key");
    assert_shows(&s, "Creating the credential this account will be owned by.");
    assert_hides(&s, "Touch it once more");
}

#[test]
fn a_failed_restore_says_no_account_was_added() {
    let mut s = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
    press(&mut s, Message::PickAccount(0));
    press(
        &mut s,
        Message::Proved(Err(failure("the security key was not touched in time", 8))),
    );
    assert!(matches!(&s.stage, Stage::ProofFailed { form, .. } if form.restoring));

    assert_shows(&s, "No account was added.");
    assert_shows(&s, "The security key was not touched in time");
    assert_shows(&s, "Try again");
    assert_shows(&s, "Esc");
    assert_shows(&s, "to go back");
    assert_hides(
        &s,
        "The credential was created on the key, but no account was added.",
    );
}

#[test]
fn a_failed_new_account_says_the_credential_was_created() {
    let mut s = at_form("123456");
    press(&mut s, Message::Submit);
    press(&mut s, Message::Created(Ok(fork_key())));
    press(
        &mut s,
        Message::Proved(Err(failure("the security key was not touched in time", 8))),
    );
    assert!(matches!(&s.stage, Stage::ProofFailed { form, .. } if !form.restoring));

    assert_shows(
        &s,
        "The credential was created on the key, but no account was added.",
    );
    assert_hides(&s, "No account was added.");
    assert_shows(&s, "Try again");
}

#[test]
fn retrying_a_failed_restore_proves_again_and_finishes_restored() {
    let mut s = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
    press(&mut s, Message::PickAccount(0));
    press(
        &mut s,
        Message::Proved(Err(failure("the security key was not touched in time", 8))),
    );
    assert!(matches!(s.stage, Stage::ProofFailed { .. }));

    let messages = {
        let mut ui = simulator(s.view());
        ui.click("Try again").expect("Try again button");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        messages.iter().any(|m| matches!(m, Message::RetryProof)),
        "the button asks for another touch"
    );
    for message in messages {
        press(&mut s, message);
    }

    assert!(matches!(&s.stage, Stage::Proving { form, .. } if form.restoring));
    assert_shows(
        &s,
        "Checking it still signs for this account before adding it back.",
    );
    assert_hides(&s, "Create");
    assert_hides(&s, "Verify");

    press(&mut s, Message::Proved(Ok(())));
    press(&mut s, Message::ConfirmBundler);
    let Stage::Done {
        address, restored, ..
    } = &s.stage
    else {
        panic!("not done: {}", s.stage.name());
    };
    assert!(*restored);
    assert_eq!(
        *address,
        address!("0x5fD897f9C689885D3e21b812Dda1BcE23f41Ebf3")
    );
}
