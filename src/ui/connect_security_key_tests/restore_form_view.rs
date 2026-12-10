//! View and interaction tests for the security-key form and the add-back link
//! the latest commit put at the bottom of it.

#![allow(unused_must_use)]

use alloy::primitives::{bytes, uint};
use iced_test::simulator;

use super::*;

const ADD_BACK: &str = "Already made one on this key? Add it back";
const TWO_TOUCHES_HINT: &str = "Takes two touches and one credential slot on the key.";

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

/// The contract can't be changed once the account exists, so what Nexus can't do is said
/// while the choice is still open, and only for the contract it is true of.
#[test]
fn choosing_nexus_warns_that_it_cant_sign_messages() {
    let (warning, detail) = Implementation::Nexus
        .limitation()
        .expect("Nexus has a limitation to state");
    assert!(warning.contains("can't sign messages"));
    assert!(detail.contains("Transactions work"));
    assert!(CHOOSE_KERNEL_INSTEAD.contains("Kernel"));

    let mut s = at_form("123456");
    assert_eq!(form(&s).implementation, Implementation::Kernel);
    assert!(
        simulator(s.view()).find(warning).is_err(),
        "Kernel is the default and has nothing to warn about"
    );

    s.update(Message::Choose(Implementation::Nexus));
    assert!(
        simulator(s.view()).find(warning).is_ok(),
        "the warning shows as soon as Nexus is chosen"
    );
    assert!(simulator(s.view()).find(detail).is_ok());
    assert!(
        simulator(s.view()).find(CHOOSE_KERNEL_INSTEAD).is_ok(),
        "while it can still be chosen, the way out is named"
    );

    s.update(Message::Choose(Implementation::Kernel));
    assert!(simulator(s.view()).find(warning).is_err());
}

#[test]
fn the_add_back_link_is_on_the_form_and_emits_only_find_existing() {
    let mut s = at_form("123456");
    assert!(
        simulator(s.view()).find(ADD_BACK).is_ok(),
        "the form shows the exact add-back link text"
    );

    let messages = {
        let mut ui = simulator(s.view());
        ui.click(ADD_BACK).expect("add-back link");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        matches!(messages.as_slice(), [Message::FindExisting]),
        "one click, one message: {messages:?}"
    );
    assert!(
        !messages.iter().any(|m| matches!(m, Message::Submit)),
        "the link must not create an account"
    );

    for message in messages {
        s.update(message);
    }
    assert!(
        matches!(s.stage, Stage::Finding(_)),
        "a PIN is present, so the key is asked for its accounts"
    );
}

#[test]
fn add_back_without_a_pin_keeps_the_form_and_shows_the_rendered_pin_error() {
    let mut s = at_form("");
    let messages = {
        let mut ui = simulator(s.view());
        ui.click(ADD_BACK).expect("add-back link");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        matches!(messages.as_slice(), [Message::FindExisting]),
        "one click, one message: {messages:?}"
    );

    for message in messages {
        s.update(message);
    }
    assert!(matches!(s.stage, Stage::Form(_)));
    assert_eq!(
        form(&s).error.as_deref(),
        Some("enter the key's PIN to look for accounts on it")
    );

    let mut ui = simulator(s.view());
    assert!(
        ui.find("Enter the key's PIN to look for accounts on it")
            .is_ok(),
        "the form explains why nothing was listed"
    );
}

#[test]
fn the_add_back_link_does_not_submit_a_new_account() {
    let s = at_form("123456");
    let messages = {
        let mut ui = simulator(s.view());
        ui.click(ADD_BACK).expect("add-back link");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(messages.iter().any(|m| matches!(m, Message::FindExisting)));
    assert!(
        !messages.iter().any(|m| matches!(m, Message::Submit)),
        "add-back must not create a second credential"
    );

    // The create path is still there beside it.
    let mut ui = simulator(s.view());
    assert!(ui.find("Create account").is_ok());
}

#[test]
fn the_add_back_link_is_absent_from_stages_that_cannot_offer_it() {
    let mut creating = at_form("123456");
    creating.update(Message::Submit);

    let mut proving = at_form("123456");
    proving.update(Message::Submit);
    proving.update(Message::Created(Ok(fork_key())));

    let mut finding = at_form("123456");
    finding.update(Message::FindExisting);

    let mut choosing = at_form("123456");
    choosing.update(Message::FindExisting);
    choosing.update(Message::Listed(Ok(vec![stored(
        "Kao (Kernel)",
        fork_key(),
    )])));

    let mut done = at_form("123456");
    done.update(Message::Submit);
    done.update(Message::Created(Ok(fork_key())));
    done.update(Message::Proved(Ok(())));
    done.update(Message::ConfirmBundler);

    for (expected, s) in [
        ("Creating", creating),
        ("Proving", proving),
        ("Finding", finding),
        ("Choosing", choosing),
        ("Done", done),
    ] {
        assert_eq!(s.stage.name(), expected, "built the wrong stage");
        let mut ui = simulator(s.view());
        assert!(
            ui.find(ADD_BACK).is_err(),
            "{expected} must not offer the add-back link"
        );
    }
}

#[test]
fn a_failed_listing_is_sentence_cased_and_retyping_clears_it() {
    let mut s = at_form("123456");
    s.update(Message::FindExisting);
    s.update(Message::Listed(Err(failure("wrong security key PIN", 3))));
    assert!(matches!(s.stage, Stage::Form(_)));
    assert_eq!(form(&s).error.as_deref(), Some("wrong security key PIN"));
    assert_eq!(form(&s).retries, Some(3));

    {
        let mut ui = simulator(s.view());
        assert!(
            ui.find("Wrong security key PIN").is_ok(),
            "the failure is shown as a sentence"
        );
        assert!(
            ui.find("wrong security key PIN").is_err(),
            "the raw lower-case failure is not shown"
        );
        assert!(
            ui.find("3 PIN attempts left before the key locks").is_ok(),
            "the attempts the failure cost are still visible"
        );
    }

    let messages = {
        let mut ui = simulator(s.view());
        ui.click(iced::widget::Id::from(PIN_INPUT_ID))
            .expect("PIN input");
        ui.typewrite("654321");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(!messages.is_empty(), "typing produces PIN input messages");
    for message in messages {
        s.update(message);
    }
    assert_eq!(form(&s).error, None);
    assert_eq!(form(&s).retries, Some(3));

    let mut ui = simulator(s.view());
    assert!(
        ui.find("Wrong security key PIN").is_err(),
        "typing a new PIN clears the rendered error"
    );
    assert!(
        ui.find("3 PIN attempts left before the key locks").is_ok(),
        "the retries text survives the retype"
    );
}

#[test]
fn the_form_shows_the_two_touches_hint_beside_the_add_back_link() {
    let s = at_form("123456");
    let mut ui = simulator(s.view());
    assert!(ui.find(TWO_TOUCHES_HINT).is_ok());
    assert!(ui.find(ADD_BACK).is_ok());
    assert!(
        ui.find("Create account").is_ok(),
        "the new-account path and the add-back path sit together"
    );
}
