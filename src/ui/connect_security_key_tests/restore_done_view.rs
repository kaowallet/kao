//! The Done screen after adding an account back from a credential already on the key.
//!
//! The `restored` flag picks between two bodies of copy and must not leak into the other: a
//! restored account already exists on-chain, while a new one has never been deployed. These
//! tests render both, then drive the Continue/Enter handover.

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
    let _ = s.update(Message::Scanned(vec![found("YubiKey OTP+FIDO+CCID", 8)]));
    let _ = s.update(Message::PinInput(pin.into()));
    s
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
    let _ = s.update(Message::FindExisting);
    assert!(matches!(s.stage, Stage::Finding(_)));
    let _ = s.update(Message::Listed(Ok(found)));
    s
}

/// A screen on a Done for an account added back under `implementation`.
fn at_restored_done(implementation: Implementation) -> ConnectSecurityKeyScreen {
    let mut s = at_choosing(vec![stored(&credential_name(implementation), fork_key())]);
    let _ = s.update(Message::PickAccount(0));
    let (_, outcome) = s.update(Message::Proved(Ok(())));
    let _ = s.update(Message::ConfirmBundler);
    assert!(outcome.is_none(), "the proof only reaches Done");
    s
}

/// A screen on a Done for an account made new under `implementation`.
fn at_new_done(implementation: Implementation) -> ConnectSecurityKeyScreen {
    let mut s = at_form("123456");
    let _ = s.update(Message::Choose(implementation));
    let _ = s.update(Message::Submit);
    let _ = s.update(Message::Created(Ok(fork_key())));
    let (_, outcome) = s.update(Message::Proved(Ok(())));
    let _ = s.update(Message::ConfirmBundler);
    assert!(outcome.is_none(), "the proof only reaches Done");
    s
}

fn done_details(s: &ConnectSecurityKeyScreen) -> (Address, Implementation, bool) {
    let Stage::Done {
        address,
        implementation,
        restored,
        ..
    } = &s.stage
    else {
        panic!("not done: {}", s.stage.name());
    };
    (*address, *implementation, *restored)
}

fn press(key: keyboard::Key, code: keyboard::key::Code) -> Message {
    Message::KeyboardEvent(keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: keyboard::key::Physical::Code(code),
        location: keyboard::Location::Standard,
        modifiers: keyboard::Modifiers::default(),
        text: None,
        repeat: false,
    })
}

fn enter() -> Message {
    press(
        keyboard::Key::Named(keyboard::key::Named::Enter),
        keyboard::key::Code::Enter,
    )
}

fn escape() -> Message {
    press(
        keyboard::Key::Named(keyboard::key::Named::Escape),
        keyboard::key::Code::Escape,
    )
}

/// Feed the simulator's messages to the screen, returning the one outcome they produced.
fn apply(
    s: &mut ConnectSecurityKeyScreen,
    messages: impl IntoIterator<Item = Message>,
) -> Option<Outcome> {
    let mut outcome = None;
    for message in messages {
        let (_, next) = s.update(message);
        if next.is_some() {
            assert!(
                outcome.is_none(),
                "one interaction produced more than one outcome"
            );
            outcome = next;
        }
    }
    outcome
}

/// The address the fork key has under each implementation; the two differ.
fn expected_address(implementation: Implementation) -> Address {
    match implementation {
        Implementation::Kernel => {
            address!("0x5fD897f9C689885D3e21b812Dda1BcE23f41Ebf3")
        }
        Implementation::Nexus => {
            address!("0xD85cd3198598ddaADD34d3c78F0D18a7C3B072C2")
        }
    }
}

#[test]
fn restored_done_shows_the_added_back_copy_and_the_implementation() {
    for implementation in Implementation::ALL {
        let s = at_restored_done(implementation);
        let (address, shown_implementation, restored) = done_details(&s);
        assert!(restored, "adding back must mark the account restored");
        assert_eq!(shown_implementation, implementation);
        assert_eq!(address, expected_address(implementation));

        let address = address.to_string();
        let mut ui = simulator(s.view());

        assert!(
            ui.find("Account added back").is_ok(),
            "{implementation:?}: the restored title should be shown"
        );
        assert!(
            ui.find("Account ready").is_err(),
            "{implementation:?}: the new-account title should not be shown"
        );
        assert!(
            ui.find("Found on your key, which signed for it.").is_ok(),
            "{implementation:?}: where the key came from should be shown"
        );
        assert!(
            ui.find("It is the same address as before.").is_ok(),
            "{implementation:?}: the unchanged address should be explained"
        );
        assert!(
            ui.find("Whatever it held is still there.").is_ok(),
            "{implementation:?}: the funds should be said to survive"
        );
        assert!(
            ui.find(address.as_str()).is_ok(),
            "{implementation:?}: the full address should be shown"
        );
        assert!(
            ui.find(implementation.label()).is_ok(),
            "{implementation:?}: the account contract should be named"
        );

        // None of the copy that only makes sense for a never-deployed account.
        assert!(
            ui.find("Your key created it and signed for it.").is_err(),
            "{implementation:?}: a restored account was not created now"
        );
        assert!(
            ui.find("Nothing is on-chain until its first transaction.")
                .is_err(),
            "{implementation:?}: a restored account already exists on-chain"
        );
        assert!(
            ui.find("It can receive now. Its first send also deploys it, so fund it first.")
                .is_err(),
            "{implementation:?}: a restored account needs no first-send deployment"
        );
    }
}

#[test]
fn new_account_done_shows_account_ready_copy_not_the_restored_copy() {
    for implementation in Implementation::ALL {
        let s = at_new_done(implementation);
        let (address, shown_implementation, restored) = done_details(&s);
        assert!(!restored, "a made account must not be marked restored");
        assert_eq!(shown_implementation, implementation);
        assert_eq!(address, expected_address(implementation));

        let address = address.to_string();
        let mut ui = simulator(s.view());

        assert!(
            ui.find("Account ready").is_ok(),
            "{implementation:?}: the new-account title should be shown"
        );
        assert!(
            ui.find("Account added back").is_err(),
            "{implementation:?}: the restored title should not be shown"
        );
        assert!(
            ui.find("Your key created it and signed for it.").is_ok(),
            "{implementation:?}: how the account was made should be shown"
        );
        assert!(
            ui.find("Nothing is on-chain until its first transaction.")
                .is_ok(),
            "{implementation:?}: the undeployed state should be explained"
        );
        assert!(
            ui.find("It can receive now. Its first send also deploys it, so fund it first.")
                .is_ok(),
            "{implementation:?}: the deployment-on-first-send note should be shown"
        );
        assert!(
            ui.find(address.as_str()).is_ok(),
            "{implementation:?}: the full address should be shown"
        );
        assert!(
            ui.find(implementation.label()).is_ok(),
            "{implementation:?}: the account contract should be named"
        );

        // None of the copy that only makes sense for an account already on-chain.
        assert!(
            ui.find("Found on your key, which signed for it.").is_err(),
            "{implementation:?}: a new account was created, not found"
        );
        assert!(
            ui.find("It is the same address as before.").is_err(),
            "{implementation:?}: a new account has no earlier address"
        );
        assert!(
            ui.find("Whatever it held is still there.").is_err(),
            "{implementation:?}: a new account held nothing before"
        );
    }
}

#[test]
fn clicking_continue_hands_over_the_picked_restored_account() {
    let mut s = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
    let Stage::Choosing { found, .. } = &s.stage else {
        panic!("not choosing: {}", s.stage.name());
    };
    let wanted = found[0].clone();

    let _ = s.update(Message::PickAccount(0));
    let (_, outcome) = s.update(Message::Proved(Ok(())));
    let _ = s.update(Message::ConfirmBundler);
    assert!(outcome.is_none());

    let messages = {
        let mut ui = simulator(s.view());
        ui.click("Continue")
            .expect("the Continue button is rendered");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        matches!(messages.as_slice(), [Message::Continue]),
        "{messages:?}"
    );

    let outcome = apply(&mut s, messages);
    let Some(Outcome::SetupComplete { account, .. }) = outcome else {
        panic!("Continue must hand over the restored account");
    };
    let AccountDescriptor::SecurityKey {
        implementation,
        credential_id,
        address,
        ..
    } = &account
    else {
        panic!("not a security-key account");
    };
    assert_eq!(*implementation, wanted.implementation);
    assert_eq!(credential_id.as_slice(), wanted.key.credential_id.as_ref());
    assert_eq!(Address::from(*address), wanted.address);
    assert_eq!(wallet::account_address(&account), Some(wanted.address));
    assert!(wallet::security_key_account_of(&account).unwrap().is_ok());
    assert!(
        matches!(s.stage, Stage::Looking),
        "the finished Done has been taken"
    );
}

#[test]
fn restored_done_has_no_back_link_and_ignores_escape_and_back() {
    let mut s = at_restored_done(Implementation::Nexus);
    {
        let mut ui = simulator(s.view());
        assert!(
            ui.find("← Back").is_err(),
            "a finished account must not offer a Back link"
        );
        assert!(
            ui.find("Continue").is_ok(),
            "Continue should be the way out of Done"
        );
    }

    let (_, outcome) = s.update(escape());
    assert!(outcome.is_none(), "Escape must not drop a restored account");
    assert!(matches!(s.stage, Stage::Done { restored: true, .. }));

    let (_, outcome) = s.update(Message::BackPressed);
    assert!(outcome.is_none(), "Back must not drop a restored account");
    assert!(matches!(s.stage, Stage::Done { restored: true, .. }));

    // The account is still there to hand over afterwards.
    let (_, outcome) = s.update(Message::Continue);
    assert!(matches!(outcome, Some(Outcome::SetupComplete { .. })));
}

#[test]
fn enter_finishes_a_restored_done_but_does_nothing_earlier() {
    let mut done = at_restored_done(Implementation::Kernel);
    let (wanted, _, _) = done_details(&done);
    let (_, outcome) = done.update(enter());
    let Some(Outcome::SetupComplete { account, .. }) = outcome else {
        panic!("Enter must finish a restored Done");
    };
    assert_eq!(wallet::account_address(&account), Some(wanted));
    assert!(wallet::security_key_account_of(&account).unwrap().is_ok());

    let mut choosing = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
    let (_, outcome) = choosing.update(enter());
    assert!(outcome.is_none(), "Enter has nothing to finish at Choosing");
    assert!(matches!(choosing.stage, Stage::Choosing { .. }));

    let mut finding = at_form("123456");
    let _ = finding.update(Message::FindExisting);
    assert!(matches!(finding.stage, Stage::Finding(_)));
    let (_, outcome) = finding.update(enter());
    assert!(outcome.is_none(), "Enter has nothing to finish at Finding");
    assert!(matches!(finding.stage, Stage::Finding(_)));
}

#[test]
fn continue_hands_a_done_account_over_only_once() {
    let mut s = at_restored_done(Implementation::Nexus);

    let (_, first) = s.update(Message::Continue);
    assert!(
        matches!(first, Some(Outcome::SetupComplete { .. })),
        "the first Continue hands the account over"
    );
    assert!(
        matches!(s.stage, Stage::Looking),
        "Done was taken by the handover"
    );

    let (_, second) = s.update(Message::Continue);
    assert!(second.is_none(), "there is nothing left to hand over");
    assert!(matches!(s.stage, Stage::Looking));
}

/// Whoever adds a Nexus account back never saw the creation form's warning, so the Done screen
/// carries it. There is nothing left to choose, so it comes without the advice; and a new
/// account, whose form already said it, isn't told twice.
#[test]
fn a_restored_nexus_account_is_told_it_cant_sign_messages() {
    let (heading, detail) = Implementation::Nexus
        .limitation()
        .expect("Nexus has a limitation to state");

    let restored = at_restored_done(Implementation::Nexus);
    assert!(simulator(restored.view()).find(heading).is_ok());
    assert!(simulator(restored.view()).find(detail).is_ok());
    assert!(
        simulator(restored.view())
            .find(CHOOSE_KERNEL_INSTEAD)
            .is_err()
    );
    assert!(simulator(restored.view()).find("Continue").is_ok());

    let kernel = at_restored_done(Implementation::Kernel);
    assert!(simulator(kernel.view()).find(heading).is_err());

    let new = at_new_done(Implementation::Nexus);
    assert!(simulator(new.view()).find(heading).is_err());
}
