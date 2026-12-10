// Tests for the security-key add-back flow: restore_navigation. Stages, keyboard handling and
// stale results across Finding, Choosing, Proving, ProofFailed and Done.
//
// This is a sibling of `mod tests`, so the helpers it shares are copied rather than imported.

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

fn finding_form(s: &ConnectSecurityKeyScreen) -> &Form {
    match &s.stage {
        Stage::Finding(form) => form,
        other => panic!("not finding: {}", other.name()),
    }
}

fn choosing_parts(s: &ConnectSecurityKeyScreen) -> (&Form, &[Candidate]) {
    match &s.stage {
        Stage::Choosing { form, found } => (form, found),
        other => panic!("not choosing: {}", other.name()),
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

/// A screen that has listed `found` on the key, with `pin` typed.
fn at_choosing_with_pin(pin: &str, found: Vec<StoredCredential>) -> ConnectSecurityKeyScreen {
    let mut s = at_form(pin);
    s.update(Message::FindExisting);
    assert!(matches!(s.stage, Stage::Finding(_)));
    s.update(Message::Listed(Ok(found)));
    assert!(matches!(s.stage, Stage::Choosing { .. }));
    s
}

/// A screen that has listed `found` on the key.
fn at_choosing(found: Vec<StoredCredential>) -> ConnectSecurityKeyScreen {
    at_choosing_with_pin("123456", found)
}

/// A new-account flow waiting for the second touch.
fn at_new_proving(pin: &str) -> ConnectSecurityKeyScreen {
    let mut s = at_form(pin);
    s.update(Message::Submit);
    s.update(Message::Created(Ok(fork_key())));
    assert!(matches!(s.stage, Stage::Proving { .. }));
    s
}

fn at_new_proof_failed(pin: &str) -> ConnectSecurityKeyScreen {
    let mut s = at_new_proving(pin);
    s.update(Message::Proved(Err(failure(
        "the security key was not touched in time",
        8,
    ))));
    assert!(matches!(s.stage, Stage::ProofFailed { .. }));
    s
}

/// An add-back flow waiting for the one touch that proves the credential still signs.
fn at_restoring_proving(pin: &str) -> ConnectSecurityKeyScreen {
    let mut s = at_choosing_with_pin(pin, vec![stored("Kao (Kernel)", fork_key())]);
    s.update(Message::PickAccount(0));
    assert!(matches!(&s.stage, Stage::Proving { form, .. } if form.restoring));
    s
}

fn at_restoring_proof_failed(pin: &str) -> ConnectSecurityKeyScreen {
    let mut s = at_restoring_proving(pin);
    s.update(Message::Proved(Err(failure(
        "the security key was not touched in time",
        8,
    ))));
    assert!(matches!(&s.stage, Stage::ProofFailed { form, .. } if form.restoring));
    s
}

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

fn enter() -> Message {
    Message::KeyboardEvent(keyboard::Event::KeyPressed {
        key: keyboard::Key::Named(keyboard::key::Named::Enter),
        modified_key: keyboard::Key::Named(keyboard::key::Named::Enter),
        physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Enter),
        location: keyboard::Location::Standard,
        modifiers: keyboard::Modifiers::default(),
        text: None,
        repeat: false,
    })
}

type FormSnapshot = (String, Option<u32>, Implementation, String, bool);

fn form_snapshot(s: &ConnectSecurityKeyScreen) -> FormSnapshot {
    let form = form(s);
    (
        form.device.label.clone(),
        form.retries,
        form.implementation,
        form.pin.as_str().to_owned(),
        form.restoring,
    )
}

#[test]
fn escape_at_choosing_returns_to_the_form_with_the_pin_and_device_kept() {
    let mut s = at_form("123456");
    s.update(Message::Choose(Implementation::Nexus));
    s.update(Message::FindExisting);
    s.update(Message::Listed(Ok(vec![stored(
        "Kao (Kernel)",
        fork_key(),
    )])));
    assert!(matches!(s.stage, Stage::Choosing { .. }));

    let (_, outcome) = s.update(escape());
    assert!(
        outcome.is_none(),
        "back from the list of accounts stays on the screen"
    );
    assert_eq!(
        form_snapshot(&s),
        (
            "YubiKey OTP+FIDO+CCID".to_owned(),
            Some(8),
            Implementation::Nexus,
            "123456".to_owned(),
            false,
        ),
        "the form comes back exactly as it was, and is no longer restoring"
    );
}

#[test]
fn back_pressed_at_choosing_matches_escape() {
    let build = || {
        let mut s = at_form("123456");
        s.update(Message::Choose(Implementation::Nexus));
        s.update(Message::FindExisting);
        s.update(Message::Listed(Ok(vec![stored(
            "Kao (Kernel)",
            fork_key(),
        )])));
        assert!(matches!(s.stage, Stage::Choosing { .. }));
        s
    };

    let mut escaped = build();
    let mut pressed = build();
    let (_, escape_outcome) = escaped.update(escape());
    let (_, pressed_outcome) = pressed.update(Message::BackPressed);

    assert!(escape_outcome.is_none());
    assert!(pressed_outcome.is_none());
    assert_eq!(
        form_snapshot(&escaped),
        form_snapshot(&pressed),
        "the Back link and Escape must leave the same form"
    );
    let form = form(&pressed);
    assert_eq!(form.pin.as_str(), "123456");
    assert_eq!(form.device.label, "YubiKey OTP+FIDO+CCID");
    assert_eq!(form.implementation, Implementation::Nexus);
    assert_eq!(form.retries, Some(8));
    assert!(!form.restoring);
}

#[test]
fn back_while_finding_leaves_the_screen_and_late_listings_are_stale() {
    for message in [escape(), Message::BackPressed] {
        let mut s = at_form("123456");
        s.update(Message::FindExisting);
        assert!(matches!(s.stage, Stage::Finding(_)));

        let (_, outcome) = s.update(message);
        assert!(
            matches!(outcome, Some(Outcome::Back)),
            "abandoning an in-flight listing leaves the screen"
        );

        // The caller has moved on. A listing that was already on its way must not
        // revive the abandoned flow or touch the stage the caller left behind.
        s.stage = Stage::Looking;
        let late = stored("Kao (Kernel)", fork_key());
        for listing in [
            Message::Listed(Ok(vec![late])),
            Message::Listed(Err(failure("wrong security key PIN", 7))),
        ] {
            let (_, outcome) = s.update(listing);
            assert!(outcome.is_none());
            assert!(matches!(s.stage, Stage::Looking));
        }
    }

    // A late listing is ignored on a form too.
    let mut moved_on = at_form("654321");
    moved_on.update(Message::Listed(Ok(vec![stored(
        "Kao (Kernel)",
        fork_key(),
    )])));
    assert!(matches!(moved_on.stage, Stage::Form(_)));
    assert_eq!(form(&moved_on).pin.as_str(), "654321");
}

#[test]
fn back_leaves_the_touch_stages_but_not_done() {
    type Builder = fn(&str) -> ConnectSecurityKeyScreen;
    let builders: [(&str, Builder); 4] = [
        ("new-account proving", at_new_proving),
        ("new-account proof failed", at_new_proof_failed),
        ("add-back proving", at_restoring_proving),
        ("add-back proof failed", at_restoring_proof_failed),
    ];
    for (name, build) in builders {
        for message in [escape(), Message::BackPressed] {
            let mut s = build("123456");
            let before = s.stage.name();
            let (_, outcome) = s.update(message);
            assert!(
                matches!(outcome, Some(Outcome::Back)),
                "{name}: back must leave the screen"
            );
            assert_eq!(
                s.stage.name(),
                before,
                "{name}: the stage waits for the caller to drop it"
            );
        }
    }

    // Both accounts that reached Done are kept, new and added back.
    for mut done in [at_new_proving("123456"), at_restoring_proving("123456")] {
        done.update(Message::Proved(Ok(())));
        done.update(Message::ConfirmBundler);
        assert!(matches!(done.stage, Stage::Done { .. }));
        for message in [escape(), Message::BackPressed] {
            let (_, outcome) = done.update(message);
            assert!(
                outcome.is_none(),
                "a finished account must never be dropped by back"
            );
            assert!(matches!(done.stage, Stage::Done { .. }));
        }
    }
    let mut restored = at_restoring_proving("123456");
    restored.update(Message::Proved(Ok(())));
    restored.update(Message::ConfirmBundler);
    assert!(matches!(
        &restored.stage,
        Stage::Done { restored: true, .. }
    ));
}

#[test]
fn enter_only_finishes_at_done() {
    let mut finding = at_form("123456");
    finding.update(Message::FindExisting);
    let cases = [
        ("Form", at_form("123456")),
        ("Finding", finding),
        (
            "Choosing",
            at_choosing(vec![stored("Kao (Kernel)", fork_key())]),
        ),
        ("Proving", at_new_proving("123456")),
    ];
    for (name, mut s) in cases {
        let before = s.stage.name();
        let (_, outcome) = s.update(enter());
        assert!(outcome.is_none(), "Enter must not finish at {name}");
        assert_eq!(s.stage.name(), before, "Enter must not move from {name}");
    }

    let mut done_screens = [at_new_proving("123456"), at_restoring_proving("123456")];
    for (i, done) in done_screens.iter_mut().enumerate() {
        done.update(Message::Proved(Ok(())));
        done.update(Message::ConfirmBundler);
        assert!(matches!(done.stage, Stage::Done { .. }));
        let (_, outcome) = done.update(enter());
        let Some(Outcome::SetupComplete { account, .. }) = outcome else {
            panic!("Enter at Done should hand over the account ({i})");
        };
        assert!(wallet::account_address(&account).is_some());
    }
}

#[test]
fn rescan_is_ignored_after_the_search_flow_starts() {
    let mut s = at_form("123456");
    assert!(!s.scanning, "the first scan has finished");

    s.update(Message::FindExisting);
    assert!(matches!(s.stage, Stage::Finding(_)));
    s.update(Message::Rescan);
    assert!(!s.scanning, "no scan starts while finding");
    assert!(matches!(s.stage, Stage::Finding(_)));
    assert_eq!(finding_form(&s).pin.as_str(), "123456");

    s.update(Message::Listed(Ok(vec![stored(
        "Kao (Kernel)",
        fork_key(),
    )])));
    assert!(matches!(s.stage, Stage::Choosing { .. }));
    s.update(Message::Rescan);
    assert!(!s.scanning, "no scan starts while choosing");
    let (form, found) = choosing_parts(&s);
    assert_eq!(form.pin.as_str(), "123456");
    assert_eq!(form.device.label, "YubiKey OTP+FIDO+CCID");
    assert_eq!(found.len(), 1);
}

#[test]
fn a_late_scan_does_not_reset_finding_or_choosing() {
    let mut finding = at_form("123456");
    finding.update(Message::FindExisting);
    let (label, retries) = {
        let form = finding_form(&finding);
        (form.device.label.clone(), form.retries)
    };

    finding.update(Message::Scanned(Vec::new()));
    assert!(matches!(finding.stage, Stage::Finding(_)));
    finding.update(Message::Scanned(vec![found("Nitrokey 3", 2)]));
    assert!(matches!(finding.stage, Stage::Finding(_)));
    let form = finding_form(&finding);
    assert_eq!(form.pin.as_str(), "123456");
    assert_eq!(form.device.label, label);
    assert_eq!(form.retries, retries);

    finding.update(Message::Listed(Ok(vec![stored(
        "Kao (Kernel)",
        fork_key(),
    )])));
    assert!(matches!(finding.stage, Stage::Choosing { .. }));
    finding.update(Message::Scanned(Vec::new()));
    finding.update(Message::Scanned(vec![found("Nitrokey 3", 2)]));
    assert!(matches!(finding.stage, Stage::Choosing { .. }));
    let (form, found) = choosing_parts(&finding);
    assert_eq!(form.pin.as_str(), "123456");
    assert_eq!(form.device.label, label);
    assert_eq!(found.len(), 1, "the listed accounts are not replaced");
}

#[test]
fn the_pin_never_appears_in_the_restore_stages_or_messages() {
    let pin = "hunter2-pin";
    let mut finding = at_form(pin);
    finding.update(Message::FindExisting);
    let choosing = at_choosing_with_pin(
        pin,
        vec![
            stored("Kao (Kernel)", fork_key()),
            stored("Kao (Nexus)", other_key()),
        ],
    );
    let mut proving = at_form(pin);
    proving.update(Message::Submit);
    proving.update(Message::Created(Ok(fork_key())));
    let mut proof_failed = at_form(pin);
    proof_failed.update(Message::Submit);
    proof_failed.update(Message::Created(Ok(fork_key())));
    proof_failed.update(Message::Proved(Err(failure(
        "the security key was not touched in time",
        8,
    ))));

    for (name, s) in [
        ("Finding", &finding),
        ("Choosing", &choosing),
        ("Proving", &proving),
        ("ProofFailed", &proof_failed),
    ] {
        assert_eq!(s.stage.name(), name);
        assert!(
            !format!("{s:?}").contains("hunter2"),
            "{name} screen debug leaked the PIN"
        );
        assert!(
            !format!("{:?}", s.stage).contains("hunter2"),
            "{name} stage debug leaked the PIN"
        );
    }

    let message = Message::PinInput(pin.into());
    assert!(
        !format!("{message:?}").contains("hunter2"),
        "the PIN-carrying message debug leaked the PIN"
    );
}
