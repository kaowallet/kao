//! View and interaction tests for the two steps of adding an account back from a key:
//! listing the credentials ([`Stage::Finding`]) and picking one of the accounts they could own
//! ([`Stage::Choosing`]).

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

/// Clicks the widget showing `label` and returns the messages it emitted.
fn click_only(s: &ConnectSecurityKeyScreen, label: &str) -> Vec<Message> {
    let mut ui = simulator(s.view());
    ui.click(label)
        .unwrap_or_else(|error| panic!("click {label:?}: {error}"));
    ui.into_messages().collect()
}

/// The index of the single [`Message::PickAccount`] in `messages`.
fn only_pick(messages: Vec<Message>) -> usize {
    assert_eq!(messages.len(), 1, "expected one message: {messages:?}");
    match messages.into_iter().next().unwrap() {
        Message::PickAccount(i) => i,
        other => panic!("expected PickAccount, got {other:?}"),
    }
}

#[test]
fn finding_shows_no_touch_and_names_the_device() {
    let mut s = at_form("123456");
    let _ = s.update(Message::FindExisting);
    assert!(matches!(s.stage, Stage::Finding(_)));

    let mut ui = simulator(s.view());
    assert!(ui.find("Looking on the key").is_ok(), "title");
    assert!(
        ui.find("Reading the accounts stored on it. No touch needed.")
            .is_ok(),
        "subtitle says the key is only being read"
    );
    assert!(
        ui.find("…asking YubiKey OTP+FIDO+CCID").is_ok(),
        "the device being read"
    );
    assert!(ui.find("← Back").is_ok(), "back link");
    assert!(ui.find("Esc").is_ok(), "escape hint");
    assert!(
        ui.find("Touch your security key").is_err(),
        "listing credentials needs no touch"
    );
    assert!(
        ui.find("Already made one on this key? Add it back")
            .is_err(),
        "the form's add-it-back link is not part of this step"
    );
}

#[test]
fn choosing_one_account_shows_its_address_and_picks_it() {
    let s = at_choosing(vec![stored("Kao (Nexus)", fork_key())]);
    let Stage::Choosing { found, .. } = &s.stage else {
        panic!("not choosing: {}", s.stage.name());
    };
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].implementation, Implementation::Nexus);
    let address = address!("0xD85cd3198598ddaADD34d3c78F0D18a7C3B072C2");
    assert_eq!(found[0].address, address);
    let address = address.to_string();
    let picked_key = found[0].key.clone();

    let mut ui = simulator(s.view());
    assert!(
        ui.find("Found an account").is_ok(),
        "single-candidate title"
    );
    assert!(
        ui.find("Pick the address you know. Adding it back takes one touch.")
            .is_ok(),
        "subtitle"
    );
    assert!(ui.find("Biconomy Nexus 1.3.3").is_ok(), "implementation");
    assert!(ui.find(address.as_str()).is_ok(), "full address");
    assert!(
        ui.find("Already made one on this key? Add it back")
            .is_err(),
        "the form's add-it-back link is not part of this step"
    );
    drop(ui);

    let mut s = s;
    let emitted = click_only(&s, &address);
    assert_eq!(emitted.len(), 1, "expected one message: {emitted:?}");
    assert!(
        matches!(&emitted[0], Message::PickAccount(0)),
        "the only row is index 0: {emitted:?}"
    );
    let (_, outcome) = s.update(emitted.into_iter().next().unwrap());
    assert!(outcome.is_none());
    let Stage::Proving { form, key } = &s.stage else {
        panic!("picking did not move to proving: {}", s.stage.name());
    };
    assert!(form.restoring, "the account is being added back");
    assert_eq!(form.implementation, Implementation::Nexus);
    assert_eq!(key, &picked_key);
}

#[test]
fn choosing_several_accounts_lists_them_in_candidate_order() {
    let s = at_choosing(vec![
        stored("Kao (Kernel)", fork_key()),
        stored("Kao (Nexus)", other_key()),
    ]);
    let Stage::Choosing { found, .. } = &s.stage else {
        panic!("not choosing: {}", s.stage.name());
    };
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].implementation, Implementation::Kernel);
    assert_eq!(found[1].implementation, Implementation::Nexus);
    let first = found[0].address.to_string();
    let second = found[1].address.to_string();
    assert_ne!(first, second);

    let mut ui = simulator(s.view());
    assert!(ui.find("Accounts on this key").is_ok(), "plural title");
    assert!(ui.find("Found an account").is_err());
    assert!(
        ui.find("Pick the address you know. Adding it back takes one touch.")
            .is_ok()
    );
    assert!(ui.find("ZeroDev Kernel v3.3").is_ok());
    assert!(ui.find("Biconomy Nexus 1.3.3").is_ok());
    let first_y = ui.find(first.as_str()).expect("first address").bounds().y;
    let second_y = ui.find(second.as_str()).expect("second address").bounds().y;
    assert!(
        first_y < second_y,
        "rows follow the candidate order: {first} at {first_y}, {second} at {second_y}"
    );

    assert_eq!(only_pick(click_only(&s, &first)), 0, "first row");
    assert_eq!(
        only_pick(click_only(&s, &second)),
        1,
        "the second row must not report index 0"
    );
}

#[test]
fn an_unknown_stored_name_offers_both_contracts_for_one_key() {
    let s = at_choosing(vec![stored("Kao manual test", fork_key())]);
    let Stage::Choosing { found, .. } = &s.stage else {
        panic!("not choosing: {}", s.stage.name());
    };
    assert_eq!(found.len(), 2, "one row per contract");
    assert_eq!(found[0].implementation, Implementation::Kernel);
    assert_eq!(found[1].implementation, Implementation::Nexus);
    assert_eq!(found[0].key, found[1].key, "both rows are the same key");
    let kernel = found[0].address.to_string();
    let nexus = found[1].address.to_string();
    assert_ne!(kernel, nexus, "the two contracts give different addresses");

    let mut ui = simulator(s.view());
    assert!(ui.find("Accounts on this key").is_ok());
    assert!(ui.find("ZeroDev Kernel v3.3").is_ok());
    assert!(ui.find("Biconomy Nexus 1.3.3").is_ok());
    assert!(ui.find(kernel.as_str()).is_ok());
    assert!(ui.find(nexus.as_str()).is_ok());

    assert_eq!(
        only_pick(click_only(&s, &kernel)),
        0,
        "the Kernel row is index 0"
    );
    assert_eq!(
        only_pick(click_only(&s, &nexus)),
        1,
        "the Nexus row is index 1"
    );
}

#[test]
fn choosing_keeps_its_own_back_link_and_escape_hint() {
    let s = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
    let Stage::Choosing { found, .. } = &s.stage else {
        panic!("not choosing: {}", s.stage.name());
    };
    let address = found[0].address.to_string();

    let mut ui = simulator(s.view());
    assert!(ui.find("← Back").is_ok(), "back link");
    assert!(ui.find("Esc").is_ok(), "escape hint");
    assert!(ui.find("to go back").is_ok());
    let back_y = ui.find("← Back").unwrap().bounds().y;
    let row_y = ui.find(address.as_str()).unwrap().bounds().y;
    assert!(back_y < row_y, "the back link sits above the account rows");

    let messages = click_only(&s, "← Back");
    assert_eq!(messages.len(), 1, "one message from the back link");
    assert!(
        matches!(messages[0], Message::BackPressed),
        "the back link is the screen's, not a row press: {messages:?}"
    );
}

/// A credential without a recognizable name is offered under both contracts, so the list is a
/// choice of contract: the one that signs no messages says so on its own row, and only there.
#[test]
fn a_nexus_row_says_it_cant_sign_messages() {
    let both = at_choosing(vec![stored("Kao manual test", fork_key())]);
    let Stage::Choosing { found, .. } = &both.stage else {
        panic!("not choosing: {}", both.stage.name());
    };
    let offered: Vec<Implementation> = found.iter().map(|c| c.implementation).collect();
    assert_eq!(offered, Implementation::ALL);
    assert!(simulator(both.view()).find(CANT_SIGN_MESSAGES).is_ok());

    let kernel_only = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
    assert!(
        simulator(kernel_only.view())
            .find(CANT_SIGN_MESSAGES)
            .is_err()
    );

    // Picking by the row's address still works with the extra line on it.
    let nexus_only = at_choosing(vec![stored("Kao (Nexus)", fork_key())]);
    assert!(
        simulator(nexus_only.view())
            .find(CANT_SIGN_MESSAGES)
            .is_ok()
    );
    let Stage::Choosing { found, .. } = &nexus_only.stage else {
        panic!("not choosing: {}", nexus_only.stage.name());
    };
    let address = found[0].address.to_string();
    assert_eq!(only_pick(click_only(&nexus_only, &address)), 0);
}
