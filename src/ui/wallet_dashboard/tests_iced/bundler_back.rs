//! Back leaves the Bundler pane from every state: clean, dirty, and under every provider.
//!
//! Backing out never saves: the draft is dropped and the dashboard returns to Settings, whether
//! or not the user has typed a key or picked a provider. These tests drive the real widget tree
//! so the header link is actually where the click lands.

use super::super::bundler_settings::{BundlerPane, Message, Outcome};
use super::super::test_support;
use crate::aa::provider::{BundlerProvider, BundlerSettings};
use crate::ui::kao_theme::{KaoTheme, ThemeKind};
use iced_test::simulator;

fn theme() -> KaoTheme {
    KaoTheme::for_kind(ThemeKind::Mint)
}

/// Click "← Back" in a freshly rendered pane and return what that click published.
fn back_click(pane: &BundlerPane) -> Vec<Message> {
    let mut ui = simulator(pane.view(theme()));
    ui.click("← Back")
        .expect("the Bundler pane always draws its Back control");
    ui.into_messages().collect()
}

/// Click Back, insist it published exactly one Back and nothing that could save, then apply it.
fn back_out(pane: &mut BundlerPane) -> Option<Outcome> {
    let messages = back_click(pane);
    assert_eq!(
        messages.len(),
        1,
        "the Back control should publish exactly one message: {messages:?}"
    );
    assert!(
        matches!(messages.first(), Some(Message::Back)),
        "the Back control published something else: {messages:?}"
    );
    assert!(
        !messages.iter().any(|m| matches!(m, Message::Save)),
        "backing out must not publish Save: {messages:?}"
    );

    let mut outcome = None;
    for message in messages {
        let next = pane.update(message);
        assert!(
            outcome.is_none(),
            "backing out produced more than one outcome"
        );
        outcome = next;
    }
    outcome
}

/// A fresh pane is clean, and Back still leaves it.
#[test]
fn clean_pane_backs_out_with_one_back_and_closes() {
    let mut pane = BundlerPane::new(BundlerSettings::default());

    // A clean draft has nothing to save, so the button says "Saved".
    let texts = test_support::texts(pane.view(theme()));
    assert!(
        texts.iter().any(|s| s == "Saved"),
        "a clean pane should say Saved: {texts:?}"
    );
    assert!(
        !texts.iter().any(|s| s == "Save"),
        "a clean pane should offer no Save: {texts:?}"
    );

    match back_out(&mut pane) {
        Some(Outcome::Closed) => {}
        other => panic!("Back should close a clean pane, got {other:?}"),
    }
}

/// A typed but unsaved key doesn't trap the user: Back discards it and closes, without saving.
#[test]
fn dirty_typed_key_still_backs_out_and_does_not_save() {
    let mut pane = BundlerPane::new(BundlerSettings::default());
    assert!(
        pane.update(Message::KeyInput("dirty_key".into())).is_none(),
        "typing a key should only edit the draft"
    );

    // The view still presents the draft as unsaved: its action reads "Save", not "Saved".
    let texts = test_support::texts(pane.view(theme()));
    assert!(
        texts.iter().any(|s| s == "Save"),
        "an unsaved key should offer Save: {texts:?}"
    );
    assert!(
        !texts.iter().any(|s| s == "Saved"),
        "the pane must not call an unsaved key saved: {texts:?}"
    );
    assert!(
        !texts
            .iter()
            .any(|s| s == "That doesn't look like an API key"),
        "dirty_key is a valid key: {texts:?}"
    );

    match back_out(&mut pane) {
        Some(Outcome::Closed) => {}
        other => panic!("Back should discard an unsaved key and close, got {other:?}"),
    }
}

/// Picking another provider is also a draft; Back leaves it unsaved and closes.
#[test]
fn dirty_alchemy_pick_still_backs_out_and_does_not_save() {
    let mut pane = BundlerPane::new(BundlerSettings::default());
    assert!(
        pane.update(Message::Pick(BundlerProvider::Alchemy))
            .is_none(),
        "picking a provider should only edit the draft"
    );

    // The view still shows the unsaved pick, plus Alchemy's requirement.
    let texts = test_support::texts(pane.view(theme()));
    assert!(
        texts.iter().any(|s| s == "Save"),
        "an unsaved provider pick should offer Save: {texts:?}"
    );
    assert!(
        !texts.iter().any(|s| s == "Saved"),
        "the pane must not call an unsaved pick saved: {texts:?}"
    );
    assert!(
        texts.iter().any(|s| s == "An API key is required"),
        "Alchemy is picked and has no key yet: {texts:?}"
    );

    match back_out(&mut pane) {
        Some(Outcome::Closed) => {}
        other => panic!("Back should discard a provider pick and close, got {other:?}"),
    }
}

/// Every provider state, including the custom-URL field, still draws a working Back control.
#[test]
fn back_works_for_every_provider() {
    for provider in BundlerProvider::ALL {
        let mut pane = BundlerPane::new(BundlerSettings::default());
        assert!(
            pane.update(Message::Pick(provider)).is_none(),
            "picking {provider:?} should only edit the draft"
        );

        let texts = test_support::texts(pane.view(theme()));
        assert!(
            texts.iter().any(|s| s == provider.label()),
            "the pane should render {provider:?}: {texts:?}"
        );
        assert!(
            texts.iter().any(|s| s == "← Back"),
            "{provider:?} lost the Back control: {texts:?}"
        );

        match back_out(&mut pane) {
            Some(Outcome::Closed) => {}
            other => panic!("{provider:?}: Back should close the pane, got {other:?}"),
        }
    }
}
