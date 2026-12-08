//! Settings → Bundler routing through the dashboard's update loop: a pick edits
//! the open pane in place, a typed key makes its Save live, Back returns to the
//! Settings root, and child messages that arrive after Back are ignored.
//!
//! Nothing here writes settings: the Save click below is on the pane's own view
//! and its message is inspected, never dispatched through the dashboard.

use std::sync::{Arc, RwLock};

use super::super::bundler_settings::Message as BundlerMessage;
use super::super::test_support;
use super::super::*;
use crate::aa::provider::BundlerProvider;
use crate::net::MockFetcher;
use crate::portfolio::new_cache;
use crate::ui::kao_theme::{KaoTheme, ThemeKind};
use crate::wallet::{ContactsBook, KaoSigner};

fn theme() -> KaoTheme {
    KaoTheme::for_kind(ThemeKind::Void)
}

/// A minimal dashboard on a smart account: no keys, no real network, no disk.
fn screen() -> WalletScreen {
    // Bundlers are per smart account: Settings → Bundler edits the active one's.
    let account = test_support::security_key_account();
    let address = crate::wallet::account_address(&account).expect("an address");
    WalletScreen::new(
        KaoSigner::ViewOnly(address),
        vec![account],
        Vec::new(),
        0,
        Arc::new(MockFetcher::new()),
        new_cache(),
        Arc::new(RwLock::new(ContactsBook::new())),
        None,
    )
}

/// What the open Bundler pane draws.
fn pane_texts(screen: &WalletScreen) -> Vec<String> {
    let SettingsPane::Bundler(pane) = &screen.settings_pane else {
        panic!(
            "settings pane is {}, not Bundler",
            screen.settings_pane.name()
        );
    };
    test_support::texts(pane.view(theme()))
}

#[test]
fn picking_custom_redraws_the_open_pane_as_a_url_field() {
    let mut screen = screen();
    let _ = screen.update(Message::OpenBundlerSettings);
    assert_eq!(screen.settings_pane.name(), "Bundler");

    let _ = screen.update(Message::BundlerSettings(BundlerMessage::Pick(
        BundlerProvider::Custom,
    )));

    assert_eq!(screen.settings_pane.name(), "Bundler");
    let texts = pane_texts(&screen);
    assert!(
        texts.iter().any(|s| s == "Bundler URL"),
        "the custom provider's field is drawn instead: {texts:?}"
    );
}

#[test]
fn typing_a_pimlico_key_marks_the_pane_dirty_and_save_is_pressable() {
    let mut screen = screen();
    let _ = screen.update(Message::OpenBundlerSettings);
    assert!(
        pane_texts(&screen).iter().any(|s| s == "Saved"),
        "a freshly seeded pane starts clean"
    );

    let _ = screen.update(Message::BundlerSettings(BundlerMessage::KeyInput(
        "pim_test_key".into(),
    )));
    let _ = screen.update(Message::BundlerSettings(BundlerMessage::Pick(
        BundlerProvider::Pimlico,
    )));
    assert_eq!(screen.settings_pane.name(), "Bundler");

    let SettingsPane::Bundler(pane) = &screen.settings_pane else {
        panic!("Bundler pane closed");
    };
    let texts = test_support::texts(pane.view(theme()));
    assert!(texts.iter().any(|s| s == "Save"), "dirty: {texts:?}");
    assert!(
        !texts.iter().any(|s| s == "Saved"),
        "the label moved off the clean state: {texts:?}"
    );

    // Click the pane's own button. This proves a press would publish exactly one
    // Save, without dispatching it through the dashboard (which would write
    // global settings).
    let mut ui = iced_test::simulator(pane.view(theme()));
    ui.click("Save")
        .expect("the dirty Save button is pressable");
    let messages = ui.into_messages().collect::<Vec<_>>();
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert!(matches!(&messages[0], BundlerMessage::Save));
}

#[test]
fn back_from_the_bundler_pane_returns_to_the_settings_root() {
    let mut screen = screen();
    let _ = screen.update(Message::OpenBundlerSettings);
    assert_eq!(screen.settings_pane.name(), "Bundler");

    let _ = screen.update(Message::BundlerSettings(BundlerMessage::Back));
    assert_eq!(screen.settings_pane.name(), "Root");
}

#[test]
fn bundler_child_messages_after_back_leave_the_root_alone() {
    let mut screen = screen();
    let _ = screen.update(Message::OpenBundlerSettings);
    let _ = screen.update(Message::BundlerSettings(BundlerMessage::Back));
    assert_eq!(screen.settings_pane.name(), "Root");

    let _ = screen.update(Message::BundlerSettings(BundlerMessage::Pick(
        BundlerProvider::Custom,
    )));
    let _ = screen.update(Message::BundlerSettings(BundlerMessage::KeyInput(
        "pim_test_key".into(),
    )));
    assert_eq!(screen.settings_pane.name(), "Root");
}
