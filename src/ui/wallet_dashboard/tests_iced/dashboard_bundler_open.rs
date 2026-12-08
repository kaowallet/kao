//! Settings → Bundler from the dashboard: the Settings root row opens the
//! pane, reopening it re-seeds from settings, and a stray child message can't
//! knock the coordinator off the root. No settings are written here.

use std::sync::{Arc, RwLock};

use iced_test::simulator;

use super::super::bundler_settings;
use super::super::settings_root;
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

/// The heading and every provider row the picker must show.
fn assert_provider_picker(texts: &[String]) {
    for needle in ["Provider", "Pimlico", "Alchemy", "Candide", "Custom URL"] {
        assert!(
            texts.iter().any(|s| s.as_str() == needle),
            "{needle}: {texts:?}"
        );
    }
}

#[test]
fn opening_bundler_settings_moves_the_pane_to_the_bundler() {
    let mut screen = screen();
    let (_, outcome) = screen.update(Message::OpenBundlerSettings);
    assert!(outcome.is_none());
    assert!(matches!(&screen.settings_pane, SettingsPane::Bundler(_)));
    assert_eq!(screen.settings_pane.name(), "Bundler");
    assert_provider_picker(&pane_texts(&screen));
}

#[test]
fn opening_bundler_settings_again_reseeds_a_usable_pane() {
    let mut screen = screen();
    let _ = screen.update(Message::OpenBundlerSettings);
    assert_eq!(screen.settings_pane.name(), "Bundler");
    let seeded = pane_texts(&screen);
    assert_provider_picker(&seeded);

    // Move the first pane off the saved choice. Reopening must build a fresh
    // pane from settings, not stack a second one or keep this abandoned draft.
    // The account has no bundler of its own yet: the pane opens on the default.
    let saved = BundlerProvider::default();
    let other = BundlerProvider::ALL
        .into_iter()
        .find(|p| *p != saved)
        .expect("there is more than one bundler provider");
    let _ = screen.update(Message::BundlerSettings(bundler_settings::Message::Pick(
        other,
    )));
    assert_ne!(pane_texts(&screen), seeded, "the pick changed the pane");

    let (_, outcome) = screen.update(Message::OpenBundlerSettings);
    assert!(outcome.is_none());
    assert_eq!(screen.settings_pane.name(), "Bundler");
    assert_eq!(
        pane_texts(&screen),
        seeded,
        "reopening reseeds from the account's bundler"
    );
    assert_provider_picker(&pane_texts(&screen));
}

#[test]
fn a_stray_bundler_back_on_the_root_does_nothing() {
    let mut screen = screen();
    assert_eq!(screen.settings_pane.name(), "Root");

    let (_, outcome) = screen.update(Message::BundlerSettings(bundler_settings::Message::Back));
    assert!(outcome.is_none());
    assert_eq!(screen.settings_pane.name(), "Root");

    // The root still renders: the stray message left no broken state.
    let texts = test_support::texts(settings_root::view(theme()));
    assert!(texts.iter().any(|s| s == "Bundler"), "{texts:?}");
}

#[test]
fn the_settings_root_bundler_row_opens_the_bundler_pane() {
    let mut screen = screen();
    let _ = screen.update(Message::SelectNav(Nav::Settings));
    assert_eq!(screen.settings_pane.name(), "Root");

    let published = {
        let mut ui = simulator(settings_root::view(theme()));
        ui.click("Bundler")
            .unwrap_or_else(|error| panic!("Bundler row is not clickable: {error}"));
        ui.into_messages().collect::<Vec<_>>()
    };
    assert_eq!(published.len(), 1, "{published:?}");
    let message = published.into_iter().next().expect("one published message");
    assert!(
        matches!(&message, Message::OpenBundlerSettings),
        "{message:?}"
    );

    let (_, outcome) = screen.update(message);
    assert!(outcome.is_none());
    assert_eq!(screen.nav, Nav::Settings);
    assert!(matches!(&screen.settings_pane, SettingsPane::Bundler(_)));
    assert_eq!(screen.settings_pane.name(), "Bundler");
    assert_provider_picker(&pane_texts(&screen));
}
