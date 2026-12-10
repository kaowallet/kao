//! The bundler is a smart account's own: Settings → Bundler edits the active account's and hands
//! it to the App to store with that account; an account that isn't a smart account has none.
//! Receive asks each chain about a smart account's address and shows the answers.

use std::sync::{Arc, RwLock};

use alloy::primitives::Address;

use super::super::bundler_settings::Message as BundlerMessage;
use super::super::test_support;
use super::super::*;
use crate::aa::confirm::Confirmation;
use crate::aa::provider::{BundlerProvider, BundlerSettings};
use crate::net::MockFetcher;
use crate::portfolio::new_cache;
use crate::ui::address_check;
use crate::ui::kao_theme::{KaoTheme, ThemeKind};
use crate::wallet::{AccountDescriptor, ContactsBook, KaoSigner, view_only_account};

fn theme() -> KaoTheme {
    KaoTheme::for_kind(ThemeKind::Void)
}

fn screen_on(account: AccountDescriptor) -> (WalletScreen, Address) {
    let address = crate::wallet::account_address(&account).expect("an address");
    let screen = WalletScreen::new(
        KaoSigner::ViewOnly(address),
        vec![account],
        Vec::new(),
        0,
        Arc::new(MockFetcher::new()),
        new_cache(),
        Arc::new(RwLock::new(ContactsBook::new())),
        None,
    );
    (screen, address)
}

fn pane_texts(screen: &WalletScreen) -> Vec<String> {
    let SettingsPane::Bundler(pane) = &screen.settings_pane else {
        panic!("settings pane is {}", screen.settings_pane.name());
    };
    test_support::texts(pane.view(theme()))
}

#[test]
fn an_account_that_isnt_a_smart_account_has_no_bundler_to_edit() {
    let (mut screen, _) = screen_on(view_only_account(Address::repeat_byte(0x42)));
    let _ = screen.update(Message::OpenBundlerSettings);
    let texts = pane_texts(&screen);
    assert!(
        texts.iter().any(|s| s.contains("The active account isn't")),
        "{texts:?}"
    );
    assert!(!texts.iter().any(|s| s == "Pimlico"), "{texts:?}");
    // Nothing in it does anything but Back.
    let _ = screen.update(Message::BundlerSettings(BundlerMessage::Pick(
        BundlerProvider::Custom,
    )));
    let (_, outcome) = screen.update(Message::BundlerSettings(BundlerMessage::Save));
    assert!(outcome.is_none());
    let _ = screen.update(Message::BundlerSettings(BundlerMessage::Back));
    assert_eq!(screen.settings_pane.name(), "Root");
}

/// Saving hands the App this account's new bundler, and the dashboard uses it from then on:
/// reopening the pane shows it.
#[test]
fn saving_stores_the_bundler_with_the_active_account_only() {
    let (mut screen, address) = screen_on(test_support::security_key_account());
    let _ = screen.update(Message::OpenBundlerSettings);
    let texts = pane_texts(&screen);
    assert!(
        texts.iter().any(|s| s.starts_with("For Account 1 only")),
        "{texts:?}"
    );

    let _ = screen.update(Message::BundlerSettings(BundlerMessage::KeyInput(
        "pim_abcdef0123456789".into(),
    )));
    let (_, outcome) = screen.update(Message::BundlerSettings(BundlerMessage::Save));
    let Some(Outcome::SetBundler {
        address: saved_for,
        settings,
    }) = outcome
    else {
        panic!("no SetBundler: {outcome:?}");
    };
    assert_eq!(saved_for, address);
    assert_eq!(
        settings.pimlico_key.as_deref(),
        Some("pim_abcdef0123456789")
    );
    assert_eq!(screen.bundler_for(address), settings);
    assert_eq!(
        screen.bundler_for(Address::repeat_byte(0x99)),
        BundlerSettings::default(),
        "another account keeps its own"
    );

    let _ = screen.update(Message::BundlerSettings(BundlerMessage::Back));
    let _ = screen.update(Message::OpenBundlerSettings);
    assert!(pane_texts(&screen).iter().any(|s| s == "Saved"));
}

/// Receive on a smart account asks the chains, shows their answers as they land, and asks no
/// more once every chain has confirmed.
#[test]
fn receive_asks_each_chain_about_a_smart_accounts_address() {
    let (mut screen, address) = screen_on(test_support::security_key_account());
    let (task, _) = screen.update(Message::OpenReceive);
    assert!(task.units() > 0, "the chains are asked");
    assert!(screen.address_checks[&address].is_pending());

    let answers = address_check::chains()
        .into_iter()
        .map(|c| (c, Ok(Confirmation::Matches)))
        .collect();
    let _ = screen.update(Message::AddressChecked(address, answers));
    let Modal::Receive(pane) = &screen.modal else {
        panic!("Receive closed");
    };
    let texts = test_support::texts(pane.view(theme(), 1.0));
    assert!(
        texts.iter().any(|s| s.contains("confirms this address")),
        "{texts:?}"
    );

    let (again, _) = screen.update(Message::OpenReceive);
    assert_eq!(again.units(), 0, "nothing left to ask");
}

/// Escape (and ✕) close Receive on a smart account whose address the chains are still being
/// asked about. The ask used to return before the modal's chrome opened, so the close it asked
/// for never started and the modal stayed up.
#[test]
fn escape_closes_receive_while_the_chains_are_still_being_asked() {
    use iced::keyboard;
    for close in [
        super::super::receive::Message::Key(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::Escape),
            modified_key: keyboard::Key::Named(keyboard::key::Named::Escape),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Escape),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::default(),
            text: None,
            repeat: false,
        }),
        super::super::receive::Message::Close,
    ] {
        let (mut screen, address) = screen_on(test_support::security_key_account());
        let (task, _) = screen.update(Message::OpenReceive);
        assert!(task.units() > 0, "the chains are asked");
        assert!(screen.address_checks[&address].is_pending());

        let _ = screen.update(Message::Receive(close.clone()));
        std::thread::sleep(std::time::Duration::from_millis(300));
        let _ = screen.update(Message::Tick);
        assert!(
            matches!(screen.modal, Modal::None),
            "{close:?} should close Receive, modal is {}",
            screen.modal.name()
        );
    }
}

#[test]
fn receive_asks_nothing_for_an_account_that_isnt_a_smart_account() {
    let (mut screen, address) = screen_on(view_only_account(Address::repeat_byte(0x42)));
    let (task, _) = screen.update(Message::OpenReceive);
    assert_eq!(task.units(), 0);
    assert!(!screen.address_checks.contains_key(&address));
}

/// Saving the "most private" preset in Settings → Network takes the keys off this account's
/// bundler and asks the App to do the same in the wallet. Closing without saving changes nothing.
#[test]
fn saving_the_most_private_preset_drops_bundler_keys() {
    use crate::ui::network_setup::Message as Wizard;
    let (mut screen, address) = screen_on(test_support::security_key_account());
    let keyed = BundlerSettings {
        provider: BundlerProvider::Alchemy,
        alchemy_key: Some("alch_abcdef0123456789".into()),
        ..BundlerSettings::default()
    };
    screen.set_bundlers([(address, keyed.clone())].into_iter().collect());

    let _ = screen.update(Message::OpenNetworksSettings);
    let _ = screen.update(Message::NetworkWizard(Wizard::MostPrivatePreset));
    let (_, outcome) = screen.update(Message::NetworkWizard(Wizard::Back));
    assert!(outcome.is_none(), "closed without saving: {outcome:?}");
    assert_eq!(screen.bundler_for(address), keyed);

    let _ = screen.update(Message::OpenNetworksSettings);
    let _ = screen.update(Message::NetworkWizard(Wizard::MostPrivatePreset));
    let (_, outcome) = screen.update(Message::NetworkWizard(Wizard::Save));
    assert!(
        matches!(outcome, Some(Outcome::DropBundlerKeys)),
        "{outcome:?}"
    );
    assert_eq!(screen.bundler_for(address), BundlerSettings::default());
}
