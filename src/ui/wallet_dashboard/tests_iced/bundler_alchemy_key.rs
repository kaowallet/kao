//! Alchemy requires an API key. The pane says so before one is typed, refuses a
//! key that cannot go into Alchemy's endpoint URL, and saves a valid one exactly
//! once. The real widget tree is driven here, not the pane's own helpers.

use iced::widget::Id;
use iced_test::simulator;

use super::super::bundler_settings::{BundlerPane, KEY_INPUT_ID, Message, Outcome};
use super::super::test_support;
use crate::aa::provider::{BundlerProvider, BundlerSettings};
use crate::ui::kao_theme::{KaoTheme, ThemeKind};

fn theme() -> KaoTheme {
    KaoTheme::for_kind(ThemeKind::Mint)
}

/// What the pane's view draws, in tree order.
fn shown(pane: &BundlerPane) -> Vec<String> {
    test_support::texts(pane.view(theme()))
}

fn shows(pane: &BundlerPane, needle: &str) -> bool {
    shown(pane).iter().any(|text| text == needle)
}

/// Click a provider row and feed the click's messages back into the pane.
fn pick(pane: &mut BundlerPane, row: &str) {
    let messages = {
        let mut ui = simulator(pane.view(theme()));
        ui.click(row)
            .unwrap_or_else(|_| panic!("the {row} row is rendered"));
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        messages.iter().any(|m| matches!(m, Message::Pick(_))),
        "clicking a provider row should publish its pick: {messages:?}"
    );
    for message in messages {
        assert!(
            pane.update(message).is_none(),
            "picking a provider is only a draft edit"
        );
    }
}

/// Click the key input, type into it, and feed the input messages back in.
fn type_key(pane: &mut BundlerPane, key: &str) {
    let messages = {
        let mut ui = simulator(pane.view(theme()));
        ui.click(Id::from(KEY_INPUT_ID))
            .expect("the API key input is rendered");
        ui.typewrite(key);
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        messages.iter().any(|m| matches!(m, Message::KeyInput(_))),
        "typing into the key input should publish key input messages: {messages:?}"
    );
    for message in messages {
        assert!(
            pane.update(message).is_none(),
            "typing a key is only a draft edit"
        );
    }
}

/// Click the Save label and return everything the click published.
fn click_save(pane: &BundlerPane) -> Vec<Message> {
    let mut ui = simulator(pane.view(theme()));
    ui.click("Save").expect("the Save label is rendered");
    ui.into_messages().collect()
}

fn save_count(messages: &[Message]) -> usize {
    messages
        .iter()
        .filter(|m| matches!(m, Message::Save))
        .count()
}

/// With no key, Alchemy's requirement is visible and Save is dead.
#[test]
fn alchemy_without_a_key_shows_the_requirement_and_cannot_save() {
    let mut pane = BundlerPane::new(BundlerSettings::default());
    pick(&mut pane, "Alchemy");

    assert!(
        shows(&pane, "An API key is required"),
        "picking Alchemy should ask for a key: {:?}",
        shown(&pane)
    );

    let messages = click_save(&pane);
    assert_eq!(
        save_count(&messages),
        0,
        "Save must be dead while Alchemy has no key: {messages:?}"
    );
}

/// A key with a space cannot go into the endpoint URL; the pane says why and
/// still refuses to save.
#[test]
fn a_key_with_a_space_shows_the_error_and_cannot_save() {
    let mut pane = BundlerPane::new(BundlerSettings::default());
    pick(&mut pane, "Alchemy");
    type_key(&mut pane, "bad key");

    assert!(
        shows(&pane, "That doesn't look like an API key"),
        "a space is not allowed in an Alchemy key: {:?}",
        shown(&pane)
    );
    assert!(
        !shows(&pane, "An API key is required"),
        "the key is present, just malformed: {:?}",
        shown(&pane)
    );

    let messages = click_save(&pane);
    assert_eq!(
        save_count(&messages),
        0,
        "Save must be dead while the key is malformed: {messages:?}"
    );
}

/// A fresh pane, a valid Alchemy key, and one Save click: the draft becomes the
/// saved settings and builds Alchemy's chain-1 endpoint.
#[test]
fn a_valid_alchemy_key_saves_once_and_builds_the_endpoint() {
    let mut pane = BundlerPane::new(BundlerSettings::default());
    pick(&mut pane, "Alchemy");
    type_key(&mut pane, "alch_test-key_2");

    assert!(
        !shows(&pane, "An API key is required"),
        "a key is present: {:?}",
        shown(&pane)
    );
    assert!(
        !shows(&pane, "That doesn't look like an API key"),
        "the key can go into Alchemy's URL: {:?}",
        shown(&pane)
    );

    let messages = click_save(&pane);
    assert_eq!(
        save_count(&messages),
        1,
        "one Save click should publish exactly one Save: {messages:?}"
    );
    let save = messages
        .into_iter()
        .find(|m| matches!(m, Message::Save))
        .expect("the click published Save");

    let settings = match pane.update(save) {
        Some(Outcome::Save(settings)) => settings,
        other => panic!("expected a Save outcome, got {other:?}"),
    };
    assert_eq!(settings.provider, BundlerProvider::Alchemy);
    assert_eq!(settings.alchemy_key.as_deref(), Some("alch_test-key_2"));
    assert_eq!(
        settings
            .endpoint(1)
            .expect("Alchemy serves chain 1")
            .as_str(),
        "https://eth-mainnet.g.alchemy.com/v2/alch_test-key_2"
    );
}
