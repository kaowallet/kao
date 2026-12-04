//! Reopening the Bundler pane from saved settings.
//!
//! A pane built from stored settings starts clean, shows the stored provider and field, and its
//! Save button (reading "Saved") publishes nothing. Switching provider starts a draft; saving it
//! keeps every provider's key, so switching back later finds the old key still usable.

use super::super::bundler_settings::{BundlerPane, Message, Outcome};
use super::super::test_support;
use crate::aa::provider::{BundlerProvider, BundlerSettings};
use crate::ui::kao_theme::{KaoTheme, ThemeKind};
use iced_test::simulator;

fn theme() -> KaoTheme {
    KaoTheme::for_kind(ThemeKind::Mint)
}

fn has(texts: &[String], needle: &str) -> bool {
    texts.iter().any(|s| s == needle)
}

fn checkmarks(texts: &[String]) -> usize {
    texts.iter().filter(|s| s.as_str() == "✓").count()
}

fn saved_alchemy(key: &str) -> BundlerSettings {
    BundlerSettings {
        provider: BundlerProvider::Alchemy,
        alchemy_key: Some(key.into()),
        ..BundlerSettings::default()
    }
}

/// Clicks the provider row `label`, insists it published exactly `Pick(expected)`, and applies it.
fn pick(pane: &mut BundlerPane, label: &str, expected: BundlerProvider) {
    let messages = {
        let mut ui = simulator(pane.view(theme()));
        ui.click(label).expect("the provider row should be drawn");
        ui.into_messages().collect::<Vec<_>>()
    };

    assert!(
        matches!(messages.as_slice(), [Message::Pick(picked)] if *picked == expected),
        "clicking {label:?} should publish one Pick({expected:?}): {messages:?}"
    );
    for message in messages {
        assert!(
            pane.update(message).is_none(),
            "picking a provider should only edit the draft"
        );
    }
}

/// Clicks Save, insists the click published exactly one Save, applies it, and returns what it
/// wrote.
fn press_save(pane: &mut BundlerPane) -> BundlerSettings {
    let messages = {
        let mut ui = simulator(pane.view(theme()));
        ui.click("Save")
            .expect("a dirty, valid pane should draw a pressable Save button");
        ui.into_messages().collect::<Vec<_>>()
    };

    assert_eq!(
        messages.len(),
        1,
        "one Save click should publish exactly one message: {messages:?}"
    );
    assert!(
        matches!(messages.first(), Some(Message::Save)),
        "the Save button published something else: {messages:?}"
    );

    match pane.update(messages.into_iter().next().expect("one message")) {
        Some(Outcome::Save(saved)) => saved,
        other => panic!("Save should produce Outcome::Save, got {other:?}"),
    }
}

/// The field holds the key, so a save would keep it, but the pane draws it masked: one bullet
/// per character, never the key itself. The text-input widget state is still the clear value.
fn assert_key_filled_but_masked(pane: &BundlerPane, key: &str) {
    let masked = "•".repeat(key.chars().count());
    let drawn = test_support::texts(pane.view(theme()));
    assert!(
        !drawn.iter().any(|line| line.contains(key)),
        "the saved key must not be drawn in the clear: {drawn:?}"
    );

    let mut ui = simulator(pane.view(theme()));
    match ui.find(key) {
        Ok(iced_test::selector::Text::Input { .. }) => {}
        other => panic!("the API-key field should hold the saved key: {other:?}"),
    }
    assert!(
        ui.find(masked.as_str()).is_err(),
        "the field state is the key, not the bullets"
    );
}

/// Reopening saved Alchemy shows it picked, its key in the field, and nothing to save.
#[test]
fn saved_alchemy_opens_selected_with_its_key_and_saves_nothing() {
    let key = "alch_SAVED-key_1";
    let pane = BundlerPane::new(saved_alchemy(key));

    let texts = test_support::texts(pane.view(theme()));
    assert!(has(&texts, "Alchemy"), "{texts:?}");
    assert_eq!(checkmarks(&texts), 1, "{texts:?}");
    assert!(has(&texts, "Required for Alchemy."), "{texts:?}");
    assert!(!has(&texts, "Optional for Pimlico."), "{texts:?}");
    assert!(has(&texts, "Saved"), "{texts:?}");
    assert!(!has(&texts, "Save"), "{texts:?}");

    assert_key_filled_but_masked(&pane, key);

    let messages = {
        let mut ui = simulator(pane.view(theme()));
        ui.click("Saved").expect("the Saved button should be drawn");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        messages.is_empty(),
        "clicking an already-saved pane must not publish Save: {messages:?}"
    );
}

/// Reopening a saved custom endpoint shows the Bundler URL field and nothing to save.
#[test]
fn saved_custom_url_opens_filled_and_saves_nothing() {
    let url = "https://bundler.example/{chain_id}/rpc";
    let pane = BundlerPane::new(BundlerSettings {
        provider: BundlerProvider::Custom,
        custom_url: Some(url.into()),
        ..BundlerSettings::default()
    });

    let texts = test_support::texts(pane.view(theme()));
    assert!(has(&texts, "Bundler URL"), "{texts:?}");
    assert!(!has(&texts, "API key"), "{texts:?}");
    assert_eq!(checkmarks(&texts), 1, "{texts:?}");
    assert!(has(&texts, "Saved"), "{texts:?}");
    assert!(!has(&texts, "Save"), "{texts:?}");

    let messages = {
        let mut ui = simulator(pane.view(theme()));
        match ui.find(url) {
            Ok(iced_test::selector::Text::Input { .. }) => {}
            other => panic!("the saved URL should fill the Bundler URL field: {other:?}"),
        }
        ui.click("Saved").expect("the Saved button should be drawn");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        messages.is_empty(),
        "clicking an already-saved pane must not publish Save: {messages:?}"
    );
}

/// Picking Pimlico over saved Alchemy is a change: Save writes Pimlico and keeps the Alchemy key.
#[test]
fn provider_switch_saves_and_keeps_the_alchemy_key() {
    let key = "alch_SAVED-key_1";
    let mut pane = BundlerPane::new(saved_alchemy(key));

    pick(&mut pane, "Pimlico", BundlerProvider::Pimlico);

    let texts = test_support::texts(pane.view(theme()));
    assert!(has(&texts, "Optional for Pimlico."), "{texts:?}");
    assert!(
        has(&texts, "Save"),
        "a provider switch is a change: {texts:?}"
    );
    assert!(!has(&texts, "Saved"), "{texts:?}");
    assert!(
        !has(&texts, "An API key is required"),
        "Pimlico does not need a key: {texts:?}"
    );

    let saved = press_save(&mut pane);
    assert_eq!(saved.provider, BundlerProvider::Pimlico);
    assert_eq!(
        saved.key_of(BundlerProvider::Alchemy),
        Some(key),
        "switching provider must not drop a stored key"
    );
    assert_eq!(saved.pimlico_key, None);

    let redrawn = test_support::texts(pane.view(theme()));
    assert!(
        has(&redrawn, "Saved"),
        "the applied outcome should redraw as saved: {redrawn:?}"
    );
    assert!(!has(&redrawn, "Save"), "{redrawn:?}");
}

/// Going back to Alchemy after a Pimlico save still finds its key: no missing-key error.
#[test]
fn returning_to_alchemy_after_saving_pimlico_keeps_its_key() {
    let key = "alch_SAVED-key_1";
    let mut pane = BundlerPane::new(saved_alchemy(key));

    pick(&mut pane, "Pimlico", BundlerProvider::Pimlico);
    let saved = press_save(&mut pane);
    assert_eq!(saved.provider, BundlerProvider::Pimlico);

    pick(&mut pane, "Alchemy", BundlerProvider::Alchemy);

    let texts = test_support::texts(pane.view(theme()));
    assert!(has(&texts, "Required for Alchemy."), "{texts:?}");
    assert!(
        !has(&texts, "An API key is required"),
        "Alchemy's saved key survived the Pimlico save: {texts:?}"
    );
    assert!(
        !has(&texts, "That doesn't look like an API key"),
        "the saved key is valid: {texts:?}"
    );
    assert!(
        has(&texts, "Save"),
        "picking Alchemy is a change: {texts:?}"
    );

    assert_key_filled_but_masked(&pane, key);

    let resaved = press_save(&mut pane);
    assert_eq!(resaved.provider, BundlerProvider::Alchemy);
    assert_eq!(resaved.key_of(BundlerProvider::Alchemy), Some(key));
}
