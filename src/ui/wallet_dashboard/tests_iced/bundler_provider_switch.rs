//! Provider switching in Settings → Bundler, driven through the real widget tree.
//!
//! The pane's own unit tests call `update` directly. These tests click the provider rows and
//! the buttons the user sees, feed what the widgets publish back through `BundlerPane::update`,
//! and assert on the redrawn view. No private field of the pane is inspected.

use iced::widget::Id;
use iced_test::simulator;

use super::super::bundler_settings::{BundlerPane, KEY_INPUT_ID, Message};
use super::super::test_support;
use crate::aa::provider::{BundlerProvider, BundlerSettings};
use crate::ui::kao_theme::{KaoTheme, ThemeKind};

fn theme() -> KaoTheme {
    KaoTheme::for_kind(ThemeKind::Mint)
}

fn drawn_texts(pane: &BundlerPane) -> Vec<String> {
    test_support::texts(pane.view(theme()))
}

/// Clicks a provider row in `pane`'s view and applies every message the click published.
fn pick(pane: &mut BundlerPane, provider: BundlerProvider) {
    let published = {
        let mut ui = simulator(pane.view(theme()));
        ui.click(provider.label())
            .unwrap_or_else(|error| panic!("{} row is not clickable: {error}", provider.label()));
        ui.into_messages().collect::<Vec<_>>()
    };
    assert_eq!(
        published.len(),
        1,
        "clicking {} should publish exactly one message: {published:?}",
        provider.label()
    );
    assert!(
        matches!(&published[0], Message::Pick(picked) if *picked == provider),
        "clicking {} should pick it: {published:?}",
        provider.label()
    );
    for message in published {
        assert!(
            pane.update(message).is_none(),
            "picking a provider must not close or save the pane"
        );
    }
}

/// Clicks `label` in `pane`'s view and returns everything the click published.
fn click(pane: &BundlerPane, label: &str) -> Vec<Message> {
    let mut ui = simulator(pane.view(theme()));
    ui.click(label)
        .unwrap_or_else(|error| panic!("{label:?} is not drawn or clickable: {error}"));
    ui.into_messages().collect()
}

#[test]
fn provider_rows_switch_the_field_and_its_sub_line() {
    for provider in BundlerProvider::ALL {
        let mut pane = BundlerPane::new(BundlerSettings::default());
        pick(&mut pane, provider);

        let (heading, sub_line, other_heading) = match provider {
            BundlerProvider::Pimlico => ("API key", "Optional for Pimlico.", "Bundler URL"),
            BundlerProvider::Alchemy => ("API key", "Required for Alchemy.", "Bundler URL"),
            BundlerProvider::Candide => ("API key", "Required for Candide.", "Bundler URL"),
            BundlerProvider::Custom => (
                "Bundler URL",
                "Your own bundler, or another provider's endpoint.",
                "API key",
            ),
        };
        let drawn = drawn_texts(&pane);
        assert!(
            drawn.iter().any(|line| line == heading),
            "{}: the pane should show the {heading:?} field: {drawn:?}",
            provider.label()
        );
        assert!(
            drawn.iter().any(|line| line == sub_line),
            "{}: the field should explain itself with {sub_line:?}: {drawn:?}",
            provider.label()
        );
        assert!(
            !drawn.iter().any(|line| line == other_heading),
            "{}: the {other_heading:?} field belongs to another provider: {drawn:?}",
            provider.label()
        );
    }
}

#[test]
fn alchemy_and_candide_without_keys_show_the_error_and_cannot_save() {
    for provider in [BundlerProvider::Alchemy, BundlerProvider::Candide] {
        let mut pane = BundlerPane::new(BundlerSettings::default());
        pick(&mut pane, provider);

        let drawn = drawn_texts(&pane);
        assert!(
            drawn.iter().any(|line| line == "An API key is required"),
            "{}: an empty required key should be called out: {drawn:?}",
            provider.label()
        );
        assert!(
            drawn.iter().any(|line| line == "Save"),
            "{}: the provider changed, so the button says Save: {drawn:?}",
            provider.label()
        );

        let published = click(&pane, "Save");
        assert!(
            !published.iter().any(|m| matches!(m, Message::Save)),
            "{}: Save must stay dead without its key: {published:?}",
            provider.label()
        );
    }
}

#[test]
fn pimlico_save_waits_for_a_change_and_custom_waits_for_a_url() {
    // Pimlico selected from the start: the pane is valid, but nothing has changed.
    let mut pane = BundlerPane::new(BundlerSettings::default());
    pick(&mut pane, BundlerProvider::Pimlico);
    let drawn = drawn_texts(&pane);
    assert!(
        drawn.iter().any(|line| line == "Saved"),
        "a clean pane should say Saved: {drawn:?}"
    );
    let published = click(&pane, "Saved");
    assert!(
        !published.iter().any(|m| matches!(m, Message::Save)),
        "a clean pane must not save: {published:?}"
    );

    // Typing an optional Pimlico key is a change, so the only reason it was dead was
    // cleanliness; Pimlico itself has no field problem.
    let typed = {
        let mut ui = simulator(pane.view(theme()));
        ui.click(Id::from(KEY_INPUT_ID))
            .expect("the Pimlico key input is drawn");
        let _ = ui.typewrite("pim_key");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(!typed.is_empty(), "typing should emit key input messages");
    for message in typed {
        assert!(
            pane.update(message).is_none(),
            "typing a key must not close or save the pane"
        );
    }
    let drawn = drawn_texts(&pane);
    assert!(
        drawn.iter().any(|line| line == "Save"),
        "a changed pane should say Save: {drawn:?}"
    );
    let published = click(&pane, "Save");
    assert!(
        published.iter().any(|m| matches!(m, Message::Save)),
        "a valid change should let Save publish its message: {published:?}"
    );

    // Switching the same pane to Custom makes Save dirty again, but a missing URL blocks it.
    pick(&mut pane, BundlerProvider::Custom);
    let drawn = drawn_texts(&pane);
    assert!(
        drawn.iter().any(|line| line == "Enter a bundler URL"),
        "Custom without a URL should be called out: {drawn:?}"
    );
    let published = click(&pane, "Save");
    assert!(
        !published.iter().any(|m| matches!(m, Message::Save)),
        "Custom without a URL must not save: {published:?}"
    );
}
