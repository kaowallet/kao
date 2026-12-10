//! Pimlico's API key is optional: typing one must keep it masked and save it,
//! and clearing a stored one must go back to the public endpoint. Neither
//! path may show the errors reserved for providers that require a key.

use super::super::bundler_settings::{BundlerPane, KEY_INPUT_ID, Message, Outcome};
use super::super::test_support;
use crate::aa::provider::{BundlerProvider, BundlerSettings};
use crate::ui::kao_theme::{KaoTheme, ThemeKind};
use iced::widget::Id;
use iced_test::simulator;

const KEY: &str = "pim_test-key_1";
const PUBLIC_HINT: &str = "Without a key the public endpoint is used: 20 requests a minute.";

fn theme() -> KaoTheme {
    KaoTheme::for_kind(ThemeKind::Mint)
}

fn texts(pane: &BundlerPane) -> Vec<String> {
    test_support::texts(pane.view(theme()))
}

fn assert_no_required_key_errors(drawn: &[String]) {
    for error in [
        "An API key is required",
        "That doesn't look like an API key",
    ] {
        assert!(
            !drawn.iter().any(|line| line == error),
            "{error:?} must not be shown for Pimlico's optional key: {drawn:?}"
        );
    }
}

/// Typing a Pimlico key through the real widget masks it, enables Save, and
/// the outcome carries the key. Once applied, the pane calls itself saved.
#[test]
fn typing_a_pimlico_key_masks_it_and_saves_it() {
    let mut pane = BundlerPane::new(BundlerSettings::default());

    let typed = {
        let mut ui = simulator(pane.view(theme()));
        ui.click(Id::new(KEY_INPUT_ID))
            .expect("the API key input is rendered");
        ui.typewrite(KEY);
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(!typed.is_empty(), "typing should emit input messages");
    for message in typed {
        assert!(
            pane.update(message).is_none(),
            "typing only updates the draft"
        );
    }

    // A secure input draws bullets, never the key — both in the rendered text
    // and in the widget state the text selector reads.
    let drawn = texts(&pane);
    assert!(
        !drawn.iter().any(|line| line.contains(KEY)),
        "the clear key must not be drawn: {drawn:?}"
    );
    let masked = "•".repeat(KEY.chars().count());
    {
        let mut ui = simulator(pane.view(theme()));
        assert!(
            ui.find(KEY).is_err(),
            "the secure input must mask the key from text selection"
        );
        match ui.find(masked.as_str()) {
            Ok(iced_test::selector::Text::Input { .. }) => {}
            other => panic!("the secure field should show one bullet per key character: {other:?}"),
        }
    }

    let clicked = {
        let mut ui = simulator(pane.view(theme()));
        ui.click("Save")
            .expect("Save is pressable with a valid optional key");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        matches!(clicked.as_slice(), [Message::Save]),
        "Save should emit exactly one message: {clicked:?}"
    );

    let outcome = pane
        .update(clicked.into_iter().next().expect("one message"))
        .expect("a valid, changed draft saves");
    let Outcome::Save(saved) = outcome else {
        panic!("expected a Save outcome");
    };
    assert_eq!(saved.provider, BundlerProvider::Pimlico);
    assert_eq!(saved.pimlico_key.as_deref(), Some(KEY));

    let mut ui = simulator(pane.view(theme()));
    assert!(
        ui.find("Saved").is_ok(),
        "the redrawn pane should show the settings as saved"
    );
}

/// A pane created from stored settings starts clean; clearing its key makes
/// it dirty, and saving that draft drops the key in favour of the public
/// endpoint.
#[test]
fn clearing_a_saved_pimlico_key_falls_back_to_the_public_endpoint() {
    let mut pane = BundlerPane::new(BundlerSettings {
        provider: BundlerProvider::Pimlico,
        pimlico_key: Some("pim_existing-key_1".to_string()),
        ..BundlerSettings::default()
    });

    {
        let mut ui = simulator(pane.view(theme()));
        assert!(ui.find("Saved").is_ok(), "a stored key starts saved");
        assert!(ui.find("Save").is_err(), "nothing to save yet");
    }

    assert!(
        pane.update(Message::KeyInput("".into())).is_none(),
        "clearing the buffer only updates the draft"
    );

    {
        let mut ui = simulator(pane.view(theme()));
        assert!(
            ui.find("Save").is_ok(),
            "clearing the key makes the pane dirty"
        );
        assert!(ui.find("Saved").is_err(), "the pane is no longer clean");
    }

    let clicked = {
        let mut ui = simulator(pane.view(theme()));
        ui.click("Save").expect("Save is pressable after clearing");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(matches!(clicked.as_slice(), [Message::Save]), "{clicked:?}");

    let outcome = pane
        .update(clicked.into_iter().next().expect("one message"))
        .expect("clearing the optional key is a valid change");
    let Outcome::Save(saved) = outcome else {
        panic!("expected a Save outcome");
    };
    assert_eq!(saved.provider, BundlerProvider::Pimlico);
    assert!(
        saved.pimlico_key.is_none(),
        "no key means the public endpoint"
    );
    assert_eq!(
        saved.endpoint(1).expect("the public endpoint").as_str(),
        "https://public.pimlico.io/v2/1/rpc"
    );
}

/// The keyless hint is shown both when the field is empty and when a valid
/// optional key is present; neither the "required" nor the "malformed" error
/// appears for Pimlico.
#[test]
fn an_optional_pimlico_key_shows_no_required_or_invalid_errors() {
    let mut pane = BundlerPane::new(BundlerSettings::default());

    let empty = texts(&pane);
    assert!(
        empty.iter().any(|line| line == PUBLIC_HINT),
        "Pimlico should explain the keyless endpoint: {empty:?}"
    );
    assert_no_required_key_errors(&empty);

    assert!(pane.update(Message::KeyInput(KEY.into())).is_none());
    let with_key = texts(&pane);
    assert!(
        with_key.iter().any(|line| line == PUBLIC_HINT),
        "the optional hint stays under a valid key: {with_key:?}"
    );
    assert_no_required_key_errors(&with_key);

    let clicked = {
        let mut ui = simulator(pane.view(theme()));
        ui.click("Save").expect("an optional key is saveable");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(matches!(clicked.as_slice(), [Message::Save]), "{clicked:?}");

    match pane.update(clicked.into_iter().next().expect("one message")) {
        Some(Outcome::Save(saved)) => {
            assert_eq!(saved.provider, BundlerProvider::Pimlico);
            assert_eq!(saved.pimlico_key.as_deref(), Some(KEY));
        }
        other => panic!("expected a Save outcome, got {other:?}"),
    }

    let after = texts(&pane);
    assert_no_required_key_errors(&after);
}
