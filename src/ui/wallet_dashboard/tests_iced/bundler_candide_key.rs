//! Candide's required key, the per-provider key buffers, and the secure field:
//! what a user sees and gets when the bundler pane is driven through the real
//! widget tree.

use super::super::bundler_settings::{BundlerPane, KEY_INPUT_ID, Message, Outcome};
use super::super::test_support;
use crate::aa::provider::{BundlerProvider, BundlerSettings};
use crate::ui::kao_theme::{KaoTheme, ThemeKind};
use iced::widget::Id;
use iced_test::simulator;

const PIMLICO_KEY: &str = "pim_test-key_1";
const ALCHEMY_KEY: &str = "alch_test-key_2";
const CANDIDE_KEY: &str = "cand_test-key_3";

fn theme() -> KaoTheme {
    KaoTheme::for_kind(ThemeKind::Mint)
}

/// Every message a click on the exact text `label` publishes.
fn click_text(pane: &BundlerPane, label: &str) -> Vec<Message> {
    let mut ui = simulator(pane.view(theme()));
    ui.click(label)
        .unwrap_or_else(|error| panic!("{label:?} should be clickable: {error}"));
    ui.into_messages().collect()
}

/// Type into the secure key field of the provider currently picked.
fn type_key(pane: &BundlerPane, key: &str) -> Vec<Message> {
    let mut ui = simulator(pane.view(theme()));
    ui.click(Id::from(KEY_INPUT_ID))
        .expect("the bundler key input is rendered");
    ui.typewrite(key);
    ui.into_messages().collect()
}

/// Feed `messages` to the pane and return the outcome it produced, if any.
fn apply(pane: &mut BundlerPane, messages: Vec<Message>) -> Option<Outcome> {
    messages
        .into_iter()
        .filter_map(|message| pane.update(message))
        .last()
}

/// Pick a provider by clicking its row, as a user would.
fn pick(pane: &mut BundlerPane, provider: BundlerProvider) {
    let messages = click_text(pane, provider.label());
    assert!(
        matches!(messages.as_slice(), [Message::Pick(picked)] if *picked == provider),
        "clicking {} picks it: {messages:?}",
        provider.label()
    );
    assert!(
        apply(pane, messages).is_none(),
        "picking a provider saves nothing by itself"
    );
}

/// Click Save through the view and return the settings it handed back.
fn save(pane: &mut BundlerPane) -> BundlerSettings {
    let messages = click_text(pane, "Save");
    match apply(pane, messages) {
        Some(Outcome::Save(settings)) => settings,
        other => panic!("Save should hand back settings, got {other:?}"),
    }
}

fn rendered(pane: &BundlerPane) -> Vec<String> {
    test_support::texts(pane.view(theme()))
}

fn assert_no_missing_key(pane: &BundlerPane, provider: &str) {
    let shown = rendered(pane);
    assert!(
        !shown.iter().any(|line| line == "An API key is required"),
        "{provider}'s saved key should satisfy the field: {shown:?}"
    );
}

/// The secure field of the picked provider holds `key`: it renders one bullet
/// per character and never exposes the clear key to text selection.
fn assert_key_in_field(pane: &BundlerPane, key: &str) {
    let masked = "•".repeat(key.chars().count());
    let mut ui = simulator(pane.view(theme()));
    assert!(
        ui.find(key).is_err(),
        "the saved key should not be readable in the clear"
    );
    match ui.find(masked.as_str()) {
        Ok(iced_test::selector::Text::Input { .. }) => {}
        other => panic!("the saved key should fill the secure field masked: {other:?}"),
    }
}

/// An unchanged pane says Saved, and its button publishes nothing.
fn assert_saved_and_inert(pane: &BundlerPane) {
    let shown = rendered(pane);
    assert!(
        shown.iter().any(|line| line == "Saved"),
        "an unchanged pane says Saved: {shown:?}"
    );
    assert!(
        click_text(pane, "Saved").is_empty(),
        "a clean Save button publishes nothing"
    );
}

/// Candide has no public endpoint: an empty key is called out and Save stays
/// dead; typing a valid key wakes Save, and the outcome names Candide and
/// builds a working Base endpoint.
#[test]
fn candide_requires_a_key_then_saves_it_through_the_view() {
    let mut pane = BundlerPane::new(BundlerSettings::default());
    pick(&mut pane, BundlerProvider::Candide);

    let shown = rendered(&pane);
    assert!(
        shown.iter().any(|line| line == "An API key is required"),
        "an empty Candide key is called out: {shown:?}"
    );
    let dead = click_text(&pane, "Save");
    assert!(
        !dead.iter().any(|message| matches!(message, Message::Save)),
        "Save is dead without a key: {dead:?}"
    );

    let typed = type_key(&pane, CANDIDE_KEY);
    assert!(!typed.is_empty(), "typing should reach the key field");
    assert!(
        typed
            .iter()
            .all(|message| matches!(message, Message::KeyInput(_))),
        "typing only edits the key: {typed:?}"
    );
    assert!(apply(&mut pane, typed).is_none(), "typing saves nothing");

    let clicked = click_text(&pane, "Save");
    assert!(
        matches!(clicked.as_slice(), [Message::Save]),
        "a valid key wakes Save: {clicked:?}"
    );
    let settings = match apply(&mut pane, clicked) {
        Some(Outcome::Save(settings)) => settings,
        other => panic!("Save should hand back settings, got {other:?}"),
    };
    assert_eq!(settings.provider, BundlerProvider::Candide);
    assert_eq!(settings.candide_key.as_deref(), Some(CANDIDE_KEY));
    let endpoint = settings.endpoint(8453).expect("Candide serves Base");
    assert_eq!(
        endpoint.as_str(),
        "https://api.candide.dev/api/v3/8453/cand_test-key_3"
    );
}

/// Each provider's key lives in its own buffer. A pane seeded from disk opens
/// clean on Pimlico; clicking through Candide, back to Pimlico and then
/// Alchemy never reports a missing key, and storing each choice carries every
/// other provider's key along.
#[test]
fn switching_saved_providers_keeps_every_key() {
    let mut pane = BundlerPane::new(BundlerSettings {
        provider: BundlerProvider::Pimlico,
        pimlico_key: Some(PIMLICO_KEY.into()),
        alchemy_key: Some(ALCHEMY_KEY.into()),
        candide_key: Some(CANDIDE_KEY.into()),
        custom_url: None,
    });

    // The pane opens on the saved settings: clean, keyed, and Save is inert.
    assert_no_missing_key(&pane, "Pimlico");
    assert_key_in_field(&pane, PIMLICO_KEY);
    assert_saved_and_inert(&pane);

    // Candide's saved key is already in its buffer, so nothing is missing.
    // Picking a provider changes the draft (the choice itself), so store that
    // choice once; every saved key must come along unchanged.
    pick(&mut pane, BundlerProvider::Candide);
    assert_no_missing_key(&pane, "Candide");
    assert_key_in_field(&pane, CANDIDE_KEY);
    let saved = save(&mut pane);
    assert_eq!(saved.provider, BundlerProvider::Candide);
    assert_eq!(saved.pimlico_key.as_deref(), Some(PIMLICO_KEY));
    assert_eq!(saved.alchemy_key.as_deref(), Some(ALCHEMY_KEY));
    assert_eq!(saved.candide_key.as_deref(), Some(CANDIDE_KEY));
    assert!(saved.endpoint(8453).is_ok());
    assert_no_missing_key(&pane, "Candide");
    assert_saved_and_inert(&pane);

    // Back to Pimlico: its key survived the detour and is used, not dropped.
    pick(&mut pane, BundlerProvider::Pimlico);
    assert_no_missing_key(&pane, "Pimlico");
    assert_key_in_field(&pane, PIMLICO_KEY);
    let saved = save(&mut pane);
    assert_eq!(saved.provider, BundlerProvider::Pimlico);
    assert_eq!(saved.pimlico_key.as_deref(), Some(PIMLICO_KEY));
    assert_eq!(saved.alchemy_key.as_deref(), Some(ALCHEMY_KEY));
    assert_eq!(saved.candide_key.as_deref(), Some(CANDIDE_KEY));
    assert_eq!(
        saved.endpoint(8453).expect("Pimlico serves Base").as_str(),
        "https://api.pimlico.io/v2/8453/rpc?apikey=pim_test-key_1"
    );
    assert_saved_and_inert(&pane);

    // Alchemy's saved key also satisfies its required field.
    pick(&mut pane, BundlerProvider::Alchemy);
    assert_no_missing_key(&pane, "Alchemy");
    assert_key_in_field(&pane, ALCHEMY_KEY);
    let saved = save(&mut pane);
    assert_eq!(saved.provider, BundlerProvider::Alchemy);
    assert_eq!(saved.pimlico_key.as_deref(), Some(PIMLICO_KEY));
    assert_eq!(saved.alchemy_key.as_deref(), Some(ALCHEMY_KEY));
    assert_eq!(saved.candide_key.as_deref(), Some(CANDIDE_KEY));
    assert_eq!(
        saved.endpoint(8453).expect("Alchemy serves Base").as_str(),
        "https://base-mainnet.g.alchemy.com/v2/alch_test-key_2"
    );
    assert_saved_and_inert(&pane);
}

/// The key field is secure, so what the user typed is never drawn in the
/// clear in the rendered text.
#[test]
fn the_typed_candide_key_never_appears_in_rendered_text() {
    let mut pane = BundlerPane::new(BundlerSettings::default());
    pick(&mut pane, BundlerProvider::Candide);
    let typed = type_key(&pane, CANDIDE_KEY);
    assert!(!typed.is_empty(), "typing should reach the key field");
    assert!(apply(&mut pane, typed).is_none(), "typing saves nothing");

    let shown = rendered(&pane);
    assert!(
        !shown.iter().any(|line| line.contains(CANDIDE_KEY)),
        "the clear key is never drawn: {shown:?}"
    );
    assert!(
        !shown.iter().any(|line| line.contains("cand_")),
        "no fragment of the key is drawn: {shown:?}"
    );
}
