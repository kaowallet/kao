//! Settings → Bundler → Custom, driven through the real widget tree: selecting
//! the provider, typing a URL into the field by its stable ID, the refusal note,
//! the Save gating, and the endpoint the saved value builds.

use iced::widget::Id;
use iced_test::simulator;

use super::super::bundler_settings::{BundlerPane, Message, Outcome, URL_INPUT_ID};
use super::super::test_support;
use crate::aa::provider::{BundlerProvider, BundlerSettings};
use crate::ui::kao_theme::{KaoTheme, ThemeKind};

const URL_ERROR: &str = "Use an https URL, or http on this machine";
const URL_HINT: &str = "Write {chain_id} where the chain goes, to use one URL for every chain.";

fn theme() -> KaoTheme {
    KaoTheme::for_kind(ThemeKind::Mint)
}

fn apply(pane: &mut BundlerPane, messages: Vec<Message>) {
    for message in messages {
        let _ = pane.update(message);
    }
}

/// Clicks the Custom provider row in the real view and applies what it publishes.
fn select_custom(pane: &mut BundlerPane) {
    let messages = {
        let mut ui = simulator(pane.view(theme()));
        ui.click("Custom URL")
            .expect("the Custom provider row should be rendered");
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        matches!(
            messages.as_slice(),
            [Message::Pick(BundlerProvider::Custom)]
        ),
        "{messages:?}"
    );
    apply(pane, messages);
}

/// Types `url` into the custom URL input, found by its stable ID, and applies
/// the input messages.
fn type_url(pane: &mut BundlerPane, url: &str) {
    let messages = {
        let mut ui = simulator(pane.view(theme()));
        ui.click(Id::from(URL_INPUT_ID))
            .expect("the custom URL input should be rendered");
        ui.typewrite(url);
        ui.into_messages().collect::<Vec<_>>()
    };
    assert!(
        !messages.is_empty(),
        "typing into the URL field should publish input messages"
    );
    assert!(
        messages.iter().all(|m| matches!(m, Message::UrlInput(_))),
        "{messages:?}"
    );
    apply(pane, messages);
}

/// Clicks the Save button in the real view and returns what it published. The
/// button renders whether or not it is live, so this works for a dead Save too.
fn click_save(pane: &BundlerPane) -> Vec<Message> {
    let mut ui = simulator(pane.view(theme()));
    ui.click("Save")
        .expect("the Save button should be rendered");
    ui.into_messages().collect::<Vec<_>>()
}

/// Clicks the live Save button and returns the settings it hands back.
fn click_save_and_take(pane: &mut BundlerPane) -> BundlerSettings {
    let messages = click_save(pane);
    assert!(
        matches!(messages.as_slice(), [Message::Save]),
        "{messages:?}"
    );
    match pane.update(messages.into_iter().next().expect("one Save message")) {
        Some(Outcome::Save(settings)) => settings,
        other => panic!("expected a Save outcome, got {other:?}"),
    }
}

/// A custom URL that is neither encrypted nor local is refused, and Save never
/// fires while it is shown.
#[test]
fn a_cleartext_url_shows_the_error_and_save_stays_dead() {
    let mut pane = BundlerPane::new(BundlerSettings::default());
    select_custom(&mut pane);

    {
        let mut ui = simulator(pane.view(theme()));
        assert!(
            ui.find("Enter a bundler URL").is_ok(),
            "Custom with no URL should ask for one"
        );
        ui.click("Save")
            .expect("the Save button should be rendered");
        assert!(
            !ui.into_messages().any(|m| matches!(m, Message::Save)),
            "Save must not fire while the URL is missing"
        );
    }

    type_url(&mut pane, "http://bundler.example");

    let drawn = test_support::texts(pane.view(theme()));
    assert!(drawn.iter().any(|s| s == URL_ERROR), "{drawn:?}");
    assert!(
        !drawn.iter().any(|s| s == URL_HINT),
        "the error replaces the hint: {drawn:?}"
    );

    let mut ui = simulator(pane.view(theme()));
    assert!(ui.find(URL_ERROR).is_ok(), "the refusal should be visible");
    ui.click("Save")
        .expect("the Save button should be rendered");
    assert!(
        !ui.into_messages().any(|m| matches!(m, Message::Save)),
        "a cleartext URL must not save"
    );
}

/// An https URL with the chain placeholder saves, is kept verbatim, and builds
/// the per-chain endpoint.
#[test]
fn an_https_url_with_a_chain_placeholder_saves_and_builds_the_endpoint() {
    let mut pane = BundlerPane::new(BundlerSettings::default());
    select_custom(&mut pane);
    type_url(&mut pane, "https://bundler.example/{chain_id}/rpc");

    {
        let mut ui = simulator(pane.view(theme()));
        assert!(
            ui.find(URL_ERROR).is_err(),
            "a valid URL must not show the error"
        );
        assert!(ui.find("Enter a bundler URL").is_err());
        assert!(
            ui.find(URL_HINT).is_ok(),
            "the chain-id hint should be shown"
        );
    }

    let settings = click_save_and_take(&mut pane);
    assert_eq!(settings.provider, BundlerProvider::Custom);
    assert_eq!(
        settings.custom_url.as_deref(),
        Some("https://bundler.example/{chain_id}/rpc")
    );
    assert_eq!(
        settings
            .endpoint(10)
            .expect("an endpoint for chain 10")
            .as_str(),
        "https://bundler.example/10/rpc"
    );
}

/// Plain http is fine for a bundler on this machine and refused for one on the
/// LAN, which would send operations across the network in the clear.
#[test]
fn plain_http_is_accepted_on_this_machine_and_refused_on_the_lan() {
    let mut local = BundlerPane::new(BundlerSettings::default());
    select_custom(&mut local);
    type_url(&mut local, "http://localhost:4337/rpc");

    {
        let mut ui = simulator(local.view(theme()));
        assert!(
            ui.find(URL_ERROR).is_err(),
            "localhost is this machine, so plain http is accepted"
        );
    }

    let settings = click_save_and_take(&mut local);
    assert_eq!(settings.provider, BundlerProvider::Custom);
    assert_eq!(
        settings.custom_url.as_deref(),
        Some("http://localhost:4337/rpc")
    );
    assert_eq!(
        settings
            .endpoint(1)
            .expect("an endpoint for chain 1")
            .as_str(),
        "http://localhost:4337/rpc"
    );

    let mut lan = BundlerPane::new(BundlerSettings::default());
    select_custom(&mut lan);
    type_url(&mut lan, "http://192.168.1.5:4337");

    let mut ui = simulator(lan.view(theme()));
    assert!(
        ui.find(URL_ERROR).is_ok(),
        "a LAN address is not this machine"
    );
    ui.click("Save")
        .expect("the Save button should be rendered");
    assert!(
        !ui.into_messages().any(|m| matches!(m, Message::Save)),
        "a LAN cleartext URL must not save"
    );
}
