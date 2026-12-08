//! What Settings → Bundler shows the moment it opens: the provider list with exactly one
//! selected row, the field for the picked provider, and the save button in its stored state.

use super::super::bundler_settings::BundlerPane;
use super::super::test_support;
use crate::aa::provider::{BundlerProvider, BundlerSettings};
use crate::ui::kao_theme::{KaoTheme, ThemeKind};

fn theme() -> KaoTheme {
    KaoTheme::for_kind(ThemeKind::Mint)
}

fn has(texts: &[String], needle: &str) -> bool {
    texts.iter().any(|s| s == needle)
}

/// The selected provider draws a "✓"; every other row draws a blank of the same size.
fn checkmarks(texts: &[String]) -> usize {
    texts.iter().filter(|s| s.as_str() == "✓").count()
}

/// A fresh pane offers every provider, starts on Pimlico (whose key is optional), and already
/// reads "Saved" because the draft matches the stored settings.
#[test]
fn default_pane_lists_every_provider_with_one_checkmark() {
    let pane = BundlerPane::new(BundlerSettings::default());
    let texts = test_support::texts(pane.view(theme()));

    for provider in BundlerProvider::ALL {
        assert!(
            has(&texts, provider.label()),
            "missing {:?}: {texts:?}",
            provider.label()
        );
    }
    assert_eq!(checkmarks(&texts), 1, "{texts:?}");
    // The field section follows the picked provider, so this pins the checkmark on Pimlico.
    assert!(has(&texts, "API key"), "{texts:?}");
    assert!(has(&texts, "Optional for Pimlico."), "{texts:?}");
    assert!(has(&texts, "Saved"), "{texts:?}");
}

/// Saved Alchemy settings open with Alchemy as the picked provider, its required-key field,
/// the shared dashboard hint, and the button still reading "Saved".
#[test]
fn saved_alchemy_settings_open_on_alchemy() {
    let saved = BundlerSettings {
        provider: BundlerProvider::Alchemy,
        alchemy_key: Some("alch_KEY-2".into()),
        ..BundlerSettings::default()
    };
    let pane = BundlerPane::new(saved);
    let texts = test_support::texts(pane.view(theme()));

    assert!(has(&texts, "Alchemy"), "{texts:?}");
    assert_eq!(checkmarks(&texts), 1, "{texts:?}");
    assert!(has(&texts, "Required for Alchemy."), "{texts:?}");
    assert!(
        has(
            &texts,
            "From your dashboard at the provider. Stored encrypted in your wallet, with this account."
        ),
        "{texts:?}"
    );
    assert!(has(&texts, "Saved"), "{texts:?}");
    assert!(!has(&texts, "Optional for Pimlico."), "{texts:?}");
}

/// A saved custom endpoint opens on the "Bundler URL" field with the chain-id template hint,
/// not on an API-key field.
#[test]
fn saved_custom_url_opens_on_the_url_field() {
    let saved = BundlerSettings {
        provider: BundlerProvider::Custom,
        custom_url: Some("https://bundler.example/{chain_id}/rpc".into()),
        ..BundlerSettings::default()
    };
    let pane = BundlerPane::new(saved);
    let texts = test_support::texts(pane.view(theme()));

    assert!(has(&texts, "Bundler URL"), "{texts:?}");
    assert!(
        has(
            &texts,
            "Write {chain_id} where the chain goes, to use one URL for every chain."
        ),
        "{texts:?}"
    );
    assert!(!has(&texts, "API key"), "{texts:?}");
    assert_eq!(checkmarks(&texts), 1, "{texts:?}");
    assert!(has(&texts, "Saved"), "{texts:?}");
}
