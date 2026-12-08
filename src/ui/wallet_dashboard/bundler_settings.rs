//! Settings → Bundler: which ERC-4337 bundler the active smart account's operations go to.
//!
//! The choice is per account, not system-wide: each smart account keeps its own provider and
//! keys, stored encrypted in the wallet beside it, so two accounts never have to share a key
//! that would tie them together at the provider. It is first made as a step of creating the
//! account (`connect_security_key`), through the same [`BundlerPane::editor`].
//!
//! The pane edits a draft and hands the whole of it back on Save; the dashboard stores it with
//! the account. Every provider's key is kept, so trying another provider doesn't lose one.

use alloy::primitives::Address;
use iced::border::Radius;
use iced::widget::{Space, button, column, container, row, text, text_input};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding};
use zeroize::Zeroizing;

use crate::aa::provider::{
    BundlerProvider, BundlerSettings, KeyNeed, valid_api_key, valid_custom_url,
};
use crate::trace::SecretInput;
use crate::ui::kao_theme::{KaoTheme, with_alpha};
use crate::ui::kao_widgets::{
    black, bold, caution_color, ghost_button, hover_tint, kao_scrollable_style, mono,
    primary_button, section, text_input_style,
};

pub const KEY_INPUT_ID: &str = "bundler_key_input";
pub const URL_INPUT_ID: &str = "bundler_url_input";

#[derive(Debug, Clone)]
pub enum Message {
    Back,
    Pick(BundlerProvider),
    /// The key of the provider currently picked.
    KeyInput(SecretInput),
    /// The custom URL. Secret too: such a URL often carries a key.
    UrlInput(SecretInput),
    Save,
}

#[derive(Debug)]
pub enum Outcome {
    Closed,
    /// Write these settings. The pane already shows them as saved.
    Save(BundlerSettings),
}

impl Outcome {
    fn name(&self) -> &'static str {
        match self {
            Outcome::Closed => "Closed",
            Outcome::Save(_) => "Save",
        }
    }
}

pub struct BundlerPane {
    /// Whose bundler this is, as Settings shows it.
    scope: Scope,
    provider: BundlerProvider,
    pimlico_key: Zeroizing<String>,
    alchemy_key: Zeroizing<String>,
    candide_key: Zeroizing<String>,
    custom_url: Zeroizing<String>,
    /// What is on disk, to tell whether the draft differs.
    saved: BundlerSettings,
}

/// Whose bundler the pane edits.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Scope {
    /// A draft with no account yet: the creation step, and tests of the editor alone.
    Draft,
    /// The active smart account's, labeled as the account list labels it.
    Account { address: Address, label: String },
    /// The active account isn't a smart account: it has no bundler to choose.
    NoSmartAccount,
}

// Not derived: the buffers hold keys.
impl std::fmt::Debug for BundlerPane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundlerPane")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl BundlerPane {
    /// A draft seeded from `saved`, belonging to no account yet.
    pub fn new(saved: BundlerSettings) -> Self {
        Self::with_scope(Scope::Draft, saved)
    }

    /// The bundler of the smart account at `address`, shown as `label`.
    pub fn for_account(address: Address, label: String, saved: BundlerSettings) -> Self {
        Self::with_scope(Scope::Account { address, label }, saved)
    }

    /// The pane for an active account that isn't a smart account: it says so, and edits nothing.
    pub fn no_smart_account() -> Self {
        Self::with_scope(Scope::NoSmartAccount, BundlerSettings::default())
    }

    fn with_scope(scope: Scope, saved: BundlerSettings) -> Self {
        let buffer = |v: &Option<String>| Zeroizing::new(v.clone().unwrap_or_default());
        Self {
            scope,
            provider: saved.provider,
            pimlico_key: buffer(&saved.pimlico_key),
            alchemy_key: buffer(&saved.alchemy_key),
            candide_key: buffer(&saved.candide_key),
            custom_url: buffer(&saved.custom_url),
            saved,
        }
    }

    /// The smart account whose bundler this is, when it is one's.
    pub fn account(&self) -> Option<Address> {
        match &self.scope {
            Scope::Account { address, .. } => Some(*address),
            Scope::Draft | Scope::NoSmartAccount => None,
        }
    }

    pub fn update(&mut self, message: Message) -> Option<Outcome> {
        crate::trace_msg!("bundler_settings", &message);
        if self.scope == Scope::NoSmartAccount && !matches!(message, Message::Back) {
            return None;
        }
        let outcome = match message {
            Message::Back => Some(Outcome::Closed),
            Message::Pick(provider) => {
                self.provider = provider;
                None
            }
            Message::KeyInput(key) => {
                if let Some(buffer) = self.key_buffer_mut() {
                    *buffer = key.take();
                }
                None
            }
            Message::UrlInput(url) => {
                self.custom_url = url.take();
                None
            }
            Message::Save => {
                if self.can_save() {
                    let settings = self.draft();
                    self.saved = settings.clone();
                    Some(Outcome::Save(settings))
                } else {
                    None
                }
            }
        };
        if let Some(o) = &outcome {
            crate::trace::outcome("bundler_settings", o.name());
        }
        outcome
    }

    fn key_buffer(&self) -> Option<&Zeroizing<String>> {
        match self.provider {
            BundlerProvider::Pimlico => Some(&self.pimlico_key),
            BundlerProvider::Alchemy => Some(&self.alchemy_key),
            BundlerProvider::Candide => Some(&self.candide_key),
            BundlerProvider::Custom => None,
        }
    }

    fn key_buffer_mut(&mut self) -> Option<&mut Zeroizing<String>> {
        match self.provider {
            BundlerProvider::Pimlico => Some(&mut self.pimlico_key),
            BundlerProvider::Alchemy => Some(&mut self.alchemy_key),
            BundlerProvider::Candide => Some(&mut self.candide_key),
            BundlerProvider::Custom => None,
        }
    }

    /// The draft as settings. Fields of providers that aren't picked are carried as typed; a
    /// malformed one is dropped by the sanitizing every save goes through.
    pub fn draft(&self) -> BundlerSettings {
        let value = |buffer: &Zeroizing<String>| {
            let trimmed = buffer.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        };
        BundlerSettings {
            provider: self.provider,
            pimlico_key: value(&self.pimlico_key),
            alchemy_key: value(&self.alchemy_key),
            candide_key: value(&self.candide_key),
            custom_url: value(&self.custom_url),
        }
        .sanitized()
    }

    /// What is wrong with the picked provider's own field, if anything. Other providers'
    /// fields don't block a save.
    pub fn problem(&self) -> Option<&'static str> {
        match self.key_buffer() {
            Some(key) => {
                let key = key.trim();
                if key.is_empty() {
                    match self.provider.key_need() {
                        KeyNeed::Required => Some("An API key is required"),
                        _ => None,
                    }
                } else if !valid_api_key(key) {
                    Some("That doesn't look like an API key")
                } else {
                    None
                }
            }
            None => {
                let url = self.custom_url.trim();
                if url.is_empty() {
                    Some("Enter a bundler URL")
                } else if !valid_custom_url(url) {
                    Some("Use an https URL, or http on this machine")
                } else {
                    None
                }
            }
        }
    }

    fn dirty(&self) -> bool {
        self.draft() != self.saved
    }

    fn can_save(&self) -> bool {
        self.problem().is_none() && self.dirty()
    }

    pub fn view(&self, t: KaoTheme) -> Element<'_, Message> {
        let header = row![
            ghost_button(t, text("← Back").size(12).color(t.sub).font(bold()))
                .padding(Padding::from([4, 8]))
                .on_press(Message::Back),
            Space::new().width(Length::Fill),
            text("Bundler").size(14).color(t.text).font(black()),
            Space::new().width(Length::Fill),
            text("    ").size(12),
        ]
        .align_y(Alignment::Center)
        .width(Length::Fill);

        let mut body = column![header, Space::new().height(16)]
            .spacing(0)
            .width(Length::Fill);
        match &self.scope {
            Scope::NoSmartAccount => {
                body = body.push(
                    text(
                        "A bundler is chosen for each smart account. The active account isn't                          one: it sends its own transactions. Switch to a smart account to see                          or change its bundler.",
                    )
                    .size(12)
                    .color(t.sub),
                );
            }
            scope => {
                if let Scope::Account { label, .. } = scope {
                    body = body
                        .push(
                            text(format!("For {label} only. Other accounts keep their own."))
                                .size(12)
                                .color(t.sub),
                        )
                        .push(Space::new().height(12));
                }
                let label = if self.dirty() { "Save" } else { "Saved" };
                let mut save = primary_button(t, label, self.can_save());
                if self.can_save() {
                    save = save.on_press(Message::Save);
                }
                body = body
                    .push(self.editor(t))
                    .push(Space::new().height(16))
                    .push(save);
            }
        }

        iced::widget::scrollable(
            container(body)
                .padding(Padding::from([22, 24]))
                .width(Length::Fill),
        )
        .height(Length::Fill)
        .width(Length::Fill)
        .style(move |_, s| kao_scrollable_style(t, s))
        .into()
    }

    /// The choice itself: the providers, the picked one's key or URL, and what a bundler sees.
    /// Enter in the field publishes [`Message::Save`]; a screen embedding the editor reads it as
    /// its own "go on".
    pub fn editor(&self, t: KaoTheme) -> Element<'_, Message> {
        let mut providers = column![].spacing(8);
        for provider in BundlerProvider::ALL {
            providers = providers.push(provider_row(t, provider, provider == self.provider));
        }
        let provider_section = section(
            t,
            "Provider",
            "(^_^)/",
            "Sends a smart account's operations to the chain.",
            providers.into(),
        );

        let problem = self.problem();
        let field = match self.key_buffer() {
            Some(key) => {
                let optional = self.provider.key_need() == KeyNeed::Optional;
                let placeholder = if optional {
                    "API key (optional)"
                } else {
                    "API key"
                };
                let hint = if optional {
                    "Without a key the public endpoint is used: 20 requests a minute."
                } else {
                    "From your dashboard at the provider. Stored encrypted in your wallet, with this \
                     account."
                };
                column![
                    text_input(placeholder, key.as_str())
                        .id(KEY_INPUT_ID)
                        .secure(true)
                        .on_input(|s| Message::KeyInput(s.into()))
                        .on_submit(Message::Save)
                        .padding(Padding::from([11, 13]))
                        .size(13)
                        .font(mono())
                        .style(move |_theme, status| text_input_style(t, status)),
                    Space::new().height(6),
                    note(t, problem, hint),
                ]
            }
            None => column![
                text_input("https://…", self.custom_url.as_str())
                    .id(URL_INPUT_ID)
                    .on_input(|s| Message::UrlInput(s.into()))
                    .on_submit(Message::Save)
                    .padding(Padding::from([11, 13]))
                    .size(13)
                    .font(mono())
                    .style(move |_theme, status| text_input_style(t, status)),
                Space::new().height(6),
                note(
                    t,
                    problem,
                    "Write {chain_id} where the chain goes, to use one URL for every chain.",
                ),
            ],
        };
        let field_title = match self.provider {
            BundlerProvider::Custom => "Bundler URL",
            _ => "API key",
        };
        let field_sub = match self.provider {
            BundlerProvider::Pimlico => "Optional for Pimlico.",
            BundlerProvider::Alchemy => "Required for Alchemy.",
            BundlerProvider::Candide => "Required for Candide.",
            BundlerProvider::Custom => "Your own bundler, or another provider's endpoint.",
        };
        let field_section = section(t, field_title, "(•_•)", field_sub, field.into());

        let amber = caution_color();
        let privacy = container(
            text(
                "A bundler sees your IP address and each operation before it lands, as an RPC \
                 provider does. A key also ties them to your account there. Requests use your \
                 proxy when one is set.",
            )
            .size(11)
            .color(t.sub),
        )
        .padding(Padding::from([10, 13]))
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(Background::Color(with_alpha(amber, 0.08))),
            border: Border {
                color: with_alpha(amber, 0.4),
                width: 1.0,
                radius: Radius::from(12),
            },
            ..container::Style::default()
        });

        column![
            provider_section,
            Space::new().height(12),
            field_section,
            Space::new().height(12),
            privacy,
        ]
        .spacing(0)
        .width(Length::Fill)
        .into()
    }
}

/// The line under a field: what is wrong with it, or else how it is used.
fn note<'a>(t: KaoTheme, problem: Option<&'a str>, hint: &'a str) -> Element<'a, Message> {
    match problem {
        Some(problem) => text(problem).size(11).color(t.down).font(bold()).into(),
        None => text(hint).size(11).color(t.sub).into(),
    }
}

fn provider_sub(provider: BundlerProvider) -> &'static str {
    match provider {
        BundlerProvider::Pimlico => "Works without a key · a key lifts the rate limit",
        BundlerProvider::Alchemy => "API key required",
        BundlerProvider::Candide => "API key required",
        BundlerProvider::Custom => "Self-hosted, or any other provider",
    }
}

fn provider_row<'a>(
    t: KaoTheme,
    provider: BundlerProvider,
    selected: bool,
) -> Element<'a, Message> {
    let check = if selected {
        text("✓").size(16).color(t.a1).font(bold())
    } else {
        text(" ").size(16).color(Color::TRANSPARENT)
    };
    let content = row![
        column![
            text(provider.label()).size(14).color(t.text).font(bold()),
            text(provider_sub(provider)).size(11).color(t.sub),
        ]
        .spacing(1)
        .width(Length::Fill),
        check,
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    button(content)
        .padding(Padding::from([11, 14]))
        .width(Length::Fill)
        .on_press(Message::Pick(provider))
        .style(move |_theme, status| button::Style {
            background: Some(Background::Color(match status {
                button::Status::Hovered | button::Status::Pressed => hover_tint(t.card_alt, t.text),
                _ => t.card_alt,
            })),
            text_color: t.text,
            border: Border {
                color: if selected { t.a1 } else { t.border },
                width: if selected { 1.5 } else { 1.0 },
                radius: Radius::from(13),
            },
            ..button::Style::default()
        })
        .into()
}

#[cfg(test)]
#[allow(unused_must_use)]
mod tests {
    use super::*;
    use crate::ui::kao_theme::ThemeKind;
    use iced_test::simulator;

    fn theme() -> KaoTheme {
        KaoTheme::for_kind(ThemeKind::Mint)
    }

    fn save(pane: &mut BundlerPane) -> Option<BundlerSettings> {
        match pane.update(Message::Save) {
            Some(Outcome::Save(settings)) => Some(settings),
            _ => None,
        }
    }

    #[test]
    fn pimlico_needs_nothing_and_takes_an_optional_key() {
        let mut pane = BundlerPane::new(BundlerSettings::default());
        assert_eq!(pane.problem(), None);
        assert!(!pane.can_save(), "nothing changed yet");

        pane.update(Message::KeyInput("pim_key".into()));
        let saved = save(&mut pane).expect("a key is a change");
        assert_eq!(saved.provider, BundlerProvider::Pimlico);
        assert_eq!(saved.pimlico_key.as_deref(), Some("pim_key"));
        assert!(!pane.can_save(), "saved, so clean again");

        // Clearing the key goes back to the public endpoint.
        pane.update(Message::KeyInput("".into()));
        assert_eq!(save(&mut pane).unwrap().pimlico_key, None);
    }

    #[test]
    fn alchemy_and_candide_cannot_be_saved_without_a_key() {
        for provider in [BundlerProvider::Alchemy, BundlerProvider::Candide] {
            let mut pane = BundlerPane::new(BundlerSettings::default());
            pane.update(Message::Pick(provider));
            assert_eq!(pane.problem(), Some("An API key is required"));
            assert!(save(&mut pane).is_none());

            pane.update(Message::KeyInput("bad key".into()));
            assert_eq!(pane.problem(), Some("That doesn't look like an API key"));
            assert!(save(&mut pane).is_none());

            pane.update(Message::KeyInput("  good_key-1 ".into()));
            let saved = save(&mut pane).expect("valid key");
            assert_eq!(saved.provider, provider);
            assert_eq!(saved.key_of(provider), Some("good_key-1"));
            assert!(saved.endpoint(1).is_ok());
        }
    }

    #[test]
    fn a_custom_url_must_be_encrypted_or_local() {
        let mut pane = BundlerPane::new(BundlerSettings::default());
        pane.update(Message::Pick(BundlerProvider::Custom));
        assert_eq!(pane.problem(), Some("Enter a bundler URL"));
        pane.update(Message::UrlInput("http://bundler.example".into()));
        assert!(pane.problem().is_some());
        assert!(save(&mut pane).is_none());
        pane.update(Message::UrlInput(
            "https://bundler.example/{chain_id}".into(),
        ));
        let saved = save(&mut pane).expect("valid URL");
        assert_eq!(
            saved.endpoint(10).unwrap().as_str(),
            "https://bundler.example/10"
        );
    }

    /// Each provider's key has its own buffer: typing under one never lands in another, and
    /// trying a different provider doesn't lose a key already entered.
    #[test]
    fn keys_are_kept_per_provider() {
        let mut pane = BundlerPane::new(BundlerSettings::default());
        pane.update(Message::KeyInput("pim".into()));
        pane.update(Message::Pick(BundlerProvider::Candide));
        pane.update(Message::KeyInput("cand".into()));
        pane.update(Message::Pick(BundlerProvider::Alchemy));
        pane.update(Message::KeyInput("alch".into()));
        let saved = save(&mut pane).unwrap();
        assert_eq!(saved.pimlico_key.as_deref(), Some("pim"));
        assert_eq!(saved.candide_key.as_deref(), Some("cand"));
        assert_eq!(saved.alchemy_key.as_deref(), Some("alch"));
        assert_eq!(
            saved.endpoint(1).unwrap().as_str(),
            "https://eth-mainnet.g.alchemy.com/v2/alch"
        );
    }

    #[test]
    fn new_seeds_every_providers_saved_keys_and_save_keeps_them() {
        let saved = BundlerSettings {
            provider: BundlerProvider::Pimlico,
            pimlico_key: Some("pim_KEY-1".into()),
            alchemy_key: Some("alch_KEY-2".into()),
            candide_key: Some("cand_KEY-3".into()),
            custom_url: Some("https://old.example/{chain_id}".into()),
        };
        let mut pane = BundlerPane::new(saved);

        // Every provider's key is seeded into its own buffer, picked or not.
        assert_eq!(pane.pimlico_key.as_str(), "pim_KEY-1");
        assert_eq!(pane.alchemy_key.as_str(), "alch_KEY-2");
        assert_eq!(pane.candide_key.as_str(), "cand_KEY-3");
        assert_eq!(pane.custom_url.as_str(), "https://old.example/{chain_id}");

        // A small edit under Custom must not lose the other providers' keys.
        pane.update(Message::Pick(BundlerProvider::Custom));
        pane.update(Message::UrlInput("https://new.example/rpc".into()));
        let written = save(&mut pane).expect("the custom URL is valid");

        assert_eq!(written.provider, BundlerProvider::Custom);
        assert_eq!(
            written.custom_url.as_deref(),
            Some("https://new.example/rpc")
        );
        assert_eq!(written.pimlico_key.as_deref(), Some("pim_KEY-1"));
        assert_eq!(written.alchemy_key.as_deref(), Some("alch_KEY-2"));
        assert_eq!(written.candide_key.as_deref(), Some("cand_KEY-3"));
    }

    #[test]
    fn saving_drops_malformed_unpicked_fields() {
        // Saved settings are not sanitized on the way in: the pane keeps these buffers as-is.
        let saved = BundlerSettings {
            provider: BundlerProvider::Custom,
            pimlico_key: Some("bad key".into()),
            alchemy_key: Some("bad key".into()),
            candide_key: Some("bad key".into()),
            custom_url: Some("https://old.example/{chain_id}".into()),
        };
        let mut pane = BundlerPane::new(saved);
        assert_eq!(pane.pimlico_key.as_str(), "bad key");

        pane.update(Message::UrlInput("https://new.example/rpc".into()));
        let written = save(&mut pane).expect("the custom URL is valid");

        assert_eq!(written.provider, BundlerProvider::Custom);
        assert_eq!(
            written.custom_url.as_deref(),
            Some("https://new.example/rpc")
        );
        assert!(
            written.pimlico_key.is_none(),
            "malformed Pimlico key dropped"
        );
        assert!(
            written.alchemy_key.is_none(),
            "malformed Alchemy key dropped"
        );
        assert!(
            written.candide_key.is_none(),
            "malformed Candide key dropped"
        );
    }

    #[test]
    fn a_no_op_save_on_a_clean_pane_returns_no_outcome() {
        let saved = BundlerSettings {
            provider: BundlerProvider::Custom,
            pimlico_key: Some("pim_KEY-1".into()),
            alchemy_key: Some("alch_KEY-2".into()),
            candide_key: Some("cand_KEY-3".into()),
            custom_url: Some("https://bundler.example/{chain_id}".into()),
        };
        let mut pane = BundlerPane::new(saved);

        assert!(!pane.dirty(), "a fresh pane matches what is saved");
        assert!(pane.update(Message::Save).is_none(), "nothing changed");

        // Pimlico works without a key, but picking it is still a change to the draft.
        pane.update(Message::Pick(BundlerProvider::Pimlico));
        assert!(pane.dirty(), "the provider is part of the draft");
        assert_eq!(pane.problem(), None, "Pimlico needs no key");
        assert!(pane.can_save(), "valid, but no longer a no-op");
    }

    #[test]
    fn the_view_picks_a_provider_and_goes_back() {
        let mut pane = BundlerPane::new(BundlerSettings::default());
        let messages = {
            let mut ui = simulator(pane.view(theme()));
            ui.click("Candide").expect("Candide row");
            ui.into_messages().collect::<Vec<_>>()
        };
        for m in messages {
            pane.update(m);
        }
        assert_eq!(pane.provider, BundlerProvider::Candide);

        // Required and empty: the button is dead.
        let mut ui = simulator(pane.view(theme()));
        ui.click("Save");
        assert!(!ui.into_messages().any(|m| matches!(m, Message::Save)));

        let mut ui = simulator(pane.view(theme()));
        ui.click("← Back").expect("Back");
        assert!(ui.into_messages().any(|m| matches!(m, Message::Back)));
    }

    #[test]
    fn keys_never_appear_in_debug_output() {
        let mut pane = BundlerPane::new(BundlerSettings::default());
        pane.update(Message::KeyInput("hunter2key".into()));
        assert!(!format!("{pane:?}").contains("hunter2"));
        assert!(!format!("{:?}", Message::KeyInput("hunter2key".into())).contains("hunter2"));
        assert!(
            !format!("{:?}", Message::UrlInput("https://x/hunter2".into())).contains("hunter2")
        );
        assert!(!format!("{:?}", save(&mut pane)).contains("hunter2"));
    }

    /// Writes the pane as PNGs into `KAO_SNAPSHOT_DIR`, for looking at.
    #[test]
    #[ignore = "writes images for visual review; set KAO_SNAPSHOT_DIR"]
    fn render_the_pane() {
        let dir = std::path::PathBuf::from(
            std::env::var("KAO_SNAPSHOT_DIR").expect("set KAO_SNAPSHOT_DIR"),
        );
        let mut alchemy = BundlerPane::new(BundlerSettings::default());
        alchemy.update(Message::Pick(BundlerProvider::Alchemy));
        let mut custom = BundlerPane::new(BundlerSettings::default());
        custom.update(Message::Pick(BundlerProvider::Custom));
        custom.update(Message::UrlInput(
            "https://bundler.example/{chain_id}/rpc".into(),
        ));
        for (name, pane) in [
            (
                "bundler-1-pimlico",
                BundlerPane::new(BundlerSettings::default()),
            ),
            ("bundler-2-alchemy-no-key", alchemy),
            ("bundler-3-custom", custom),
        ] {
            let mut ui = iced_test::Simulator::with_size(
                iced::Settings::default(),
                iced::Size::new(760.0, 760.0),
                container(pane.view(theme())).style(|_| container::Style {
                    background: Some(Background::Color(theme().bg)),
                    ..container::Style::default()
                }),
            );
            let snapshot = ui.snapshot(&iced::Theme::Dark).expect("snapshot");
            snapshot.matches_image(dir.join(name)).expect("write image");
        }
    }
}
