//! The bundler step of creating a smart account: where its operations will be sent.
//!
//! The bundler belongs to the account, not to Kao: each smart account keeps its own, stored
//! encrypted with it (`WalletDescriptor::bundlers`), and Settings → Bundler changes it later
//! for that account alone. Pimlico's public endpoint, without a key, is picked unless changed:
//! nothing then ties the new account to another one at the provider.
//!
//! [`step_view`] is the step's look, shared by the security-key screen (which runs the step
//! inside its own stages) and [`ChooseBundlerScreen`], the step on its own, which a
//! post-quantum account goes through after its phrase is verified or imported.

use iced::keyboard;
use iced::widget::{column, container, scrollable};
use iced::{Alignment, Element, Length, Padding, Subscription, Task};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::aa::pq::Verifier;
use crate::aa::provider::BundlerSettings;
use crate::settings;
use crate::ui::kao_theme::KaoTheme;
use crate::ui::kao_widgets::{
    auth_background, auth_card, kao_hero, kao_scrollable_style, link_button, primary_button,
    screen_subtitle, screen_title, vspace,
};
use crate::ui::wallet_dashboard::bundler_settings::{self, BundlerPane};
use crate::wallet::AccountDescriptor;

const CARD_WIDTH: f32 = 480.0;

/// The step: what a bundler is for this account, the editor, and Continue (live only while
/// the picked provider can be used as entered).
pub fn step_view<'a, M: Clone + 'a>(
    t: KaoTheme,
    pane: &'a BundlerPane,
    restored: bool,
    on_editor: impl Fn(bundler_settings::Message) -> M + 'a,
    on_continue: M,
) -> Element<'a, M> {
    let ready = pane.problem().is_none();
    let mut go = primary_button(t, "Continue", ready);
    if ready {
        go = go.on_press(on_continue);
    }
    let body = column![
        kao_hero(t, "(^_^)/", 44.0),
        vspace(10),
        screen_title(t, "Choose a bundler"),
        vspace(6),
        screen_subtitle(
            t,
            if restored {
                "Where this account's transactions are sent. Only this account uses it."
            } else {
                "A smart account's transactions go through a bundler. This one is for this \
                 account only; change it later in Settings → Bundler."
            },
        ),
        vspace(16),
        pane.editor(t).map(on_editor),
        vspace(16),
        go,
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center);
    // Room on the right for the scrollbar, so it never sits over the text.
    let body = container(body).padding(Padding {
        right: 14.0,
        ..Padding::ZERO
    });
    scrollable(body)
        .height(Length::Fixed(560.0))
        .style(move |_, status| kao_scrollable_style(t, status))
        .into()
}

#[derive(Debug, Clone)]
pub enum Message {
    Bundler(bundler_settings::Message),
    Continue,
    BackPressed,
    KeyboardEvent(keyboard::Event),
}

/// Where Back goes: the screen the account was derived from, as it was left.
pub enum BackTo {
    /// The import screen, with the phrase and the toggle as they were.
    Import {
        phrase: SecretString,
        verifier: Verifier,
    },
    /// The new seed, shown again (its words, its first key and address, the toggle on).
    NewSeed {
        phrase: SecretString,
        key_bytes: Zeroizing<[u8; 32]>,
        address: alloy::primitives::Address,
        verifier: Verifier,
    },
}

pub enum Outcome {
    /// Save `account` with `bundler` as its own.
    Continue {
        account: Box<AccountDescriptor>,
        bundler: Box<BundlerSettings>,
    },
    Back(BackTo),
}

impl Outcome {
    fn name(&self) -> &'static str {
        match self {
            Outcome::Continue { .. } => "Continue",
            Outcome::Back(_) => "Back",
        }
    }
}

/// The bundler step for an account already derived, before it is saved.
pub struct ChooseBundlerScreen {
    account: AccountDescriptor,
    pane: BundlerPane,
    /// Taken by Back; `None` only after it has been.
    back: Option<BackTo>,
}

// Not derived: the pane holds keys, the way back holds a seed phrase.
impl std::fmt::Debug for ChooseBundlerScreen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChooseBundlerScreen")
            .finish_non_exhaustive()
    }
}

impl ChooseBundlerScreen {
    pub fn new(account: AccountDescriptor, back: BackTo) -> Self {
        Self {
            account,
            pane: BundlerPane::new(BundlerSettings::default()),
            back: Some(back),
        }
    }

    pub fn update(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        crate::trace_msg!("choose_bundler", &message);
        let outcome = match message {
            Message::Bundler(child) => match self.pane.update(child) {
                // Enter in the field: go on, as the button does.
                Some(bundler_settings::Outcome::Save(_)) => self.go_on(),
                _ => None,
            },
            Message::Continue => self.go_on(),
            Message::BackPressed => self.back.take().map(Outcome::Back),
            Message::KeyboardEvent(keyboard::Event::KeyPressed { key, .. }) => match key {
                keyboard::Key::Named(keyboard::key::Named::Enter) => self.go_on(),
                keyboard::Key::Named(keyboard::key::Named::Escape) => {
                    self.back.take().map(Outcome::Back)
                }
                _ => None,
            },
            Message::KeyboardEvent(_) => None,
        };
        if let Some(o) = &outcome {
            crate::trace::outcome("choose_bundler", o.name());
        }
        (Task::none(), outcome)
    }

    /// The account with the bundler shown, unless the picked provider can't be used yet.
    fn go_on(&self) -> Option<Outcome> {
        if self.pane.problem().is_some() {
            return None;
        }
        Some(Outcome::Continue {
            account: Box::new(self.account.clone()),
            bundler: Box::new(self.pane.draft().sanitized()),
        })
    }

    pub fn subscription(&self) -> Subscription<Message> {
        keyboard::listen().map(Message::KeyboardEvent)
    }

    pub fn view(&self) -> Element<'_, Message> {
        let t = KaoTheme::for_kind(settings::theme());
        let card = auth_card(
            t,
            CARD_WIDTH,
            step_view(t, &self.pane, false, Message::Bundler, Message::Continue),
        );
        let back = container(link_button(t, "← Back").on_press(Message::BackPressed))
            .padding(Padding::from([12, 14]))
            .width(Length::Fill);
        auth_background(
            t,
            column![back, card]
                .width(Length::Fill)
                .height(Length::Fill)
                .into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aa::provider::BundlerProvider;
    use bundler_settings::Message as B;

    fn screen() -> ChooseBundlerScreen {
        ChooseBundlerScreen::new(
            crate::ui::wallet_dashboard::test_support::security_key_account(),
            BackTo::Import {
                phrase: SecretString::from("abandon about"),
                verifier: Verifier::EthFalcon,
            },
        )
    }

    #[test]
    fn going_straight_on_keeps_pimlico_without_a_key() {
        let mut s = screen();
        let texts = crate::ui::wallet_dashboard::test_support::texts(s.view());
        assert!(texts.iter().any(|t| t == "Choose a bundler"), "{texts:?}");
        let Some(Outcome::Continue { account, bundler }) = s.update(Message::Continue).1 else {
            panic!("not handed over");
        };
        assert_eq!(*bundler, BundlerSettings::default());
        assert_eq!(
            crate::wallet::account_address(&account),
            crate::wallet::account_address(
                &crate::ui::wallet_dashboard::test_support::security_key_account()
            ),
        );
    }

    #[test]
    fn a_provider_that_cant_be_used_yet_holds_the_step() {
        let mut s = screen();
        let _ = s.update(Message::Bundler(B::Pick(BundlerProvider::Candide)));
        assert!(
            s.update(Message::Continue).1.is_none(),
            "Candide needs a key"
        );
        let _ = s.update(Message::Bundler(B::KeyInput(
            "cand_abcdef0123456789".into(),
        )));
        // Enter in the field goes on.
        let Some(Outcome::Continue { bundler, .. }) = s.update(Message::Bundler(B::Save)).1 else {
            panic!("not handed over");
        };
        assert_eq!(bundler.provider, BundlerProvider::Candide);
        assert_eq!(
            bundler.candide_key.as_deref(),
            Some("cand_abcdef0123456789")
        );
    }

    #[test]
    fn back_returns_where_the_account_came_from_once() {
        let mut s = screen();
        let Some(Outcome::Back(BackTo::Import { verifier, .. })) = s.update(Message::BackPressed).1
        else {
            panic!("not back");
        };
        assert_eq!(verifier, Verifier::EthFalcon);
        assert!(s.update(Message::BackPressed).1.is_none());
    }

    #[test]
    fn nothing_secret_is_printed() {
        assert!(!format!("{:?}", screen()).contains("abandon"));
    }
}
