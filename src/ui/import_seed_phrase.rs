use std::fmt;

use iced::keyboard;
use iced::widget::{Space, column, container, row, text, text_input};
use iced::{Alignment, Element, Length, Padding, Subscription, Task};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::aa::pq::Verifier;
use crate::settings;
use crate::ui::kao_theme::KaoTheme;
use crate::ui::kao_widgets::{
    auth_background, auth_card, error_text, hint_pill, kao_hero, kao_scrollable_style, link_button,
    mono, primary_button, screen_subtitle, screen_title, text_input_style, vspace,
};
use crate::ui::post_quantum_choice::{PostQuantumChoice, Purpose};
use crate::wallet;

pub const PHRASE_INPUT_ID: &str = "seed_phrase_input";

#[derive(Clone)]
pub enum Message {
    // The phrase is secret text the user typed — `SecretInput` redacts it
    // from the derived-Debug trace stream.
    PhraseInput(crate::trace::SecretInput),
    ConfirmPressed,
    BackPressed,
    KeyboardEvent(keyboard::Event),
    /// The post-quantum toggle was clicked.
    TogglePostQuantum,
    /// A verifier was picked from the list the toggle shows.
    ChooseVerifier(Verifier),
}

// Manual Debug: the keyboard subscription receives every key event the
// focused phrase input ignores (all `KeyReleased`s in particular), so a
// derived impl would leak typed phrase characters into the trace stream —
// character keys are redacted, named keys (Enter, Escape, …) stay legible.
impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Message::PhraseInput(s) => f.debug_tuple("PhraseInput").field(s).finish(),
            Message::ConfirmPressed => f.write_str("ConfirmPressed"),
            Message::BackPressed => f.write_str("BackPressed"),
            Message::TogglePostQuantum => f.write_str("TogglePostQuantum"),
            Message::ChooseVerifier(v) => f.debug_tuple("ChooseVerifier").field(v).finish(),
            Message::KeyboardEvent(e) => {
                f.write_str("KeyboardEvent(")?;
                match e {
                    keyboard::Event::KeyPressed {
                        key: keyboard::Key::Named(n),
                        ..
                    } => write!(f, "KeyPressed({n:?})")?,
                    keyboard::Event::KeyPressed { .. } => f.write_str("KeyPressed(<redacted>)")?,
                    keyboard::Event::KeyReleased {
                        key: keyboard::Key::Named(n),
                        ..
                    } => write!(f, "KeyReleased({n:?})")?,
                    keyboard::Event::KeyReleased { .. } => {
                        f.write_str("KeyReleased(<redacted>)")?
                    }
                    keyboard::Event::ModifiersChanged(m) => write!(f, "ModifiersChanged({m:?})")?,
                }
                f.write_str(")")
            }
        }
    }
}

/// Outcome signals emitted by this screen to its parent.
#[derive(Debug, Clone)]
pub enum Outcome {
    Confirmed {
        phrase: SecretString,
        /// Add back the post-quantum account this phrase owns under this
        /// verifier, instead of picking among the phrase's EOAs.
        post_quantum: Option<Verifier>,
    },
    Back,
}

impl Outcome {
    /// Variant name for the GUI state trace — never the payload, which
    /// carries the seed phrase.
    fn name(&self) -> &'static str {
        match self {
            Outcome::Confirmed { .. } => "Confirmed",
            Outcome::Back => "Back",
        }
    }
}

#[derive(Debug, Default)]
pub struct ImportSeedPhraseScreen {
    /// Live `text_input` buffer. `Zeroizing<String>` zeros the heap allocation
    /// each time the input is replaced (every keystroke) and on screen drop.
    phrase_input: Zeroizing<String>,
    error: Option<String>,
    /// The post-quantum toggle: the same one the create screen has, so the
    /// same phrase and verifier give back the same account.
    post_quantum: PostQuantumChoice,
}

impl ImportSeedPhraseScreen {
    /// Pre-fill the phrase input (used when navigating back from SelectHdAccount).
    pub fn with_phrase(phrase: SecretString) -> Self {
        Self {
            phrase_input: Zeroizing::new(phrase.expose_secret().to_string()),
            error: None,
            post_quantum: PostQuantumChoice::default(),
        }
    }

    /// The post-quantum verifier chosen, if the toggle is on.
    #[cfg(test)]
    pub fn post_quantum(&self) -> Option<Verifier> {
        self.post_quantum.chosen()
    }

    /// Restore the toggle as it was left, coming back from the step after this one.
    pub fn with_post_quantum(mut self, choice: Option<Verifier>) -> Self {
        self.post_quantum = PostQuantumChoice::from_chosen(choice);
        self
    }

    pub fn update(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        crate::trace_msg!("import_seed", &message);
        let choice_before = self.post_quantum.chosen();
        let (task, outcome) = self.update_inner(message);
        if choice_before != self.post_quantum.chosen() {
            let label = |c: Option<Verifier>| c.map_or("off", Verifier::label);
            crate::trace::state(
                "import_seed",
                "post_quantum",
                label(choice_before),
                label(self.post_quantum.chosen()),
            );
        }
        if let Some(o) = &outcome {
            crate::trace::outcome("import_seed", o.name());
        }
        (task, outcome)
    }

    fn update_inner(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        match message {
            Message::PhraseInput(s) => {
                self.phrase_input = s.take();
                (Task::none(), None)
            }
            Message::ConfirmPressed => (Task::none(), self.try_confirm()),
            Message::BackPressed => (Task::none(), Some(Outcome::Back)),
            Message::TogglePostQuantum => {
                self.post_quantum.toggle();
                (Task::none(), None)
            }
            Message::ChooseVerifier(verifier) => {
                self.post_quantum.choose(verifier);
                (Task::none(), None)
            }
            Message::KeyboardEvent(keyboard::Event::KeyPressed { key, .. }) => match key {
                keyboard::Key::Named(keyboard::key::Named::Escape) => {
                    (Task::none(), Some(Outcome::Back))
                }
                _ => (Task::none(), None),
            },
            Message::KeyboardEvent(_) => (Task::none(), None),
        }
    }

    fn try_confirm(&mut self) -> Option<Outcome> {
        if self.post_quantum.blocked(Purpose::Restore).is_some() {
            return None;
        }
        let normalized: Zeroizing<String> = Zeroizing::new(
            self.phrase_input
                .split_whitespace()
                .map(|w| w.to_lowercase())
                .collect::<Vec<_>>()
                .join(" "),
        );

        if normalized.is_empty() {
            self.error = Some("Please enter your seed phrase.".into());
            return None;
        }

        let word_count = normalized.split_whitespace().count();
        if word_count != 12 && word_count != 24 {
            self.error = Some(format!(
                "A seed phrase must be 12 or 24 words, but you entered {word_count}."
            ));
            return None;
        }

        match wallet::validate_mnemonic(&normalized) {
            Ok(()) => {
                self.error = None;
                // Reallocate into a `Box<str>` and wrap in `SecretString`.
                // The intermediate allocation is brief; `normalized` zeros on
                // scope exit and `SecretString` takes over from there.
                let phrase = SecretString::new(Box::from(normalized.as_str()));
                Some(Outcome::Confirmed {
                    phrase,
                    post_quantum: self.post_quantum.chosen(),
                })
            }
            Err(e) => {
                self.error = Some(format!("Invalid seed phrase: {e}"));
                None
            }
        }
    }

    pub fn subscription(&self) -> Subscription<Message> {
        keyboard::listen().map(Message::KeyboardEvent)
    }

    pub fn view(&self) -> Element<'_, Message> {
        let t = KaoTheme::for_kind(settings::theme());

        let phrase_input = text_input("word1 word2 word3 …", self.phrase_input.as_str())
            .id(PHRASE_INPUT_ID)
            .on_input(|s| Message::PhraseInput(s.into()))
            .on_submit(Message::ConfirmPressed)
            .padding(Padding::from([12, 14]))
            .size(14)
            .font(mono())
            .style(move |_theme, status| text_input_style(t, status));

        let blocked = self.post_quantum.blocked(Purpose::Restore);
        let confirm_btn = primary_button(t, "Continue →", blocked.is_none());
        let confirm_btn = if blocked.is_none() {
            confirm_btn.on_press(Message::ConfirmPressed)
        } else {
            confirm_btn
        };

        let hint = container(
            row![
                hint_pill(t, "Enter"),
                Space::new().width(6),
                text("to continue · ").size(11).color(t.sub),
                hint_pill(t, "Esc"),
                Space::new().width(6),
                text("to go back").size(11).color(t.sub),
            ]
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .center_x(Length::Fill);

        let mut content = column![
            kao_hero(t, "(っ◕‿◕)っ", 56.0),
            vspace(10),
            screen_title(t, "Import from Seed Phrase"),
            vspace(6),
            screen_subtitle(t, "Enter your 12 or 24-word BIP39 recovery phrase."),
            vspace(22),
            phrase_input,
            vspace(16),
            self.post_quantum.view(
                t,
                Purpose::Restore,
                Message::TogglePostQuantum,
                Message::ChooseVerifier
            ),
        ]
        .width(Length::Fill)
        .align_x(Alignment::Center);
        if let Some(why) = blocked {
            content = content
                .push(vspace(10))
                .push(text(why).size(11).color(t.down).width(Length::Fill));
        }
        content = content
            .push(vspace(18))
            .push(confirm_btn)
            .push(vspace(14))
            .push(hint);

        if let Some(e) = &self.error {
            content = content.push(vspace(10)).push(error_text(t, e));
        }

        let card = auth_card(t, 520.0, content.into());
        // The verifier list makes the card taller than a small window.
        let card: Element<'_, Message> = if self.post_quantum.is_on() {
            iced::widget::scrollable(card)
                .style(move |_, status| kao_scrollable_style(t, status))
                .into()
        } else {
            card
        };

        let back_bar = container(link_button(t, "← Back").on_press(Message::BackPressed))
            .padding(Padding::from([12, 14]))
            .width(Length::Fill);

        let layout = column![back_bar, card]
            .width(Length::Fill)
            .height(Length::Fill);

        auth_background(t, layout.into())
    }
}

#[cfg(test)]
#[allow(unused_must_use)]
mod tests {
    use super::*;
    use iced::widget::Id;
    use iced_test::simulator;

    /// Same Hardhat default mnemonic used in `wallet/mod.rs` derivation tests.
    const VALID: &str = "test test test test test test test test test test test junk";

    /// Feed the messages produced by a `Simulator` back through `update`,
    /// returning the last non-`None` outcome (mirrors the app loop).
    fn apply(
        screen: &mut ImportSeedPhraseScreen,
        messages: impl IntoIterator<Item = Message>,
    ) -> Option<Outcome> {
        let mut outcome = None;
        for message in messages {
            let (_, next) = screen.update(message);
            if next.is_some() {
                outcome = next;
            }
        }
        outcome
    }

    #[test]
    fn empty_phrase_errors_without_outcome() {
        let mut s = ImportSeedPhraseScreen::default();
        let (_, outcome) = s.update(Message::ConfirmPressed);
        assert!(outcome.is_none());
        assert!(s.error.is_some());
    }

    #[test]
    fn wrong_word_count_errors_with_count_in_message() {
        let mut s = ImportSeedPhraseScreen::default();
        s.update(Message::PhraseInput("test test test test test".into()));
        let (_, outcome) = s.update(Message::ConfirmPressed);
        assert!(outcome.is_none());
        let err = s.error.unwrap();
        assert!(err.contains("12 or 24"));
        assert!(err.contains('5'));
    }

    #[test]
    fn invalid_checksum_errors() {
        let mut s = ImportSeedPhraseScreen::default();
        // 12 valid BIP39 words but the checksum doesn't add up.
        s.update(Message::PhraseInput(
            "test test test test test test test test test test test test".into(),
        ));
        let (_, outcome) = s.update(Message::ConfirmPressed);
        assert!(outcome.is_none());
        assert!(s.error.unwrap().to_lowercase().contains("invalid"));
    }

    #[test]
    fn valid_phrase_emits_confirmed_with_normalized_whitespace_and_case() {
        let mut s = ImportSeedPhraseScreen::default();
        // Mixed case, leading/trailing whitespace, tabs, and double spaces.
        let messy = " \tTEST  test test  test\ttest test test test test test test JUNK ";
        s.update(Message::PhraseInput(messy.into()));
        let (_, outcome) = s.update(Message::ConfirmPressed);
        match outcome {
            Some(Outcome::Confirmed {
                phrase,
                post_quantum: None,
            }) => assert_eq!(phrase.expose_secret(), VALID),
            other => panic!("expected Confirmed, got {other:?}"),
        }
        assert!(s.error.is_none());
    }

    #[test]
    fn back_pressed_emits_back() {
        let mut s = ImportSeedPhraseScreen::default();
        let (_, outcome) = s.update(Message::BackPressed);
        assert!(matches!(outcome, Some(Outcome::Back)));
    }

    #[test]
    fn with_phrase_constructor_prefills_input() {
        let s = ImportSeedPhraseScreen::with_phrase(SecretString::new(
            "foo bar".to_string().into_boxed_str(),
        ));
        assert_eq!(s.phrase_input.as_str(), "foo bar");
        assert!(s.error.is_none());
    }

    #[test]
    fn simulator_continue_with_empty_input_shows_error() {
        let mut s = ImportSeedPhraseScreen::default();
        let messages = {
            let mut ui = simulator(s.view());
            ui.click("Continue →")
                .expect("Continue button should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert!(
            apply(&mut s, messages).is_none(),
            "an empty phrase must not emit an outcome"
        );

        let mut ui = simulator(s.view());
        assert!(
            ui.find("Please enter your seed phrase.").is_ok(),
            "the empty-phrase error should be visible in the widget tree"
        );
    }

    #[test]
    fn simulator_typing_valid_phrase_then_continue_emits_confirmed() {
        let mut s = ImportSeedPhraseScreen::default();
        let messages = {
            let mut ui = simulator(s.view());
            ui.click(Id::from(PHRASE_INPUT_ID))
                .expect("phrase input should be rendered");
            ui.typewrite(VALID);
            ui.click("Continue →")
                .expect("Continue button should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };

        match apply(&mut s, messages) {
            Some(Outcome::Confirmed {
                phrase,
                post_quantum: None,
            }) => assert_eq!(phrase.expose_secret(), VALID),
            other => panic!("expected Confirmed, got {other:?}"),
        }
        assert!(s.error.is_none());
    }

    /// The same toggle as on the create screen, worded for adding an account back.
    #[test]
    fn the_toggle_offers_to_add_back_a_post_quantum_account() {
        let mut s = ImportSeedPhraseScreen::default();
        let messages = {
            let mut ui = simulator(s.view());
            ui.click("Post-quantum account")
                .expect("the toggle's label");
            ui.into_messages().collect::<Vec<_>>()
        };
        apply(&mut s, messages);
        assert_eq!(s.post_quantum.chosen(), Some(Verifier::MlDsa44));
        {
            let mut ui = simulator(s.view());
            for verifier in Verifier::ALL {
                assert!(ui.find(verifier.label()).is_ok(), "{verifier:?}");
            }
            assert!(
                ui.find("This adds an ERC-4337 account, not the phrase's regular addresses")
                    .is_ok()
            );
        }
        s.update(Message::ChooseVerifier(Verifier::EthFalcon));
        assert_eq!(s.post_quantum.chosen(), Some(Verifier::EthFalcon));
    }

    /// With no validator deployed there is no post-quantum account to add back: a valid phrase
    /// goes nowhere with the toggle on, and to the regular import with it off.
    #[test]
    fn a_valid_phrase_waits_for_a_deployed_validator() {
        let mut s = ImportSeedPhraseScreen::default();
        s.update(Message::PhraseInput(VALID.into()));
        s.update(Message::TogglePostQuantum);
        let (_, outcome) = s.update(Message::ConfirmPressed);
        assert!(outcome.is_none());
        {
            let mut ui = iced_test::Simulator::with_size(
                iced::Settings::default(),
                iced::Size::new(900.0, 1400.0),
                s.view(),
            );
            assert!(ui.find("Validator not deployed yet").is_ok());
            ui.click("Continue →").expect("the button is shown");
            assert!(ui.into_messages().next().is_none(), "disabled");
        }
        s.update(Message::TogglePostQuantum);
        let (_, outcome) = s.update(Message::ConfirmPressed);
        assert!(matches!(
            outcome,
            Some(Outcome::Confirmed {
                post_quantum: None,
                ..
            })
        ));
    }
}
