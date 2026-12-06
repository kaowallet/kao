use alloy::primitives::Address;
use iced::border::Radius;
use iced::clipboard;
use iced::keyboard;
use iced::widget::{Space, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length, Padding, Subscription, Task};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::aa::pq::Verifier;
use crate::settings;
use crate::ui::kao_theme::{KaoTheme, with_alpha};
use crate::ui::kao_widgets::{
    auth_background, auth_card, black, bold, hint_pill, kao_hero, kao_scrollable_style, kao_toggle,
    link_button, mono, mono_bold, primary_button, screen_subtitle, screen_title, secondary_button,
    vspace,
};
use crate::wallet;

/// The account implementation a post-quantum account is created under.
pub const POST_QUANTUM_IMPLEMENTATION: crate::aa::account::Implementation =
    crate::aa::account::Implementation::Kernel;

#[derive(Debug, Clone)]
pub enum Message {
    CopySeed,
    /// A clipboard write finished (the seed copy, or the clear-on-exit). We
    /// don't act on it: `did_copy` is set eagerly at copy time, so the exit
    /// clear can't race this async confirmation.
    ClipboardWritten,
    Continue,
    BackPressed,
    KeyboardEvent(keyboard::Event),
    /// The post-quantum toggle was clicked.
    TogglePostQuantum,
    /// A verifier was picked from the list the toggle shows.
    ChooseVerifier(Verifier),
}

/// Outcome signals emitted by this screen to its parent.
#[derive(Debug, Clone)]
pub enum Outcome {
    Continue,
    Back,
}

impl Outcome {
    /// Variant name for the GUI state trace.
    fn name(&self) -> &'static str {
        match self {
            Outcome::Continue => "Continue",
            Outcome::Back => "Back",
        }
    }
}

#[derive(Debug)]
pub struct ShowSeedScreen {
    seed_phrase: SecretString,
    key_bytes: Zeroizing<[u8; 32]>,
    address: Address,
    /// True once the user has clicked Copy on the current visit. Set **eagerly**
    /// the instant Copy is pressed — not when the async clipboard write confirms
    /// — so a fast Copy→Continue (or Copy→Enter) can't leave the screen before
    /// the flag flips and silently skip the clipboard clear. Drives the
    /// auto-clear-on-exit behavior so we don't clobber unrelated clipboard
    /// contents when the user never copied. Reset per-instance.
    did_copy: bool,
    /// The post-quantum toggle: create an ERC-4337 account owned by a
    /// post-quantum key from this seed, instead of the seed's first address.
    post_quantum: bool,
    /// The verifier picked under the toggle. Kept while the toggle is off, so
    /// turning it back on shows the same choice.
    verifier: Verifier,
}

impl ShowSeedScreen {
    /// Create a new screen by generating a fresh mnemonic.
    pub fn generate() -> Result<Self, wallet::WalletError> {
        let (phrase, signer) = wallet::generate_mnemonic()?;
        let key_bytes = Zeroizing::new(signer.to_bytes().into());
        let address = wallet::signer_address(&signer);
        Ok(Self {
            seed_phrase: phrase,
            key_bytes,
            address,
            did_copy: false,
            post_quantum: false,
            verifier: Verifier::MlDsa44,
        })
    }

    /// Reconstruct a ShowSeedScreen when navigating back from VerifySeed.
    pub fn from_existing(
        phrase: SecretString,
        key_bytes: Zeroizing<[u8; 32]>,
        address: Address,
    ) -> Self {
        Self {
            seed_phrase: phrase,
            key_bytes,
            address,
            did_copy: false,
            post_quantum: false,
            verifier: Verifier::MlDsa44,
        }
    }

    /// Restore the toggle as it was when the user left, coming back from the
    /// verify screen.
    pub fn with_post_quantum(mut self, choice: Option<Verifier>) -> Self {
        self.post_quantum = choice.is_some();
        if let Some(verifier) = choice {
            self.verifier = verifier;
        }
        self
    }

    /// The post-quantum account to create, if the toggle is on.
    pub fn post_quantum(&self) -> Option<Verifier> {
        self.post_quantum.then_some(self.verifier)
    }

    /// Why Continue is unavailable, if it is: a post-quantum account under a
    /// verifier whose validator isn't deployed has no address that could ever
    /// be opened.
    fn blocked(&self) -> Option<String> {
        let verifier = self.post_quantum()?;
        verifier.validator().is_none().then(|| {
            format!(
                "Kao's {} validator isn't deployed yet, so this account can't be created. \
                 Turn the toggle off to create a regular wallet from this seed.",
                verifier.label()
            )
        })
    }

    /// Consume the screen and return data needed by the verify screen.
    pub fn into_wallet_data(self) -> (SecretString, Zeroizing<[u8; 32]>, Address) {
        (self.seed_phrase, self.key_bytes, self.address)
    }

    /// Best-effort wipe of the clipboard slot we wrote the seed into. Returns
    /// an empty task when we never copied, so we don't clobber unrelated
    /// clipboard contents. Only clears the current slot, not clipboard-manager
    /// history.
    fn clear_clipboard_task(&self) -> Task<Message> {
        if self.did_copy {
            clipboard::write(String::new()).map(|_: ()| Message::ClipboardWritten)
        } else {
            Task::none()
        }
    }

    /// Build the (Task, Outcome) pair that moves the user *past* this screen,
    /// overwriting the clipboard if we put the seed there.
    fn continue_outcome(&self) -> (Task<Message>, Option<Outcome>) {
        if self.blocked().is_some() {
            return (Task::none(), None);
        }
        (self.clear_clipboard_task(), Some(Outcome::Continue))
    }

    /// Build the (Task, Outcome) pair that takes the user *back* off this
    /// screen. Clears the clipboard on the way out too — leaving Back/Escape
    /// would otherwise strand a copied seed in the clipboard.
    fn back_outcome(&self) -> (Task<Message>, Option<Outcome>) {
        (self.clear_clipboard_task(), Some(Outcome::Back))
    }

    pub fn update(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        crate::trace_msg!("show_seed", &message);
        let copied_before = self.did_copy;
        let choice_before = self.post_quantum();
        let (task, outcome) = self.update_inner(message);
        if copied_before != self.did_copy {
            crate::trace::state("show_seed", "did_copy", copied_before, self.did_copy);
        }
        if choice_before != self.post_quantum() {
            let label = |c: Option<Verifier>| c.map_or("off", Verifier::label);
            crate::trace::state(
                "show_seed",
                "post_quantum",
                label(choice_before),
                label(self.post_quantum()),
            );
        }
        if let Some(o) = &outcome {
            crate::trace::outcome("show_seed", o.name());
        }
        (task, outcome)
    }

    fn update_inner(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        match message {
            Message::CopySeed => {
                // Clipboard write requires an owned String — the one
                // unavoidable plaintext copy on the path to the OS clipboard.
                // We auto-clear on exit (see `continue_outcome` / `back_outcome`).
                //
                // Mark `did_copy` NOW, synchronously — not when the async write
                // confirms. The confirmation and the user's next action
                // (Continue / Enter) arrive as unordered messages; waiting for
                // the confirmation would let a fast Copy→Enter run the exit
                // clear while `did_copy` was still false, stranding the seed in
                // the clipboard.
                self.did_copy = true;
                let phrase = self.seed_phrase.expose_secret().to_string();
                (
                    clipboard::write(phrase).map(|_: ()| Message::ClipboardWritten),
                    None,
                )
            }
            // Both the seed copy and the clear-on-exit map their completion
            // here; nothing to do — `did_copy` was already set at copy time.
            Message::ClipboardWritten => (Task::none(), None),
            Message::Continue => self.continue_outcome(),
            Message::BackPressed => self.back_outcome(),
            Message::TogglePostQuantum => {
                self.post_quantum = !self.post_quantum;
                (Task::none(), None)
            }
            Message::ChooseVerifier(verifier) => {
                self.verifier = verifier;
                (Task::none(), None)
            }
            Message::KeyboardEvent(keyboard::Event::KeyPressed { key, .. }) => match key {
                keyboard::Key::Named(keyboard::key::Named::Escape) => self.back_outcome(),
                keyboard::Key::Named(keyboard::key::Named::Enter) => self.continue_outcome(),
                _ => (Task::none(), None),
            },
            Message::KeyboardEvent(_) => (Task::none(), None),
        }
    }

    pub fn subscription(&self) -> Subscription<Message> {
        keyboard::listen().map(Message::KeyboardEvent)
    }

    pub fn view(&self) -> Element<'_, Message> {
        let t = KaoTheme::for_kind(settings::theme());

        let words: Vec<&str> = self
            .seed_phrase
            .expose_secret()
            .split_whitespace()
            .collect();
        let mut grid = column![].spacing(8);
        for (chunk_idx, chunk) in words.chunks(4).enumerate() {
            let mut row_el = row![].spacing(8);
            for (offset, w) in chunk.iter().enumerate() {
                let idx = chunk_idx * 4 + offset + 1;
                row_el = row_el.push(word_cell(t, idx, Some(*w)));
            }
            grid = grid.push(row_el);
        }

        let warning = container(
            row![
                text("⚠").size(15).color(t.down),
                Space::new().width(8),
                text("Save this seed now — it cannot be exported later.")
                    .size(12)
                    .color(t.text)
                    .font(bold()),
            ]
            .align_y(Alignment::Center),
        )
        .padding(Padding::from([10, 14]))
        .style(move |_| container::Style {
            background: Some(Background::Color(with_alpha(t.down, 0.10))),
            border: Border {
                color: with_alpha(t.down, 0.35),
                width: 1.0,
                radius: Radius::from(12),
            },
            text_color: Some(t.text),
            ..container::Style::default()
        });

        let blocked = self.blocked();
        let continue_button = primary_button(t, "Continue →", blocked.is_none());
        let continue_button = if blocked.is_none() {
            continue_button.on_press(Message::Continue)
        } else {
            continue_button
        };
        let action_row = row![
            container(secondary_button(t, "Copy ⎘").on_press(Message::CopySeed))
                .width(Length::FillPortion(1)),
            Space::new().width(10),
            container(continue_button).width(Length::FillPortion(2)),
        ]
        .width(Length::Fill);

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
            kao_hero(t, "(¬‿¬)", if self.post_quantum { 40.0 } else { 56.0 }),
            vspace(10),
            screen_title(t, "Your Seed Phrase"),
            vspace(6),
            screen_subtitle(t, "Write these words down and store them somewhere safe."),
            vspace(22),
            grid,
            vspace(16),
            warning,
            vspace(14),
            post_quantum_toggle(t, self.post_quantum),
        ]
        .width(Length::Fill)
        .align_x(Alignment::Center);
        if self.post_quantum {
            content = content
                .push(vspace(10))
                .push(post_quantum_panel(t, self.verifier));
        }
        if let Some(why) = blocked {
            content = content
                .push(vspace(10))
                .push(text(why).size(11).color(t.down).width(Length::Fill));
        }
        let content = content
            .push(vspace(18))
            .push(action_row)
            .push(vspace(14))
            .push(hint);

        let card = auth_card(t, 560.0, content.into());
        // The verifier list makes the card taller than a small window.
        let card: Element<'_, Message> = if self.post_quantum {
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

/// The toggle row: switch, label, and what the switch makes.
fn post_quantum_toggle<'a>(t: KaoTheme, on: bool) -> Element<'a, Message> {
    let label = iced::widget::mouse_area(
        column![
            text("Post-quantum account")
                .size(13)
                .color(t.text)
                .font(bold()),
            text("An ERC-4337 smart account owned by a post-quantum key from this seed")
                .size(11)
                .color(t.sub),
        ]
        .spacing(2),
    )
    .on_press(Message::TogglePostQuantum)
    .interaction(iced::mouse::Interaction::Pointer);
    row![
        kao_toggle(t, on, Message::TogglePostQuantum),
        Space::new().width(12),
        label,
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill)
    .into()
}

/// What the toggle shows: the 4337 note, then one card per verifier.
fn post_quantum_panel<'a>(t: KaoTheme, chosen: Verifier) -> Element<'a, Message> {
    let note = container(
        column![
            text("This creates an ERC-4337 account, not a regular address")
                .size(12)
                .color(t.text)
                .font(bold()),
            text(format!(
                "A smart contract wallet ({}) whose only owner is the post-quantum key below. \
                 No secp256k1 key controls it, so nothing on-chain can be forged from a \
                 broken ECDSA key. Transactions go through the bundler set in Settings, \
                 and it can't own a Safe or connect to dapps yet.",
                POST_QUANTUM_IMPLEMENTATION.label()
            ))
            .size(11)
            .color(t.sub),
        ]
        .spacing(4),
    )
    .padding(Padding::from([10, 14]))
    .width(Length::Fill)
    .style(move |_| container::Style {
        background: Some(Background::Color(with_alpha(t.a1, 0.08))),
        border: Border {
            color: with_alpha(t.a1, 0.35),
            width: 1.0,
            radius: Radius::from(12),
        },
        text_color: Some(t.text),
        ..container::Style::default()
    });
    let mut cards = column![note].spacing(8).width(Length::Fill);
    for verifier in Verifier::ALL {
        cards = cards.push(verifier_card(t, verifier, verifier == chosen));
    }
    cards.into()
}

/// One verifier: name, scheme, who checks it on-chain, cost, and whether it
/// can be used yet.
fn verifier_card<'a>(t: KaoTheme, verifier: Verifier, selected: bool) -> Element<'a, Message> {
    let (bg, border, dot) = if selected {
        (t.ab3, t.a3, t.a3)
    } else {
        (t.card_alt, t.border, iced::Color::TRANSPARENT)
    };
    let radio =
        container(
            container(Space::new().width(8).height(8)).style(move |_| container::Style {
                background: Some(Background::Color(dot)),
                border: Border {
                    radius: Radius::from(4),
                    ..Border::default()
                },
                ..container::Style::default()
            }),
        )
        .padding(3)
        .style(move |_| container::Style {
            border: Border {
                color: if selected { t.a3 } else { t.sub },
                width: 1.5,
                radius: Radius::from(8),
            },
            ..container::Style::default()
        });
    let status = match verifier.validator() {
        Some(_) => text("Available").size(10).color(t.up).font(bold()),
        None => text("Validator not deployed yet")
            .size(10)
            .color(t.down)
            .font(bold()),
    };
    let body = column![
        row![
            text(verifier.label()).size(14).color(t.text).font(black()),
            Space::new().width(Length::Fill),
            status,
        ]
        .align_y(Alignment::Center),
        text(verifier.standard()).size(11).color(t.sub),
        text(format!(
            "Verifier: {} · ~{:.1}M gas per transaction",
            verifier.maker(),
            verifier.verify_gas() as f64 / 1e6
        ))
        .size(11)
        .color(t.sub)
        .font(mono()),
        text(verifier.note()).size(11).color(t.text),
    ]
    .spacing(3)
    .width(Length::Fill);
    let content = row![radio, Space::new().width(10), body].align_y(Alignment::Start);
    iced::widget::mouse_area(
        container(content)
            .padding(Padding::from([11, 13]))
            .width(Length::Fill)
            .style(move |_| container::Style {
                background: Some(Background::Color(bg)),
                border: Border {
                    color: border,
                    width: 1.5,
                    radius: Radius::from(13),
                },
                ..container::Style::default()
            }),
    )
    .on_press(Message::ChooseVerifier(verifier))
    .interaction(iced::mouse::Interaction::Pointer)
    .into()
}

fn word_cell<'a>(t: KaoTheme, num: usize, word: Option<&'a str>) -> Element<'a, Message> {
    let label = word.unwrap_or("???");
    let inner = row![
        text(format!("{num:>2}")).size(11).color(t.sub).font(mono()),
        Space::new().width(6),
        text(label).size(13).color(t.text).font(mono_bold()),
    ]
    .align_y(Alignment::Center);

    container(inner)
        .padding(Padding::from([8, 10]))
        .width(Length::Fixed(120.0))
        .style(move |_| container::Style {
            background: Some(Background::Color(t.card_alt)),
            border: Border {
                color: t.border,
                width: 1.0,
                radius: Radius::from(10),
            },
            text_color: Some(t.text),
            ..container::Style::default()
        })
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_test::simulator;

    fn screen() -> ShowSeedScreen {
        ShowSeedScreen::generate().expect("mnemonic generation should succeed")
    }

    #[test]
    fn copy_sets_did_copy_synchronously() {
        let mut s = screen();
        assert!(!s.did_copy);
        let _ = s.update(Message::CopySeed);
        // Must flip immediately, without processing the async ClipboardWritten
        // confirmation — that ordering is exactly what the race exploited.
        assert!(
            s.did_copy,
            "did_copy must be set synchronously on CopySeed so the exit clear is never skipped",
        );
    }

    #[test]
    fn fast_copy_then_continue_still_arms_clear() {
        // The race: Copy, then Continue *before* ClipboardWritten is delivered.
        // `did_copy` must already be true so `clear_clipboard_task` writes the
        // empty string instead of returning `Task::none()`.
        let mut s = screen();
        let _ = s.update(Message::CopySeed);
        let (_task, outcome) = s.update(Message::Continue);
        assert!(matches!(outcome, Some(Outcome::Continue)));
        assert!(
            s.did_copy,
            "fast Copy→Continue must still arm the clipboard clear",
        );
    }

    #[test]
    fn never_copied_does_not_arm_clear() {
        // Without a copy we must not clobber unrelated clipboard contents.
        let mut s = screen();
        let (_task, outcome) = s.update(Message::Continue);
        assert!(matches!(outcome, Some(Outcome::Continue)));
        assert!(!s.did_copy, "no copy → no clipboard clear");
    }

    #[test]
    fn clipboard_written_ack_is_noop() {
        let mut s = screen();
        let _ = s.update(Message::CopySeed);
        let before = s.did_copy;
        let (_task, outcome) = s.update(Message::ClipboardWritten);
        assert!(outcome.is_none());
        assert_eq!(
            s.did_copy, before,
            "the write-completed ack must not change state"
        );
    }

    /// Every generated word (and therefore the phrase the user is told to
    /// write down) is actually in the widget tree.
    #[test]
    fn the_generated_seed_words_are_rendered_in_the_view() {
        let s = screen();
        let words: Vec<String> = s
            .seed_phrase
            .expose_secret()
            .split_whitespace()
            .map(str::to_string)
            .collect();

        let mut ui = simulator(s.view());
        for (index, word) in words.iter().enumerate() {
            assert!(
                ui.find(word.as_str()).is_ok(),
                "word {} ({word}) should be shown",
                index + 1
            );
        }
    }

    /// The Continue button is wired to `Message::Continue`, and leaving
    /// without copying must not arm the clipboard clear.
    #[test]
    fn clicking_continue_emits_continue_without_arming_the_clear() {
        let mut s = screen();

        let messages = {
            let mut ui = simulator(s.view());
            ui.click("Continue →")
                .expect("the Continue button is rendered");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            matches!(messages.as_slice(), [Message::Continue]),
            "{messages:?}"
        );

        let (_, outcome) = s.update(messages.into_iter().next().expect("one message"));
        assert!(matches!(outcome, Some(Outcome::Continue)));
        assert!(!s.did_copy, "Continue without Copy must not arm the clear");
    }

    /// The Back link leaves the screen through the back outcome.
    #[test]
    fn clicking_back_emits_back() {
        let mut s = screen();

        let messages = {
            let mut ui = simulator(s.view());
            ui.click("← Back").expect("the Back link is rendered");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            matches!(messages.as_slice(), [Message::BackPressed]),
            "{messages:?}"
        );

        let (_, outcome) = s.update(messages.into_iter().next().expect("one message"));
        assert!(matches!(outcome, Some(Outcome::Back)));
    }

    /// Clicking the toggle's label turns it on and shows every verifier and the 4337 note.
    #[test]
    fn the_toggle_shows_the_verifiers_and_the_4337_note() {
        let mut s = screen();
        {
            let mut ui = simulator(s.view());
            assert!(ui.find("ML-DSA-44").is_err(), "hidden while off");
        }
        let messages = {
            let mut ui = simulator(s.view());
            ui.click("Post-quantum account")
                .expect("the toggle's label");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            matches!(messages.as_slice(), [Message::TogglePostQuantum]),
            "{messages:?}"
        );
        let _ = s.update(Message::TogglePostQuantum);
        assert_eq!(s.post_quantum(), Some(Verifier::MlDsa44));
        let mut ui = simulator(s.view());
        for verifier in Verifier::ALL {
            assert!(ui.find(verifier.label()).is_ok(), "{verifier:?}");
        }
        assert!(
            ui.find("This creates an ERC-4337 account, not a regular address")
                .is_ok()
        );
    }

    #[test]
    fn a_verifier_card_picks_its_verifier() {
        let mut s = screen();
        let _ = s.update(Message::TogglePostQuantum);
        let messages = {
            let mut ui = simulator(s.view());
            ui.click("ETHFALCON").expect("the ETHFALCON card");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            matches!(
                messages.as_slice(),
                [Message::ChooseVerifier(Verifier::EthFalcon)]
            ),
            "{messages:?}"
        );
        let _ = s.update(Message::ChooseVerifier(Verifier::EthFalcon));
        assert_eq!(s.post_quantum(), Some(Verifier::EthFalcon));
        // Off and on again keeps the choice.
        let _ = s.update(Message::TogglePostQuantum);
        assert_eq!(s.post_quantum(), None);
        let _ = s.update(Message::TogglePostQuantum);
        assert_eq!(s.post_quantum(), Some(Verifier::EthFalcon));
    }

    /// No verifier has a deployed validator yet, so with the toggle on neither the button nor
    /// Enter leaves the screen, and the screen says why. Off again, Continue works.
    #[test]
    fn continue_waits_for_a_deployed_validator() {
        let mut s = screen();
        let _ = s.update(Message::TogglePostQuantum);
        for verifier in Verifier::ALL {
            let _ = s.update(Message::ChooseVerifier(verifier));
            assert!(verifier.validator().is_none());
            let (_, outcome) = s.update(Message::Continue);
            assert!(outcome.is_none(), "{verifier:?}");
            let (_, outcome) = s.update(Message::KeyboardEvent(keyboard::Event::KeyPressed {
                key: keyboard::Key::Named(keyboard::key::Named::Enter),
                modified_key: keyboard::Key::Named(keyboard::key::Named::Enter),
                physical_key: keyboard::key::Physical::Unidentified(
                    keyboard::key::NativeCode::Unidentified,
                ),
                location: keyboard::Location::Standard,
                modifiers: keyboard::Modifiers::empty(),
                text: None,
                repeat: false,
            }));
            assert!(outcome.is_none(), "{verifier:?}");
            // Tall enough that the button is inside the scrolled card's viewport.
            let mut ui = iced_test::Simulator::with_size(
                iced::Settings::default(),
                iced::Size::new(900.0, 1400.0),
                s.view(),
            );
            assert!(ui.find("Validator not deployed yet").is_ok());
            ui.click("Continue →").expect("the button is shown");
            assert!(ui.into_messages().next().is_none(), "disabled");
        }
        let _ = s.update(Message::TogglePostQuantum);
        let (_, outcome) = s.update(Message::Continue);
        assert!(matches!(outcome, Some(Outcome::Continue)));
    }

    #[test]
    fn coming_back_restores_the_choice() {
        let s = screen();
        let (phrase, key, address) = s.into_wallet_data();
        let back = ShowSeedScreen::from_existing(phrase, key, address)
            .with_post_quantum(Some(Verifier::EthFalcon));
        assert_eq!(back.post_quantum(), Some(Verifier::EthFalcon));
        let (phrase, key, address) = back.into_wallet_data();
        let off = ShowSeedScreen::from_existing(phrase, key, address).with_post_quantum(None);
        assert_eq!(off.post_quantum(), None);
    }

    /// Writes the screen with the toggle off and on as PNGs into `KAO_SNAPSHOT_DIR`:
    ///
    ///   KAO_SNAPSHOT_DIR=/tmp/kao cargo test --locked show_seed::tests::render -- --ignored
    #[test]
    #[ignore = "writes images for visual review; set KAO_SNAPSHOT_DIR"]
    fn render_the_toggle() {
        let dir = std::path::PathBuf::from(
            std::env::var("KAO_SNAPSHOT_DIR").expect("set KAO_SNAPSHOT_DIR"),
        );
        let off = screen();
        let mut on = screen();
        let _ = on.update(Message::TogglePostQuantum);
        let mut falcon = screen();
        let _ = falcon.update(Message::TogglePostQuantum);
        let _ = falcon.update(Message::ChooseVerifier(Verifier::EthFalcon));
        for (name, s, height) in [
            ("seed-1-off", &off, 760.0),
            ("seed-2-on", &on, 1300.0),
            ("seed-3-falcon", &falcon, 1300.0),
        ] {
            let mut ui = iced_test::Simulator::with_size(
                iced::Settings::default(),
                iced::Size::new(900.0, height),
                s.view(),
            );
            let snapshot = ui.snapshot(&iced::Theme::Dark).expect("snapshot");
            snapshot.matches_image(dir.join(name)).expect("write image");
        }
    }
}
