//! The post-quantum toggle shared by the two screens that hold a seed phrase: creating a
//! wallet (`show_seed`) and importing one (`import_seed_phrase`).
//!
//! On, it shows a note that the account is an ERC-4337 smart account and the verifiers to
//! choose from. The key comes from the phrase alone (`aa::pq::derive_seed`), so the same
//! phrase, toggle and verifier give the same account on both screens: importing is how a
//! post-quantum account is added back.

use iced::border::Radius;
use iced::widget::{Space, column, container, mouse_area, row, text};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding};

use crate::aa::account::Implementation;
use crate::aa::pq::Verifier;
use crate::ui::kao_theme::{KaoTheme, with_alpha};
use crate::ui::kao_widgets::{black, bold, kao_toggle, mono};

/// The account implementation every post-quantum account is created under. Part of the
/// account's address, so restoring from a phrase relies on it never changing.
pub const IMPLEMENTATION: Implementation = Implementation::Kernel;

/// Which screen the toggle is on: the wording differs, the account doesn't.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// A new phrase, a new account.
    Create,
    /// A phrase the user already has, and the account it owns.
    Restore,
}

/// The toggle's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostQuantumChoice {
    on: bool,
    /// Kept while the toggle is off, so turning it back on shows the same choice.
    verifier: Verifier,
}

impl Default for PostQuantumChoice {
    fn default() -> Self {
        Self {
            on: false,
            verifier: Verifier::MlDsa44,
        }
    }
}

impl PostQuantumChoice {
    /// The state that gives `choice` back from [`Self::chosen`].
    pub fn from_chosen(choice: Option<Verifier>) -> Self {
        let mut this = Self::default();
        if let Some(verifier) = choice {
            this.on = true;
            this.verifier = verifier;
        }
        this
    }

    pub fn is_on(&self) -> bool {
        self.on
    }

    pub fn toggle(&mut self) {
        self.on = !self.on;
    }

    pub fn choose(&mut self, verifier: Verifier) {
        self.verifier = verifier;
    }

    /// The verifier to create or restore under, if the toggle is on.
    pub fn chosen(&self) -> Option<Verifier> {
        self.on.then_some(self.verifier)
    }

    /// Why the screen can't go on, if it can't: an account under a verifier whose validator
    /// isn't deployed has no address that could ever be opened.
    pub fn blocked(&self, purpose: Purpose) -> Option<String> {
        let verifier = self.chosen()?;
        verifier.validator().is_none().then(|| match purpose {
            Purpose::Create => format!(
                "Kao's {} validator isn't deployed yet, so this account can't be created. \
                 Turn the toggle off to create a regular wallet from this seed.",
                verifier.label()
            ),
            Purpose::Restore => format!(
                "Kao's {} validator isn't deployed yet, so no {} account can exist to add \
                 back. Turn the toggle off to import this phrase's regular addresses.",
                verifier.label(),
                verifier.label()
            ),
        })
    }

    /// The toggle row, then (when on) the note and the verifier cards.
    pub fn view<'a, M: Clone + 'a>(
        &self,
        t: KaoTheme,
        purpose: Purpose,
        on_toggle: M,
        on_choose: impl Fn(Verifier) -> M,
    ) -> Element<'a, M> {
        let mut col = column![toggle_row(t, self.on, purpose, on_toggle)].width(Length::Fill);
        if self.on {
            col =
                col.push(Space::new().height(10))
                    .push(panel(t, purpose, self.verifier, on_choose));
        }
        col.into()
    }
}

fn toggle_row<'a, M: Clone + 'a>(
    t: KaoTheme,
    on: bool,
    purpose: Purpose,
    on_toggle: M,
) -> Element<'a, M> {
    let subtitle = match purpose {
        Purpose::Create => "An ERC-4337 smart account owned by a post-quantum key from this seed",
        Purpose::Restore => {
            "Add back the ERC-4337 account a post-quantum key from this phrase owns"
        }
    };
    let label = mouse_area(
        column![
            text("Post-quantum account")
                .size(13)
                .color(t.text)
                .font(bold()),
            text(subtitle).size(11).color(t.sub),
        ]
        .spacing(2),
    )
    .on_press(on_toggle.clone())
    .interaction(iced::mouse::Interaction::Pointer);
    row![kao_toggle(t, on, on_toggle), Space::new().width(12), label]
        .align_y(Alignment::Center)
        .width(Length::Fill)
        .into()
}

fn panel<'a, M: Clone + 'a>(
    t: KaoTheme,
    purpose: Purpose,
    chosen: Verifier,
    on_choose: impl Fn(Verifier) -> M,
) -> Element<'a, M> {
    let heading = match purpose {
        Purpose::Create => "This creates an ERC-4337 account, not a regular address",
        Purpose::Restore => "This adds an ERC-4337 account, not the phrase's regular addresses",
    };
    let restore_hint = match purpose {
        Purpose::Create => "",
        Purpose::Restore => {
            " Pick the verifier the account was created with: each gives a \
                             different account."
        }
    };
    let note = container(
        column![
            text(heading).size(12).color(t.text).font(bold()),
            text(format!(
                "A smart contract wallet ({}) whose only owner is the post-quantum key below. \
                 No secp256k1 key controls it, so nothing on-chain can be forged from a \
                 broken ECDSA key. Transactions go through the bundler set in Settings, \
                 and it can't own a Safe or connect to dapps yet.{restore_hint}",
                IMPLEMENTATION.label()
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
        cards = cards.push(verifier_card(
            t,
            verifier,
            verifier == chosen,
            on_choose(verifier),
        ));
    }
    cards.into()
}

/// One verifier: name, scheme, who checks it on-chain, cost, and whether it can be used yet.
fn verifier_card<'a, M: Clone + 'a>(
    t: KaoTheme,
    verifier: Verifier,
    selected: bool,
    on_press: M,
) -> Element<'a, M> {
    let (bg, border, dot) = if selected {
        (t.ab3, t.a3, t.a3)
    } else {
        (t.card_alt, t.border, Color::TRANSPARENT)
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
    mouse_area(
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
    .on_press(on_press)
    .interaction(iced::mouse::Interaction::Pointer)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_choice_round_trips_and_survives_turning_off() {
        let mut c = PostQuantumChoice::default();
        assert_eq!(c.chosen(), None);
        c.toggle();
        assert_eq!(c.chosen(), Some(Verifier::MlDsa44));
        c.choose(Verifier::EthFalcon);
        c.toggle();
        assert_eq!(c.chosen(), None);
        c.toggle();
        assert_eq!(c.chosen(), Some(Verifier::EthFalcon));
        for choice in [None, Some(Verifier::MlDsa44), Some(Verifier::EthFalcon)] {
            assert_eq!(PostQuantumChoice::from_chosen(choice).chosen(), choice);
        }
    }

    /// No validator is deployed, so on means blocked, on both screens; off never is.
    #[test]
    fn blocked_while_no_validator_is_deployed() {
        let mut c = PostQuantumChoice::default();
        for purpose in [Purpose::Create, Purpose::Restore] {
            assert_eq!(c.blocked(purpose), None);
        }
        c.toggle();
        assert!(c.blocked(Purpose::Create).unwrap().contains("created"));
        assert!(c.blocked(Purpose::Restore).unwrap().contains("add back"));
    }
}
