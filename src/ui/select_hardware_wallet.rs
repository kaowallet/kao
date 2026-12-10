use iced::border::Radius;
use iced::keyboard;
use iced::widget::{Space, column, container, mouse_area, row, text};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding, Subscription, Task};

use crate::settings;
use crate::ui::kao_theme::{KaoTheme, with_alpha};
use crate::ui::kao_widgets::{
    auth_background, auth_card, black, bold, hint_pill, kao_hero, link_button, mono,
    screen_subtitle, screen_title, vspace,
};

#[derive(Debug, Clone)]
pub enum Message {
    ConnectLedger,
    ConnectTrezor,
    ConnectSecurityKey,
    BackPressed,
    KeyboardEvent(keyboard::Event),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ledger,
    Trezor,
    SecurityKey,
    Back,
}

impl Outcome {
    /// Variant name for the GUI state trace.
    fn name(&self) -> &'static str {
        match self {
            Outcome::Ledger => "Ledger",
            Outcome::Trezor => "Trezor",
            Outcome::SecurityKey => "SecurityKey",
            Outcome::Back => "Back",
        }
    }
}

#[derive(Debug, Default)]
pub struct SelectHardwareWalletScreen {
    /// Offer a security key beside the hardware wallets. Off by default: a
    /// security key owns a smart account, not an EOA, so it is only offered
    /// where a new account is being added, never where an EOA signer is
    /// being picked (a Safe owner).
    security_key: bool,
}

struct DeviceCard<'a> {
    bg: Color,
    accent: Color,
    number: &'a str,
    label: &'a str,
    sub: &'a str,
    on_press: Message,
}

impl SelectHardwareWalletScreen {
    /// The picker for adding an account, which also offers a security key.
    pub fn for_new_account() -> Self {
        Self { security_key: true }
    }

    pub fn update(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        crate::trace_msg!("select_hw", &message);
        let (task, outcome) = match message {
            Message::ConnectLedger => (Task::none(), Some(Outcome::Ledger)),
            Message::ConnectTrezor => (Task::none(), Some(Outcome::Trezor)),
            Message::ConnectSecurityKey if self.security_key => {
                (Task::none(), Some(Outcome::SecurityKey))
            }
            Message::ConnectSecurityKey => (Task::none(), None),
            Message::BackPressed => (Task::none(), Some(Outcome::Back)),
            Message::KeyboardEvent(keyboard::Event::KeyPressed { key, .. }) => match &key {
                keyboard::Key::Character(c) if c.as_str() == "1" => {
                    (Task::none(), Some(Outcome::Ledger))
                }
                keyboard::Key::Character(c) if c.as_str() == "2" => {
                    (Task::none(), Some(Outcome::Trezor))
                }
                keyboard::Key::Character(c) if c.as_str() == "3" && self.security_key => {
                    (Task::none(), Some(Outcome::SecurityKey))
                }
                keyboard::Key::Named(keyboard::key::Named::Escape) => {
                    (Task::none(), Some(Outcome::Back))
                }
                _ => (Task::none(), None),
            },
            Message::KeyboardEvent(_) => (Task::none(), None),
        };
        if let Some(o) = &outcome {
            crate::trace::outcome("select_hw", o.name());
        }
        (task, outcome)
    }

    pub fn view(&self) -> Element<'_, Message> {
        let t = KaoTheme::for_kind(settings::theme());

        let ledger_card = self.device_card(
            t,
            DeviceCard {
                bg: t.ab1,
                accent: t.a1,
                number: "1",
                label: "Connect Ledger",
                sub: "Sign with a Ledger hardware wallet",
                on_press: Message::ConnectLedger,
            },
        );
        let trezor_card = self.device_card(
            t,
            DeviceCard {
                bg: t.ab2,
                accent: t.a2,
                number: "2",
                label: "Connect Trezor",
                sub: "Sign with a Trezor hardware wallet",
                on_press: Message::ConnectTrezor,
            },
        );

        let security_key_card = self.security_key.then(|| {
            self.device_card(
                t,
                DeviceCard {
                    bg: t.ab3,
                    accent: t.a3,
                    number: "3",
                    label: "Use a Security Key",
                    sub: "A smart account owned by a YubiKey or Nitrokey",
                    on_press: Message::ConnectSecurityKey,
                },
            )
        });

        let mut hint_keys = row![hint_pill(t, "1"), Space::new().width(4), hint_pill(t, "2")]
            .align_y(Alignment::Center);
        if self.security_key {
            hint_keys = hint_keys
                .push(Space::new().width(4))
                .push(hint_pill(t, "3"));
        }
        let hint = container(
            row![
                hint_keys,
                Space::new().width(8),
                text("pick a device").size(11).color(t.sub).font(mono()),
            ]
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .center_x(Length::Fill);

        let back =
            container(link_button(t, "← Back").on_press(Message::BackPressed)).width(Length::Fill);

        let content = column![
            kao_hero(t, "(⌐■_■)", 56.0),
            vspace(10),
            screen_title(t, "Connect Hardware Wallet"),
            vspace(6),
            screen_subtitle(t, "Choose your device."),
            vspace(22),
            ledger_card,
            vspace(10),
            trezor_card,
        ]
        .width(Length::Fill)
        .align_x(Alignment::Center);
        let content = match security_key_card {
            Some(card) => content.push(vspace(10)).push(card),
            None => content,
        }
        .push(vspace(16))
        .push(hint)
        .push(vspace(12))
        .push(back);

        auth_background(t, auth_card(t, 460.0, content.into()))
    }

    fn device_card<'a>(&self, t: KaoTheme, card: DeviceCard<'a>) -> Element<'a, Message> {
        let DeviceCard {
            bg,
            accent,
            number,
            label,
            sub,
            on_press,
        } = card;
        let info = column![
            row![
                container(text(number).size(11).color(accent).font(black()))
                    .padding(Padding::from([2, 7]))
                    .style(move |_| container::Style {
                        background: Some(Background::Color(bg)),
                        border: Border {
                            color: with_alpha(accent, 0.3),
                            width: 1.0,
                            radius: Radius::from(6),
                        },
                        text_color: Some(accent),
                        ..container::Style::default()
                    }),
                Space::new().width(8),
                text(label).size(15).color(t.text).font(black()),
            ]
            .align_y(Alignment::Center),
            Space::new().height(2),
            text(sub).size(12).color(t.sub),
        ]
        .spacing(0);

        let row_content = row![
            container(info).width(Length::Fill),
            text("→").size(18).color(accent).font(bold()),
        ]
        .align_y(Alignment::Center)
        .width(Length::Fill);

        let styled = container(row_content)
            .padding(Padding::from([14, 16]))
            .width(Length::Fill)
            .style(move |_| container::Style {
                background: Some(Background::Color(bg)),
                border: Border {
                    color: with_alpha(accent, 0.25),
                    width: 1.5,
                    radius: Radius::from(15),
                },
                text_color: Some(t.text),
                ..container::Style::default()
            });

        mouse_area(styled)
            .on_press(on_press)
            .interaction(iced::mouse::Interaction::Pointer)
            .into()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        keyboard::listen().map(Message::KeyboardEvent)
    }
}

#[cfg(test)]
#[allow(unused_must_use)]
mod tests {
    use super::*;
    use iced_test::simulator;

    /// Feed the messages produced by a `Simulator` back through `update`,
    /// returning the last non-`None` outcome (mirrors the app loop).
    fn apply(
        screen: &mut SelectHardwareWalletScreen,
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
    fn simulator_clicking_ledger_card_emits_ledger() {
        let mut s = SelectHardwareWalletScreen::default();
        let messages = {
            let mut ui = simulator(s.view());
            ui.click("Connect Ledger")
                .expect("Ledger card should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert_eq!(apply(&mut s, messages), Some(Outcome::Ledger));
    }

    #[test]
    fn simulator_clicking_trezor_card_emits_trezor() {
        let mut s = SelectHardwareWalletScreen::default();
        let messages = {
            let mut ui = simulator(s.view());
            ui.click("Connect Trezor")
                .expect("Trezor card should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert_eq!(apply(&mut s, messages), Some(Outcome::Trezor));
    }

    #[test]
    fn security_key_is_offered_only_for_a_new_account() {
        let mut s = SelectHardwareWalletScreen::for_new_account();
        let messages = {
            let mut ui = simulator(s.view());
            ui.click("Use a Security Key")
                .expect("security key card should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert_eq!(apply(&mut s, messages), Some(Outcome::SecurityKey));

        // Where an EOA signer is being picked it is neither shown nor reachable.
        let mut s = SelectHardwareWalletScreen::default();
        assert!(simulator(s.view()).click("Use a Security Key").is_err());
        assert_eq!(s.update(Message::ConnectSecurityKey).1, None);
        let three = keyboard::Event::KeyPressed {
            key: keyboard::Key::Character("3".into()),
            modified_key: keyboard::Key::Character("3".into()),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Digit3),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::default(),
            text: None,
            repeat: false,
        };
        assert_eq!(s.update(Message::KeyboardEvent(three.clone())).1, None);
        let mut s = SelectHardwareWalletScreen::for_new_account();
        assert_eq!(
            s.update(Message::KeyboardEvent(three)).1,
            Some(Outcome::SecurityKey)
        );
    }

    #[test]
    fn simulator_clicking_back_emits_back() {
        let mut s = SelectHardwareWalletScreen::default();
        let messages = {
            let mut ui = simulator(s.view());
            ui.click("← Back").expect("Back button should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert_eq!(apply(&mut s, messages), Some(Outcome::Back));
    }

    #[test]
    fn new_account_picker_shows_the_third_choice_and_hint() {
        let mut s = SelectHardwareWalletScreen::for_new_account();
        let messages = {
            let mut ui = simulator(s.view());

            assert!(
                ui.find("Connect Ledger").is_ok(),
                "the Ledger card should still be offered"
            );
            assert!(
                ui.find("Sign with a Ledger hardware wallet").is_ok(),
                "the Ledger card's sub-line should render"
            );
            assert!(
                ui.find("Connect Trezor").is_ok(),
                "the Trezor card should still be offered"
            );
            assert!(
                ui.find("Sign with a Trezor hardware wallet").is_ok(),
                "the Trezor card's sub-line should render"
            );

            assert!(
                ui.find("Use a Security Key").is_ok(),
                "the security key card should be the third choice"
            );
            assert!(
                ui.find("A smart account owned by a YubiKey or Nitrokey")
                    .is_ok(),
                "the security key card should explain what it connects"
            );
            assert!(
                ui.find("3").is_ok(),
                "the security key card and hint should show its number"
            );
            assert!(
                ui.find("pick a device").is_ok(),
                "the keyboard hint should be rendered"
            );

            ui.click("Use a Security Key")
                .expect("the security key card should be clickable");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert_eq!(apply(&mut s, messages), Some(Outcome::SecurityKey));
    }

    #[test]
    fn keyboard_shortcuts_follow_whether_the_key_choice_is_offered() {
        let press = |key: keyboard::Key, code: keyboard::key::Code| {
            Message::KeyboardEvent(keyboard::Event::KeyPressed {
                key: key.clone(),
                modified_key: key,
                physical_key: keyboard::key::Physical::Code(code),
                location: keyboard::Location::Standard,
                modifiers: keyboard::Modifiers::default(),
                text: None,
                repeat: false,
            })
        };
        let digit =
            |c: &str, code: keyboard::key::Code| press(keyboard::Key::Character(c.into()), code);
        let escape = || {
            press(
                keyboard::Key::Named(keyboard::key::Named::Escape),
                keyboard::key::Code::Escape,
            )
        };

        let mut s = SelectHardwareWalletScreen::for_new_account();
        assert_eq!(
            apply(&mut s, [digit("1", keyboard::key::Code::Digit1)]),
            Some(Outcome::Ledger)
        );
        assert_eq!(
            apply(&mut s, [digit("2", keyboard::key::Code::Digit2)]),
            Some(Outcome::Trezor)
        );
        assert_eq!(
            apply(&mut s, [digit("3", keyboard::key::Code::Digit3)]),
            Some(Outcome::SecurityKey)
        );
        assert_eq!(apply(&mut s, [escape()]), Some(Outcome::Back));
        assert_eq!(
            s.update(Message::ConnectSecurityKey).1,
            Some(Outcome::SecurityKey)
        );

        // Where an EOA signer is being picked, the key choice is absent and
        // its digit must stay inert; the other shortcuts keep working.
        let mut s = SelectHardwareWalletScreen::default();
        assert_eq!(
            apply(&mut s, [digit("3", keyboard::key::Code::Digit3)]),
            None,
            "3 must not select a choice that is not offered"
        );
        assert_eq!(
            apply(&mut s, [digit("1", keyboard::key::Code::Digit1)]),
            Some(Outcome::Ledger)
        );
        assert_eq!(
            apply(&mut s, [digit("2", keyboard::key::Code::Digit2)]),
            Some(Outcome::Trezor)
        );
        assert_eq!(apply(&mut s, [escape()]), Some(Outcome::Back));
        assert_eq!(s.update(Message::ConnectSecurityKey).1, None);
    }
}
