//! Receive modal — QR code + copy-to-clipboard.
//!
//! For a smart account it also says what each chain's account factory answered about the
//! address ([`AddressChecks`]); when a chain says the address is wrong, the QR code and the copy
//! action are withheld: funds sent there could never be moved.

use std::time::Duration;

use alloy::primitives::Address;
use iced::border::Radius;
use iced::keyboard;
use iced::widget::{Space, button, column, container, qr_code, stack, text};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding, Subscription, Task};

use crate::ui::address_check::AddressChecks;
use crate::ui::kao_theme::KaoTheme;
use crate::ui::kao_widgets::{
    black, colored_address, ghost_button, hover_fill, kao_fit, modal_wrapper,
};

#[derive(Debug, Clone)]
pub enum Message {
    Copy,
    CopyReset,
    /// No-op kick published by the click-to-copy address so the update loop
    /// runs after a copy (see [`crate::ui::kao_widgets::CopyKick`]).
    AddressCopied,
    Close,
    BoxClickIgnored,
    Key(keyboard::Event),
}

#[derive(Debug, Clone)]
pub enum Outcome {
    Closed,
}

impl Outcome {
    /// Variant name for the GUI state trace.
    fn name(&self) -> &'static str {
        match self {
            Outcome::Closed => "Closed",
        }
    }
}

#[derive(Debug)]
pub struct ReceivePane {
    address: Address,
    qr: Option<qr_code::Data>,
    copied: bool,
    /// A smart account's answers from each chain; `None` for any other account.
    checks: Option<AddressChecks>,
}

impl ReceivePane {
    pub fn new(address: Address) -> Self {
        // An Ethereum address always fits in a QR code, so this realistically
        // never fails — but fall back to `None` (the view shows a placeholder)
        // rather than panicking the whole GUI if encoding ever errors.
        let qr = qr_code::Data::new(format!("{:#x}", address)).ok();
        Self {
            address,
            qr,
            copied: false,
            checks: None,
        }
    }

    /// Show the chains' answers about this address. Answers for another address are ignored.
    pub fn set_checks(&mut self, checks: AddressChecks) {
        if checks.address() == self.address {
            self.checks = Some(checks);
        }
    }

    /// Why the address must not be given out, if a chain said so.
    fn refusal(&self) -> Option<String> {
        self.checks.as_ref().and_then(AddressChecks::refusal)
    }

    pub fn update(&mut self, msg: Message) -> (Task<Message>, Option<Outcome>) {
        crate::trace_msg!("receive", &msg);
        let copied_before = self.copied;
        let (task, outcome) = self.update_inner(msg);
        if copied_before != self.copied {
            crate::trace::state("receive", "copied", copied_before, self.copied);
        }
        if let Some(o) = &outcome {
            crate::trace::outcome("receive", o.name());
        }
        (task, outcome)
    }

    fn update_inner(&mut self, msg: Message) -> (Task<Message>, Option<Outcome>) {
        match msg {
            Message::Copy if self.refusal().is_some() => (Task::none(), None),
            Message::Copy => {
                self.copied = true;
                // EIP-55 checksum form — the same string the click-to-copy
                // address renders and copies, so both affordances agree.
                let addr = self.address.to_checksum(None);
                let task = Task::batch([
                    iced::clipboard::write(addr).map(|_: ()| Message::CopyReset),
                    Task::perform(
                        async {
                            tokio::time::sleep(Duration::from_millis(2200)).await;
                        },
                        |_| Message::CopyReset,
                    ),
                ]);
                (task, None)
            }
            Message::CopyReset => {
                self.copied = false;
                (Task::none(), None)
            }
            // The click-to-copy address wrote the clipboard itself; this kick
            // just wakes the update loop and needs no state change.
            Message::AddressCopied => (Task::none(), None),
            Message::Close => (Task::none(), Some(Outcome::Closed)),
            Message::BoxClickIgnored => (Task::none(), None),
            Message::Key(keyboard::Event::KeyPressed { key, .. }) => {
                if let keyboard::Key::Named(keyboard::key::Named::Escape) = key {
                    (Task::none(), Some(Outcome::Closed))
                } else {
                    (Task::none(), None)
                }
            }
            Message::Key(_) => (Task::none(), None),
        }
    }

    pub fn subscription(&self) -> Subscription<Message> {
        keyboard::listen().map(Message::Key)
    }

    pub fn view<'a>(&'a self, t: KaoTheme, progress: f32) -> Element<'a, Message> {
        let header_kao = container(kao_fit(t, "(っ◕‿◕)っ", 260.0, 52.0))
            .width(Length::Fill)
            .center_x(Length::Fill);

        let title = container(text("Receive").size(21).color(t.text).font(black()))
            .width(Length::Fill)
            .center_x(Length::Fill);
        let sub = container(text("Share your address").size(13).color(t.sub))
            .width(Length::Fill)
            .center_x(Length::Fill);

        let dark_cell = if t.dark {
            t.text
        } else {
            Color::from_rgb8(30, 30, 30)
        };
        let light_cell = if t.dark { t.card_alt } else { Color::WHITE };
        let qr_box: Element<'_, Message> = if let Some(qr_data) = &self.qr {
            let qr = qr_code(qr_data)
                .total_size(300.0)
                .style(move |_| qr_code::Style {
                    cell: dark_cell,
                    background: light_cell,
                });
            container(qr)
                .width(Length::Fill)
                .align_x(iced::alignment::Horizontal::Center)
                .into()
        } else {
            container(text("QR code unavailable").size(13).color(t.sub))
                .width(Length::Fill)
                .align_x(iced::alignment::Horizontal::Center)
                .into()
        };

        // Colored, click-to-copy address (same widget the review screens use):
        // each 4-hex chunk gets a palette colour, hovering greys it, and a click
        // copies the EIP-55 checksum form to the clipboard.
        let addr_box = container(colored_address(t, self.address))
            .padding(Padding::from([12, 14]))
            .width(Length::Fill)
            .style(move |_| container::Style {
                background: Some(Background::Color(t.card_alt)),
                border: Border {
                    color: t.border,
                    width: 1.0,
                    radius: Radius::from(11),
                },
                text_color: Some(t.sub),
                ..container::Style::default()
            });

        let btn_label = if self.copied {
            "Copied! ٩(◕‿◕｡)۶"
        } else {
            "Copy Address (ﾉ◕ヮ◕)ﾉ"
        };
        let btn_bg = if self.copied { t.up } else { t.a2 };
        let copy_btn = button(
            container(text(btn_label).size(15).color(Color::WHITE).font(black()))
                .width(Length::Fill)
                .center_x(Length::Fill)
                .padding(Padding::from([13, 0])),
        )
        .width(Length::Fill)
        .style(move |_theme, status| button::Style {
            background: Some(Background::Color(match status {
                button::Status::Hovered | button::Status::Pressed => {
                    hover_fill(btn_bg, Color::WHITE)
                }
                _ => btn_bg,
            })),
            text_color: Color::WHITE,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(13),
            },
            ..button::Style::default()
        })
        .on_press(Message::Copy);

        let mut content = column![
            header_kao,
            Space::new().height(8),
            title,
            Space::new().height(4),
            sub,
            Space::new().height(22),
        ]
        .width(Length::Fill)
        .align_x(Alignment::Center);
        match (&self.checks, self.refusal()) {
            // Nothing to scan, nothing to copy: only why.
            (Some(checks), Some(_)) => content = content.push(checks.view(t)),
            (checks, None) => {
                content = content
                    .push(qr_box)
                    .push(Space::new().height(20))
                    .push(addr_box)
                    .push(Space::new().height(14))
                    .push(copy_btn);
                if let Some(checks) = checks {
                    content = content.push(Space::new().height(14)).push(checks.view(t));
                }
            }
            (None, Some(_)) => unreachable!("a refusal comes from the checks"),
        }

        // The ✕ floats over the header's top-right corner (the same control Swap has), so it
        // adds no height to the centred column beneath it.
        let close =
            container(ghost_button(t, text("✕").size(15).color(t.sub)).on_press(Message::Close))
                .width(Length::Fill)
                .align_x(iced::alignment::Horizontal::Right);

        modal_wrapper(
            t,
            480.0,
            progress,
            Message::Close,
            Message::BoxClickIgnored,
            stack![content, close].into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::kao_theme::ThemeKind;
    use iced::Point;
    use iced_test::simulator;

    /// A well-known address with a mixed-case EIP-55 checksum, so the pane
    /// renders the same form the copy action writes.
    const ADDR: &str = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045";
    const COPY_LABEL: &str = "Copy Address (ﾉ◕ヮ◕)ﾉ";
    const COPIED_LABEL: &str = "Copied! ٩(◕‿◕｡)۶";

    fn address() -> Address {
        ADDR.parse().expect("a valid address literal")
    }

    fn pane() -> ReceivePane {
        ReceivePane::new(address())
    }

    fn theme() -> KaoTheme {
        KaoTheme::for_kind(ThemeKind::Void)
    }

    fn apply(p: &mut ReceivePane, messages: Vec<Message>) -> Option<Outcome> {
        let mut outcome = None;
        for message in messages {
            let (_, next) = p.update(message);
            if next.is_some() {
                outcome = next;
            }
        }
        outcome
    }

    /// The modal says what it is, offers the copy action, and leaves a
    /// 300px-high hole for the QR code. When encoding is unavailable, the
    /// pane swaps in its placeholder instead — and the copy action survives.
    #[test]
    fn view_renders_the_copy_affordance_and_the_qr_block() {
        let t = theme();
        let p = pane();

        let mut ui = simulator(p.view(t, 1.0));
        assert!(ui.find("Receive").is_ok(), "title should render");
        assert!(
            ui.find("Share your address").is_ok(),
            "subtitle should render"
        );
        assert!(
            ui.find("QR code unavailable").is_err(),
            "an encodable address must not show the QR placeholder"
        );
        let sub = ui
            .find("Share your address")
            .expect("subtitle is rendered")
            .bounds();
        let sub_bottom = sub.y + sub.height;
        let copy = ui
            .find(COPY_LABEL)
            .expect("copy button is rendered")
            .bounds();
        assert!(
            copy.y - sub_bottom >= 300.0,
            "the 300px QR block should sit between the subtitle and the copy action \
             (subtitle bottom {sub_bottom:.1}, copy top {:.1})",
            copy.y,
        );

        let mut degraded = ReceivePane::new(address());
        degraded.qr = None;
        let mut ui = simulator(degraded.view(t, 1.0));
        assert!(
            ui.find("QR code unavailable").is_ok(),
            "a pane without QR data should explain the gap"
        );
        assert!(
            ui.find(COPY_LABEL).is_ok(),
            "the copy affordance must survive a failed QR encode"
        );
        let sub = ui
            .find("Share your address")
            .expect("subtitle is rendered")
            .bounds();
        let sub_bottom = sub.y + sub.height;
        let copy = ui
            .find(COPY_LABEL)
            .expect("copy button is rendered")
            .bounds();
        assert!(
            copy.y - sub_bottom < 300.0,
            "the placeholder must not reserve the full QR block \
             (subtitle bottom {sub_bottom:.1}, copy top {:.1})",
            copy.y,
        );
    }

    /// Pressing the real button publishes `Copy`; applying it flips the
    /// button to its confirmation label, and `CopyReset` flips it back.
    #[test]
    fn copy_button_emits_copy_and_swaps_to_the_copied_label() {
        let t = theme();
        let mut p = pane();

        let messages = {
            let mut ui = simulator(p.view(t, 1.0));
            ui.click(COPY_LABEL).expect("copy button is rendered");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            matches!(messages.as_slice(), [Message::Copy]),
            "one click should publish exactly Copy, got {messages:?}"
        );
        assert!(
            apply(&mut p, messages).is_none(),
            "Copy must not close the modal"
        );
        assert!(p.copied, "Copy should mark the pane as copied");

        {
            let mut ui = simulator(p.view(t, 1.0));
            assert!(
                ui.find(COPIED_LABEL).is_ok(),
                "the button should confirm the copy"
            );
            assert!(
                ui.find(COPY_LABEL).is_err(),
                "the idle copy label should be gone while confirming"
            );
        }

        let _ = p.update(Message::CopyReset);
        assert!(!p.copied);
        let mut ui = simulator(p.view(t, 1.0));
        assert!(
            ui.find(COPY_LABEL).is_ok(),
            "CopyReset should restore the idle label"
        );
        assert!(ui.find(COPIED_LABEL).is_err());
    }

    /// The coloured address is a custom hit target rather than plain text
    /// widgets, so it is not visible to selectors: click where the address
    /// card sits, directly above the copy button, and check the real wiring —
    /// the kick message and the copy-toast timestamp.
    #[test]
    fn clicking_the_address_emits_the_copy_kick() {
        let t = theme();

        let p = pane();
        let messages = {
            let mut ui = simulator(p.view(t, 1.0));
            let copy = ui
                .find(COPY_LABEL)
                .expect("copy button is rendered")
                .bounds();
            // 13px button padding + 14px gap + 12px card padding + half of
            // the 14px address row = the row's vertical centre.
            ui.point_at(Point::new(copy.center().x, copy.y - 49.0));
            let _ = ui.simulate(iced_test::simulator::click());
            ui.into_messages().collect::<Vec<_>>()
        };

        assert!(
            matches!(messages.as_slice(), [Message::AddressCopied]),
            "clicking the address must publish only its copy kick, got {messages:?}"
        );
        assert!(
            crate::ui::kao_widgets::copy_toast_progress().is_some(),
            "the address widget should have recorded the copy for the toast"
        );
    }

    /// A click on the card is swallowed (`BoxClickIgnored`); the backdrop
    /// and Escape (and the ✕, below) close the modal.
    #[test]
    fn backdrop_and_escape_close_but_an_inside_click_does_not() {
        let t = theme();
        let mut p = pane();

        let inside = {
            let mut ui = simulator(p.view(t, 1.0));
            ui.click("Receive").expect("the card title is rendered");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            matches!(inside.as_slice(), [Message::BoxClickIgnored]),
            "a click inside the card must not dismiss it, got {inside:?}"
        );
        assert!(apply(&mut p, inside).is_none());

        let outside = {
            let mut ui = simulator(p.view(t, 1.0));
            ui.point_at(Point::new(8.0, 8.0));
            let _ = ui.simulate(iced_test::simulator::click());
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            matches!(outside.as_slice(), [Message::Close]),
            "the backdrop should close the modal, got {outside:?}"
        );
        assert!(
            matches!(apply(&mut p, outside), Some(Outcome::Closed)),
            "Close should bubble the Closed outcome"
        );

        let escape = keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::Escape),
            modified_key: keyboard::Key::Named(keyboard::key::Named::Escape),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Escape),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::default(),
            text: None,
            repeat: false,
        };
        let (_, outcome) = p.update(Message::Key(escape));
        assert!(
            matches!(outcome, Some(Outcome::Closed)),
            "Escape should close the modal"
        );
    }

    /// The modal has a ✕ in its corner, and pressing it closes the modal.
    #[test]
    fn the_close_button_closes_the_modal() {
        let mut p = pane();
        let messages = {
            let mut ui = simulator(p.view(theme(), 1.0));
            ui.click("✕").expect("the close button is rendered");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            matches!(messages.as_slice(), [Message::Close]),
            "the ✕ should publish only Close, got {messages:?}"
        );
        assert!(matches!(apply(&mut p, messages), Some(Outcome::Closed)));
    }

    /// A smart account's address a chain disagrees on: no QR code, no address to copy, and a
    /// stray Copy writes nothing.
    #[test]
    fn a_refused_address_is_never_given_out() {
        use crate::aa::confirm::Confirmation;
        use crate::ui::address_check;
        let mut p = pane();
        let mut checks = AddressChecks::pending(address());
        checks.land(
            address(),
            address_check::chains()
                .into_iter()
                .map(|c| (c, Ok(Confirmation::Refused)))
                .collect(),
        );
        p.set_checks(checks);
        let texts = crate::ui::wallet_dashboard::test_support::texts(p.view(theme(), 1.0));
        assert!(!texts.iter().any(|s| s == COPY_LABEL), "{texts:?}");
        assert!(texts.iter().any(|s| s.contains("Don't send")), "{texts:?}");
        let (task, _) = p.update(Message::Copy);
        assert_eq!(task.units(), 0);
        assert!(!p.copied);
    }

    /// Confirmed on every chain: the pane as before, with the confirmation under it.
    #[test]
    fn a_confirmed_address_is_shown_with_its_confirmation() {
        use crate::aa::confirm::Confirmation;
        use crate::ui::address_check;
        let mut p = pane();
        let mut checks = AddressChecks::pending(address());
        checks.land(
            address(),
            address_check::chains()
                .into_iter()
                .map(|c| (c, Ok(Confirmation::Matches)))
                .collect(),
        );
        p.set_checks(checks);
        let texts = crate::ui::wallet_dashboard::test_support::texts(p.view(theme(), 1.0));
        assert!(texts.iter().any(|s| s == COPY_LABEL), "{texts:?}");
        assert!(
            texts.iter().any(|s| s.contains("confirms this address")),
            "{texts:?}"
        );
        // Answers for another address change nothing.
        p.set_checks(AddressChecks::pending(Address::repeat_byte(3)));
        assert!(p.checks.as_ref().unwrap().all_confirmed());
    }
}
