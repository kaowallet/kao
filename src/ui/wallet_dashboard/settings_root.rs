//! Settings root pane — the list of category cards under the Settings nav. Every row opens its
//! sub-screen; below the list, a plain line says which Kao this is.

use iced::border::Radius;
use iced::widget::{Space, button, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length, Padding};

use crate::ui::kao_theme::KaoTheme;
use crate::ui::kao_widgets::{avatar, bold, hover_tint, kao_scrollable_style};

use super::Message;

/// `(label, kaomoji, subtitle)`, in display order; [`row_message`] maps each label to its pane.
const SETTINGS_ROWS: &[(&str, &str, &str)] = &[
    ("Networks", "( ・∀・)ﾉ", "RPC · API · proxy · privacy"),
    ("Accounts", "(◕‿◕)", "Rename · remove"),
    ("Safes", "(◐‿◐)", "Rename · remove · transaction service"),
    ("Contacts", "(✿◠‿◠)", "Named addresses · saved recipients"),
    (
        "Signed messages",
        "(｀・ω・´)ゞ",
        "What you signed for dapps · CoW swaps",
    ),
    (
        "Connection history",
        "(・ω・)ノ",
        "Dapps you connected with WalletConnect",
    ),
    (
        "Bundler",
        "(^_^)/",
        "Smart-account operations · provider · API key",
    ),
    ("Appearance", "(｡◕‿◕｡)", "Theme · palette"),
];

/// The pane a root row opens.
fn row_message(label: &str) -> Message {
    match label {
        "Networks" => Message::OpenNetworksSettings,
        "Accounts" => Message::OpenAccountsSettings,
        "Safes" => Message::OpenSafesSettings,
        "Contacts" => Message::OpenContactsSettings,
        "Signed messages" => Message::OpenSignedMessagesSettings,
        "Connection history" => Message::OpenConnectionHistorySettings,
        "Bundler" => Message::OpenBundlerSettings,
        "Appearance" => Message::OpenAppearanceSettings,
        other => unreachable!("settings row {other:?} has no pane"),
    }
}

/// The footer line: the running build's version, from Cargo.
pub(super) fn version_line() -> String {
    format!("Kao v{}", env!("CARGO_PKG_VERSION"))
}

pub fn view<'a>(t: KaoTheme) -> Element<'a, Message> {
    let mut list = column![].spacing(7);
    for (label, kao, sub) in SETTINGS_ROWS {
        list = list.push(settings_row(t, label, kao, sub, row_message(label)));
    }
    // Plain text, not a card: nothing to open.
    list = list.push(Space::new().height(14));
    list = list.push(
        container(text(version_line()).size(11).color(t.sub))
            .width(Length::Fill)
            .center_x(Length::Fill),
    );

    iced::widget::scrollable(
        container(list)
            .padding(Padding::from([22, 24]))
            .width(Length::Fill),
    )
    .height(Length::Fill)
    .width(Length::Fill)
    .style(move |_, s| kao_scrollable_style(t, s))
    .into()
}

fn settings_row<'a>(
    t: KaoTheme,
    label: &'a str,
    kao: &'a str,
    sub: &'a str,
    on_click: Message,
) -> Element<'a, Message> {
    let info = column![
        text(label).size(14).color(t.text).font(bold()),
        text(sub).size(11).color(t.sub),
    ]
    .spacing(0);

    let row = row![
        avatar(t, kao, 38.0, t.ab2),
        Space::new().width(14),
        column![info].width(Length::Fill),
        text("→").size(15).color(t.sub).font(bold()),
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    // A button, so the row picks up the canonical hover tint.
    button(row)
        .padding(Padding::from([15, 17]))
        .width(Length::Fill)
        .on_press(on_click)
        .style(move |_theme, status| button::Style {
            background: Some(Background::Color(match status {
                button::Status::Hovered | button::Status::Pressed => hover_tint(t.card, t.text),
                _ => t.card,
            })),
            text_color: t.text,
            border: Border {
                color: t.border,
                width: 1.0,
                radius: Radius::from(14),
            },
            ..button::Style::default()
        })
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::kao_theme::ThemeKind;
    use iced::Point;
    use iced_test::simulator;

    fn theme() -> KaoTheme {
        KaoTheme::for_kind(ThemeKind::Void)
    }

    /// The rows that did nothing are gone, the new history panes are there, and the version the
    /// About row used to claim (wrongly) is now the build's own, in a plain footer.
    #[test]
    fn every_row_is_a_pane_and_the_footer_shows_the_version() {
        let texts = super::super::test_support::texts(view(theme()));
        for gone in ["Security", "Notifications", "About Kao"] {
            assert!(!texts.iter().any(|s| s == gone), "{gone}: {texts:?}");
        }
        for (label, _, _) in SETTINGS_ROWS {
            assert!(texts.iter().any(|s| s == label), "{label}: {texts:?}");
        }
        assert!(texts.iter().any(|s| s == "Signed messages"));
        assert!(texts.iter().any(|s| s == "Connection history"));
        let footer = format!("Kao v{}", env!("CARGO_PKG_VERSION"));
        assert_eq!(texts.last(), Some(&footer), "{texts:?}");
    }

    /// A click on each row's label lands on that row's button, which opens its pane.
    #[test]
    fn clicking_each_row_opens_its_pane() {
        for (label, _, _) in SETTINGS_ROWS {
            let published = super::super::test_support::click_text(view(theme()), label);
            assert_eq!(published.len(), 1, "{label}: {published:?}");
            assert_eq!(
                format!("{:?}", published[0]),
                format!("{:?}", row_message(label)),
                "{label}"
            );
        }
        // The footer is text, not a control.
        let footer = version_line();
        assert!(super::super::test_support::click_text(view(theme()), &footer).is_empty());
    }

    /// Each category row is a real button in the simulator: clicking its label publishes exactly
    /// that row's pane message, so the coordinator can open the matching sub-screen.
    #[test]
    fn each_category_row_emits_its_pane_message() {
        for (label, _, _) in SETTINGS_ROWS {
            let mut ui = simulator(view(theme()));
            ui.click(*label)
                .unwrap_or_else(|error| panic!("{label} row is not clickable: {error}"));
            let messages = ui.into_messages().collect::<Vec<_>>();
            assert_eq!(
                messages.len(),
                1,
                "{label} should publish exactly one message: {messages:?}"
            );
            assert_eq!(
                format!("{:?}", messages[0]),
                format!("{:?}", row_message(label)),
                "{label} opened the wrong settings pane"
            );
        }
    }

    /// The whole card is the hit target, not just its text: a press in the avatar gutter left of
    /// the label still lands on the row's button.
    #[test]
    fn each_row_opens_from_the_avatar_gutter_too() {
        for (label, _, _) in SETTINGS_ROWS {
            let mut ui = simulator(view(theme()));
            let label_bounds = ui
                .find(*label)
                .unwrap_or_else(|error| panic!("{label} label is not drawn: {error}"))
                .visible_bounds()
                .unwrap_or_else(|| panic!("{label} label is off-screen"));
            // Row padding is 17px inside a 24px container inset; x=48 sits on the 38px avatar.
            ui.point_at(Point::new(48.0, label_bounds.center_y()));
            ui.simulate(iced_test::simulator::click());
            let messages = ui.into_messages().collect::<Vec<_>>();
            assert_eq!(
                messages.len(),
                1,
                "{label}: pressing the avatar should open the row: {messages:?}"
            );
            assert_eq!(
                format!("{:?}", messages[0]),
                format!("{:?}", row_message(label)),
                "{label} opened the wrong settings pane"
            );
        }
    }

    /// The Bundler row is a real root entry: it sits between Connection history and Appearance,
    /// carries its own kaomoji and subtitle, maps to the Bundler pane, and renders both lines.
    #[test]
    fn bundler_row_sits_between_connection_history_and_appearance() {
        const SUBTITLE: &str = "Smart-account operations · provider · API key";

        let labels = SETTINGS_ROWS
            .iter()
            .map(|(label, _, _)| *label)
            .collect::<Vec<_>>();
        let bundler = labels
            .iter()
            .position(|label| *label == "Bundler")
            .unwrap_or_else(|| panic!("no Bundler row: {labels:?}"));

        assert!(bundler > 0, "Bundler must not be the first row: {labels:?}");
        assert_eq!(
            labels[bundler - 1],
            "Connection history",
            "Bundler must follow Connection history: {labels:?}"
        );
        assert_eq!(
            labels.get(bundler + 1).copied(),
            Some("Appearance"),
            "Bundler must precede Appearance: {labels:?}"
        );

        assert_eq!(
            SETTINGS_ROWS[bundler],
            ("Bundler", "(^_^)/", SUBTITLE),
            "Bundler row's exact label, kaomoji and subtitle"
        );
        assert_eq!(
            format!("{:?}", row_message("Bundler")),
            format!("{:?}", Message::OpenBundlerSettings),
            "the Bundler row must open the Bundler pane"
        );

        let texts = super::super::test_support::texts(view(theme()));
        assert!(
            texts.iter().any(|text| text == "Bundler"),
            "the rendered settings root must draw the Bundler label: {texts:?}"
        );
        assert!(
            texts.iter().any(|text| text == SUBTITLE),
            "the rendered settings root must draw the Bundler subtitle: {texts:?}"
        );
    }

    /// Clicking the Bundler card opens exactly one pane. The label and the subtitle are both part
    /// of the card's button, so either hit publishes `OpenBundlerSettings` and nothing else.
    #[test]
    fn clicking_the_bundler_row_opens_only_the_bundler_pane() {
        const SUBTITLE: &str = "Smart-account operations · provider · API key";
        let expected = format!("{:?}", Message::OpenBundlerSettings);

        let mut ui = simulator(view(theme()));
        ui.click("Bundler")
            .unwrap_or_else(|error| panic!("Bundler row is not clickable: {error}"));
        let messages = ui.into_messages().collect::<Vec<_>>();
        assert_eq!(
            messages.len(),
            1,
            "clicking the Bundler label should publish exactly one message: {messages:?}"
        );
        assert_eq!(
            format!("{:?}", messages[0]),
            expected,
            "clicking the Bundler label opened the wrong settings pane"
        );

        // The subtitle is inside the same button: a click there is another hit on the card, not
        // another pane, so it publishes the same single message.
        let mut ui = simulator(view(theme()));
        ui.click(SUBTITLE)
            .unwrap_or_else(|error| panic!("Bundler subtitle is not clickable: {error}"));
        let messages = ui.into_messages().collect::<Vec<_>>();
        assert_eq!(
            messages.len(),
            1,
            "clicking the Bundler subtitle should publish exactly one message: {messages:?}"
        );
        assert_eq!(
            format!("{:?}", messages[0]),
            expected,
            "clicking the subtitle must open Bundler, not a different pane"
        );
    }
}
