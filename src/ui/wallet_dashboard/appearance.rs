//! Appearance settings sub-screen — theme picker. Owned by the dashboard's
//! Settings nav slot.

use iced::border::Radius;
use iced::widget::{Space, button, column, container, row, text};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding};

use crate::ui::kao_theme::{KaoTheme, ThemeKind};
use crate::ui::kao_widgets::{
    black, bold, ghost_button, hover_tint, kao_scrollable_style, section,
};

use super::Message;

pub fn view<'a>(t: KaoTheme, current: ThemeKind) -> Element<'a, Message> {
    let header = row![
        ghost_button(t, text("← Back").size(12).color(t.sub).font(bold()))
            .padding(Padding::from([4, 8]))
            .on_press(Message::CloseAppearanceSettings),
        Space::new().width(Length::Fill),
        text("Appearance").size(14).color(t.text).font(black()),
        Space::new().width(Length::Fill),
        text("    ").size(12),
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    let mut swatches = column![].spacing(8);
    for k in ThemeKind::ALL {
        swatches = swatches.push(theme_row(t, current, k));
    }

    let theme_section = section(
        t,
        "Theme",
        "(｡◕‿◕｡)",
        "Pick a palette. Applies instantly across the app.",
        swatches.into(),
    );

    let body = column![header, Space::new().height(16), theme_section]
        .spacing(0)
        .width(Length::Fill);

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

fn theme_row<'a>(t: KaoTheme, current: ThemeKind, k: ThemeKind) -> Element<'a, Message> {
    let selected = current == k;
    let theme = KaoTheme::for_kind(k);
    let swatch_color = k.swatch();

    let outline_col = if selected { t.a1 } else { Color::TRANSPARENT };
    let swatch = container(Space::new().width(36).height(36))
        .width(Length::Fixed(40.0))
        .height(Length::Fixed(40.0))
        .style(move |_| container::Style {
            background: Some(Background::Color(swatch_color)),
            border: Border {
                color: outline_col,
                width: 2.0,
                radius: Radius::from(10),
            },
            ..container::Style::default()
        });

    let info = column![
        text(theme.name).size(14).color(t.text).font(bold()),
        text(theme.icon).size(11).color(t.sub),
    ]
    .spacing(0);

    let check = if selected {
        text("✓").size(16).color(t.a1).font(bold())
    } else {
        text(" ").size(16).color(Color::TRANSPARENT)
    };

    let row = row![
        swatch,
        Space::new().width(14),
        column![info].width(Length::Fill),
        check,
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    button(row)
        .padding(Padding::from([12, 14]))
        .width(Length::Fill)
        .on_press(Message::SelectTheme(k))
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
    use iced_test::simulator;

    fn theme() -> KaoTheme {
        KaoTheme::for_kind(ThemeKind::Void)
    }

    /// Every swatch row is wired to one theme: clicking the row's name publishes
    /// `SelectTheme` with exactly that kind, whichever palette is currently active.
    #[test]
    fn each_theme_row_emits_select_theme() {
        for current in ThemeKind::ALL {
            for kind in ThemeKind::ALL {
                let name = KaoTheme::for_kind(kind).name;
                let mut ui = simulator(view(theme(), current));
                ui.click(name)
                    .unwrap_or_else(|error| panic!("{name} row is not clickable: {error}"));
                let messages = ui.into_messages().collect::<Vec<_>>();
                assert_eq!(
                    messages.len(),
                    1,
                    "{name} from {current:?} should publish exactly one message: {messages:?}"
                );
                assert!(
                    matches!(
                        messages.as_slice(),
                        [Message::SelectTheme(selected)] if *selected == kind
                    ),
                    "{name} from {current:?} selected the wrong theme: {messages:?}"
                );
            }
        }
    }

    /// Selected state is rendered, not merely stored: the check mark lands on the row of the
    /// current theme and on no other row.
    #[test]
    fn the_check_marks_only_the_selected_theme_row() {
        for current in ThemeKind::ALL {
            let mut ui = simulator(view(theme(), current));
            let check = ui
                .find("✓")
                .expect("the selected theme's row should draw a check")
                .visible_bounds()
                .expect("the check should be visible");

            for kind in ThemeKind::ALL {
                let name = KaoTheme::for_kind(kind).name;
                let row = ui
                    .find(name)
                    .unwrap_or_else(|error| panic!("{name} row is not drawn: {error}"))
                    .visible_bounds()
                    .unwrap_or_else(|| panic!("{name} row is off-screen"));
                let dy = (check.center_y() - row.center_y()).abs();
                if kind == current {
                    assert!(
                        dy < 8.0,
                        "the check should sit on the {current:?} row, {dy}px off"
                    );
                } else {
                    assert!(
                        dy > 8.0,
                        "the check should not sit on the {kind:?} row, {dy}px off"
                    );
                }
            }
        }
    }

    /// The back affordance in the pane header returns to the settings root.
    #[test]
    fn back_closes_the_pane() {
        let mut ui = simulator(view(theme(), ThemeKind::Mint));
        ui.click("← Back")
            .expect("the Back button should be rendered");
        let messages = ui.into_messages().collect::<Vec<_>>();
        assert!(
            matches!(messages.as_slice(), [Message::CloseAppearanceSettings]),
            "Back should close the pane: {messages:?}"
        );
    }
}
