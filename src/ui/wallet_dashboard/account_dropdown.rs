//! Account picker overlay anchored under the sidebar account card. Lists all
//! accounts in the unlocked wallet, then "Add new address" and "Manage
//! accounts" (Settings → Accounts: rename / remove) actions.
//!
//! TEA component: owns no internal state today (it's a pure view of the
//! coordinator's accounts + active_index), but wrapping it in the standard
//! shape keeps the coordinator's `Message` enum decoupled from the dropdown's
//! internal events and gives the dropdown its own keyboard subscription.

use iced::border::Radius;
use iced::keyboard;
use iced::widget::{Space, button, column, container, mouse_area, row, scrollable, stack, text};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding, Subscription, Task};

use crate::chain::Chain;
use crate::ui::kao_theme::{KaoTheme, with_alpha};
use crate::ui::kao_widgets::{
    avatar, black, bold, ghost_button, hover_tint, kao_scrollable_style, kaomoji_for_account, mono,
    thin_divider,
};
use crate::wallet::{
    AccountDescriptor, SafeDescriptor, account_is_safe_signer, account_short_address, short_address,
};

#[derive(Debug, Clone)]
pub enum Message {
    Select(usize),
    SelectSafe(usize),
    Add,
    Manage,
    Close,
    BoxClickIgnored,
    Key(keyboard::Event),
}

#[derive(Debug, Clone)]
pub enum Outcome {
    Switch(usize),
    SelectSafe(usize),
    Add,
    /// Open Settings → Accounts.
    Manage,
    Closed,
}

impl Outcome {
    /// Variant name for the GUI state trace.
    fn name(&self) -> &'static str {
        match self {
            Outcome::Switch(_) => "Switch",
            Outcome::SelectSafe(_) => "SelectSafe",
            Outcome::Add => "Add",
            Outcome::Manage => "Manage",
            Outcome::Closed => "Closed",
        }
    }
}

#[derive(Debug, Default)]
pub struct AccountDropdown;

impl AccountDropdown {
    pub fn new() -> Self {
        Self
    }

    pub fn update(&mut self, msg: Message) -> (Task<Message>, Option<Outcome>) {
        crate::trace_msg!("account_dropdown", &msg);
        // Stateless overlay — no coarse state to diff; log outcomes only.
        let (task, outcome) = self.update_inner(msg);
        if let Some(o) = &outcome {
            crate::trace::outcome("account_dropdown", o.name());
        }
        (task, outcome)
    }

    fn update_inner(&mut self, msg: Message) -> (Task<Message>, Option<Outcome>) {
        match msg {
            Message::Select(idx) => (Task::none(), Some(Outcome::Switch(idx))),
            Message::SelectSafe(idx) => (Task::none(), Some(Outcome::SelectSafe(idx))),
            Message::Add => (Task::none(), Some(Outcome::Add)),
            Message::Manage => (Task::none(), Some(Outcome::Manage)),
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

    pub fn view<'a>(
        &self,
        t: KaoTheme,
        accounts: &'a [AccountDescriptor],
        safes: &'a [SafeDescriptor],
        active_index: usize,
        active_safe: Option<usize>,
    ) -> Element<'a, Message> {
        // Backdrop: full-window mouse_area to catch outside clicks.
        let backdrop = mouse_area(
            container(Space::new().width(Length::Fill).height(Length::Fill))
                .width(Length::Fill)
                .height(Length::Fill),
        )
        .on_press(Message::Close);

        // Build the panel: one row per account, then any Safes inline
        // (matching the user's flow language "The Safe then appears in
        // the account list"), then "Add new address". Safes carry no
        // signing handle yet in 3b, so they render as non-clickable
        // info rows — the affordance comes back when the Safe-TX flow
        // lands in a future stage.
        let mut list = column![].spacing(2).width(Length::Fill);
        // When a Safe is the active context, suppress the EOA active
        // marker — otherwise both the active Safe and the underlying
        // executor EOA would show ◉ at the same time.
        let eoa_active_index = if active_safe.is_some() {
            usize::MAX
        } else {
            active_index
        };
        for (idx, account) in accounts.iter().enumerate() {
            let is_signer = account_is_safe_signer(idx as u32, safes);
            list = list.push(account_row(t, idx, account, eoa_active_index, is_signer));
        }
        for (idx, safe) in safes.iter().enumerate() {
            let watch_only = !safe.has_signing_link(accounts);
            list = list.push(safe_row(t, idx, safe, active_safe == Some(idx), watch_only));
        }
        list = list.push(thin_divider(t));
        list = list.push(add_account_row(t));
        list = list.push(manage_accounts_row(t));

        let panel = container(
            scrollable(list)
                .height(Length::Shrink)
                .style(move |_, s| kao_scrollable_style(t, s)),
        )
        .padding(Padding::from([10, 8]))
        .width(Length::Fixed(296.0))
        .max_height(360.0)
        .style(move |_| container::Style {
            background: Some(Background::Color(t.card)),
            border: Border {
                color: t.border,
                width: 1.0,
                radius: Radius::from(14),
            },
            text_color: Some(t.text),
            shadow: iced::Shadow {
                color: Color::from_rgba(0.0, 0.0, 0.0, if t.dark { 0.6 } else { 0.16 }),
                offset: iced::Vector::new(0.0, 12.0),
                blur_radius: 32.0,
            },
            ..container::Style::default()
        });

        // Anchor the panel just under the sidebar account card (the trigger).
        // The sidebar is 256 wide with 16px padding; an 18px-tall brand row
        // and an ~56px-tall card sit above, so the card's bottom lands ~128
        // from the window top. Left-align the panel with the card at ~16 from
        // the window left; the 296-wide panel overhangs into the content pane.
        let layer = container(column![
            Space::new().height(128.0),
            row![
                Space::new().width(16.0),
                mouse_area(panel).on_press(Message::BoxClickIgnored),
                Space::new().width(Length::Fill),
            ],
            Space::new().height(Length::Fill),
        ])
        .width(Length::Fill)
        .height(Length::Fill);

        stack![backdrop, layer].into()
    }
}

fn account_row<'a>(
    t: KaoTheme,
    idx: usize,
    account: &'a AccountDescriptor,
    active_index: usize,
    is_safe_signer: bool,
) -> Element<'a, Message> {
    let active = idx == active_index;
    let kao = kaomoji_for_account(idx);
    let label = account.display_name(idx);
    let addr_text = account_short_address(account);
    let kind = match account {
        AccountDescriptor::Local { .. } => "Local",
        AccountDescriptor::Ledger { .. } => "Ledger",
        AccountDescriptor::Trezor { .. } => "Trezor",
        AccountDescriptor::ViewOnly { .. } => "View Only",
        AccountDescriptor::SecurityKey { .. } => "Security Key",
        AccountDescriptor::PostQuantum { .. } => "Post-Quantum",
    };

    let mut kind_row = row![
        text(label).size(13).color(t.text).font(bold()),
        Space::new().width(8),
        text(kind).size(10).color(t.sub).font(mono()),
    ]
    .align_y(Alignment::Center);
    if is_safe_signer {
        // Tiny accent-tinted chip telling the user this account is
        // load-bearing for at least one Safe in the wallet.
        kind_row = kind_row
            .push(Space::new().width(6))
            .push(text("Safe signer").size(10).color(t.a1).font(mono()));
    }
    let info = column![kind_row, text(addr_text).size(11).color(t.sub).font(mono())].spacing(1);

    let check = if active {
        text("◉").size(14).color(t.a1)
    } else {
        text("○").size(14).color(t.sub)
    };

    let inner = row![
        avatar(t, kao, 32.0, t.ab1),
        Space::new().width(10),
        container(info).width(Length::Fill),
        check,
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    let bg = if active { t.ab1 } else { Color::TRANSPARENT };
    button(inner)
        .padding(Padding::from([6, 8]))
        .width(Length::Fill)
        .on_press(Message::Select(idx))
        .style(move |_theme, status| button::Style {
            background: Some(Background::Color(match status {
                button::Status::Hovered | button::Status::Pressed => hover_tint(bg, t.text),
                _ => bg,
            })),
            text_color: t.text,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(10),
            },
            ..button::Style::default()
        })
        .into()
}

/// Render one Safe row.
///
/// Signing Safes are clickable and emit `Message::SelectSafe(idx)` — the
/// dashboard then opens the Safe-send modal. Watch-only Safes stay
/// non-clickable: there's no signing path, so the click would be a false
/// affordance. `watch_only` is `!SafeDescriptor::has_signing_link` — no
/// linked account that can sign and is still an owner — the same rule
/// that drops the dashboard out of Safe mode, so a Safe offered here
/// stays active once picked.
///
/// Layout mirrors `account_row`: avatar + info column + active
/// indicator on the right (◉ when this Safe is the active context,
/// ○ otherwise). Background is transparent until hover/active, so
/// the row sits flush with the surrounding accounts instead of
/// reading as a permanently-highlighted strip.
fn safe_row<'a>(
    t: KaoTheme,
    idx: usize,
    safe: &'a SafeDescriptor,
    active: bool,
    watch_only: bool,
) -> Element<'a, Message> {
    let label = safe.display_name(idx);
    let chain_label = chain_label_for_id(safe.chain_id);
    let badge_text = if watch_only { "Safe (watch)" } else { "Safe" };
    // Watch-only Safes mute the text colors but keep the same row
    // structure. The strong bg tint used to be a substitute for the
    // missing active marker — now that the row carries ◉/○, that
    // visual crutch is gone and watch-only just reads as "muted".
    let (text_color, sub_color) = if watch_only {
        (t.sub, with_alpha(t.sub, 0.7))
    } else {
        (t.text, t.sub)
    };

    let kind_row = row![
        text(label).size(13).color(text_color).font(bold()),
        Space::new().width(8),
        text(badge_text).size(10).color(t.a2).font(mono()),
        Space::new().width(6),
        text(chain_label).size(10).color(sub_color).font(mono()),
    ]
    .align_y(Alignment::Center);
    let info = column![
        kind_row,
        text(short_address(safe.address()))
            .size(11)
            .color(sub_color)
            .font(mono()),
    ]
    .spacing(1);

    // (◐‿◐) for signing Safes (two-eyes hint at multi-sig); (◐_◐) for
    // watch-only (same shape but a flat mouth — no "joy of signing").
    let kao = if watch_only {
        "(◐_◐)"
    } else {
        "(◐‿◐)"
    };
    // Active indicator: ◉ when this Safe is the open context, ○
    // otherwise (only when signable — watch-only Safes can't be the
    // active context, so the slot stays empty for them).
    let trailing: Element<'_, Message> = if watch_only {
        Space::new().width(0).into()
    } else if active {
        text("◉").size(14).color(t.a1).into()
    } else {
        text("○").size(14).color(t.sub).into()
    };
    let inner = row![
        avatar(t, kao, 32.0, t.ab1),
        Space::new().width(10),
        container(info).width(Length::Fill),
        trailing,
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    if watch_only {
        // Non-clickable but the row body still rounds + tints on
        // hover-less; muted bg keeps observe-only Safes visually
        // distinct without the wider chip treatment.
        container(inner)
            .padding(Padding::from([6, 8]))
            .width(Length::Fill)
            .style(move |_| container::Style {
                background: Some(Background::Color(with_alpha(t.ab2, 0.3))),
                border: Border {
                    color: Color::TRANSPARENT,
                    width: 0.0,
                    radius: Radius::from(10),
                },
                text_color: Some(text_color),
                ..container::Style::default()
            })
            .into()
    } else {
        let bg = if active { t.ab1 } else { Color::TRANSPARENT };
        button(inner)
            .padding(Padding::from([6, 8]))
            .width(Length::Fill)
            .on_press(Message::SelectSafe(idx))
            .style(move |_theme, status| button::Style {
                background: Some(Background::Color(match status {
                    button::Status::Hovered | button::Status::Pressed => hover_tint(bg, t.text),
                    _ => bg,
                })),
                text_color,
                border: Border {
                    color: Color::TRANSPARENT,
                    width: 0.0,
                    radius: Radius::from(10),
                },
                ..button::Style::default()
            })
            .into()
    }
}

fn chain_label_for_id(chain_id: u64) -> &'static str {
    // Map back to Chain so we render the display label the rest of the
    // app uses ("Ethereum Mainnet" / "OP Mainnet" / "Base"). An
    // unknown chain_id (e.g. a future addition saved by a newer Kao)
    // renders as "?" — the row is still readable and the staleness is
    // visible.
    Chain::ALL
        .iter()
        .find(|c| c.chain_id() == chain_id)
        .map(|c| c.display_name())
        .unwrap_or("?")
}

fn add_account_row<'a>(t: KaoTheme) -> Element<'a, Message> {
    let inner = row![
        text("＋").size(15).color(t.a1).font(black()),
        Space::new().width(10),
        text("Add new address").size(13).color(t.text).font(bold()),
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    ghost_button(t, inner)
        .padding(Padding::from([8, 8]))
        .width(Length::Fill)
        .on_press(Message::Add)
        .into()
}

/// "✎ Manage accounts" under "Add new address" — the way to Settings →
/// Accounts (rename any account, remove one) from where accounts live.
fn manage_accounts_row<'a>(t: KaoTheme) -> Element<'a, Message> {
    let inner = row![
        text("✎").size(14).color(t.sub).font(bold()),
        Space::new().width(10),
        text("Manage accounts").size(13).color(t.text).font(bold()),
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    ghost_button(t, inner)
        .padding(Padding::from([8, 8]))
        .width(Length::Fill)
        .on_press(Message::Manage)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::kao_theme::ThemeKind;
    use crate::wallet::{LedgerHdPath, SafeTrust, account_address};
    use iced_test::simulator;

    fn theme() -> KaoTheme {
        KaoTheme::for_kind(ThemeKind::Void)
    }

    /// Feed a widget click's messages through `update`, returning the last
    /// outcome (mirrors the coordinator's dispatch loop).
    fn apply(
        dropdown: &mut AccountDropdown,
        messages: impl IntoIterator<Item = Message>,
    ) -> Option<Outcome> {
        let mut outcome = None;
        for message in messages {
            let (_, next) = dropdown.update(message);
            if next.is_some() {
                outcome = next;
            }
        }
        outcome
    }

    fn ledger(address_byte: u8, name: &str) -> AccountDescriptor {
        AccountDescriptor::Ledger {
            name: Some(name.into()),
            path: LedgerHdPath::LedgerLive(0),
            address: [address_byte; 20],
        }
    }

    fn watch(address_byte: u8, name: &str) -> AccountDescriptor {
        AccountDescriptor::ViewOnly {
            name: Some(name.into()),
            address: [address_byte; 20],
        }
    }

    /// A Mainnet Safe owned by `owner`, linking `linked` account indices.
    fn safe(byte: u8, name: &str, owner: &AccountDescriptor, linked: Vec<u32>) -> SafeDescriptor {
        SafeDescriptor {
            name: Some(name.into()),
            chain_id: Chain::Mainnet.chain_id(),
            address: [byte; 20],
            version: "1.4.1".into(),
            trust: SafeTrust::Canonical,
            threshold: 1,
            owners: vec![account_address(owner).unwrap().into_array()],
            modules: Vec::new(),
            guard: None,
            fallback_handler: None,
            module_guard: None,
            bunker: None,
            linked_signer_indices: linked,
            sibling_chains: Vec::new(),
            cached_at: 0,
            tx_service_url: None,
        }
    }

    /// The rows are the whole point of the overlay: names, signer kinds,
    /// short addresses, the Safe badge + chain, the "Safe signer" cross-chip,
    /// and — with an EOA active — ◉ on it and ○ everywhere else.
    #[test]
    fn simulator_renders_account_and_safe_rows_with_active_markers() {
        let accounts = [ledger(0xAA, "Ledger key"), watch(0xBB, "Cold watch")];
        let safes = [safe(0x55, "Treasury", &accounts[0], vec![0])];
        let t = theme();
        let d = AccountDropdown::new();

        let mut ui = simulator(d.view(t, &accounts, &safes, 0, None));

        assert!(ui.find("Ledger key").is_ok(), "first account row");
        assert!(ui.find("Ledger").is_ok(), "hardware-wallet kind");
        assert!(
            ui.find(account_short_address(&accounts[0])).is_ok(),
            "account address is abbreviated under its name"
        );
        assert!(
            ui.find("Safe signer").is_ok(),
            "account 0 is linked by Treasury, so it gets the cross-badge"
        );
        assert!(ui.find("Cold watch").is_ok(), "second account row");
        assert!(ui.find("View Only").is_ok(), "watch-only kind");
        assert!(
            ui.find(account_short_address(&accounts[1])).is_ok(),
            "second account address"
        );

        assert!(ui.find("Treasury").is_ok(), "Safe row");
        assert!(ui.find("Safe").is_ok(), "signable Safe badge");
        assert!(ui.find("Ethereum Mainnet").is_ok(), "Safe chain label");
        assert!(
            ui.find(short_address(safes[0].address())).is_ok(),
            "Safe address"
        );

        assert!(
            ui.find("◉").is_ok(),
            "the active EOA carries the filled marker"
        );
        assert!(
            ui.find("○").is_ok(),
            "inactive account and Safe rows carry the hollow marker"
        );
        assert!(ui.find("Add new address").is_ok());
        assert!(ui.find("Manage accounts").is_ok());
    }

    /// Clicking any account row bubbles `Select(idx)`; the coordinator turns
    /// that into a switch (including selecting the already-active account,
    /// which is also how the user steps out of Safe mode).
    #[test]
    fn simulator_clicking_an_account_row_switches_account() {
        let accounts = [ledger(0xAA, "Main"), watch(0xBB, "Cold")];
        let safes: [SafeDescriptor; 0] = [];
        let t = theme();
        let mut d = AccountDropdown::new();

        let messages = {
            let mut ui = simulator(d.view(t, &accounts, &safes, 1, None));
            ui.click("Main").expect("first account row is clickable");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(matches!(apply(&mut d, messages), Some(Outcome::Switch(0))));

        let messages = {
            let mut ui = simulator(d.view(t, &accounts, &safes, 1, None));
            ui.click("Cold").expect("second account row is clickable");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            matches!(apply(&mut d, messages), Some(Outcome::Switch(1))),
            "re-selecting the active account still emits Switch so Safe mode can exit"
        );
    }

    /// A Safe with a live signing link opens the Safe send flow; a watch-only
    /// Safe renders muted as "Safe (watch)" and must not pretend to be
    /// clickable.
    #[test]
    fn simulator_signable_safe_selects_while_watch_only_safe_is_inert() {
        let accounts = [ledger(0xAA, "Signer"), watch(0xBB, "Watcher")];
        let safes = [
            safe(0x55, "Treasury", &accounts[0], vec![0]),
            safe(0x77, "Observed", &accounts[1], vec![]),
        ];
        let t = theme();
        let mut d = AccountDropdown::new();

        let messages = {
            let mut ui = simulator(d.view(t, &accounts, &safes, 0, None));
            assert!(ui.find("Treasury").is_ok());
            assert!(
                ui.find("Safe (watch)").is_ok(),
                "watch-only Safe carries the muted badge"
            );
            ui.click("Treasury")
                .expect("signable Safe row is clickable");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(matches!(
            apply(&mut d, messages),
            Some(Outcome::SelectSafe(0))
        ));

        let messages = {
            let mut ui = simulator(d.view(t, &accounts, &safes, 0, None));
            ui.click("Observed")
                .expect("watch-only Safe row still renders");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            apply(&mut d, messages).is_none(),
            "a watch-only Safe has no signing path, so its row is inert"
        );
    }

    /// Even with no accounts and no Safes, the overlay keeps the two escape
    /// hatches — add a fresh address or jump into Settings → Accounts.
    #[test]
    fn simulator_empty_wallet_still_offers_add_and_manage() {
        let accounts: [AccountDescriptor; 0] = [];
        let safes: [SafeDescriptor; 0] = [];
        let t = theme();
        let mut d = AccountDropdown::new();

        {
            let mut ui = simulator(d.view(t, &accounts, &safes, 0, None));
            assert!(
                ui.find("Account 1").is_err(),
                "an empty wallet must not invent an account row"
            );
            assert!(
                ui.find("Safe 1").is_err(),
                "an empty wallet must not invent a Safe row"
            );
            assert!(ui.find("Add new address").is_ok());
            assert!(ui.find("Manage accounts").is_ok());
        }

        let messages = {
            let mut ui = simulator(d.view(t, &accounts, &safes, 0, None));
            ui.click("Add new address").expect("Add row is rendered");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(matches!(apply(&mut d, messages), Some(Outcome::Add)));

        let messages = {
            let mut ui = simulator(d.view(t, &accounts, &safes, 0, None));
            ui.click("Manage accounts").expect("Manage row is rendered");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(matches!(apply(&mut d, messages), Some(Outcome::Manage)));
    }
}
