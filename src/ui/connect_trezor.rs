//! Hardware-wallet connect screen for Trezor devices.
//! Sibling to `connect_ledger.rs` — see that file for the design rationale.

use std::sync::Arc;

use alloy::primitives::Address;
use alloy::signers::Signer;
use alloy::signers::trezor::{TrezorError, TrezorSigner};
use iced::border::Radius;
use iced::keyboard;
use iced::widget::{Space, column, container, row, scrollable, text};
use iced::{Alignment, Background, Border, Element, Length, Padding, Subscription, Task};

use crate::net::BalanceFetcher;
use crate::settings;
use crate::ui::kao_theme::KaoTheme;
use crate::ui::kao_widgets::{
    auth_background, auth_card, avatar, black, bold, error_text, hint_pill, kao_hero,
    kao_scrollable_style, link_button, mono, mono_bold, primary_button, screen_subtitle,
    screen_title, vspace,
};
use crate::wallet::{AccountDescriptor, KaoSigner, SignerHandoff, TrezorHdPath, handoff_with};

const PROBE_COUNT: u32 = 5;

#[derive(Debug, Clone)]
pub enum Message {
    SetupProbed(Result<Vec<(u32, Address)>, String>),
    ReconnectProbed(Result<SignerHandoff, String>),
    BalanceFetched {
        hd_index: u32,
        balance: Result<String, String>,
    },
    Pick(u32),
    SignerBuilt(Result<SignerHandoff, String>),
    Retry,
    BackPressed,
    KeyboardEvent(keyboard::Event),
}

#[derive(Debug)]
pub enum Outcome {
    SetupComplete {
        account: AccountDescriptor,
        signer: KaoSigner,
    },
    ReconnectComplete {
        signer: KaoSigner,
    },
    Back,
}

impl Outcome {
    /// Variant name for the GUI state trace — never the payload, which
    /// carries the live signer.
    fn name(&self) -> &'static str {
        match self {
            Outcome::SetupComplete { .. } => "SetupComplete",
            Outcome::ReconnectComplete { .. } => "ReconnectComplete",
            Outcome::Back => "Back",
        }
    }
}

#[derive(Debug, Clone)]
pub enum Mode {
    Setup,
    /// Reconnect to a previously-registered Trezor account. `expected_address`
    /// is the address that was saved at setup time; we abort if the device now
    /// returns a different one (different seed, swapped device, etc.).
    Reconnect {
        path: TrezorHdPath,
        expected_address: Address,
    },
}

#[derive(Debug)]
struct PickRow {
    hd_index: u32,
    address: Address,
    balance: Option<Result<String, String>>,
    fetching: bool,
}

#[derive(Debug)]
enum Stage {
    Connecting,
    Picking { rows: Vec<PickRow> },
    Building { picked: u32 },
    Error(String),
}

impl Stage {
    fn name(&self) -> &'static str {
        match self {
            Stage::Connecting => "Connecting",
            Stage::Picking { .. } => "Picking",
            Stage::Building { .. } => "Building",
            Stage::Error(_) => "Error",
        }
    }
}

#[derive(Debug)]
pub struct ConnectTrezorScreen {
    mode: Mode,
    stage: Stage,
    network: Arc<dyn BalanceFetcher>,
}

impl ConnectTrezorScreen {
    pub fn new_setup(network: Arc<dyn BalanceFetcher>) -> (Self, Task<Message>) {
        let screen = Self {
            mode: Mode::Setup,
            stage: Stage::Connecting,
            network,
        };
        (screen, probe_setup_task())
    }

    pub fn new_reconnect(
        path: TrezorHdPath,
        expected_address: Address,
        network: Arc<dyn BalanceFetcher>,
    ) -> (Self, Task<Message>) {
        let task = reconnect_task(path.clone());
        let screen = Self {
            mode: Mode::Reconnect {
                path,
                expected_address,
            },
            stage: Stage::Connecting,
            network,
        };
        (screen, task)
    }

    pub fn update(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        crate::trace_msg!("connect_trezor", &message);
        let stage_before = self.stage.name();
        let (task, outcome) = self.update_inner(message);
        let stage_after = self.stage.name();
        if stage_before != stage_after {
            crate::trace::state("connect_trezor", "stage", stage_before, stage_after);
        }
        if let Some(o) = &outcome {
            crate::trace::outcome("connect_trezor", o.name());
        }
        (task, outcome)
    }

    fn update_inner(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        match message {
            Message::SetupProbed(Ok(addrs)) => {
                let rows: Vec<PickRow> = addrs
                    .into_iter()
                    .map(|(hd_index, address)| PickRow {
                        hd_index,
                        address,
                        balance: None,
                        fetching: false,
                    })
                    .collect();
                self.stage = Stage::Picking { rows };
                (self.fetch_balance_tasks(), None)
            }
            Message::SetupProbed(Err(e)) => {
                self.stage = Stage::Error(e);
                (Task::none(), None)
            }
            Message::ReconnectProbed(Ok(cell)) => {
                let signer = match cell.lock().ok().and_then(|mut guard| guard.take()) {
                    Some(s) => s,
                    None => {
                        self.stage = Stage::Error("internal: empty signer handoff".into());
                        return (Task::none(), None);
                    }
                };
                // Verify the device returned the address we registered at
                // setup. A mismatch means a different seed is loaded, the
                // device has been swapped, or the saved descriptor was
                // tampered with — refuse rather than silently sign with the
                // wrong key.
                if let Mode::Reconnect {
                    expected_address, ..
                } = &self.mode
                {
                    let actual = signer.address();
                    if actual != *expected_address {
                        self.stage = Stage::Error(format!(
                            "Device returned {actual} but this account was set up with {expected_address}. \
                             Make sure the same device and seed are connected.",
                        ));
                        return (Task::none(), None);
                    }
                }
                (Task::none(), Some(Outcome::ReconnectComplete { signer }))
            }
            Message::ReconnectProbed(Err(e)) => {
                self.stage = Stage::Error(e);
                (Task::none(), None)
            }
            Message::BalanceFetched { hd_index, balance } => {
                if let Stage::Picking { rows } = &mut self.stage
                    && let Some(r) = rows.iter_mut().find(|r| r.hd_index == hd_index)
                {
                    r.fetching = false;
                    r.balance = Some(balance);
                }
                (Task::none(), None)
            }
            Message::Pick(hd_index) => {
                if !matches!(self.stage, Stage::Picking { .. }) {
                    return (Task::none(), None);
                }
                self.stage = Stage::Building { picked: hd_index };
                (
                    Task::perform(
                        async move {
                            TrezorSigner::new(TrezorHdPath::TrezorLive(hd_index).to_alloy(), None)
                                .await
                                .map(|s| handoff_with(KaoSigner::Trezor(s)))
                                .map_err(trezor_err_message)
                        },
                        Message::SignerBuilt,
                    ),
                    None,
                )
            }
            Message::SignerBuilt(Ok(cell)) => {
                let picked = match self.stage {
                    Stage::Building { picked } => picked,
                    _ => return (Task::none(), None),
                };
                let signer = match cell.lock().ok().and_then(|mut guard| guard.take()) {
                    Some(s) => s,
                    None => {
                        self.stage = Stage::Error("internal: empty signer handoff".into());
                        return (Task::none(), None);
                    }
                };
                let address = signer.address();
                let account = AccountDescriptor::Trezor {
                    name: None,
                    path: TrezorHdPath::TrezorLive(picked),
                    address: address.into_array(),
                };
                (
                    Task::none(),
                    Some(Outcome::SetupComplete { account, signer }),
                )
            }
            Message::SignerBuilt(Err(e)) => {
                self.stage = Stage::Error(e);
                (Task::none(), None)
            }
            Message::Retry => match &self.mode {
                Mode::Setup => {
                    self.stage = Stage::Connecting;
                    (probe_setup_task(), None)
                }
                Mode::Reconnect { path, .. } => {
                    self.stage = Stage::Connecting;
                    (reconnect_task(path.clone()), None)
                }
            },
            Message::BackPressed => (Task::none(), Some(Outcome::Back)),
            Message::KeyboardEvent(keyboard::Event::KeyPressed { key, .. }) => match key {
                keyboard::Key::Named(keyboard::key::Named::Escape) => {
                    (Task::none(), Some(Outcome::Back))
                }
                _ => (Task::none(), None),
            },
            Message::KeyboardEvent(_) => (Task::none(), None),
        }
    }

    fn fetch_balance_tasks(&mut self) -> Task<Message> {
        let Stage::Picking { rows } = &mut self.stage else {
            return Task::none();
        };
        let tasks: Vec<Task<Message>> = rows
            .iter_mut()
            .filter(|r| !r.fetching && r.balance.is_none())
            .map(|r| {
                r.fetching = true;
                let hd_index = r.hd_index;
                let address = r.address;
                let network = self.network.clone();
                Task::perform(
                    async move { network.balance(address, crate::chain::Chain::Mainnet).await },
                    move |balance| Message::BalanceFetched { hd_index, balance },
                )
            })
            .collect();
        Task::batch(tasks)
    }

    pub fn subscription(&self) -> Subscription<Message> {
        keyboard::listen().map(Message::KeyboardEvent)
    }

    pub fn view(&self) -> Element<'_, Message> {
        let t = KaoTheme::for_kind(settings::theme());
        match &self.stage {
            Stage::Connecting => connecting_card(t, &self.mode),
            Stage::Picking { rows } => picking_card(t, rows),
            Stage::Building { picked } => building_card(t, *picked),
            Stage::Error(msg) => error_card(t, msg),
        }
    }
}

// ── view helpers ───────────────────────────────────────────────────────────

fn connecting_card<'a>(t: KaoTheme, mode: &Mode) -> Element<'a, Message> {
    let title = match mode {
        Mode::Setup => "Connect your Trezor",
        Mode::Reconnect { .. } => "Reconnecting to Trezor…",
    };

    let body = column![
        kao_hero(t, "(・・;)ゞ", 56.0),
        vspace(12),
        screen_title(t, title),
        vspace(14),
        instruction_steps(t),
        vspace(18),
        container(text("…probing device").size(12).color(t.sub).font(mono()))
            .width(Length::Fill)
            .center_x(Length::Fill),
        vspace(18),
        back_hint(t),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center);

    let card = auth_card(t, 460.0, body.into());
    let back_bar = container(link_button(t, "← Back").on_press(Message::BackPressed))
        .padding(Padding::from([12, 14]))
        .width(Length::Fill);
    auth_background(
        t,
        column![back_bar, card]
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
    )
}

fn picking_card<'a>(t: KaoTheme, rows: &'a [PickRow]) -> Element<'a, Message> {
    let header = row![
        text("#")
            .size(11)
            .color(t.sub)
            .font(bold())
            .width(Length::Fixed(28.0)),
        text("Address")
            .size(11)
            .color(t.sub)
            .font(bold())
            .width(Length::Fill),
        text("Balance")
            .size(11)
            .color(t.sub)
            .font(bold())
            .width(Length::Fixed(110.0)),
        Space::new().width(80),
    ]
    .padding(Padding::from([0, 14]))
    .spacing(8);

    let mut list = column![].spacing(6);
    for r in rows {
        list = list.push(account_row(t, r));
    }

    let body = column![
        kao_hero(t, "ʕ•ᴥ•ʔ", 52.0),
        vspace(10),
        screen_title(t, "Choose a Trezor Account"),
        vspace(6),
        screen_subtitle(
            t,
            "Pick which Trezor Live account to register (m/44'/60'/0'/0/N)."
        ),
        vspace(20),
        header,
        vspace(4),
        scrollable(list)
            .height(Length::Fixed(260.0))
            .style(move |_, s| kao_scrollable_style(t, s)),
        vspace(14),
        back_hint(t),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center);

    let card = auth_card(t, 560.0, body.into());
    let back_bar = container(link_button(t, "← Back").on_press(Message::BackPressed))
        .padding(Padding::from([12, 14]))
        .width(Length::Fill);
    auth_background(
        t,
        column![back_bar, card]
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
    )
}

fn building_card<'a>(t: KaoTheme, picked: u32) -> Element<'a, Message> {
    let body = column![
        kao_hero(t, "(￣ω￣)", 56.0),
        vspace(12),
        screen_title(t, "Confirm on your Trezor"),
        vspace(6),
        screen_subtitle(
            t,
            "Approve the address request on the device to finish setup."
        ),
        vspace(18),
        container(
            text(format!("HD account #{picked} (m/44'/60'/0'/0/{picked})"))
                .size(12)
                .color(t.sub)
                .font(mono())
        )
        .width(Length::Fill)
        .center_x(Length::Fill),
        vspace(14),
        back_hint(t),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center);
    auth_background(t, auth_card(t, 460.0, body.into()))
}

fn error_card<'a>(t: KaoTheme, msg: &'a str) -> Element<'a, Message> {
    let body = column![
        kao_hero(t, "(╥﹏╥)", 56.0),
        vspace(12),
        screen_title(t, "Couldn't connect"),
        vspace(6),
        error_text(t, msg),
        vspace(16),
        instruction_steps(t),
        vspace(18),
        primary_button(t, "Retry", true).on_press(Message::Retry),
        vspace(12),
        back_hint(t),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center);

    let card = auth_card(t, 460.0, body.into());
    let back_bar = container(link_button(t, "← Back").on_press(Message::BackPressed))
        .padding(Padding::from([12, 14]))
        .width(Length::Fill);
    auth_background(
        t,
        column![back_bar, card]
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
    )
}

fn instruction_steps<'a>(t: KaoTheme) -> Element<'a, Message> {
    container(
        column![
            step_row(t, "1.", "Plug your Trezor in via USB"),
            vspace(6),
            step_row(t, "2.", "Unlock the device with your PIN"),
            vspace(6),
            step_row(t, "3.", "Approve prompts on the device when asked"),
            vspace(6),
            container(
                text("(close Trezor Suite first — it can hold the USB handle)")
                    .size(11)
                    .color(t.sub),
            )
            .padding(Padding::default().left(28)),
        ]
        .width(Length::Shrink),
    )
    .width(Length::Fill)
    .center_x(Length::Fill)
    .into()
}

fn step_row<'a>(t: KaoTheme, num: &'a str, label: &'a str) -> Element<'a, Message> {
    row![
        text(num)
            .size(13)
            .color(t.a2)
            .font(mono_bold())
            .width(Length::Fixed(28.0)),
        text(label).size(13).color(t.text),
    ]
    .align_y(Alignment::Center)
    .into()
}

fn back_hint<'a>(t: KaoTheme) -> Element<'a, Message> {
    container(
        row![
            hint_pill(t, "Esc"),
            Space::new().width(6),
            text("to go back").size(11).color(t.sub),
        ]
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .center_x(Length::Fill)
    .into()
}

fn account_row<'a>(t: KaoTheme, r: &'a PickRow) -> Element<'a, Message> {
    let addr = format!("{}", r.address);
    let addr_display = if addr.len() >= 12 {
        format!("{}…{}", &addr[..8], &addr[addr.len() - 4..])
    } else {
        addr.clone()
    };
    let balance_display = match &r.balance {
        None => "Loading…".to_string(),
        Some(Ok(eth)) => {
            let short: String = eth.chars().take(4).collect();
            format!("{short} ETH")
        }
        Some(Err(_)) => "—".to_string(),
    };
    let balance_color = match &r.balance {
        Some(Ok(_)) => t.text,
        _ => t.sub,
    };

    let kao = match r.hd_index % 4 {
        0 => "(◕‿◕✿)",
        1 => "( ´ ▽ ` )ﾉ",
        2 => "(￣ω￣)",
        _ => "(˘ᵕ˘)",
    };

    let row_inner = row![
        text(format!("{}", r.hd_index))
            .size(13)
            .color(t.sub)
            .font(mono_bold())
            .width(Length::Fixed(28.0)),
        avatar(t, kao, 32.0, t.ab2),
        Space::new().width(10),
        text(addr_display)
            .size(13)
            .color(t.text)
            .font(mono())
            .width(Length::Fill),
        text(balance_display)
            .size(12)
            .color(balance_color)
            .font(mono_bold())
            .width(Length::Fixed(110.0)),
        select_pill(t).on_press(Message::Pick(r.hd_index)),
    ]
    .align_y(Alignment::Center)
    .spacing(8);

    container(row_inner)
        .padding(Padding::from([8, 14]))
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(Background::Color(t.card_alt)),
            border: Border {
                color: t.border,
                width: 1.0,
                radius: Radius::from(12),
            },
            text_color: Some(t.text),
            ..container::Style::default()
        })
        .into()
}

fn select_pill<'a>(t: KaoTheme) -> iced::widget::Button<'a, Message> {
    use iced::widget::button;
    let label_color = iced::Color::WHITE;
    iced::widget::button(
        container(text("Select").size(12).color(label_color).font(black()))
            .padding(Padding::from([4, 12])),
    )
    .style(move |_theme, status| button::Style {
        background: Some(Background::Color(match status {
            button::Status::Hovered | button::Status::Pressed => {
                crate::ui::kao_theme::mix(t.a2, iced::Color::WHITE, 0.10)
            }
            _ => t.a2,
        })),
        text_color: label_color,
        border: Border {
            color: iced::Color::TRANSPARENT,
            width: 0.0,
            radius: Radius::from(10),
        },
        ..button::Style::default()
    })
}

// ── Async tasks ────────────────────────────────────────────────────────────

fn probe_setup_task() -> Task<Message> {
    Task::perform(
        async move {
            // chain_id = None: see the matching note in connect_ledger.rs.
            let signer = TrezorSigner::new(TrezorHdPath::TrezorLive(0).to_alloy(), None)
                .await
                .map_err(trezor_err_message)?;

            let mut out: Vec<(u32, Address)> = Vec::with_capacity(PROBE_COUNT as usize);
            out.push((0, Signer::address(&signer)));
            for i in 1..PROBE_COUNT {
                let addr = signer
                    .get_address_with_path(&TrezorHdPath::TrezorLive(i).to_alloy())
                    .await
                    .map_err(trezor_err_message)?;
                out.push((i, addr));
            }
            Ok(out)
        },
        Message::SetupProbed,
    )
}

fn reconnect_task(path: TrezorHdPath) -> Task<Message> {
    Task::perform(
        async move {
            TrezorSigner::new(path.to_alloy(), None)
                .await
                .map(|s| handoff_with(KaoSigner::Trezor(s)))
                .map_err(trezor_err_message)
        },
        Message::ReconnectProbed,
    )
}

/// Convert a `TrezorError` to a user-facing string.
///
/// `Features` fires when the firmware can't return device features — almost
/// always because the device is locked, asleep, or another process (e.g.
/// Trezor Suite) is holding the USB handle. Surface that as actionable
/// instructions rather than the cryptic upstream text.
fn trezor_err_message(e: TrezorError) -> String {
    match e {
        TrezorError::Features => {
            "Couldn't read your Trezor's features. Make sure it's plugged in, \
             unlocked with your PIN, and not already in use by Trezor Suite or \
             another wallet."
                .to_string()
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
#[allow(unused_must_use)]
mod tests {
    use super::*;
    use crate::net::MockFetcher;
    use iced_test::simulator;

    fn address(tag: u8) -> Address {
        Address::from([tag; 20])
    }

    fn row(hd_index: u32, balance: Option<Result<String, String>>) -> PickRow {
        PickRow {
            hd_index,
            address: address(hd_index as u8 + 1),
            balance,
            fetching: false,
        }
    }

    /// Build a screen in an arbitrary stage without running any probe task.
    /// The mock fetcher is never hit in these tests: the simulator only
    /// collects messages, and we discard the tasks `update` returns.
    fn screen(mode: Mode, stage: Stage) -> ConnectTrezorScreen {
        ConnectTrezorScreen {
            mode,
            stage,
            network: Arc::new(MockFetcher::new()),
        }
    }

    /// Feed the messages produced by a `Simulator` back through `update`,
    /// returning the last non-`None` outcome (mirrors the app loop).
    fn apply(
        screen: &mut ConnectTrezorScreen,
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
    fn simulator_connecting_shows_probe_instructions_and_back_emits_back() {
        let mut s = screen(Mode::Setup, Stage::Connecting);
        let messages = {
            let mut ui = simulator(s.view());
            ui.find("Connect your Trezor")
                .expect("setup title should be rendered");
            ui.find("Plug your Trezor in via USB")
                .expect("USB instruction should be rendered");
            ui.find("Unlock the device with your PIN")
                .expect("PIN instruction should be rendered");
            ui.find("…probing device")
                .expect("busy copy should be rendered while probing");
            // No signer can be built yet, so there must be no actionable
            // pick/retry control during the initial probe.
            assert!(ui.find("Select").is_err());
            assert!(ui.find("Retry").is_err());
            ui.click("← Back").expect("Back button should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert!(matches!(apply(&mut s, messages), Some(Outcome::Back)));
    }

    #[test]
    fn simulator_reconnect_connecting_uses_reconnect_title() {
        let s = screen(
            Mode::Reconnect {
                path: TrezorHdPath::TrezorLive(0),
                expected_address: address(1),
            },
            Stage::Connecting,
        );
        let mut ui = simulator(s.view());
        ui.find("Reconnecting to Trezor…")
            .expect("reconnect title should be rendered");
        assert!(
            ui.find("Connect your Trezor").is_err(),
            "setup title must not leak into reconnect mode"
        );
    }

    #[test]
    fn simulator_error_shows_copy_and_retry_restarts_the_probe() {
        let msg = "Couldn't read your Trezor's features. Make sure it's plugged in, \
                   unlocked with your PIN, and not already in use by Trezor Suite or \
                   another wallet.";
        let mut s = screen(Mode::Setup, Stage::Error(msg.to_string()));

        let messages = {
            let mut ui = simulator(s.view());
            ui.find("Couldn't connect")
                .expect("error title should be rendered");
            ui.find(msg).expect("error copy should be rendered");
            ui.find("Plug your Trezor in via USB")
                .expect("troubleshooting instructions should be rendered");
            ui.click("Retry").expect("Retry button should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert!(
            apply(&mut s, messages).is_none(),
            "Retry must not complete setup on its own"
        );
        assert!(matches!(s.stage, Stage::Connecting));

        let mut ui = simulator(s.view());
        ui.find("…probing device")
            .expect("retry should return to the busy connecting view");
        ui.find("Connect your Trezor")
            .expect("setup title should be back after retry");
        assert!(
            ui.find("Retry").is_err(),
            "Retry must be gone while probing"
        );
    }

    #[test]
    fn simulator_picking_select_enters_building_for_that_row() {
        let mut s = screen(
            Mode::Setup,
            Stage::Picking {
                rows: vec![row(1, None), row(2, Some(Ok("1.5".into())))],
            },
        );

        let messages = {
            let mut ui = simulator(s.view());
            ui.find("Choose a Trezor Account")
                .expect("picking title should be rendered");
            ui.find("Loading…")
                .expect("unfetched rows should show a busy balance");
            ui.find("1.5 ETH")
                .expect("fetched balances should be displayed");
            // The first row belongs to HD index 1; `click` targets the first
            // "Select" in traversal order, so the emitted Pick must carry 1.
            ui.click("Select").expect("Select pill should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert!(apply(&mut s, messages).is_none());
        assert!(matches!(s.stage, Stage::Building { picked: 1 }));

        let mut ui = simulator(s.view());
        ui.find("Confirm on your Trezor")
            .expect("building title should be rendered");
        ui.find("Approve the address request on the device to finish setup.")
            .expect("device confirmation instruction should be rendered");
        ui.find("HD account #1 (m/44'/60'/0'/0/1)")
            .expect("building view should name the picked HD account");
        assert!(ui.find("Select").is_err());
        assert!(ui.find("Retry").is_err());
    }
}
