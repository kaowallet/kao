//! Hardware-wallet connect screen for Ledger devices.
//!
//! Used in two modes:
//!     - Setup    — first-run flow. Probes the device for 5 addresses and lets
//!                  the user pick which HD account to register.
//!     - Reconnect — wallet was previously set up as Ledger; we already know
//!                  the saved path and just need to re-establish the USB
//!                  transport before entering the dashboard.

use std::sync::Arc;

use alloy::primitives::Address;
use alloy::signers::Signer;
use alloy::signers::ledger::{LedgerError, LedgerSigner};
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
use crate::wallet::{AccountDescriptor, KaoSigner, LedgerHdPath, SignerHandoff, handoff_with};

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
    /// Setup mode picked an account. Parent should persist the descriptor
    /// and enter the dashboard with the live signer.
    SetupComplete {
        account: AccountDescriptor,
        signer: KaoSigner,
    },
    /// Reconnect mode finished. Parent enters the dashboard; no save needed.
    ReconnectComplete { signer: KaoSigner },
    /// User backed out (setup mode → return to setup-method picker;
    /// reconnect mode → return to unlock screen).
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
    /// Reconnect to a previously-registered Ledger account. `expected_address`
    /// is the address that was saved at setup time; we abort if the device now
    /// returns a different one (different seed, swapped device, etc.).
    Reconnect {
        path: LedgerHdPath,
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
    Picking {
        rows: Vec<PickRow>,
    },
    /// Setup-mode: user has picked, awaiting signer construction.
    Building {
        picked: u32,
    },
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
pub struct ConnectLedgerScreen {
    mode: Mode,
    stage: Stage,
    network: Arc<dyn BalanceFetcher>,
}

impl ConnectLedgerScreen {
    pub fn new_setup(network: Arc<dyn BalanceFetcher>) -> (Self, Task<Message>) {
        let screen = Self {
            mode: Mode::Setup,
            stage: Stage::Connecting,
            network,
        };
        (screen, probe_setup_task())
    }

    pub fn new_reconnect(
        path: LedgerHdPath,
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
        crate::trace_msg!("connect_ledger", &message);
        let stage_before = self.stage.name();
        let (task, outcome) = self.update_inner(message);
        let stage_after = self.stage.name();
        if stage_before != stage_after {
            crate::trace::state("connect_ledger", "stage", stage_before, stage_after);
        }
        if let Some(o) = &outcome {
            crate::trace::outcome("connect_ledger", o.name());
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
                            LedgerSigner::new(LedgerHdPath::LedgerLive(hd_index).to_alloy(), None)
                                .await
                                .map(|s| handoff_with(KaoSigner::Ledger(s)))
                                .map_err(ledger_err_message)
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
                let account = AccountDescriptor::Ledger {
                    name: None,
                    path: LedgerHdPath::LedgerLive(picked),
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
        Mode::Setup => "Connect your Ledger",
        Mode::Reconnect { .. } => "Reconnecting to Ledger…",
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
        kao_hero(t, "(•̀ᴗ•́ )و", 52.0),
        vspace(10),
        screen_title(t, "Choose a Ledger Account"),
        vspace(6),
        screen_subtitle(
            t,
            "Pick which Ledger Live account to register (m/44'/60'/N'/0/0)."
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
        screen_title(t, "Confirm on your Ledger"),
        vspace(6),
        screen_subtitle(
            t,
            "Approve the address request on the device to finish setup.",
        ),
        vspace(18),
        container(
            text(format!("HD account #{picked} (m/44'/60'/{picked}'/0/0)"))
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
            step_row(t, "1.", "Plug your Ledger in via USB"),
            vspace(6),
            step_row(t, "2.", "Unlock the device with your PIN"),
            vspace(6),
            step_row(t, "3.", "Open the Ethereum app on the device"),
            vspace(6),
            container(
                text("(the Ledger dashboard alone isn't enough — open the app)")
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
            .color(t.a1)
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
                crate::ui::kao_theme::mix(t.a1, iced::Color::WHITE, 0.10)
            }
            _ => t.a1,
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
            // chain_id = None: the EIP-1559 envelope built in `wallet::tx`
            // already carries the correct chain id, and leaving it unset
            // here keeps `TxSigner::sign_transaction` from rejecting L2
            // sends with a mainnet/L2 mismatch.
            let signer = LedgerSigner::new(LedgerHdPath::LedgerLive(0).to_alloy(), None)
                .await
                .map_err(ledger_err_message)?;

            let mut out: Vec<(u32, Address)> = Vec::with_capacity(PROBE_COUNT as usize);
            out.push((0, Signer::address(&signer)));
            for i in 1..PROBE_COUNT {
                let addr = signer
                    .get_address_with_path(&LedgerHdPath::LedgerLive(i).to_alloy())
                    .await
                    .map_err(ledger_err_message)?;
                out.push((i, addr));
            }
            Ok(out)
        },
        Message::SetupProbed,
    )
}

fn reconnect_task(path: LedgerHdPath) -> Task<Message> {
    Task::perform(
        async move {
            LedgerSigner::new(path.to_alloy(), None)
                .await
                .map(|s| handoff_with(KaoSigner::Ledger(s)))
                .map_err(ledger_err_message)
        },
        Message::ReconnectProbed,
    )
}

/// Convert a `LedgerError` to a user-facing string.
///
/// Recognized variants are surfaced as a short *what went wrong* line; the
/// `error_card` shows the step list below it, so we don't repeat the
/// recovery instructions in the message itself. Unrecognized variants fall
/// through to the upstream Display impl.
fn ledger_err_message(e: LedgerError) -> String {
    use alloy::signers::ledger::coins_ledger::{
        errors::LedgerError as CoinsLedgerError,
        transports::native::NativeTransportError as NativeErr,
    };

    if matches!(e, LedgerError::UnexpectedNullResponse) {
        return "The Ethereum app isn't responding (the dashboard isn't enough).".to_string();
    }

    if let LedgerError::LedgerError(CoinsLedgerError::NativeTransportError(transport)) = &e {
        match transport {
            NativeErr::DeviceNotFound => {
                return "No Ledger detected over USB.".to_string();
            }
            NativeErr::CantOpen(_) => {
                return "Another app is holding the Ledger (close Ledger Live or any \
                        browser wallet extension)."
                    .to_string();
            }
            NativeErr::Comm(_) => {
                return "Lost contact with the Ledger mid-exchange — try unplugging \
                        and re-plugging it."
                    .to_string();
            }
            _ => {}
        }
    }

    e.to_string()
}

#[cfg(test)]
#[allow(unused_must_use)]
mod tests {
    use super::*;
    use crate::net::MockFetcher;
    use alloy::primitives::B256;
    use iced_test::simulator;

    /// Setup-mode screen with the probe task dropped: constructing the view
    /// must never touch a USB device, and no task is polled in these tests.
    fn setup_screen() -> ConnectLedgerScreen {
        let (screen, _probe) = ConnectLedgerScreen::new_setup(Arc::new(MockFetcher::new()));
        screen
    }

    /// Feed the messages produced by a `Simulator` back through `update`,
    /// returning the last non-`None` outcome (mirrors the app loop).
    fn apply(
        screen: &mut ConnectLedgerScreen,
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
    fn simulator_connecting_shows_instructions_and_back_emits_back() {
        let mut s = setup_screen();
        let messages = {
            let mut ui = simulator(s.view());
            for copy in [
                "Connect your Ledger",
                "Plug your Ledger in via USB",
                "Unlock the device with your PIN",
                "Open the Ethereum app on the device",
                "(the Ledger dashboard alone isn't enough — open the app)",
                "…probing device",
                "Esc",
            ] {
                assert!(
                    ui.find(copy).is_ok(),
                    "{copy:?} should be visible while probing"
                );
            }
            ui.click("← Back")
                .expect("the Back link should be rendered while probing");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert!(matches!(apply(&mut s, messages), Some(Outcome::Back)));
    }

    #[test]
    fn simulator_error_retry_returns_to_connecting_probe() {
        let mut s = setup_screen();
        let (_, outcome) = s.update(Message::SetupProbed(Err(
            "No Ledger detected over USB.".to_string()
        )));
        assert!(
            outcome.is_none(),
            "a probe failure must not emit an outcome"
        );

        let messages = {
            let mut ui = simulator(s.view());
            assert!(ui.find("Couldn't connect").is_ok(), "error title");
            assert!(
                ui.find("No Ledger detected over USB.").is_ok(),
                "the device error should be shown verbatim"
            );
            assert!(
                ui.find("Open the Ethereum app on the device").is_ok(),
                "the recovery steps should accompany the error"
            );
            ui.click("Retry")
                .expect("the Retry button should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert!(
            matches!(messages.as_slice(), [Message::Retry]),
            "{messages:?}"
        );
        assert!(apply(&mut s, messages).is_none());

        let mut ui = simulator(s.view());
        assert!(
            ui.find("…probing device").is_ok(),
            "Retry should return to the probing state"
        );
        assert!(
            ui.find("Couldn't connect").is_err(),
            "the error card should be gone after Retry"
        );
    }

    #[test]
    fn simulator_picking_select_opens_building_with_hd_path() {
        let mut s = setup_screen();
        let (_, outcome) = s.update(Message::SetupProbed(Ok(vec![
            (0, Address::repeat_byte(0x11)),
            (2, Address::repeat_byte(0x22)),
        ])));
        assert!(
            outcome.is_none(),
            "discovery alone must not emit an outcome"
        );

        let messages = {
            let mut ui = simulator(s.view());
            assert!(ui.find("Choose a Ledger Account").is_ok());
            assert!(
                ui.find("Pick which Ledger Live account to register (m/44'/60'/N'/0/0).")
                    .is_ok(),
                "the picking subtitle should explain the derivation scheme"
            );
            assert!(ui.find("0x111111…1111").is_ok(), "first row address");
            assert!(ui.find("0x222222…2222").is_ok(), "second row address");
            assert!(
                ui.find("Loading…").is_ok(),
                "rows should show the balance-loading state"
            );
            ui.click("Select")
                .expect("the first row's Select pill should be rendered");
            ui.into_messages().collect::<Vec<_>>()
        };

        assert!(
            matches!(messages.as_slice(), [Message::Pick(0)]),
            "clicking the first row's Select should pick HD index 0: {messages:?}"
        );
        assert!(apply(&mut s, messages).is_none());

        let mut ui = simulator(s.view());
        assert!(ui.find("Confirm on your Ledger").is_ok(), "building title");
        assert!(
            ui.find("Approve the address request on the device to finish setup.")
                .is_ok(),
            "the building card should instruct the user to approve on-device"
        );
        assert!(
            ui.find("HD account #0 (m/44'/60'/0'/0/0)").is_ok(),
            "the picked HD path should be shown while waiting"
        );
    }

    #[test]
    fn simulator_reconnect_mismatch_shows_error_copy() {
        // A local signer stands in for whatever the device would hand back;
        // no USB transport is opened.
        let signer = KaoSigner::Local(
            crate::wallet::signer_from_bytes(&B256::repeat_byte(0x11)).expect("test key"),
        );
        let actual = signer.address();
        let expected = Address::repeat_byte(0x22);
        let (mut s, _task) = ConnectLedgerScreen::new_reconnect(
            LedgerHdPath::LedgerLive(0),
            expected,
            Arc::new(MockFetcher::new()),
        );

        {
            let mut ui = simulator(s.view());
            assert!(
                ui.find("Reconnecting to Ledger…").is_ok(),
                "reconnect mode should show its own title"
            );
            assert!(ui.find("…probing device").is_ok());
        }

        let (_, outcome) = s.update(Message::ReconnectProbed(Ok(handoff_with(signer))));
        assert!(
            outcome.is_none(),
            "a different device address must not unlock the wallet"
        );

        let error = format!(
            "Device returned {actual} but this account was set up with {expected}. \
             Make sure the same device and seed are connected."
        );
        let mut ui = simulator(s.view());
        assert!(ui.find("Couldn't connect").is_ok());
        assert!(
            ui.find(error.as_str()).is_ok(),
            "the mismatch should be explained with both addresses"
        );
        assert!(
            ui.find("Retry").is_ok(),
            "the mismatch card should still offer a retry"
        );
    }
}
