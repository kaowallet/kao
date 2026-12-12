//! Bunker app — set up and look after bunker Safes ([`crate::bunker`]).
//!
//! A bunker Safe is a 1-of-1 Safe whose owner key signs exactly once: every
//! operation hands the Safe to the next key of a dedicated seed, which has
//! never signed. This pane holds the parts that aren't an operation:
//!
//! - the bunker seed: create it, show its backup;
//! - creating a bunker Safe: pick a chain, fund its setup key, review the
//!   deployment;
//! - the wallet's bunker Safes: switch to one, see its current key and the
//!   gas that key holds, rotate the key without doing anything else.
//!
//! Everything that needs the passphrase, the network or a signature is an
//! [`Outcome`] the coordinator services.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use alloy::primitives::{Address, U256};
use iced::widget::{Space, button, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length, Padding};
use secrecy::{ExposeSecret, SecretString};

use crate::bunker::BunkerState;
use crate::bunker::keys::BunkerRoot;
use crate::bunker::setup::{self, SetupPlan};
use crate::chain::Chain;
use crate::ui::kao_theme::{KaoTheme, with_alpha};
use crate::ui::kao_widgets::{
    avatar, bold, caution_color, ghost_button, mono, mono_bold, primary_button, screen_subtitle,
    screen_title, small_secondary_button,
};
use crate::wallet::{SafeKey, short_address};

pub const KAO_MASCOT: &str = "[▪_▪]";

/// One bunker Safe in the wallet, as the coordinator sees it.
#[derive(Debug, Clone)]
pub struct BunkerRow {
    pub key: SafeKey,
    pub name: String,
    pub address: Address,
    pub chain: Chain,
    pub state: BunkerState,
    /// It is the dashboard's active identity.
    pub active: bool,
}

#[derive(Debug, Clone)]
pub enum Message {
    Back,
    CreateSeed,
    LoadSeed,
    ShowBackup,
    HideBackup,
    /// Copy the shown phrase.
    CopyBackup,
    SelectChain(Chain),
    /// Reserve a fresh branch and start setting a Safe up on the chosen chain.
    StartCreate,
    /// Pick an unfinished setup (a branch reserved, no Safe in the wallet).
    Resume(u32),
    CancelCreate,
    CheckFunding,
    Deploy,
    Activate(SafeKey),
    Rotate(SafeKey),
    RefreshGas,
    Copy(String),
}

#[derive(Debug, Clone)]
pub enum Outcome {
    Close,
    /// Create the bunker seed (App: needs the passphrase). Answered with
    /// `set_seed` + `show_backup`.
    CreateSeed,
    /// Show the seed's phrase (App). Answered with `show_backup`.
    RevealSeed,
    /// Load the seed (App). Answered with `set_seed`.
    LoadSeed,
    /// Reserve the next branch for a Safe on `chain` (App). Answered with
    /// `on_slot_reserved`.
    ReserveSlot {
        chain: Chain,
    },
    /// Pick branch `slot`'s setup up again (App: the store knows which chain
    /// the branch belongs to; `chain` only pins a branch that predates
    /// pinning). Answered with `on_slot_reserved` for the branch's chain.
    ResumeSlot {
        slot: u32,
        chain: Chain,
    },
    /// Read the setup key's balance, what the setup needs, and whether the
    /// Safe is already there. Answered with `on_funding`.
    CheckFunding {
        seq: u64,
        plan: SetupPlan,
    },
    /// Read each bunker Safe's current key balance. Answered with
    /// `on_gas_keys`.
    GasKeys {
        seq: u64,
        rows: Vec<(SafeKey, Chain, BunkerState)>,
    },
    /// Open the setup review.
    Setup(SetupPlan),
    /// Make this bunker Safe the active identity.
    Activate(SafeKey),
    /// Open a rotate-only operation for the (active) bunker Safe.
    Rotate(SafeKey),
    /// Copy with the coordinator's auto-clear. Can carry the seed phrase.
    CopyText(String),
}

impl Outcome {
    /// Variant name for the GUI state trace, never the payload: `CopyText` can
    /// carry the seed phrase.
    pub fn name(&self) -> &'static str {
        match self {
            Outcome::Close => "Close",
            Outcome::CreateSeed => "CreateSeed",
            Outcome::RevealSeed => "RevealSeed",
            Outcome::LoadSeed => "LoadSeed",
            Outcome::ReserveSlot { .. } => "ReserveSlot",
            Outcome::ResumeSlot { .. } => "ResumeSlot",
            Outcome::CheckFunding { .. } => "CheckFunding",
            Outcome::GasKeys { .. } => "GasKeys",
            Outcome::Setup(_) => "Setup",
            Outcome::Activate(_) => "Activate",
            Outcome::Rotate(_) => "Rotate",
            Outcome::CopyText(_) => "CopyText",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seed {
    /// Not asked for yet this session.
    Unknown,
    /// The load failed: it may exist. Never offer to create over it.
    Unreadable,
    Missing,
    Ready,
}

/// A Safe being set up.
#[derive(Debug, Clone)]
struct Creating {
    plan: SetupPlan,
    seq: u64,
    checking: bool,
    /// `(setup key balance, needed, already deployed)` from the last check.
    funding: Option<Result<(U256, U256, bool), String>>,
}

#[derive(Debug)]
pub struct BunkerApp {
    root: Option<Arc<BunkerRoot>>,
    seed: Seed,
    next_slot: Option<u32>,
    rows: Vec<BunkerRow>,
    gas: HashMap<SafeKey, Result<U256, String>>,
    gas_seq: u64,
    backup: Option<SecretString>,
    chain: Chain,
    creating: Option<Creating>,
    /// A `ReserveSlot` is out.
    reserving: bool,
    error: Option<String>,
}

impl Default for BunkerApp {
    fn default() -> Self {
        Self {
            root: None,
            seed: Seed::Unknown,
            next_slot: None,
            rows: Vec::new(),
            gas: HashMap::new(),
            gas_seq: 0,
            backup: None,
            chain: Chain::Base,
            creating: None,
            reserving: false,
            error: None,
        }
    }
}

impl BunkerApp {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opening the app: load the seed the first time, refresh the gas keys.
    pub fn on_open(&mut self) -> Option<Outcome> {
        self.error = None;
        match self.seed {
            Seed::Unknown => Some(Outcome::LoadSeed),
            Seed::Ready => self.gas_keys(),
            Seed::Unreadable | Seed::Missing => None,
        }
    }

    /// The App's answer to a seed load / create.
    pub fn set_seed(
        &mut self,
        root: Option<Arc<BunkerRoot>>,
        next_slot: Option<u32>,
        unreadable: bool,
        rows: Vec<BunkerRow>,
    ) {
        self.seed = match (&root, unreadable) {
            (Some(_), _) => Seed::Ready,
            (None, true) => Seed::Unreadable,
            (None, false) => Seed::Missing,
        };
        self.root = root;
        self.next_slot = next_slot;
        self.rows = rows;
    }

    pub fn set_rows(&mut self, rows: Vec<BunkerRow>) {
        self.rows = rows;
    }

    pub fn show_backup(&mut self, phrase: SecretString) {
        self.backup = Some(phrase);
    }

    pub fn set_error(&mut self, e: Option<String>) {
        self.reserving = false;
        self.error = e;
    }

    /// The error line, for the coordinator's tests.
    #[cfg(test)]
    pub(super) fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// The rows last pushed in, for the coordinator's tests.
    #[cfg(test)]
    pub(super) fn rows(&self) -> &[BunkerRow] {
        &self.rows
    }

    fn gas_keys(&mut self) -> Option<Outcome> {
        if self.rows.is_empty() {
            return None;
        }
        self.gas_seq += 1;
        Some(Outcome::GasKeys {
            seq: self.gas_seq,
            rows: self
                .rows
                .iter()
                .map(|r| (r.key, r.chain, r.state))
                .collect(),
        })
    }

    pub fn on_gas_keys(&mut self, seq: u64, balances: Vec<(SafeKey, Result<U256, String>)>) {
        if seq != self.gas_seq {
            return;
        }
        self.gas = balances.into_iter().collect();
    }

    /// Branches handed out with no Safe in the wallet: setups the user can
    /// pick up again (the setup key may hold their ETH).
    fn unfinished(&self) -> Vec<u32> {
        let used: BTreeSet<u32> = self.rows.iter().map(|r| r.state.slot).collect();
        let current = self.creating.as_ref().map(|c| c.plan.slot);
        (0..self.next_slot.unwrap_or(0))
            .filter(|s| !used.contains(s) && Some(*s) != current)
            .collect()
    }

    fn begin(&mut self, chain: Chain, slot: u32) -> Option<Outcome> {
        let root = self.root.as_ref()?;
        match setup::plan(root, chain, slot) {
            Ok(plan) => {
                self.creating = Some(Creating {
                    plan,
                    seq: 0,
                    checking: false,
                    funding: None,
                });
                self.check_funding()
            }
            Err(e) => {
                self.error = Some(e);
                None
            }
        }
    }

    /// The App reserved `slot` for a Safe on `chain`.
    pub fn on_slot_reserved(&mut self, chain: Chain, slot: u32) -> Option<Outcome> {
        self.reserving = false;
        self.next_slot = Some(self.next_slot.unwrap_or(0).max(slot + 1));
        self.begin(chain, slot)
    }

    fn check_funding(&mut self) -> Option<Outcome> {
        let c = self.creating.as_mut()?;
        c.seq += 1;
        c.checking = true;
        Some(Outcome::CheckFunding {
            seq: c.seq,
            plan: c.plan,
        })
    }

    pub fn on_funding(&mut self, seq: u64, result: Result<(U256, U256, bool), String>) {
        if let Some(c) = self.creating.as_mut()
            && c.seq == seq
        {
            c.checking = false;
            c.funding = Some(result);
        }
    }

    /// The setup finished and the Safe is being added.
    pub fn on_created(&mut self, plan: SetupPlan) {
        if self.creating.as_ref().is_some_and(|c| c.plan == plan) {
            self.creating = None;
        }
    }

    pub fn update(&mut self, msg: Message) -> Option<Outcome> {
        match msg {
            Message::Back => Some(Outcome::Close),
            Message::CreateSeed => {
                if self.seed != Seed::Missing {
                    return None;
                }
                Some(Outcome::CreateSeed)
            }
            Message::LoadSeed => Some(Outcome::LoadSeed),
            Message::ShowBackup => Some(Outcome::RevealSeed),
            Message::HideBackup => {
                self.backup = None;
                None
            }
            Message::CopyBackup => self
                .backup
                .as_ref()
                .map(|p| Outcome::CopyText(p.expose_secret().to_string())),
            Message::SelectChain(c) => {
                self.chain = c;
                None
            }
            Message::StartCreate => {
                if self.seed != Seed::Ready || self.reserving || self.creating.is_some() {
                    return None;
                }
                self.error = None;
                self.reserving = true;
                Some(Outcome::ReserveSlot { chain: self.chain })
            }
            Message::Resume(slot) => {
                if self.seed != Seed::Ready
                    || self.reserving
                    || self.creating.is_some()
                    || !self.unfinished().contains(&slot)
                {
                    return None;
                }
                self.error = None;
                self.reserving = true;
                // The App answers with the chain the branch belongs to —
                // not necessarily the one selected here.
                Some(Outcome::ResumeSlot {
                    slot,
                    chain: self.chain,
                })
            }
            Message::CancelCreate => {
                // The branch stays reserved; it shows under unfinished setups.
                self.creating = None;
                None
            }
            Message::CheckFunding => self.check_funding(),
            Message::Deploy => {
                let c = self.creating.as_ref()?;
                match &c.funding {
                    Some(Ok((have, need, deployed))) if *deployed || have >= need => {
                        Some(Outcome::Setup(c.plan))
                    }
                    _ => None,
                }
            }
            Message::Activate(k) => Some(Outcome::Activate(k)),
            Message::Rotate(k) => {
                self.error = None;
                Some(Outcome::Rotate(k))
            }
            Message::RefreshGas => self.gas_keys(),
            Message::Copy(s) => Some(Outcome::CopyText(s)),
        }
    }

    pub fn view(&self, t: KaoTheme) -> Element<'_, Message> {
        let mut content = column![
            ghost_button(t, text("← Apps").size(13).color(t.sub).font(bold()))
                .on_press(Message::Back),
            Space::new().height(10),
            row![
                avatar(t, KAO_MASCOT, 40.0, t.ab2),
                Space::new().width(12),
                column![
                    screen_title(t, "Bunker"),
                    screen_subtitle(
                        t,
                        "One-owner Safes whose key signs once, then hands over to a fresh one"
                    ),
                ]
                .spacing(4),
            ]
            .align_y(Alignment::Center),
            Space::new().height(18),
        ]
        .width(Length::Fill)
        .max_width(560);

        if let Some(e) = &self.error {
            content = content.push(text(e.clone()).size(12).color(t.down));
            content = content.push(Space::new().height(10));
        }

        content = content.push(self.seed_card(t));
        if let Some(phrase) = &self.backup {
            content = content.push(Space::new().height(10));
            content = content.push(backup_card(t, phrase));
        }
        if self.seed == Seed::Ready {
            if !self.rows.is_empty() {
                content = content.push(Space::new().height(10));
                content = content.push(
                    row![
                        text("Your bunker Safes").size(13).color(t.sub).font(bold()),
                        Space::new().width(Length::Fill),
                        small_secondary_button(t, "↻ Gas").on_press(Message::RefreshGas),
                    ]
                    .align_y(Alignment::Center),
                );
            }
            for r in &self.rows {
                content = content.push(Space::new().height(10));
                content = content.push(self.row_card(t, r));
            }
            content = content.push(Space::new().height(10));
            content = content.push(self.create_card(t));
        }

        content = content.push(Space::new().height(18));
        content = content.push(
            text(
                "Why: an address only reveals its public key when it first signs. If ECDSA ever \
                 breaks (\"bunker mode\"), every revealed key is at risk. A bunker Safe's owner \
                 key signs exactly one transaction — and that transaction makes a never-used key \
                 the owner. Messages and swaps are signed on-chain, so they outlive the key.",
            )
            .size(11)
            .color(t.sub),
        );
        content.into()
    }

    fn seed_card<'a>(&'a self, t: KaoTheme) -> Element<'a, Message> {
        let body: Element<'a, Message> =
            match self.seed {
                Seed::Unknown => row![
                    text("Bunker seed: not loaded yet").size(13).color(t.sub),
                    Space::new().width(Length::Fill),
                    small_secondary_button(t, "Load").on_press(Message::LoadSeed),
                ]
                .align_y(Alignment::Center)
                .into(),
                Seed::Unreadable => row![
                    text("Couldn't read the bunker seed this session.")
                        .size(13)
                        .color(t.down),
                    Space::new().width(Length::Fill),
                    small_secondary_button(t, "Try again").on_press(Message::LoadSeed),
                ]
                .align_y(Alignment::Center)
                .into(),
                Seed::Missing => column![
                text("No bunker seed yet").size(14).color(t.text).font(bold()),
                Space::new().height(6),
                text(
                    "A dedicated 24-word seed, stored encrypted in this wallet. Each bunker Safe \
                     gets its own branch of it; its owner keys are derived one after another and \
                     each is used once. Back it up — it is the only way back into these Safes.",
                )
                .size(12)
                .color(t.sub),
                Space::new().height(12),
                primary_button(t, "Create bunker seed", true).on_press(Message::CreateSeed),
            ]
                .into(),
                Seed::Ready => row![
                    text("Bunker seed").size(13).color(t.text).font(bold()),
                    Space::new().width(8),
                    text(match self.next_slot {
                        Some(n) => format!("{n} branch{} used", if n == 1 { "" } else { "es" }),
                        None => String::new(),
                    })
                    .size(12)
                    .color(t.sub),
                    Space::new().width(Length::Fill),
                    if self.backup.is_some() {
                        small_secondary_button(t, "Hide backup").on_press(Message::HideBackup)
                    } else {
                        small_secondary_button(t, "Show backup").on_press(Message::ShowBackup)
                    },
                ]
                .align_y(Alignment::Center)
                .into(),
            };
        card(t, body)
    }

    fn row_card<'a>(&'a self, t: KaoTheme, r: &'a BunkerRow) -> Element<'a, Message> {
        let key = self
            .root
            .as_ref()
            .and_then(|root| root.address(r.state.slot, r.state.index).ok());
        let gas = match self.gas.get(&r.key) {
            Some(Ok(wei)) => format!(
                "{} ETH",
                trim(&alloy::primitives::utils::format_ether(*wei))
            ),
            Some(Err(_)) => "unreadable".to_string(),
            None => "…".to_string(),
        };
        let mut actions = row![].spacing(8);
        if r.active {
            actions = actions
                .push(small_secondary_button(t, "Rotate key").on_press(Message::Rotate(r.key)));
        } else {
            actions =
                actions.push(small_secondary_button(t, "Use").on_press(Message::Activate(r.key)));
        }
        actions = actions.push(
            small_secondary_button(t, "Copy address")
                .on_press(Message::Copy(format!("{:#x}", r.address))),
        );
        let mut col = column![
            row![
                text(r.name.clone()).size(14).color(t.text).font(bold()),
                Space::new().width(8),
                text(r.chain.label()).size(12).color(t.sub),
                Space::new().width(Length::Fill),
                if r.active {
                    text("active").size(11).color(t.up).font(bold())
                } else {
                    text("")
                },
            ]
            .align_y(Alignment::Center),
            Space::new().height(4),
            text(format!("{:#x}", r.address))
                .size(11)
                .color(t.sub)
                .font(mono()),
            Space::new().height(8),
            text(format!(
                "Your Safe on {} only. Never send to this address on another network: there it \
                 is not this Safe.",
                r.chain.label()
            ))
            .size(11)
            .color(caution_color()),
            Space::new().height(8),
            kv(t, "Owner key", format!("#{}", r.state.index)),
        ]
        .width(Length::Fill);
        if let Some(k) = key {
            col = col.push(kv(t, "Its gas", format!("{gas} at {}", short_address(k))));
        }
        col = col.push(Space::new().height(10));
        col = col.push(actions);
        card(t, col.into())
    }

    fn create_card<'a>(&'a self, t: KaoTheme) -> Element<'a, Message> {
        let Some(c) = &self.creating else {
            let mut chains = row![].spacing(8);
            for ch in Chain::ALL {
                chains = chains.push(tab(
                    t,
                    ch.label(),
                    ch == self.chain,
                    Message::SelectChain(ch),
                ));
            }
            let mut col = column![
                text("New bunker Safe").size(14).color(t.text).font(bold()),
                Space::new().height(8),
                chains,
                Space::new().height(12),
                primary_button(
                    t,
                    if self.reserving {
                        "Reserving…"
                    } else {
                        "Create bunker Safe"
                    },
                    !self.reserving
                )
                .on_press_maybe((!self.reserving).then_some(Message::StartCreate)),
            ]
            .width(Length::Fill);
            let unfinished = self.unfinished();
            if !unfinished.is_empty() {
                col = col.push(Space::new().height(12));
                col = col.push(
                    text(format!(
                        "Unfinished setups — resume one on {} (its setup key may hold ETH):",
                        self.chain.label()
                    ))
                    .size(12)
                    .color(t.sub),
                );
                let mut r = row![].spacing(8);
                for s in unfinished {
                    r = r.push(owned_button(
                        t,
                        format!("Resume branch {s}"),
                        Message::Resume(s),
                    ));
                }
                col = col.push(Space::new().height(6));
                col = col.push(r);
            }
            return card(t, col.into());
        };

        let p = &c.plan;
        let mut col = column![
            text(format!("New bunker Safe on {}", p.chain.label()))
                .size(14)
                .color(t.text)
                .font(bold()),
            Space::new().height(8),
            kv(t, "Safe (predicted)", format!("{:#x}", p.safe)),
            kv(t, "First owner key", format!("{:#x}", p.owner)),
            Space::new().height(10),
            text("1. Fund the setup key — from any account. Receiving reveals nothing.")
                .size(12)
                .color(t.text),
            Space::new().height(4),
            row![
                text(format!("{:#x}", p.setup_key))
                    .size(12)
                    .color(t.text)
                    .font(mono_bold()),
                Space::new().width(8),
                small_secondary_button(t, "Copy")
                    .on_press(Message::Copy(format!("{:#x}", p.setup_key))),
            ]
            .align_y(Alignment::Center),
            Space::new().height(8),
        ]
        .width(Length::Fill);
        let ready = match &c.funding {
            None => {
                col = col.push(text("Checking…").size(12).color(t.sub));
                false
            }
            Some(Err(e)) => {
                col = col.push(text(e.clone()).size(12).color(t.down));
                false
            }
            Some(Ok((have, need, deployed))) => {
                let fmt = |w: &U256| trim(&alloy::primitives::utils::format_ether(*w));
                if *deployed {
                    col = col.push(
                        text("Already deployed — creating forwards what the setup key holds.")
                            .size(12)
                            .color(t.up),
                    );
                    true
                } else {
                    let ok = have >= need;
                    col = col.push(
                        text(format!(
                            "Holds {} ETH · needs about {} ETH (deploy + a first operation's gas)",
                            fmt(have),
                            fmt(need)
                        ))
                        .size(12)
                        .color(if ok { t.up } else { caution_color() }),
                    );
                    ok
                }
            }
        };
        col = col.push(Space::new().height(8));
        col = col.push(
            row![
                small_secondary_button(
                    t,
                    if c.checking {
                        "Checking…"
                    } else {
                        "Check again"
                    }
                )
                .on_press_maybe((!c.checking).then_some(Message::CheckFunding)),
                Space::new().width(Length::Fill),
                small_secondary_button(t, "Cancel").on_press(Message::CancelCreate),
            ]
            .align_y(Alignment::Center),
        );
        col = col.push(Space::new().height(12));
        col = col.push(
            text("2. Review and create: the setup key deploys the Safe and passes its leftover ETH to the first owner key.")
                .size(12)
                .color(t.text),
        );
        col = col.push(Space::new().height(8));
        col = col.push(
            primary_button(t, "Review & create", ready)
                .on_press_maybe(ready.then_some(Message::Deploy)),
        );
        card(t, col.into())
    }
}

fn trim(s: &str) -> String {
    match s.split_once('.') {
        Some((w, f)) => {
            let f: String = f.chars().take(6).collect();
            let f = f.trim_end_matches('0');
            if f.is_empty() {
                w.to_string()
            } else {
                format!("{w}.{f}")
            }
        }
        None => s.to_string(),
    }
}

fn backup_card<'a>(t: KaoTheme, phrase: &SecretString) -> Element<'a, Message> {
    let words: Vec<String> = phrase
        .expose_secret()
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let mut grid = column![].spacing(4);
    for (i, chunk) in words.chunks(4).enumerate() {
        let mut r = row![].spacing(12);
        for (j, w) in chunk.iter().enumerate() {
            r = r.push(
                text(format!("{:>2}. {w}", i * 4 + j + 1))
                    .size(12)
                    .color(t.text)
                    .font(mono())
                    .width(Length::FillPortion(1)),
            );
        }
        grid = grid.push(r);
    }
    card(
        t,
        column![
            text("Bunker seed backup")
                .size(14)
                .color(t.text)
                .font(bold()),
            Space::new().height(6),
            text(
                "Write these 24 words down and keep them offline. With them, every bunker Safe's \
                 keys can be re-derived (path m/44'/60'/<branch>'/0'/<n>'). Anyone who has them \
                 controls those Safes.",
            )
            .size(12)
            .color(caution_color()),
            Space::new().height(10),
            grid,
            Space::new().height(10),
            row![
                small_secondary_button(t, "Copy").on_press(Message::CopyBackup),
                small_secondary_button(t, "Done").on_press(Message::HideBackup),
            ]
            .spacing(8),
            Space::new().height(6),
            text(
                "Copying puts the words on the clipboard, where other apps can read them. Kao \
                 clears it after 10 seconds, but not if you lock or quit first, and a clipboard \
                 manager may keep a copy.",
            )
            .size(11)
            .color(t.sub),
        ]
        .into(),
    )
}

/// [`small_secondary_button`] with a label built at render time.
fn owned_button<'a>(t: KaoTheme, label: String, msg: Message) -> Element<'a, Message> {
    button(text(label).size(11).color(t.text).font(bold()))
        .padding(Padding::from([4, 10]))
        .on_press(msg)
        .style(move |_, _| button::Style {
            background: Some(Background::Color(t.card_alt)),
            text_color: t.text,
            border: Border {
                color: t.border,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        })
        .into()
}

fn kv<'a>(t: KaoTheme, k: &'a str, v: String) -> Element<'a, Message> {
    row![
        text(k).size(12).color(t.sub).width(Length::Fixed(130.0)),
        text(v).size(12).color(t.text).font(mono()),
    ]
    .into()
}

fn tab<'a>(t: KaoTheme, label: &'static str, active: bool, msg: Message) -> Element<'a, Message> {
    button(
        text(label)
            .size(12)
            .font(bold())
            .color(if active { t.text } else { t.sub }),
    )
    .padding(Padding::from([5, 12]))
    .on_press(msg)
    .style(move |_, _| button::Style {
        background: Some(Background::Color(if active {
            with_alpha(t.a3, 0.14)
        } else {
            t.card
        })),
        text_color: t.text,
        border: Border {
            color: if active { t.a3 } else { t.border },
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    })
    .into()
}

fn card<'a>(t: KaoTheme, body: Element<'a, Message>) -> Element<'a, Message> {
    container(body)
        .padding(Padding::from([16, 18]))
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(Background::Color(t.card)),
            border: Border {
                color: t.border,
                width: 1.0,
                radius: 14.0.into(),
            },
            ..Default::default()
        })
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> Arc<BunkerRoot> {
        Arc::new(
            BunkerRoot::from_phrase(&SecretString::from(
                "test test test test test test test test test test test junk",
            ))
            .unwrap(),
        )
    }

    #[test]
    fn opening_loads_the_seed_once() {
        let mut app = BunkerApp::new();
        assert!(matches!(app.on_open(), Some(Outcome::LoadSeed)));
        app.set_seed(None, None, false, vec![]);
        assert!(app.on_open().is_none());
    }

    #[test]
    fn create_is_never_offered_over_an_unreadable_seed() {
        let mut app = BunkerApp::new();
        app.set_seed(None, None, true, vec![]);
        assert!(app.update(Message::CreateSeed).is_none());
        app.set_seed(None, None, false, vec![]);
        assert!(matches!(
            app.update(Message::CreateSeed),
            Some(Outcome::CreateSeed)
        ));
    }

    #[test]
    fn the_phrase_is_copied_only_while_shown() {
        let phrase = "test test test test test test test test test test test junk";
        let mut app = BunkerApp::new();
        assert!(app.update(Message::CopyBackup).is_none());
        app.show_backup(SecretString::from(phrase));
        assert!(matches!(
            app.update(Message::CopyBackup),
            Some(Outcome::CopyText(s)) if s == phrase
        ));
        app.update(Message::HideBackup);
        assert!(app.update(Message::CopyBackup).is_none());
    }

    #[test]
    fn create_reserves_then_checks_funding_then_reviews() {
        let mut app = BunkerApp::new();
        app.set_seed(Some(root()), Some(0), false, vec![]);
        app.update(Message::SelectChain(Chain::Optimism));
        assert!(matches!(
            app.update(Message::StartCreate),
            Some(Outcome::ReserveSlot {
                chain: Chain::Optimism
            })
        ));
        // A second click while reserving does nothing.
        assert!(app.update(Message::StartCreate).is_none());
        let Some(Outcome::CheckFunding { seq, plan }) = app.on_slot_reserved(Chain::Optimism, 0)
        else {
            panic!("expected a funding check");
        };
        assert_eq!(plan.slot, 0);
        assert_eq!(plan.chain, Chain::Optimism);
        // Underfunded: no review.
        app.on_funding(seq, Ok((U256::from(1), U256::from(10), false)));
        assert!(app.update(Message::Deploy).is_none());
        // A stale answer is ignored.
        app.on_funding(seq - 1, Ok((U256::from(10), U256::from(10), false)));
        assert!(app.update(Message::Deploy).is_none());
        app.on_funding(seq, Ok((U256::from(10), U256::from(10), false)));
        assert!(matches!(app.update(Message::Deploy), Some(Outcome::Setup(p)) if p == plan));
    }

    fn row(slot: u32, addr: u8, chain: Chain) -> BunkerRow {
        BunkerRow {
            key: ([addr; 20], chain.chain_id()),
            name: format!("Bunker {}", slot + 1),
            address: Address::repeat_byte(addr),
            chain,
            state: BunkerState { slot, index: 1 },
            active: false,
        }
    }

    fn ready(next_slot: u32, rows: Vec<BunkerRow>) -> BunkerApp {
        let mut app = BunkerApp::new();
        app.set_seed(Some(root()), Some(next_slot), false, rows);
        app
    }

    #[test]
    fn nothing_is_created_without_a_ready_seed() {
        // Not asked for yet, unreadable, missing: no branch is reserved and
        // no setup is resumed.
        let mut unknown = BunkerApp::new();
        let mut unreadable = BunkerApp::new();
        unreadable.set_seed(None, Some(3), true, vec![]);
        let mut missing = BunkerApp::new();
        missing.set_seed(None, None, false, vec![]);
        for app in [&mut unknown, &mut unreadable, &mut missing] {
            assert!(app.update(Message::StartCreate).is_none());
            assert!(app.update(Message::Resume(0)).is_none());
            assert!(app.update(Message::Deploy).is_none());
            assert!(app.update(Message::CheckFunding).is_none());
            assert!(app.creating.is_none());
        }
        // A seed that isn't known to be missing is never created over.
        assert!(unknown.update(Message::CreateSeed).is_none());
        assert!(unreadable.update(Message::CreateSeed).is_none());
        assert!(ready(0, vec![]).update(Message::CreateSeed).is_none());
    }

    #[test]
    fn an_unreadable_seed_is_retried_not_reloaded_on_open() {
        let mut app = BunkerApp::new();
        app.set_seed(None, None, true, vec![]);
        assert!(app.on_open().is_none());
        assert!(matches!(
            app.update(Message::LoadSeed),
            Some(Outcome::LoadSeed)
        ));
    }

    #[test]
    fn one_setup_at_a_time() {
        let mut app = ready(1, vec![]);
        app.update(Message::StartCreate);
        app.on_slot_reserved(Chain::Base, 1);
        assert_eq!(app.creating.as_ref().unwrap().plan.slot, 1);
        // Neither a new branch nor an unfinished one replaces it.
        assert!(app.update(Message::StartCreate).is_none());
        assert!(app.update(Message::Resume(0)).is_none());
        assert_eq!(app.creating.as_ref().unwrap().plan.slot, 1);
        // The one in hand isn't listed as unfinished; the older one is.
        assert_eq!(app.unfinished(), vec![0]);
    }

    #[test]
    fn unfinished_is_every_reserved_branch_without_a_safe() {
        let rows = vec![row(0, 0xa0, Chain::Base), row(3, 0xa3, Chain::Mainnet)];
        let app = ready(5, rows);
        assert_eq!(app.unfinished(), vec![1, 2, 4]);
        // Nothing reserved, nothing unfinished.
        assert!(ready(0, vec![]).unfinished().is_empty());
        let mut none = BunkerApp::new();
        none.set_seed(Some(root()), None, false, vec![]);
        assert!(none.unfinished().is_empty());
    }

    #[test]
    fn a_reserved_branch_moves_the_counter_forward_only() {
        let mut app = ready(4, vec![]);
        app.update(Message::StartCreate);
        // A late answer for an older branch doesn't pull the counter back.
        app.on_slot_reserved(Chain::Base, 1);
        assert_eq!(app.next_slot, Some(4));
        app.update(Message::CancelCreate);
        app.update(Message::StartCreate);
        app.on_slot_reserved(Chain::Base, 4);
        assert_eq!(app.next_slot, Some(5));
        assert!(!app.reserving);
    }

    #[test]
    fn a_refused_reservation_can_be_tried_again() {
        let mut app = ready(0, vec![]);
        assert!(app.update(Message::StartCreate).is_some());
        app.set_error(Some("wallet is locked".into()));
        assert!(app.creating.is_none());
        assert!(matches!(
            app.update(Message::StartCreate),
            Some(Outcome::ReserveSlot { .. })
        ));
    }

    #[test]
    fn the_setup_plan_is_the_seeds_for_that_branch_and_chain() {
        let mut app = ready(0, vec![]);
        app.update(Message::SelectChain(Chain::Mainnet));
        app.update(Message::StartCreate);
        let Some(Outcome::CheckFunding { plan, .. }) = app.on_slot_reserved(Chain::Mainnet, 6)
        else {
            panic!("expected a funding check");
        };
        assert_eq!(plan, setup::plan(&root(), Chain::Mainnet, 6).unwrap());
    }

    #[test]
    fn deploy_waits_for_a_good_funding_answer() {
        let mut app = ready(0, vec![]);
        app.update(Message::StartCreate);
        let Some(Outcome::CheckFunding { seq, plan }) = app.on_slot_reserved(Chain::Base, 0) else {
            panic!("expected a funding check");
        };
        // No answer yet, then a failed read: no review.
        assert!(app.update(Message::Deploy).is_none());
        app.on_funding(seq, Err("rpc down".into()));
        assert!(app.update(Message::Deploy).is_none());
        // Checking again supersedes the old answer.
        let Some(Outcome::CheckFunding { seq: seq2, .. }) = app.update(Message::CheckFunding)
        else {
            panic!("expected a funding check");
        };
        assert!(seq2 > seq);
        app.on_funding(seq, Ok((U256::from(10), U256::from(10), false)));
        assert!(app.update(Message::Deploy).is_none(), "stale answer");
        // An already-deployed Safe needs no funding to be picked up.
        app.on_funding(seq2, Ok((U256::ZERO, U256::from(10), true)));
        assert!(matches!(app.update(Message::Deploy), Some(Outcome::Setup(p)) if p == plan));
    }

    #[test]
    fn a_finished_setup_clears_only_its_own_plan() {
        let mut app = ready(0, vec![]);
        app.update(Message::StartCreate);
        let Some(Outcome::CheckFunding { plan, .. }) = app.on_slot_reserved(Chain::Base, 0) else {
            panic!("expected a funding check");
        };
        let other = setup::plan(&root(), Chain::Base, 9).unwrap();
        app.on_created(other);
        assert!(app.creating.is_some());
        app.on_created(plan);
        assert!(app.creating.is_none());
    }

    #[test]
    fn gas_keys_are_read_for_every_row_and_stale_answers_dropped() {
        let rows = vec![row(0, 0xa0, Chain::Base), row(1, 0xa1, Chain::Mainnet)];
        let mut app = ready(2, rows.clone());
        let Some(Outcome::GasKeys { seq, rows: asked }) = app.on_open() else {
            panic!("expected a gas read");
        };
        assert_eq!(
            asked,
            vec![
                (rows[0].key, Chain::Base, rows[0].state),
                (rows[1].key, Chain::Mainnet, rows[1].state),
            ]
        );
        let Some(Outcome::GasKeys { seq: seq2, .. }) = app.update(Message::RefreshGas) else {
            panic!("expected a gas read");
        };
        app.on_gas_keys(seq, vec![(rows[0].key, Ok(U256::from(1)))]);
        assert!(app.gas.is_empty(), "stale answer");
        app.on_gas_keys(seq2, vec![(rows[0].key, Ok(U256::from(2)))]);
        assert_eq!(app.gas.get(&rows[0].key), Some(&Ok(U256::from(2))));
        // No Safes, nothing to read.
        assert!(ready(0, vec![]).on_open().is_none());
    }

    /// The trace logs an outcome by name: the seed phrase a `CopyText` can
    /// carry never reaches it.
    #[test]
    fn outcome_names_never_carry_the_payload() {
        let phrase = "test test test test test test test test test test test junk";
        let o = Outcome::CopyText(phrase.to_string());
        assert_eq!(o.name(), "CopyText");
        let mut app = BunkerApp::new();
        app.show_backup(SecretString::from(phrase));
        let Some(o) = app.update(Message::CopyBackup) else {
            panic!("expected a copy");
        };
        assert!(!o.name().contains("test"));
    }

    #[test]
    fn a_cancelled_setup_is_offered_for_resume() {
        let mut app = BunkerApp::new();
        app.set_seed(Some(root()), Some(0), false, vec![]);
        app.update(Message::StartCreate);
        app.on_slot_reserved(Chain::Base, 0);
        app.update(Message::CancelCreate);
        assert_eq!(app.unfinished(), vec![0]);
        // Resuming asks the App which chain the branch belongs to …
        app.update(Message::SelectChain(Chain::Mainnet));
        assert!(matches!(
            app.update(Message::Resume(0)),
            Some(Outcome::ResumeSlot {
                slot: 0,
                chain: Chain::Mainnet
            })
        ));
        assert!(app.update(Message::Resume(0)).is_none(), "one at a time");
        // … and sets up on that chain, whatever is selected here.
        assert!(matches!(
            app.on_slot_reserved(Chain::Base, 0),
            Some(Outcome::CheckFunding { plan, .. })
                if plan.slot == 0 && plan.chain == Chain::Base
        ));
        assert_eq!(app.next_slot, Some(1), "resuming hands out no new branch");
    }

    #[test]
    fn only_an_unfinished_branch_can_be_resumed() {
        let mut app = ready(3, vec![row(1, 0xa1, Chain::Base)]);
        // In use by a Safe, and never handed out.
        assert!(app.update(Message::Resume(1)).is_none());
        assert!(app.update(Message::Resume(3)).is_none());
        assert!(app.update(Message::Resume(99)).is_none());
        assert!(matches!(
            app.update(Message::Resume(2)),
            Some(Outcome::ResumeSlot { slot: 2, .. })
        ));
    }
}
