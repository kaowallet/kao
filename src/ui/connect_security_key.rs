//! Creating a smart account owned by a FIDO2 security key (YubiKey, Nitrokey).
//!
//! Unlike the Ledger and Trezor screens there is no address to read off the device: the account
//! is new. The flow is find the key, take its PIN and the choice of account contract, create a
//! credential (first touch), then have that credential sign a throwaway hash (second touch). The
//! second step is the point of the screen: an address is only shown, and can only be funded,
//! once the key has proven it can sign for it.
//!
//! Then the account's bundler, where its operations will be sent (Pimlico by default, no key).
//! It is the account's own, not a system-wide setting: Settings → Bundler changes it later for
//! this account alone. Last, the address, once each chain's account factory has been asked to
//! confirm it ([`crate::ui::address_check`]): an address a chain disagrees on is never shown to
//! be funded.
//!
//! The PIN is typed here because a security key has no keypad. It lives in a zeroizing buffer
//! for as long as the form is open and is handed to the key once per touch.

use std::sync::Arc;
use std::time::Duration;

use alloy::primitives::{Address, B256};
use iced::border::Radius;
use iced::keyboard;
use iced::widget::operation::focus as focus_widget;
use iced::widget::{Space, column, container, mouse_area, row, text, text_input};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding, Subscription, Task};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::aa::account::Implementation;
use crate::aa::ctap::{self, Device, StoredCredential};
use crate::aa::provider::BundlerSettings;
use crate::aa::zerodev::WebAuthnKey;
use crate::net::BalanceFetcher;
use crate::settings;
use crate::trace::SecretInput;
use crate::ui::address_check::{self, AddressChecks};
use crate::ui::kao_theme::{KaoTheme, with_alpha};
use crate::ui::kao_widgets::{
    auth_background, auth_card, black, bold, caution_color, error_text, hint_pill, kao_hero,
    kao_scrollable_style, link_button, mono, mono_bold, primary_button, screen_subtitle,
    screen_title, secondary_button, text_input_style, vspace,
};
use crate::ui::wallet_dashboard::bundler_settings::{self, BundlerPane};
use crate::wallet::{self, AccountDescriptor};

pub const PIN_INPUT_ID: &str = "security_key_pin_input";

/// How often to look again while no key is plugged in.
const RESCAN_EVERY: Duration = Duration::from_millis(1500);

/// At or below this many PIN attempts the count is shown as a warning: the key erases nothing
/// at zero, but only a full reset (losing every credential on it) unlocks it again.
const LOW_PIN_RETRIES: u32 = 3;

const CARD_WIDTH: f32 = 480.0;

/// A key found by a scan, with its remaining PIN attempts if it reported them.
#[derive(Debug, Clone)]
pub struct Found {
    device: Device,
    retries: Option<u32>,
}

/// Why a step on the key failed, with the PIN attempts left afterwards (a wrong PIN costs one).
#[derive(Debug, Clone)]
pub struct Failure {
    message: String,
    retries: Option<u32>,
}

#[derive(Debug, Clone)]
pub enum Message {
    Scanned(Vec<Found>),
    Rescan,
    PickDevice(usize),
    Choose(Implementation),
    PinInput(SecretInput),
    Submit,
    Created(Result<WebAuthnKey, Failure>),
    Proved(Result<(), Failure>),
    RetryProof,
    /// Look on the key for accounts made earlier, instead of making a new one.
    FindExisting,
    Listed(Result<Vec<StoredCredential>, Failure>),
    PickAccount(usize),
    /// The bundler step's editor.
    Bundler(bundler_settings::Message),
    /// Go on from the bundler step with what it shows.
    ConfirmBundler,
    /// Each chain's answer about the new account's address.
    Checked(Address, address_check::Answers),
    Continue,
    BackPressed,
    KeyboardEvent(keyboard::Event),
}

#[derive(Debug)]
pub enum Outcome {
    /// The account exists on the key and has signed once; the caller saves it, with `bundler`
    /// as its own.
    SetupComplete {
        account: AccountDescriptor,
        bundler: Box<BundlerSettings>,
    },
    Back,
}

impl Outcome {
    fn name(&self) -> &'static str {
        match self {
            Outcome::SetupComplete { .. } => "SetupComplete",
            Outcome::Back => "Back",
        }
    }
}

/// What the user has entered. Kept across a failed attempt so nothing is retyped.
struct Form {
    device: Device,
    retries: Option<u32>,
    implementation: Implementation,
    pin: Zeroizing<String>,
    error: Option<String>,
    /// The account is being added back from a credential already on the key, not created.
    restoring: bool,
}

/// An account a credential on the key could own.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    key: WebAuthnKey,
    implementation: Implementation,
    address: Address,
}

/// The accounts to offer for the credentials found on a key. The name stored beside a
/// credential says which contract it was made for; one without a recognizable name is offered
/// under both, since the key alone can't tell. The name only decides what is listed: the
/// address is derived from the key, and the user picks by address.
fn candidates(stored: Vec<StoredCredential>) -> Vec<Candidate> {
    let mut out = Vec::new();
    for credential in stored {
        let named = Implementation::ALL
            .into_iter()
            .find(|i| credential.name == credential_name(*i));
        let offered = match named {
            Some(implementation) => vec![implementation],
            None => Implementation::ALL.to_vec(),
        };
        for implementation in offered {
            let Ok(account) =
                wallet::security_key_account(implementation, 0, credential.key.clone())
            else {
                continue;
            };
            let Some(address) = wallet::account_address(&account) else {
                continue;
            };
            out.push(Candidate {
                key: credential.key.clone(),
                implementation,
                address,
            });
        }
    }
    out
}

/// Said under a contract's limitation while the contract can still be chosen. The address
/// comes from the contract, so the choice is for the life of the account.
const CHOOSE_KERNEL_INSTEAD: &str =
    "Choose Kernel if you need those: the contract can't be changed later.";

/// Beside an account in a list, when its contract signs no messages.
const CANT_SIGN_MESSAGES: &str = "Can't sign messages";

/// A contract's limitation as an amber box, with `advice` under it where there is still
/// something to do about it.
fn limitation_box<'a>(
    t: KaoTheme,
    implementation: Implementation,
    advice: Option<&'a str>,
) -> Option<Element<'a, Message>> {
    let (heading, detail) = implementation.limitation()?;
    let amber = caution_color();
    let mut lines = column![
        text(heading).size(12).color(t.text).font(black()),
        text(detail).size(12).color(t.sub),
    ]
    .spacing(3);
    if let Some(advice) = advice {
        lines = lines.push(text(advice).size(12).color(t.sub));
    }
    Some(
        tinted(
            lines,
            with_alpha(amber, 0.08),
            with_alpha(amber, 0.45),
            Padding::from([11, 13]),
        )
        .into(),
    )
}

/// The name stored on the key beside a credential; key-management tools list it, and
/// [`candidates`] reads it back.
fn credential_name(implementation: Implementation) -> String {
    format!("Kao ({})", implementation.short_label())
}

// Not derived: the PIN must never reach a log or a panic message.
impl std::fmt::Debug for Form {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Form")
            .field("device", &self.device)
            .field("retries", &self.retries)
            .field("implementation", &self.implementation)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
enum Stage {
    /// No key seen yet; scanning on a timer.
    Looking,
    /// Several keys plugged in.
    Picking(Vec<Found>),
    Form(Form),
    /// First touch: the key is creating the credential.
    Creating(Form),
    /// The key is listing the credentials it holds. No touch.
    Finding(Form),
    /// Accounts found on the key; the user picks one by address.
    Choosing {
        form: Form,
        found: Vec<Candidate>,
    },
    /// Second touch: the new credential is signing a test hash.
    Proving {
        form: Form,
        key: WebAuthnKey,
    },
    /// The credential exists but has not signed. Retrying costs only a touch.
    ProofFailed {
        form: Form,
        key: WebAuthnKey,
        message: String,
    },
    /// The key has signed: where should this account's operations go?
    Bundler {
        account: AccountDescriptor,
        address: Address,
        implementation: Implementation,
        restored: bool,
        pane: Box<BundlerPane>,
    },
    Done {
        account: AccountDescriptor,
        address: Address,
        implementation: Implementation,
        /// Added back from the key, not newly created.
        restored: bool,
        bundler: BundlerSettings,
    },
}

impl Stage {
    fn name(&self) -> &'static str {
        match self {
            Stage::Looking => "Looking",
            Stage::Picking(_) => "Picking",
            Stage::Form(_) => "Form",
            Stage::Creating(_) => "Creating",
            Stage::Finding(_) => "Finding",
            Stage::Choosing { .. } => "Choosing",
            Stage::Proving { .. } => "Proving",
            Stage::ProofFailed { .. } => "ProofFailed",
            Stage::Bundler { .. } => "Bundler",
            Stage::Done { .. } => "Done",
        }
    }
}

#[derive(Debug)]
pub struct ConnectSecurityKeyScreen {
    stage: Stage,
    /// A scan is running; the timer doesn't start another on top of it.
    scanning: bool,
    /// Where each chain is asked about the new account's address. Without one (tests), nothing
    /// is asked and every chain stays unanswered.
    network: Option<Arc<dyn BalanceFetcher>>,
    /// The chains' answers about the account's address, from the moment the key has signed.
    checks: Option<AddressChecks>,
}

impl ConnectSecurityKeyScreen {
    pub fn new() -> (Self, Task<Message>) {
        (
            Self {
                stage: Stage::Looking,
                scanning: true,
                network: None,
                checks: None,
            },
            scan_task(),
        )
    }

    /// Ask the chains through `network` about the new account's address.
    pub fn with_network(mut self, network: Arc<dyn BalanceFetcher>) -> Self {
        self.network = Some(network);
        self
    }

    /// Start asking every chain about `account`'s address.
    fn start_checks(&mut self, account: &AccountDescriptor, address: Address) -> Task<Message> {
        self.checks = Some(AddressChecks::pending(address));
        let Some(network) = self.network.clone() else {
            return Task::none();
        };
        match address_check::check(network, account) {
            Some(asking) => Task::perform(asking, |(address, answers)| {
                Message::Checked(address, answers)
            }),
            None => Task::none(),
        }
    }

    pub fn update(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        crate::trace_msg!("connect_security_key", &message);
        let before = self.stage.name();
        let (task, outcome) = self.update_inner(message);
        let after = self.stage.name();
        if before != after {
            crate::trace::state("connect_security_key", "stage", before, after);
        }
        if let Some(o) = &outcome {
            crate::trace::outcome("connect_security_key", o.name());
        }
        (task, outcome)
    }

    fn update_inner(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        match message {
            Message::Scanned(mut found) => {
                self.scanning = false;
                if !matches!(self.stage, Stage::Looking | Stage::Picking(_)) {
                    return (Task::none(), None);
                }
                match found.len() {
                    0 => {
                        self.stage = Stage::Looking;
                        (Task::none(), None)
                    }
                    1 => (self.open_form(found.remove(0)), None),
                    _ => {
                        self.stage = Stage::Picking(found);
                        (Task::none(), None)
                    }
                }
            }
            Message::Rescan => {
                if self.scanning || !matches!(self.stage, Stage::Looking | Stage::Picking(_)) {
                    return (Task::none(), None);
                }
                self.scanning = true;
                (scan_task(), None)
            }
            Message::PickDevice(i) => {
                let Stage::Picking(found) = &mut self.stage else {
                    return (Task::none(), None);
                };
                if i >= found.len() {
                    return (Task::none(), None);
                }
                let picked = found.remove(i);
                (self.open_form(picked), None)
            }
            Message::Choose(implementation) => {
                if let Stage::Form(form) = &mut self.stage {
                    form.implementation = implementation;
                }
                (Task::none(), None)
            }
            Message::PinInput(pin) => {
                if let Stage::Form(form) = &mut self.stage {
                    form.pin = pin.take();
                    form.error = None;
                }
                (Task::none(), None)
            }
            Message::Submit => {
                let Stage::Form(form) = &mut self.stage else {
                    return (Task::none(), None);
                };
                if form.pin.is_empty() {
                    return (Task::none(), None);
                }
                form.error = None;
                let task = create_task(form.device.clone(), form.pin.clone(), form.implementation);
                self.advance(Stage::Creating);
                (task, None)
            }
            Message::Created(result) => {
                let Stage::Creating(_) = &self.stage else {
                    return (Task::none(), None);
                };
                match result {
                    Ok(key) => {
                        let Stage::Creating(form) = self.take_stage() else {
                            unreachable!("checked above");
                        };
                        let task = prove_task(form.device.clone(), key.clone(), form.pin.clone());
                        self.stage = Stage::Proving { form, key };
                        (task, None)
                    }
                    Err(failure) => {
                        let Stage::Creating(mut form) = self.take_stage() else {
                            unreachable!("checked above");
                        };
                        form.retries = failure.retries.or(form.retries);
                        form.error = Some(failure.message);
                        self.stage = Stage::Form(form);
                        (focus_widget(PIN_INPUT_ID), None)
                    }
                }
            }
            Message::Proved(result) => {
                let Stage::Proving { .. } = &self.stage else {
                    return (Task::none(), None);
                };
                let Stage::Proving { mut form, key } = self.take_stage() else {
                    unreachable!("checked above");
                };
                match result {
                    Ok(()) => match wallet::security_key_account(form.implementation, 0, key) {
                        Ok(account) => {
                            let address =
                                wallet::account_address(&account).unwrap_or(Address::ZERO);
                            let checks = self.start_checks(&account, address);
                            self.stage = Stage::Bundler {
                                account,
                                address,
                                implementation: form.implementation,
                                restored: form.restoring,
                                // Pimlico's public endpoint, no key: nothing ties this
                                // account to another one at the provider.
                                pane: Box::new(BundlerPane::new(BundlerSettings::default())),
                            };
                            return (checks, None);
                        }
                        Err(e) => {
                            form.error = Some(e.to_string());
                            form.restoring = false;
                            self.stage = Stage::Form(form);
                        }
                    },
                    Err(failure) => {
                        form.retries = failure.retries.or(form.retries);
                        self.stage = Stage::ProofFailed {
                            form,
                            key,
                            message: sentence(&failure.message),
                        };
                    }
                }
                (Task::none(), None)
            }
            Message::RetryProof => {
                let Stage::ProofFailed { .. } = &self.stage else {
                    return (Task::none(), None);
                };
                let Stage::ProofFailed { form, key, .. } = self.take_stage() else {
                    unreachable!("checked above");
                };
                let task = prove_task(form.device.clone(), key.clone(), form.pin.clone());
                self.stage = Stage::Proving { form, key };
                (task, None)
            }
            Message::FindExisting => {
                let Stage::Form(form) = &mut self.stage else {
                    return (Task::none(), None);
                };
                if form.pin.is_empty() {
                    form.error = Some("enter the key's PIN to look for accounts on it".into());
                    return (focus_widget(PIN_INPUT_ID), None);
                }
                form.error = None;
                let task = find_task(form.device.clone(), form.pin.clone());
                self.advance(Stage::Finding);
                (task, None)
            }
            Message::Listed(result) => {
                let Stage::Finding(_) = &self.stage else {
                    return (Task::none(), None);
                };
                let Stage::Finding(mut form) = self.take_stage() else {
                    unreachable!("checked above");
                };
                match result.map(candidates) {
                    Ok(found) if !found.is_empty() => {
                        self.stage = Stage::Choosing { form, found };
                        (Task::none(), None)
                    }
                    Ok(_) => {
                        form.error = Some("no Kao accounts are stored on this key".into());
                        self.stage = Stage::Form(form);
                        (focus_widget(PIN_INPUT_ID), None)
                    }
                    Err(failure) => {
                        form.retries = failure.retries.or(form.retries);
                        form.error = Some(failure.message);
                        self.stage = Stage::Form(form);
                        (focus_widget(PIN_INPUT_ID), None)
                    }
                }
            }
            Message::PickAccount(i) => {
                let Stage::Choosing { found, .. } = &self.stage else {
                    return (Task::none(), None);
                };
                let Some(picked) = found.get(i).cloned() else {
                    return (Task::none(), None);
                };
                let Stage::Choosing { mut form, .. } = self.take_stage() else {
                    unreachable!("checked above");
                };
                form.implementation = picked.implementation;
                form.restoring = true;
                // The listing proved nothing about signing: one touch shows this key and PIN
                // still sign for the credential before the account is added.
                let task = prove_task(form.device.clone(), picked.key.clone(), form.pin.clone());
                self.stage = Stage::Proving {
                    form,
                    key: picked.key,
                };
                (task, None)
            }
            Message::Bundler(child) => {
                let Stage::Bundler { pane, .. } = &mut self.stage else {
                    return (Task::none(), None);
                };
                match pane.update(child) {
                    // Enter in the field: go on, as the button does.
                    Some(bundler_settings::Outcome::Save(_)) => self.confirm_bundler(),
                    _ => (Task::none(), None),
                }
            }
            Message::ConfirmBundler => self.confirm_bundler(),
            Message::Checked(address, answers) => {
                if let Some(checks) = self.checks.as_mut() {
                    checks.land(address, answers);
                }
                (Task::none(), None)
            }
            Message::Continue => self.finish(),
            Message::BackPressed => self.back(),
            Message::KeyboardEvent(keyboard::Event::KeyPressed { key, .. }) => match key {
                keyboard::Key::Named(keyboard::key::Named::Escape) => self.back(),
                keyboard::Key::Named(keyboard::key::Named::Enter) => match self.stage {
                    Stage::Bundler { .. } => self.confirm_bundler(),
                    Stage::Done { .. } => self.finish(),
                    _ => (Task::none(), None),
                },
                _ => (Task::none(), None),
            },
            Message::KeyboardEvent(_) => (Task::none(), None),
        }
    }

    fn open_form(&mut self, found: Found) -> Task<Message> {
        self.stage = Stage::Form(Form {
            device: found.device,
            retries: found.retries,
            implementation: Implementation::Kernel,
            pin: Zeroizing::new(String::new()),
            error: None,
            restoring: false,
        });
        focus_widget(PIN_INPUT_ID)
    }

    /// Move the stage out, leaving `Looking` behind for the caller to overwrite.
    fn take_stage(&mut self) -> Stage {
        std::mem::replace(&mut self.stage, Stage::Looking)
    }

    /// Wrap the current form in the next stage.
    fn advance(&mut self, next: fn(Form) -> Stage) {
        if let Stage::Form(form) = self.take_stage() {
            self.stage = next(form);
        }
    }

    /// From the bundler step to the address, with the bundler it shows. Nothing happens while
    /// the picked provider can't be used as entered (a required key missing, a bad URL).
    fn confirm_bundler(&mut self) -> (Task<Message>, Option<Outcome>) {
        let Stage::Bundler { pane, .. } = &self.stage else {
            return (Task::none(), None);
        };
        if pane.problem().is_some() {
            return (Task::none(), None);
        }
        let Stage::Bundler {
            account,
            address,
            implementation,
            restored,
            pane,
        } = self.take_stage()
        else {
            unreachable!("checked above");
        };
        self.stage = Stage::Done {
            account,
            address,
            implementation,
            restored,
            bundler: pane.draft().sanitized(),
        };
        (Task::none(), None)
    }

    /// Why the account must not be added, if a chain said its address is wrong.
    fn refusal(&self) -> Option<String> {
        self.checks.as_ref().and_then(AddressChecks::refusal)
    }

    fn finish(&mut self) -> (Task<Message>, Option<Outcome>) {
        let Stage::Done { .. } = &self.stage else {
            return (Task::none(), None);
        };
        // A chain says the address is wrong: the account is not added. Back is the way out.
        if self.refusal().is_some() {
            return (Task::none(), None);
        }
        let Stage::Done {
            account, bundler, ..
        } = self.take_stage()
        else {
            unreachable!("checked above");
        };
        (
            Task::none(),
            Some(Outcome::SetupComplete {
                account,
                bundler: Box::new(bundler),
            }),
        )
    }

    /// Escape and the Back link. A finished account is never dropped by a stray Escape: its
    /// record of which credential it belongs to exists only here until it is saved.
    fn back(&mut self) -> (Task<Message>, Option<Outcome>) {
        match self.stage {
            // Unless a chain refused its address: then leaving without it is the only way on.
            Stage::Done { .. } if self.refusal().is_some() => (Task::none(), Some(Outcome::Back)),
            Stage::Bundler { .. } | Stage::Done { .. } => (Task::none(), None),
            // From the list of found accounts, back is the form, not out of the screen.
            Stage::Choosing { .. } => {
                if let Stage::Choosing { form, .. } = self.take_stage() {
                    self.stage = Stage::Form(form);
                }
                (focus_widget(PIN_INPUT_ID), None)
            }
            _ => (Task::none(), Some(Outcome::Back)),
        }
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let keys = keyboard::listen().map(Message::KeyboardEvent);
        if matches!(self.stage, Stage::Looking | Stage::Picking(_)) {
            Subscription::batch([
                keys,
                iced::time::every(RESCAN_EVERY).map(|_| Message::Rescan),
            ])
        } else {
            keys
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let t = KaoTheme::for_kind(settings::theme());
        let (body, can_go_back) = match &self.stage {
            Stage::Looking => (looking_body(t), true),
            Stage::Picking(found) => (picking_body(t, found), true),
            Stage::Form(form) => (form_body(t, form), true),
            Stage::Finding(form) => (finding_body(t, &form.device.label), true),
            Stage::Choosing { found, .. } => (choosing_body(t, found), true),
            Stage::Creating(form) => (
                touch_body(
                    t,
                    Some(1),
                    "Touch your security key",
                    "Creating the credential this account will be owned by.",
                    &form.device.label,
                ),
                true,
            ),
            Stage::Proving { form, .. } if form.restoring => (
                touch_body(
                    t,
                    None,
                    "Touch your security key",
                    "Checking it still signs for this account before adding it back.",
                    &form.device.label,
                ),
                true,
            ),
            Stage::Proving { form, .. } => (
                touch_body(
                    t,
                    Some(2),
                    "Touch it once more",
                    "Checking the new credential can sign before you get an address.",
                    &form.device.label,
                ),
                true,
            ),
            Stage::ProofFailed { message, form, .. } => {
                (proof_failed_body(t, message, form.restoring), true)
            }
            Stage::Bundler { pane, restored, .. } => (bundler_body(t, pane, *restored), false),
            Stage::Done {
                address,
                implementation,
                restored,
                bundler,
                ..
            } => match self.refusal() {
                Some(_) => (refused_body(t, self.checks.as_ref()), true),
                None => (
                    done_body(
                        t,
                        *address,
                        *implementation,
                        *restored,
                        bundler,
                        self.checks.as_ref(),
                    ),
                    false,
                ),
            },
        };
        let card = auth_card(t, CARD_WIDTH, body);
        let back_bar: Element<'_, Message> = if can_go_back {
            container(link_button(t, "← Back").on_press(Message::BackPressed))
                .padding(Padding::from([12, 14]))
                .width(Length::Fill)
                .into()
        } else {
            // Same height as the link, so the card doesn't jump when it goes away.
            container(Space::new().height(20))
                .padding(Padding::from([12, 14]))
                .width(Length::Fill)
                .into()
        };
        auth_background(
            t,
            column![back_bar, card]
                .width(Length::Fill)
                .height(Length::Fill)
                .into(),
        )
    }
}

// ── device work ────────────────────────────────────────────────────────────
//
// Everything below blocks on USB and on the user's touch, so it runs on the blocking pool.

fn scan_task() -> Task<Message> {
    Task::perform(
        async {
            tokio::task::spawn_blocking(|| {
                ctap::devices()
                    .into_iter()
                    .map(|device| {
                        let retries = ctap::pin_retries(&device).ok();
                        Found { device, retries }
                    })
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default()
        },
        Message::Scanned,
    )
}

fn secret(pin: &Zeroizing<String>) -> SecretString {
    SecretString::new(Box::from(pin.as_str()))
}

/// Run one step on the key, attaching the PIN attempts left to a failure.
async fn on_key<T: Send + 'static>(
    device: Device,
    step: impl FnOnce(&Device) -> Result<T, crate::aa::AaError> + Send + 'static,
) -> Result<T, Failure> {
    tokio::task::spawn_blocking(move || {
        step(&device).map_err(|e| Failure {
            message: e.to_string(),
            retries: ctap::pin_retries(&device).ok(),
        })
    })
    .await
    .unwrap_or_else(|_| {
        Err(Failure {
            message: "the security key request stopped unexpectedly".into(),
            retries: None,
        })
    })
}

fn create_task(
    device: Device,
    pin: Zeroizing<String>,
    implementation: Implementation,
) -> Task<Message> {
    let name = credential_name(implementation);
    Task::perform(
        on_key(device, move |device| {
            ctap::create_credential(device, &secret(&pin), &name)
        }),
        Message::Created,
    )
}

fn find_task(device: Device, pin: Zeroizing<String>) -> Task<Message> {
    Task::perform(
        on_key(device, move |device| {
            ctap::stored_credentials(device, &secret(&pin))
        }),
        Message::Listed,
    )
}

fn prove_task(device: Device, key: WebAuthnKey, pin: Zeroizing<String>) -> Task<Message> {
    Task::perform(
        on_key(device, move |device| {
            // Any hash will do: `ctap::sign` verifies the signature against `key` itself.
            let mut hash = [0u8; 32];
            getrandom::fill(&mut hash)
                .map_err(|_| crate::aa::AaError::Signer("no system randomness available".into()))?;
            ctap::sign(device, &key, B256::new(hash), &secret(&pin)).map(|_| ())
        }),
        Message::Proved,
    )
}

// ── view helpers ───────────────────────────────────────────────────────────

/// A device error as a sentence: they are written lower-case, to follow "error: ".
fn sentence(message: &str) -> String {
    let mut chars = message.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn centered<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .width(Length::Fill)
        .center_x(Length::Fill)
        .into()
}

fn back_hint<'a>(t: KaoTheme) -> Element<'a, Message> {
    centered(
        row![
            hint_pill(t, "Esc"),
            Space::new().width(6),
            text("to go back").size(11).color(t.sub),
        ]
        .align_y(Alignment::Center),
    )
}

fn step_row<'a>(t: KaoTheme, num: &'a str, label: &'a str) -> Element<'a, Message> {
    row![
        text(num)
            .size(13)
            .color(t.a3)
            .font(mono_bold())
            .width(Length::Fixed(28.0)),
        text(label).size(13).color(t.text),
    ]
    .align_y(Alignment::Center)
    .into()
}

/// A tinted, bordered box: the frame of the device chip, the option cards and the notes.
fn tinted<'a>(
    content: impl Into<Element<'a, Message>>,
    bg: Color,
    border: Color,
    padding: Padding,
) -> container::Container<'a, Message> {
    container(content)
        .padding(padding)
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: border,
                width: 1.5,
                radius: Radius::from(13),
            },
            ..container::Style::default()
        })
}

fn field_label<'a>(t: KaoTheme, label: &'a str) -> Element<'a, Message> {
    text(label).size(11).color(t.sub).font(bold()).into()
}

fn looking_body<'a>(t: KaoTheme) -> Element<'a, Message> {
    column![
        kao_hero(t, "(o_o)?", 56.0),
        vspace(12),
        screen_title(t, "Plug in your security key"),
        vspace(6),
        screen_subtitle(t, "A YubiKey or Nitrokey, over USB."),
        vspace(18),
        centered(
            column![
                step_row(t, "1.", "Plug the key into a USB port"),
                vspace(6),
                step_row(t, "2.", "Have its FIDO2 PIN ready"),
                vspace(6),
                step_row(t, "3.", "Touch it when it blinks"),
            ]
            .width(Length::Shrink)
        ),
        vspace(18),
        centered(
            text("…looking for a key")
                .size(12)
                .color(t.sub)
                .font(mono())
        ),
        vspace(18),
        back_hint(t),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center)
    .into()
}

fn picking_body<'a>(t: KaoTheme, found: &'a [Found]) -> Element<'a, Message> {
    let mut list = column![].spacing(8);
    for (i, f) in found.iter().enumerate() {
        let line = row![
            text(f.device.label.as_str())
                .size(14)
                .color(t.text)
                .font(black())
                .width(Length::Fill),
            text("→").size(18).color(t.a3).font(bold()),
        ]
        .align_y(Alignment::Center);
        list = list.push(
            mouse_area(tinted(
                line,
                t.ab3,
                with_alpha(t.a3, 0.25),
                Padding::from([13, 16]),
            ))
            .on_press(Message::PickDevice(i))
            .interaction(iced::mouse::Interaction::Pointer),
        );
    }
    column![
        kao_hero(t, "(o_O)", 56.0),
        vspace(12),
        screen_title(t, "Which key?"),
        vspace(6),
        screen_subtitle(t, "More than one security key is plugged in."),
        vspace(20),
        list,
        vspace(16),
        back_hint(t),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center)
    .into()
}

/// One of the two account contracts, as a radio card.
fn implementation_card<'a>(
    t: KaoTheme,
    implementation: Implementation,
    selected: bool,
) -> Element<'a, Message> {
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
    let content = row![
        radio,
        Space::new().width(10),
        column![
            text(implementation.short_label())
                .size(14)
                .color(t.text)
                .font(black()),
            text(implementation.maker()).size(11).color(t.sub),
        ]
        .spacing(1),
    ]
    .align_y(Alignment::Center);
    mouse_area(tinted(content, bg, border, Padding::from([11, 13])))
        .on_press(Message::Choose(implementation))
        .interaction(iced::mouse::Interaction::Pointer)
        .into()
}

fn form_body<'a>(t: KaoTheme, form: &'a Form) -> Element<'a, Message> {
    let device = centered(
        container(
            row![
                text("●").size(9).color(t.up),
                Space::new().width(7),
                text(form.device.label.as_str())
                    .size(12)
                    .color(t.text)
                    .font(bold()),
            ]
            .align_y(Alignment::Center),
        )
        .padding(Padding::from([5, 11]))
        .style(move |_| container::Style {
            background: Some(Background::Color(t.card_alt)),
            border: Border {
                color: t.border,
                width: 1.0,
                radius: Radius::from(12),
            },
            ..container::Style::default()
        }),
    );

    let mut choices = row![].spacing(10);
    for implementation in Implementation::ALL {
        choices = choices.push(implementation_card(
            t,
            implementation,
            implementation == form.implementation,
        ));
    }

    let pin_input = text_input("FIDO2 PIN", form.pin.as_str())
        .id(PIN_INPUT_ID)
        .secure(true)
        .on_input(|s| Message::PinInput(s.into()))
        .on_submit(Message::Submit)
        .padding(Padding::from([12, 14]))
        .size(14)
        .font(mono())
        .style(move |_theme, status| text_input_style(t, status));

    let retries: Element<'_, Message> = match form.retries {
        Some(0) => text("PIN is blocked. The key must be reset before it can be used.")
            .size(11)
            .color(t.down)
            .font(bold())
            .into(),
        Some(n) if n <= LOW_PIN_RETRIES => text(format!(
            "{n} PIN attempt{} left before the key locks",
            if n == 1 { "" } else { "s" }
        ))
        .size(11)
        .color(caution_color())
        .font(bold())
        .into(),
        Some(n) => text(format!("{n} PIN attempts left"))
            .size(11)
            .color(t.sub)
            .into(),
        None => Space::new().height(0).into(),
    };

    let amber = caution_color();
    let warning = tinted(
        column![
            text("This key will be the only way into the account")
                .size(12)
                .color(t.text)
                .font(black()),
            text(
                "If it is lost or breaks, the funds are gone. Kao can't add a backup key yet, \
                 so keep amounts small."
            )
            .size(12)
            .color(t.sub),
        ]
        .spacing(3),
        with_alpha(amber, 0.08),
        with_alpha(amber, 0.45),
        Padding::from([11, 13]),
    );

    let mut body = column![
        kao_hero(t, "ʕ•ᴥ•ʔ", 48.0),
        vspace(10),
        screen_title(t, "New security-key account"),
        vspace(6),
        screen_subtitle(t, "A smart account that only this key can sign for."),
        vspace(12),
        device,
        vspace(20),
        field_label(t, "ACCOUNT CONTRACT"),
        vspace(6),
        choices,
    ]
    .width(Length::Fill);
    // What the chosen contract can't do, said where it can still be changed.
    if let Some(warning) = limitation_box(t, form.implementation, Some(CHOOSE_KERNEL_INSTEAD)) {
        body = body.push(vspace(8)).push(warning);
    }
    let mut body = body.push(column![
        vspace(16),
        field_label(t, "SECURITY KEY PIN"),
        vspace(6),
        pin_input,
        vspace(6),
    ]);
    // Right under the field it is about, above the attempts it has just cost.
    if let Some(error) = &form.error {
        body = body
            .push(text(sentence(error)).size(12).color(t.down).font(bold()))
            .push(vspace(3));
    }
    let body = body
        .push(retries)
        .push(vspace(14))
        .push(warning)
        .push(vspace(16));
    let ready = !form.pin.is_empty() && form.retries != Some(0);
    let mut create = primary_button(t, "Create account", ready);
    if ready {
        create = create.on_press(Message::Submit);
    }
    body.push(create)
        .push(vspace(10))
        .push(centered(
            text("Takes two touches and one credential slot on the key.")
                .size(11)
                .color(t.sub),
        ))
        .push(vspace(12))
        .push(centered(
            link_button(t, "Already made one on this key? Add it back")
                .on_press(Message::FindExisting),
        ))
        .into()
}

/// The two touches as a pair of pills, the current one lit.
fn touch_progress<'a>(t: KaoTheme, step: u8) -> Element<'a, Message> {
    let pill = |n: u8, label: &'a str| {
        let (bg, fg, border) = if n == step {
            (t.ab3, t.a3, with_alpha(t.a3, 0.5))
        } else if n < step {
            (t.card_alt, t.up, t.border)
        } else {
            (t.card_alt, t.sub, t.border)
        };
        let mark = if n < step {
            "✓".to_string()
        } else {
            n.to_string()
        };
        container(
            row![
                text(mark).size(11).color(fg).font(mono_bold()),
                Space::new().width(6),
                text(label).size(12).color(fg).font(bold()),
            ]
            .align_y(Alignment::Center),
        )
        .padding(Padding::from([5, 12]))
        .style(move |_| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: border,
                width: 1.0,
                radius: Radius::from(12),
            },
            ..container::Style::default()
        })
    };
    centered(
        row![
            pill(1, "Create"),
            text("—").size(12).color(t.border),
            pill(2, "Verify"),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
}

fn touch_body<'a>(
    t: KaoTheme,
    step: Option<u8>,
    title: &'a str,
    subtitle: &'a str,
    device: &'a str,
) -> Element<'a, Message> {
    column![
        kao_hero(t, "(•_•)☞", 56.0),
        vspace(12),
        screen_title(t, title),
        vspace(6),
        screen_subtitle(t, subtitle),
        vspace(20),
        // The two pills count a new account's two touches; adding one back takes one.
        step.map_or_else(|| Space::new().height(0).into(), |s| touch_progress(t, s)),
        vspace(if step.is_some() { 18 } else { 0 }),
        centered(
            text(format!("…waiting for {device}"))
                .size(12)
                .color(t.sub)
                .font(mono())
        ),
        vspace(18),
        back_hint(t),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center)
    .into()
}

/// The key is listing its credentials: no touch, usually well under a second.
fn finding_body<'a>(t: KaoTheme, device: &'a str) -> Element<'a, Message> {
    column![
        kao_hero(t, "(o_o)", 56.0),
        vspace(12),
        screen_title(t, "Looking on the key"),
        vspace(6),
        screen_subtitle(t, "Reading the accounts stored on it. No touch needed."),
        vspace(20),
        centered(
            text(format!("…asking {device}"))
                .size(12)
                .color(t.sub)
                .font(mono())
        ),
        vspace(18),
        back_hint(t),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center)
    .into()
}

/// The accounts found on the key, each a row to pick, told apart by address.
fn choosing_body<'a>(t: KaoTheme, found: &'a [Candidate]) -> Element<'a, Message> {
    let mut list = column![].spacing(8);
    for (i, c) in found.iter().enumerate() {
        let mut account = column![
            text(c.implementation.label()).size(11).color(t.sub),
            vspace(4),
            text(c.address.to_string())
                .size(12)
                .color(t.text)
                .font(mono()),
        ]
        .width(Length::Fill);
        // One credential can be offered under both contracts: say which one is the lesser
        // before it is picked. The Done screen says the rest.
        if !c.implementation.signs_messages() {
            account = account.push(vspace(4)).push(
                text(CANT_SIGN_MESSAGES)
                    .size(11)
                    .color(caution_color())
                    .font(bold()),
            );
        }
        let line =
            row![account, text("→").size(18).color(t.a3).font(bold()),].align_y(Alignment::Center);
        list = list.push(
            mouse_area(tinted(
                line,
                t.ab3,
                with_alpha(t.a3, 0.25),
                Padding::from([11, 14]),
            ))
            .on_press(Message::PickAccount(i))
            .interaction(iced::mouse::Interaction::Pointer),
        );
    }
    column![
        kao_hero(t, "(^_^)", 56.0),
        vspace(12),
        screen_title(
            t,
            if found.len() == 1 {
                "Found an account"
            } else {
                "Accounts on this key"
            }
        ),
        vspace(6),
        screen_subtitle(
            t,
            "Pick the address you know. Adding it back takes one touch."
        ),
        vspace(20),
        list,
        vspace(16),
        back_hint(t),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center)
    .into()
}

fn proof_failed_body<'a>(t: KaoTheme, message: &'a str, restoring: bool) -> Element<'a, Message> {
    column![
        kao_hero(t, "(╥﹏╥)", 56.0),
        vspace(12),
        screen_title(t, "The key didn't sign"),
        vspace(8),
        error_text(t, message),
        vspace(14),
        screen_subtitle(
            t,
            if restoring {
                "No account was added."
            } else {
                "The credential was created on the key, but no account was added."
            },
        ),
        vspace(4),
        screen_subtitle(t, "Trying again only needs a touch."),
        vspace(18),
        primary_button(t, "Try again", true).on_press(Message::RetryProof),
        vspace(12),
        back_hint(t),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center)
    .into()
}

/// Where the new account's operations go: the bundler editor, Pimlico picked.
fn bundler_body<'a>(t: KaoTheme, pane: &'a BundlerPane, restored: bool) -> Element<'a, Message> {
    let ready = pane.problem().is_none();
    let mut go = primary_button(t, "Continue", ready);
    if ready {
        go = go.on_press(Message::ConfirmBundler);
    }
    let body = column![
        kao_hero(t, "(^_^)/", 44.0),
        vspace(10),
        screen_title(t, "Choose a bundler"),
        vspace(6),
        screen_subtitle(
            t,
            if restored {
                "Where this account's transactions are sent. Only this account uses it."
            } else {
                "A smart account's transactions go through a bundler. This one is for this \
                 account only; change it later in Settings → Bundler."
            },
        ),
        vspace(16),
        pane.editor(t).map(Message::Bundler),
        vspace(16),
        go,
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center);
    // Room on the right for the scrollbar, so it never sits over the text.
    let body = container(body).padding(Padding {
        right: 14.0,
        ..Padding::ZERO
    });
    iced::widget::scrollable(body)
        .height(Length::Fixed(560.0))
        .style(move |_, status| kao_scrollable_style(t, status))
        .into()
}

/// A chain says the account's address is wrong: no address, why, and the way out.
fn refused_body<'a>(t: KaoTheme, checks: Option<&AddressChecks>) -> Element<'a, Message> {
    let mut body = column![
        kao_hero(t, "(・_・;)", 56.0),
        vspace(12),
        screen_title(t, "This account can't be used"),
        vspace(14),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center);
    if let Some(checks) = checks {
        body = body.push(checks.view(t));
    }
    body.push(vspace(20))
        .push(secondary_button(t, "Back").on_press(Message::BackPressed))
        .into()
}

fn done_body<'a>(
    t: KaoTheme,
    address: Address,
    implementation: Implementation,
    restored: bool,
    bundler: &BundlerSettings,
    checks: Option<&AddressChecks>,
) -> Element<'a, Message> {
    let (made, chain, funds) = if restored {
        (
            "Found on your key, which signed for it.",
            "It is the same address as before.",
            "Whatever it held is still there.",
        )
    } else {
        (
            "Your key created it and signed for it.",
            "Nothing is on-chain until its first transaction.",
            "It can receive now. Its first send also deploys it, so fund it first.",
        )
    };
    let address_box = tinted(
        column![
            row![
                field_label(t, "ADDRESS"),
                Space::new().width(Length::Fill),
                text(implementation.label()).size(11).color(t.sub),
            ]
            .align_y(Alignment::Center),
            vspace(6),
            text(address.to_string())
                .size(13)
                .color(t.text)
                .font(mono()),
        ],
        t.card_alt,
        t.border,
        Padding::from([12, 14]),
    );
    let mut body = column![
        kao_hero(t, "\\(^o^)/", 56.0),
        vspace(12),
        screen_title(
            t,
            if restored {
                "Account added back"
            } else {
                "Account ready"
            }
        ),
        vspace(6),
        screen_subtitle(t, made),
        vspace(20),
        address_box,
        vspace(14),
        screen_subtitle(t, chain),
        vspace(4),
        screen_subtitle(t, funds),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center);
    // An account made before Kao said so, or picked from a list by its address: the form's
    // warning was never seen. Nothing is left to choose, so no advice goes with it.
    let warning = if restored {
        limitation_box(t, implementation, None)
    } else {
        None
    };
    if let Some(warning) = warning {
        body = body.push(vspace(14)).push(warning);
    }
    if let Some(checks) = checks {
        body = body.push(vspace(14)).push(checks.view(t));
    }
    let keyed = if bundler.key_of(bundler.provider).is_some() {
        " with your API key"
    } else {
        ""
    };
    body = body.push(vspace(10)).push(
        text(format!(
            "Sends through {}{keyed}.",
            bundler.provider.label()
        ))
        .size(12)
        .color(t.sub),
    );
    body.push(vspace(20))
        .push(primary_button(t, "Continue", true).on_press(Message::Continue))
        .into()
}

#[cfg(test)]
#[allow(unused_must_use)]
mod tests {
    use super::*;
    use crate::aa::confirm::Confirmation;
    use crate::chain::Chain;
    use alloy::primitives::{address, bytes, uint};
    use iced_test::simulator;

    /// The key of the mainnet-fork runs in `crate::aa`.
    fn fork_key() -> WebAuthnKey {
        WebAuthnKey {
            x: uint!(0x1a95ef719e7507b81bc314e69a400069e66af53c7e5f9088ad044848317926b0_U256),
            y: uint!(0xd45de53b172da38834ac9c8e0b60e5762559e552142549f237f4baea6c855908_U256),
            credential_id: bytes!(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            ),
        }
    }

    fn found(label: &str, retries: u32) -> Found {
        Found {
            device: Device::fake(label),
            retries: Some(retries),
        }
    }

    fn screen() -> ConnectSecurityKeyScreen {
        ConnectSecurityKeyScreen {
            stage: Stage::Looking,
            scanning: true,
            network: None,
            checks: None,
        }
    }

    /// A screen at the form with `pin` typed.
    fn at_form(pin: &str) -> ConnectSecurityKeyScreen {
        let mut s = screen();
        s.update(Message::Scanned(vec![found("YubiKey OTP+FIDO+CCID", 8)]));
        s.update(Message::PinInput(pin.into()));
        s
    }

    fn form(s: &ConnectSecurityKeyScreen) -> &Form {
        match &s.stage {
            Stage::Form(form) => form,
            other => panic!("not at the form: {}", other.name()),
        }
    }

    fn failure(message: &str, retries: u32) -> Failure {
        Failure {
            message: message.into(),
            retries: Some(retries),
        }
    }

    fn escape() -> Message {
        Message::KeyboardEvent(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::Escape),
            modified_key: keyboard::Key::Named(keyboard::key::Named::Escape),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Escape),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::default(),
            text: None,
            repeat: false,
        })
    }

    #[test]
    fn a_scan_leads_to_the_form_by_the_number_of_keys() {
        let mut s = screen();
        s.update(Message::Scanned(Vec::new()));
        assert!(matches!(s.stage, Stage::Looking));
        assert!(!s.scanning, "the timer may scan again");

        s.update(Message::Scanned(vec![found("Nitrokey 3", 8)]));
        assert_eq!(form(&s).device.label, "Nitrokey 3");
        assert_eq!(form(&s).implementation, Implementation::Kernel);

        let mut s = screen();
        s.update(Message::Scanned(vec![
            found("YubiKey", 8),
            found("Nitrokey 3", 5),
        ]));
        assert!(matches!(&s.stage, Stage::Picking(f) if f.len() == 2));
        s.update(Message::PickDevice(7));
        assert!(
            matches!(s.stage, Stage::Picking(_)),
            "out of range is ignored"
        );
        s.update(Message::PickDevice(1));
        assert_eq!(form(&s).device.label, "Nitrokey 3");
        assert_eq!(form(&s).retries, Some(5));
    }

    /// Once the form is open a late scan result must not reset it (and with it the typed PIN).
    #[test]
    fn a_late_scan_does_not_reset_the_form() {
        let mut s = at_form("123456");
        s.update(Message::Scanned(Vec::new()));
        assert_eq!(form(&s).pin.as_str(), "123456");
        // And the timer starts no scan from here.
        s.update(Message::Rescan);
        assert!(!s.scanning);
    }

    #[test]
    fn nothing_is_sent_to_the_key_without_a_pin() {
        let mut s = at_form("");
        s.update(Message::Submit);
        assert!(matches!(s.stage, Stage::Form(_)));
    }

    #[test]
    fn a_failed_creation_returns_to_the_form_with_everything_kept() {
        let mut s = at_form("123456");
        s.update(Message::Choose(Implementation::Nexus));
        s.update(Message::Submit);
        assert!(matches!(s.stage, Stage::Creating(_)));

        s.update(Message::Created(Err(failure("wrong security key PIN", 7))));
        let f = form(&s);
        assert_eq!(f.error.as_deref(), Some("wrong security key PIN"));
        assert_eq!(f.retries, Some(7));
        assert_eq!(f.pin.as_str(), "123456");
        assert_eq!(f.implementation, Implementation::Nexus);

        // Typing clears the error.
        s.update(Message::PinInput("654321".into()));
        assert_eq!(form(&s).error, None);
    }

    /// A new account through to its proof, at the bundler step.
    fn at_bundler_step() -> ConnectSecurityKeyScreen {
        let mut s = at_form("123456");
        s.update(Message::Submit);
        s.update(Message::Created(Ok(fork_key())));
        s.update(Message::Proved(Ok(())));
        assert!(
            matches!(s.stage, Stage::Bundler { .. }),
            "{}",
            s.stage.name()
        );
        s
    }

    fn view_texts(s: &ConnectSecurityKeyScreen) -> Vec<String> {
        crate::ui::wallet_dashboard::test_support::texts(s.view())
    }

    /// Once the key has signed, the account picks its own bundler: Pimlico's public endpoint
    /// unless changed, nothing to go on with while the picked provider can't be used, and the
    /// choice handed over with the account.
    #[test]
    fn the_account_picks_its_own_bundler_before_its_address_is_shown() {
        use crate::aa::provider::BundlerProvider;
        use bundler_settings::Message as B;
        let mut s = at_bundler_step();
        let texts = view_texts(&s);
        assert!(texts.iter().any(|t| t == "Choose a bundler"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Pimlico"), "{texts:?}");
        // The credential exists only here: Escape and Back don't drop it.
        assert!(s.update(escape()).1.is_none());
        assert!(s.update(Message::BackPressed).1.is_none());
        assert!(matches!(s.stage, Stage::Bundler { .. }));
        // Continue (the Done stage's) isn't this step's.
        assert!(s.update(Message::Continue).1.is_none());

        s.update(Message::Bundler(B::Pick(BundlerProvider::Alchemy)));
        s.update(Message::ConfirmBundler);
        assert!(
            matches!(s.stage, Stage::Bundler { .. }),
            "Alchemy needs a key first"
        );

        s.update(Message::Bundler(B::Pick(BundlerProvider::Pimlico)));
        s.update(Message::Bundler(B::KeyInput("pim_abcdef0123456789".into())));
        // Enter in the key field goes on.
        s.update(Message::Bundler(B::Save));
        let Stage::Done { bundler, .. } = &s.stage else {
            panic!("not done: {}", s.stage.name());
        };
        assert_eq!(bundler.provider, BundlerProvider::Pimlico);
        let texts = view_texts(&s);
        assert!(
            texts
                .iter()
                .any(|t| t == "Sends through Pimlico with your API key."),
            "{texts:?}"
        );
        let Some(Outcome::SetupComplete { bundler, .. }) = s.update(Message::Continue).1 else {
            panic!("not handed over");
        };
        assert_eq!(bundler.pimlico_key.as_deref(), Some("pim_abcdef0123456789"));
    }

    /// Untouched, the step hands over the default: Pimlico, no key.
    #[test]
    fn going_straight_on_keeps_pimlico_without_a_key() {
        let mut s = at_bundler_step();
        s.update(Message::ConfirmBundler);
        let Some(Outcome::SetupComplete { bundler, .. }) = s.update(Message::Continue).1 else {
            panic!("not handed over");
        };
        assert_eq!(*bundler, BundlerSettings::default());
    }

    /// Every chain is asked about the address as soon as the key has signed. One that says the
    /// factory would put the account elsewhere stops it: no address shown, nothing handed over,
    /// and Back is the way out.
    #[test]
    fn a_chain_that_disagrees_on_the_address_stops_the_account() {
        let mut s = at_bundler_step();
        let Stage::Bundler { address, .. } = &s.stage else {
            unreachable!()
        };
        let address = *address;
        assert_eq!(
            s.checks.as_ref().map(AddressChecks::address),
            Some(address),
            "asked from the proof on"
        );
        s.update(Message::Checked(
            address,
            vec![(
                Chain::Base,
                Ok(Confirmation::Differs {
                    reported: Address::repeat_byte(5),
                }),
            )],
        ));
        s.update(Message::ConfirmBundler);
        assert!(matches!(s.stage, Stage::Done { .. }));
        assert!(s.update(Message::Continue).1.is_none());
        let texts = view_texts(&s);
        assert!(
            !texts.iter().any(|t| t.contains(&address.to_string())),
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t.contains("Don't send")), "{texts:?}");
        assert!(matches!(
            s.update(Message::BackPressed).1,
            Some(Outcome::Back)
        ));
    }

    /// Answers that confirm the address are shown with it, and the account goes through.
    #[test]
    fn confirmed_answers_show_with_the_address() {
        let mut s = at_bundler_step();
        let Stage::Bundler { address, .. } = &s.stage else {
            unreachable!()
        };
        let address = *address;
        s.update(Message::Checked(
            address,
            crate::ui::address_check::chains()
                .into_iter()
                .map(|c| (c, Ok(Confirmation::Matches)))
                .collect(),
        ));
        s.update(Message::ConfirmBundler);
        let texts = view_texts(&s);
        assert!(
            texts.iter().any(|t| t.contains("confirms this address")),
            "{texts:?}"
        );
        assert!(matches!(
            s.update(Message::Continue).1,
            Some(Outcome::SetupComplete { .. })
        ));
    }

    #[test]
    fn an_account_is_only_handed_over_after_the_key_has_signed() {
        let mut s = at_form("123456");
        s.update(Message::Submit);
        let (_, outcome) = s.update(Message::Created(Ok(fork_key())));
        assert!(outcome.is_none());
        assert!(matches!(s.stage, Stage::Proving { .. }));
        // Continue does nothing before the proof.
        assert!(s.update(Message::Continue).1.is_none());

        // A failed proof keeps the credential and offers another touch.
        s.update(Message::Proved(Err(failure("not touched in time", 8))));
        assert!(
            matches!(&s.stage, Stage::ProofFailed { message, .. } if message == "Not touched in time")
        );
        s.update(Message::RetryProof);
        assert!(matches!(s.stage, Stage::Proving { .. }));

        s.update(Message::Proved(Ok(())));
        s.update(Message::ConfirmBundler);
        let want = address!("0x5fD897f9C689885D3e21b812Dda1BcE23f41Ebf3");
        assert!(matches!(&s.stage, Stage::Done { address, .. } if *address == want));

        // Escape can't drop a finished account.
        assert!(s.update(escape()).1.is_none());
        assert!(s.update(Message::BackPressed).1.is_none());
        assert!(matches!(s.stage, Stage::Done { .. }));

        let (_, outcome) = s.update(Message::Continue);
        let Some(Outcome::SetupComplete { account, .. }) = outcome else {
            panic!("expected the account");
        };
        assert_eq!(wallet::account_address(&account), Some(want));
        assert!(wallet::security_key_account_of(&account).unwrap().is_ok());
    }

    /// Results for a step the screen is no longer on are dropped.
    fn stored(name: &str, key: WebAuthnKey) -> StoredCredential {
        StoredCredential {
            key,
            name: name.into(),
        }
    }

    /// A second key, so two credentials don't collide on one address.
    fn other_key() -> WebAuthnKey {
        WebAuthnKey {
            credential_id: bytes!("aabbccddeeff00112233445566778899"),
            ..fork_key()
        }
    }

    /// A screen that has listed `found` on the key.
    fn at_choosing(found: Vec<StoredCredential>) -> ConnectSecurityKeyScreen {
        let mut s = at_form("123456");
        s.update(Message::FindExisting);
        assert!(matches!(s.stage, Stage::Finding(_)));
        s.update(Message::Listed(Ok(found)));
        s
    }

    #[test]
    fn the_stored_name_decides_which_contracts_are_offered() {
        let named = candidates(vec![stored("Kao (Nexus)", fork_key())]);
        assert_eq!(named.len(), 1);
        assert_eq!(named[0].implementation, Implementation::Nexus);
        assert_eq!(
            named[0].address,
            address!("0xD85cd3198598ddaADD34d3c78F0D18a7C3B072C2")
        );

        // A name Kao didn't write says nothing, so both are offered.
        let unnamed = candidates(vec![stored("Kao manual test", fork_key())]);
        let offered: Vec<_> = unnamed.iter().map(|c| c.implementation).collect();
        assert_eq!(offered, Implementation::ALL);
        assert_eq!(
            unnamed[0].address,
            address!("0x5fD897f9C689885D3e21b812Dda1BcE23f41Ebf3")
        );
    }

    #[test]
    fn finding_needs_the_pin_and_an_empty_key_returns_to_the_form() {
        let mut s = at_form("");
        s.update(Message::FindExisting);
        assert!(form(&s).error.as_deref().unwrap().contains("PIN"));

        let s = at_choosing(Vec::new());
        assert_eq!(
            form(&s).error.as_deref(),
            Some("no Kao accounts are stored on this key")
        );
        assert_eq!(form(&s).pin.as_str(), "123456");

        let mut s = at_form("123456");
        s.update(Message::FindExisting);
        s.update(Message::Listed(Err(failure("wrong security key PIN", 7))));
        assert_eq!(form(&s).retries, Some(7));
        assert_eq!(form(&s).error.as_deref(), Some("wrong security key PIN"));
    }

    #[test]
    fn a_found_account_is_added_back_only_after_the_key_signs() {
        let mut s = at_choosing(vec![
            stored("Kao (Kernel)", fork_key()),
            stored("Kao (Nexus)", other_key()),
        ]);
        let Stage::Choosing { found, .. } = &s.stage else {
            panic!("not choosing: {}", s.stage.name());
        };
        assert_eq!(found.len(), 2);
        let wanted = found[1].clone();

        // Out of range does nothing; Escape returns to the form, not out of the screen.
        s.update(Message::PickAccount(9));
        assert!(matches!(s.stage, Stage::Choosing { .. }));
        let (_, outcome) = s.update(escape());
        assert!(outcome.is_none());
        assert!(matches!(s.stage, Stage::Form(_)));

        s.update(Message::FindExisting);
        s.update(Message::Listed(Ok(vec![
            stored("Kao (Kernel)", fork_key()),
            stored("Kao (Nexus)", other_key()),
        ])));
        s.update(Message::PickAccount(1));
        assert!(matches!(s.stage, Stage::Proving { .. }));
        let (_, outcome) = s.update(Message::Continue);
        assert!(outcome.is_none(), "nothing to hand over before the proof");

        s.update(Message::Proved(Ok(())));
        s.update(Message::ConfirmBundler);
        let Stage::Done {
            address, restored, ..
        } = &s.stage
        else {
            panic!("not done: {}", s.stage.name());
        };
        assert!(*restored);
        assert_eq!(*address, wanted.address);
        let (_, outcome) = s.update(Message::Continue);
        let Some(Outcome::SetupComplete { account, .. }) = outcome else {
            panic!("no account handed over");
        };
        let AccountDescriptor::SecurityKey {
            implementation,
            credential_id,
            ..
        } = &account
        else {
            panic!("not a security-key account");
        };
        assert_eq!(*implementation, Implementation::Nexus);
        assert_eq!(credential_id.as_slice(), wanted.key.credential_id.as_ref());
        assert_eq!(wallet::account_address(&account), Some(wanted.address));
    }

    #[test]
    fn a_failed_proof_while_adding_back_says_nothing_was_created() {
        let mut s = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
        s.update(Message::PickAccount(0));
        s.update(Message::Proved(Err(failure(
            "this security key does not hold the account's credential",
            8,
        ))));
        assert!(matches!(s.stage, Stage::ProofFailed { .. }));
        let mut ui = simulator(s.view());
        assert!(ui.find("No account was added.").is_ok());
        assert!(ui.find("Try again").is_ok());
    }

    #[test]
    fn stale_results_are_ignored() {
        let mut s = at_form("123456");
        s.update(Message::Created(Ok(fork_key())));
        assert!(matches!(s.stage, Stage::Form(_)));
        s.update(Message::Proved(Ok(())));
        s.update(Message::ConfirmBundler);
        assert!(matches!(s.stage, Stage::Form(_)));
        s.update(Message::RetryProof);
        assert!(matches!(s.stage, Stage::Form(_)));
    }

    #[test]
    fn escape_goes_back_before_the_account_exists() {
        for mut s in [screen(), at_form("1")] {
            assert!(matches!(s.update(escape()).1, Some(Outcome::Back)));
        }
    }

    #[test]
    fn the_pin_never_appears_in_debug_output() {
        let s = at_form("hunter2-pin");
        assert!(!format!("{s:?}").contains("hunter2"));
        assert!(!format!("{:?}", Message::PinInput("hunter2-pin".into())).contains("hunter2"));
    }

    #[test]
    fn the_form_drives_the_choice_and_the_submit() {
        let mut s = at_form("");
        let messages = {
            let mut ui = simulator(s.view());
            ui.click("Nexus").expect("Nexus card");
            ui.click(iced::widget::Id::from(PIN_INPUT_ID))
                .expect("PIN input");
            ui.typewrite("1234");
            ui.into_messages().collect::<Vec<_>>()
        };
        for m in messages {
            s.update(m);
        }
        assert_eq!(form(&s).implementation, Implementation::Nexus);
        assert!(!form(&s).pin.is_empty());

        // The button is live only with a PIN, and dead on a blocked key.
        let mut ui = simulator(s.view());
        ui.click("Create account").expect("button");
        assert!(ui.into_messages().any(|m| matches!(m, Message::Submit)));

        let mut blocked = screen();
        blocked.update(Message::Scanned(vec![found("YubiKey", 0)]));
        blocked.update(Message::PinInput("1234".into()));
        let mut ui = simulator(blocked.view());
        ui.click("Create account");
        assert!(!ui.into_messages().any(|m| matches!(m, Message::Submit)));
    }

    /// Writes every stage as a PNG into `KAO_SNAPSHOT_DIR`, for looking at:
    ///
    ///   KAO_SNAPSHOT_DIR=/tmp/kao cargo test --locked connect_security_key::tests::render \
    ///       -- --ignored
    #[test]
    #[ignore = "writes images for visual review; set KAO_SNAPSHOT_DIR"]
    fn render_every_stage() {
        let dir = std::path::PathBuf::from(
            std::env::var("KAO_SNAPSHOT_DIR").expect("set KAO_SNAPSHOT_DIR"),
        );
        let mut stages: Vec<(&str, ConnectSecurityKeyScreen)> = Vec::new();
        stages.push(("1-looking", screen()));
        let mut picking = screen();
        picking.update(Message::Scanned(vec![
            found("YubiKey OTP+FIDO+CCID", 8),
            found("Nitrokey 3", 8),
        ]));
        stages.push(("2-picking", picking));
        stages.push(("3-form-empty", at_form("")));
        let mut failed = at_form("123456");
        failed.update(Message::Choose(Implementation::Nexus));
        failed.update(Message::Submit);
        failed.update(Message::Created(Err(failure("wrong security key PIN", 2))));
        stages.push(("4-form-wrong-pin", failed));
        let mut creating = at_form("123456");
        creating.update(Message::Submit);
        stages.push(("5-creating", creating));
        let mut proving = at_form("123456");
        proving.update(Message::Submit);
        proving.update(Message::Created(Ok(fork_key())));
        stages.push(("6-proving", proving));
        let mut proof_failed = at_form("123456");
        proof_failed.update(Message::Submit);
        proof_failed.update(Message::Created(Ok(fork_key())));
        proof_failed.update(Message::Proved(Err(failure(
            "the security key was not touched in time",
            8,
        ))));
        stages.push(("7-proof-failed", proof_failed));
        stages.push(("7b-bundler", at_bundler_step()));
        let mut done_checked = at_bundler_step();
        if let Stage::Bundler { address, .. } = &done_checked.stage {
            let address = *address;
            done_checked.update(Message::Checked(
                address,
                crate::ui::address_check::chains()
                    .into_iter()
                    .map(|c| (c, Ok(Confirmation::Matches)))
                    .collect(),
            ));
        }
        done_checked.update(Message::ConfirmBundler);
        stages.push(("8b-done-confirmed", done_checked));
        let mut refused = at_bundler_step();
        if let Stage::Bundler { address, .. } = &refused.stage {
            let address = *address;
            refused.update(Message::Checked(
                address,
                vec![(
                    Chain::Base,
                    Ok(Confirmation::Differs {
                        reported: Address::repeat_byte(5),
                    }),
                )],
            ));
        }
        refused.update(Message::ConfirmBundler);
        stages.push(("8c-refused", refused));
        let mut done = at_form("123456");
        done.update(Message::Submit);
        done.update(Message::Created(Ok(fork_key())));
        done.update(Message::Proved(Ok(())));
        done.update(Message::ConfirmBundler);
        stages.push(("8-done", done));
        let mut finding = at_form("123456");
        finding.update(Message::FindExisting);
        stages.push(("9-finding", finding));
        let choosing = at_choosing(vec![
            stored("Kao (Kernel)", fork_key()),
            stored("Kao manual test", other_key()),
        ]);
        stages.push(("10-choosing", choosing));
        let mut restoring = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
        restoring.update(Message::PickAccount(0));
        stages.push(("11-restoring-touch", restoring));
        let mut restored = at_choosing(vec![stored("Kao (Kernel)", fork_key())]);
        restored.update(Message::PickAccount(0));
        restored.update(Message::Proved(Ok(())));
        restored.update(Message::ConfirmBundler);
        stages.push(("12-restored", restored));
        let mut restored_nexus = at_choosing(vec![stored("Kao (Nexus)", fork_key())]);
        restored_nexus.update(Message::PickAccount(0));
        restored_nexus.update(Message::Proved(Ok(())));
        restored_nexus.update(Message::ConfirmBundler);
        stages.push(("13-restored-nexus", restored_nexus));

        for (name, s) in &stages {
            let mut ui = iced_test::Simulator::with_size(
                iced::Settings::default(),
                iced::Size::new(900.0, 760.0),
                s.view(),
            );
            let snapshot = ui.snapshot(&iced::Theme::Dark).expect("snapshot");
            snapshot.matches_image(dir.join(name)).expect("write image");
        }
    }
}

#[cfg(test)]
#[path = "connect_security_key_tests/restore_navigation.rs"]
mod restore_navigation;

#[cfg(test)]
#[path = "connect_security_key_tests/restore_candidates.rs"]
mod restore_candidates;

#[cfg(test)]
#[path = "connect_security_key_tests/restore_proof_view.rs"]
mod restore_proof_view;

#[cfg(test)]
#[path = "connect_security_key_tests/restore_listing_flow.rs"]
mod restore_listing_flow;

#[cfg(test)]
#[path = "connect_security_key_tests/restore_form_view.rs"]
mod restore_form_view;

#[cfg(test)]
#[path = "connect_security_key_tests/restore_done_view.rs"]
mod restore_done_view;

#[cfg(test)]
#[path = "connect_security_key_tests/restore_pick_flow.rs"]
mod restore_pick_flow;

#[cfg(test)]
#[path = "connect_security_key_tests/restore_choose_view.rs"]
mod restore_choose_view;
