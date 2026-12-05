//! Kao Wallet dashboard — the main screen shown after unlock.
//!
//! Layout: a wide sidebar (brand mark · account card · Portfolio/Apps/
//! Activity/Settings nav rows · network-privacy footer), a slim header
//! (account title · Helios badge · mood kaomoji), and one of the content
//! panes. Send and Receive are modal overlays rendered via `stack`.

use std::mem;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256, Bytes, TxHash, U256};
use iced::border::Radius;
use iced::widget::operation::focus as focus_widget;
use iced::widget::{Space, column, container, row, stack, text};
use iced::{Alignment, Background, Border, Element, Length, Padding, Subscription, Task};
use tracing::{debug, error, info, warn};

mod account_dropdown;
mod accounts_settings;
mod activity;
mod appearance;
mod approvals_app;
mod apps;
mod bundler_settings;
mod connection_history_settings;
mod contacts_settings;
mod function_panel;
mod header;
mod home;
mod modal_chrome;
mod names_app;
mod nav;
mod pool_app;
mod receive;
mod safe_tx_detail;
mod safes_settings;
mod send;
mod settings_root;
mod sidebar;
mod sign_review;
mod signed_messages_settings;
mod sim_view;
mod swap;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests_iced;
/// For the App's tests, which drive Settings → Connection history from outside.
#[cfg(test)]
pub(crate) use connection_history_settings::Message as ConnectionHistoryMessage;
mod tx_builder;
mod tx_details;
mod wc_app;
mod wc_flow;
mod wc_sign;

pub use pool_app::IDENTITY_STILL_UNREAD as POOL_IDENTITY_STILL_UNREAD;
pub use pool_app::IDENTITY_UNREAD as POOL_IDENTITY_UNREAD;
#[cfg(test)]
pub use wc_flow::WcMsg;
pub use wc_flow::handle_orphan_message;

use account_dropdown::AccountDropdown;
use accounts_settings::AccountsPane;
use apps::AppsPane;
use connection_history_settings::ConnectionsPane;
use contacts_settings::ContactsPane;
use receive::ReceivePane;
use safe_tx_detail::SafeTxDetailPane;
use safes_settings::SafesPane;
use send::SafeSendRequest;
use send::SendPane;
use signed_messages_settings::SignedMessagesPane;
use swap::SwapPane;
use tx_details::TxDetailsPane;

/// User mood emoji shown in the header and balance hero. Currently constant;
/// future iterations might derive it from portfolio P&L or recent activity.
pub(super) const MOOD: &str = "(´｡• ᵕ •｡`)";

/// How many transactions to ask the indexer for. Generous enough that the
/// Activity scroll view is rarely empty after a single round-trip, small
/// enough that providers without server-side paging stay responsive.
const HISTORY_LIMIT: usize = 50;

/// How many of the address's CoW orders the Apps "Fetch" action pulls per
/// chain (newest first). CoW caps a page at 1000; 100 covers essentially any
/// real user's history in one round trip without rendering a huge list. Repeat
/// fetches dedup by UID, so this is a per-fetch page size, not a hard ceiling
/// on what can accumulate.
const ACCOUNT_ORDERS_LIMIT: u16 = 100;

/// How long after a copy we wait before nuking the clipboard. Doubles as
/// the lifetime of the bottom-right "autoclear in N…" chip — the chip's
/// progress bar fills this whole duration.
const CLIPBOARD_CLEAR_SECS: u64 = 10;

/// Next tag for an async reply's staleness guard — `SignReviewPrepared`'s
/// `seq`, the clipboard auto-clear generation, and every app pane's `*_seq`.
///
/// Process-wide rather than per-screen: the dashboard is rebuilt on every
/// account switch (and on return from add-account), but a task the old screen
/// spawned still lands on the new one. Per-screen counters restarted at 0, so
/// the old screen's reply for seq 1 matched the new screen's own seq 1 and was
/// applied to an unrelated request (the previous account's Send quote appended
/// to the review now open). Never returns 0, so a guard still at its initial 0
/// matches nothing.
fn next_task_seq() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

use modal_chrome::ModalChrome;
pub use nav::Nav;

use crate::chain::{Chain, PerChain};
use crate::cow::{
    self,
    composer::SwapDraft,
    history::CowHistory,
    tracked::{OrderStatus, TrackedOrder},
};
use crate::indexer::IndexedTx;
use crate::names::manage::{NameStatus, Registry, SearchHit};
use crate::names::registrar::{Namespace, RegisterPlan};
use crate::net::{BalanceFetcher, VerificationStatus};
use crate::portfolio::{DiscoveredToken, LiveToken, PortfolioCache};
use crate::settings::{self, IndexerProvider};
use crate::sign::context::{SafeNeed, SignerContext};
use crate::ui::kao_theme::with_alpha;
use crate::ui::kao_theme::{KaoTheme, ThemeKind};
use crate::ui::kao_widgets::{bold, copy_toast_progress, fill_style, mark_copied, mono};
use crate::ui::network_setup::{self, NetworkSetupScreen, WizardMode};
use crate::wallet::sim::SimulationResult;
use crate::wallet::tx::SendPlan;
use crate::wallet::{
    AccountDescriptor, Contact, ContactsBook, KaoSigner, SafeDescriptor, SignerHandoff,
    account_address, ensure_connected, handoff_with, short_address,
};

// ── colored_address copy-toast kicks ──────────────────────────────────────────
// Each screen that renders a `colored_address` implements `CopyKick` so a
// click-to-copy publishes a no-op message that wakes this screen's update loop
// and starts the bottom-right "Copied!" toast animation (see
// `kao_widgets::CopyKick` — a click changes no app state, so nothing would
// otherwise re-evaluate the toast's tick subscription). The dashboard panes
// return their `AddressCopied` variant (ignored in `update`); the standalone
// Safe-onboarding screen shows no toast and keeps the `None` default.
use crate::ui::kao_widgets::CopyKick;

impl CopyKick for send::Message {
    fn copy_kick() -> Option<Self> {
        Some(send::Message::AddressCopied)
    }
}
impl CopyKick for tx_details::Message {
    fn copy_kick() -> Option<Self> {
        Some(tx_details::Message::AddressCopied)
    }
}
impl CopyKick for sign_review::Message {
    fn copy_kick() -> Option<Self> {
        Some(sign_review::Message::AddressCopied)
    }
}
impl CopyKick for names_app::Message {
    fn copy_kick() -> Option<Self> {
        Some(names_app::Message::AddressCopied)
    }
}
impl CopyKick for contacts_settings::Message {
    fn copy_kick() -> Option<Self> {
        Some(contacts_settings::Message::AddressCopied)
    }
}
impl CopyKick for safes_settings::Message {
    fn copy_kick() -> Option<Self> {
        Some(safes_settings::Message::AddressCopied)
    }
}
impl CopyKick for signed_messages_settings::Message {
    fn copy_kick() -> Option<Self> {
        Some(signed_messages_settings::Message::AddressCopied)
    }
}
impl CopyKick for accounts_settings::Message {
    fn copy_kick() -> Option<Self> {
        Some(accounts_settings::Message::AddressCopied)
    }
}
impl CopyKick for safe_tx_detail::Message {
    fn copy_kick() -> Option<Self> {
        Some(safe_tx_detail::Message::AddressCopied)
    }
}
impl CopyKick for receive::Message {
    fn copy_kick() -> Option<Self> {
        Some(receive::Message::AddressCopied)
    }
}
impl CopyKick for crate::ui::safe_onboarding::Message {}

// ── Messages ────────────────────────────────────────────────────────────────

/// Which swap surface a CoW task's result routes back to: the blocking modal
/// (surface 1) or the persistent Apps pane (surface 2).
#[derive(Debug, Clone, Copy)]
pub enum CowHost {
    Modal,
    Apps,
}

/// The on-success payload every in-app signing task resolves to — the unified
/// result carried by [`Message::Signed`]. Heterogeneous per flow, but every flow
/// lands in exactly one of these shapes: a broadcast/mined transaction, a placed
/// CoW order, nothing (a propose-to-service / off-chain-cancel that produces no
/// artifact the coordinator needs), or — for WalletConnect, which answers the
/// dapp with it — a signature or a proposed Safe transaction's hash.
#[derive(Debug, Clone)]
pub enum SignOutcome {
    /// A broadcast (and, for names, mined) transaction hash — EOA/Safe sends,
    /// every name write.
    Tx(TxHash),
    /// A placed CoW order.
    Order(Box<TrackedOrder>),
    /// No artifact — a Safe propose-to-service, or an off-chain order cancel.
    Unit,
    /// A 65-byte EOA signature or a Safe's packed EIP-1271 owner blob
    /// (WalletConnect messages).
    Signature(Bytes),
    /// A Safe transaction proposed to the Transaction Service — its safeTxHash.
    SafeProposed(B256),
}

impl SignOutcome {
    /// Extract the transaction hash from a `Tx` outcome. The producer/handler
    /// pairing guarantees a tx-shaped flow (Send / Safe / names) always yields
    /// `Tx`; a mismatch can only be an internal wiring bug, surfaced as an error
    /// (never a panic — this runs on the fund-safety result path).
    fn tx(self) -> Result<TxHash, String> {
        match self {
            SignOutcome::Tx(hash) => Ok(hash),
            _ => Err("internal: expected a transaction outcome".to_string()),
        }
    }

    /// Extract the placed order from an `Order` outcome (see [`Self::tx`]).
    fn order(self) -> Result<Box<TrackedOrder>, String> {
        match self {
            SignOutcome::Order(order) => Ok(order),
            _ => Err("internal: expected an order outcome".to_string()),
        }
    }
}

/// Which in-app signing flow produced a [`Message::Signed`], plus the small bit
/// of flow context the result handler needs but the [`SignOutcome`] doesn't
/// carry (the CoW host surface, a cancelled order's uid, a commit's plan). One
/// tag per flow: the result-side mirror of `sign_review::SignAction`.
#[derive(Debug, Clone)]
pub enum SignTag {
    /// EOA send (overlay kept open until this lands).
    Send,
    /// A security-key smart account's operation, once it is in a block (or
    /// failed on the way there).
    UserOp,
    /// Safe send, direct sign+execute.
    SafeSendExecute,
    /// Safe send, propose to the transaction service.
    SafeSendPropose,
    /// CoW order placement, routed back to `host`.
    Cow { host: CowHost },
    /// CoW off-chain order cancellation for `uid`, reported on `host`.
    CowCancel { host: CowHost, uid: String },
    /// Name registration step 1 (commit) — carries the plan for the reveal step.
    NameCommit { plan: RegisterPlan },
    /// Name registration step 2 (reveal/register) — the pane holds its own label
    /// state, so the result collapses to `Ok(())` / `Err`.
    NameRegister,
    /// Name renewal — the success notice ("Renewed {name}") needs the label.
    NameRenew { name: String },
    /// Set-recipient — the success notice ("Updated {name}'s recipient") needs it.
    NameSetRecipient { name: String },
    /// Transaction Builder Safe batch — sign the owners' safeTxHash and
    /// broadcast the MultiSend `execTransaction`.
    TxBuilderExecute,
    /// Transaction Builder Safe batch — one owner signs and the batch is queued
    /// on the Transaction Service for the remaining co-signers.
    TxBuilderPropose,
    /// Transaction Builder EOA single call — broadcast an ordinary tx.
    TxBuilderEoa,
    /// A WalletConnect request; the result is answered to the dapp by
    /// `wc_on_signed` (or, off-screen, `handle_orphan_message`).
    WalletConnect {
        key: crate::walletconnect::WcKey,
        kind: WcSignKind,
    },
}

/// Which WalletConnect signing flow produced a [`SignTag::WalletConnect`]
/// result — decides how its [`SignOutcome`] is answered to the dapp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WcSignKind {
    Personal,
    Typed,
    EoaTx,
    /// A security-key smart account's operation, answered with the hash of the transaction
    /// that included it.
    UserOp,
    SafeExecute,
    SafePropose,
    SafeMessage,
}

#[derive(Debug, Clone)]
pub enum Message {
    /// Side-effect ack from the Mainnet Helios verification refresh.
    /// The handler just samples `network.last_status(Mainnet)` to drive
    /// the header badge — no per-address state changes here, so a stale
    /// fetch landing after an account switch is harmless.
    VerificationRefreshed,
    /// The App refreshed the wallet's Safes (typically on
    /// app-open). Carries the new full safes vec — the dashboard
    /// replaces its stale clone wholesale so the account dropdown
    /// stops rendering old labels / owner sets / watch-vs-signer
    /// classifications. Sent at most once per unlock.
    SafesUpdated(Vec<SafeDescriptor>),
    /// The App removed an account other than the one this dashboard signs
    /// with, and updates the dashboard in place instead of rebuilding it —
    /// a rebuild would drop a connected Ledger/Trezor to its placeholder
    /// and reset the pane the user is on. Every later account shifted down
    /// one position, so the full account list, the Safes (whose signer
    /// links were remapped with it) and the active account's new position
    /// arrive together and replace the mirrors in one step.
    AccountsUpdated {
        accounts: Vec<AccountDescriptor>,
        safes: Vec<SafeDescriptor>,
        active_index: usize,
    },
    /// Per-chain portfolio result. The dashboard issues one fetch per
    /// configured chain in parallel and merges by `chain` as each lands,
    /// so a slow Optimism RPC never blocks the Mainnet rows from
    /// rendering. `address` is checked on arrival so a late response
    /// can't pollute the wrong account's portfolio (or its cache slot).
    PortfolioFetched {
        address: Address,
        /// The network the rows were fetched from — a built-in chain or a
        /// user-defined custom network. Keys the cache slot and gates the
        /// merge so a custom network's rows land in their own slot.
        network: crate::chain::NetworkId,
        result: Result<Vec<LiveToken>, String>,
    },
    /// Result of a per-chain history fetch. `address` is the address it
    /// was issued against (dropped on mismatch); `chain` is the network
    /// it was fetched from. Each configured chain emits its own message
    /// so a slow L2 RPC can't stall Mainnet rows from rendering.
    HistoryFetched {
        address: Address,
        chain: crate::chain::Chain,
        result: Result<Vec<IndexedTx>, String>,
    },
    /// User clicked the "couldn't load activity" retry button.
    RetryHistory,
    /// Result of fetching the active Safe's pending multisig queue from
    /// the Safe Transaction Service. `safe` is the Safe address the fetch
    /// was issued against — dropped on arrival if the user has switched
    /// identity since (same staleness guard as `PortfolioFetched`). `seq`
    /// names the read: only the one in flight (`safe_pending_reading`) is
    /// applied.
    SafePendingFetched {
        safe: Address,
        chain: crate::chain::Chain,
        seq: u64,
        result: Result<Vec<crate::safe::service::PendingSafeTx>, String>,
    },
    SelectNav(Nav),
    SelectTheme(ThemeKind),
    OpenSend,
    OpenReceive,
    OpenSwap,
    OpenAccountDropdown,
    /// User clicked the sidebar's "Reconnect" button for a hardware account
    /// whose device isn't connected. Escalates to the App to push the
    /// matching connect screen (no Send modal afterwards).
    ReconnectHardware,
    /// User clicked the refresh button next to the assets list.
    /// Re-issues the portfolio fetch (and verification refresh) for
    /// the current identity. Tokens stay visible during the refresh;
    /// only the indicator on the button reflects the in-flight state.
    RefreshPortfolio,
    /// User clicked the sidebar's "Refresh checkpoint" button, shown when
    /// Helios can't verify (a stale weak-subjectivity checkpoint is a common
    /// cause). Fetches a fresh community checkpoint through the configured
    /// proxy; the badge flips to "Connecting…" while it runs.
    RefreshCheckpoint,
    /// Result of the sidebar checkpoint refresh. On success the new root is
    /// persisted as the checkpoint override and the network client is
    /// invalidated so Helios rebuilds against it; on failure the badge is
    /// re-probed to reflect reality.
    CheckpointRefreshed(Result<B256, String>),
    /// User clicked an activity row. The argument is the index into
    /// `self.history` at the moment of the click; bounds-checked when
    /// handling because the history can refresh between view and event.
    OpenTxDetails(usize),
    AccountDropdown(account_dropdown::Message),
    Receive(receive::Message),
    Send(send::Message),
    Swap(swap::Message),
    TxDetails(tx_details::Message),
    Tick,
    OpenNetworksSettings,
    NetworkWizard(network_setup::Message),
    OpenSafesSettings,
    SafesSettings(safes_settings::Message),
    /// Open Settings → Accounts — from the Settings root or the account
    /// dropdown's "Manage accounts".
    OpenAccountsSettings,
    AccountsSettings(accounts_settings::Message),
    OpenAppearanceSettings,
    CloseAppearanceSettings,
    /// Open Settings → Bundler (from the Settings root).
    OpenBundlerSettings,
    BundlerSettings(bundler_settings::Message),
    OpenContactsSettings,
    /// Open Settings → Signed messages (from the Settings root).
    OpenSignedMessagesSettings,
    /// Child messages of Settings → Signed messages: record ids, never what was signed.
    SignedMessagesSettings(signed_messages_settings::Message),
    /// Open Settings → Connection history — from the Settings root, or the WalletConnect pane's
    /// "See all in Settings ›".
    OpenConnectionHistorySettings,
    ConnectionHistorySettings(connection_history_settings::Message),
    /// Open the Contacts pane in Add mode pre-filled with the given
    /// address (and optional ENS string when known). Wired from the Send
    /// pane's "Save as contact" CTA so users go straight from a fresh
    /// recipient to a contact draft.
    OpenContactsPaneWith {
        address: Address,
        ens: Option<String>,
    },
    Contacts(contacts_settings::Message),
    /// Unified result of every in-app signing task — EOA/Safe sends, CoW
    /// place/cancel, and name writes all resolve here. `tag` names the flow (+ the
    /// little context the outcome doesn't carry), `signer` is `Some` for the
    /// parked-EOA flows that must reclaim it (`None` for Safe, whose owner signers
    /// are built inside the task), and `result` is the flow's [`SignOutcome`] or a
    /// friendly error. Replaced the per-flow `*BroadcastReturn` / `CowPlaced` /
    /// `CowCancel` / `Name*` fan-out. (Privacy-Pools keeps its own `PoolSubmitted`
    /// — its `Option<String>` payload + no-signature relayed path don't fit here.)
    Signed {
        tag: SignTag,
        signer: Option<SignerHandoff>,
        result: Result<SignOutcome, String>,
    },
    /// User tapped a pending Safe queue row. Index into `safe_pending`
    /// at click time; bounds-checked on handling.
    OpenSafeTxDetails(usize),
    /// Child messages from the Safe-tx detail modal.
    SafeTxDetail(safe_tx_detail::Message),
    /// Full detail (owners + signatures) for the open queued tx landed.
    SafeTxDetailLoaded(Result<crate::safe::service::SafeTxDetail, String>),
    /// Inner-call preflight for the open queued tx landed. Tagged with
    /// the safeTxHash it was simulated for — the staleness guard (the
    /// analogue of safe_send's seq): dropped unless the detail modal is
    /// still showing that exact tx.
    SafeTxInnerSimLoaded {
        safe_tx_hash: B256,
        result: SimulationResult,
    },
    /// Execute-time (`execTransaction`) preflight for the open queued
    /// tx landed. Same safeTxHash staleness guard as the inner sim.
    SafeTxExecSimLoaded {
        safe_tx_hash: B256,
        result: SimulationResult,
    },
    /// A confirm / execute / reject action finished. `Ok` carries a short
    /// success label for the modal's notice line.
    SafeTxActionDone(Result<String, String>),
    /// Header pencil clicked — switch the title slot to an editable text
    /// input pre-filled with the active identity's own name: the active
    /// Safe's in Safe mode, otherwise the active account's.
    BeginRenameAccount,
    /// Each keystroke while the rename input is open.
    RenameInput(String),
    /// User pressed Enter (or clicked ✓) — commit the draft to the account
    /// or Safe it was opened for.
    CommitRename,
    /// User pressed Escape (or clicked ✗) — discard the draft.
    CancelRename,
    /// Result of the dashboard's startup reverse-ENS lookup. Carries the
    /// address it was issued against so a quick account switch can't apply
    /// a name to the wrong account.
    EnsAutoNameResolved {
        address: Address,
        result: Result<Option<String>, String>,
    },
    /// Side-effect ack from a clipboard write. No-op handler.
    ClipboardWritten,
    /// Auto-clear timer fired. Carries the generation it was armed
    /// against; if a fresher copy bumped the counter, this dispatches
    /// nothing and returns. Otherwise it kicks the ownership-check
    /// `clipboard::read` so we don't clobber unrelated content the user
    /// copied after the wallet's copy.
    ClipboardClearArmed {
        generation: u64,
    },
    /// Result of the ownership check. Clears the system clipboard only
    /// when its current contents still match what the wallet wrote
    /// (guards against the user copying a phone number five seconds
    /// later and having it nuked at second ten).
    ClipboardClearProbe {
        generation: u64,
        /// Live system clipboard contents — redacted because the user may
        /// have copied anything (including a secret from another app)
        /// since the wallet's write.
        actual: Option<crate::trace::SecretInput>,
    },
    /// Child messages from the Apps (swap workspace) pane.
    Apps(apps::Message),
    /// User interacted with the clear-signing review overlay (confirm/cancel/esc).
    SignReview(sign_review::Message),
    /// A sign-review prepare task finished building its review steps (decoded
    /// raw-tx legs, or Safe `execTransaction` / EIP-1271 steps). `seq` round-trips
    /// so a result for a review the user cancelled or replaced is dropped. `Err`
    /// carries a build/decode failure to surface to the user.
    /// A smart account's operation was signed and the bundler took it. Carries
    /// the bundler so the wait for its receipt asks the same one.
    UserOpSubmitted {
        hash: B256,
        bundler: Box<crate::aa::bundler::Bundler>,
    },
    SignReviewPrepared {
        seq: u64,
        steps: Result<Vec<sign_review::SignStep>, String>,
    },
    /// Transaction Builder: a contract's runtime bytecode was fetched (or the
    /// fetch failed) so the composer can recover its ABI — the code of the
    /// implementation when the address turned out to be a proxy. `seq`
    /// round-trips to drop a stale answer after the user typed a different
    /// address.
    TxBuilderResolved {
        seq: u64,
        result: Result<tx_builder::ResolvedCode, String>,
    },
    /// Transaction Builder: Sourcify / Etherscan ABI lookup finished.
    TxBuilderVerifiedAbi {
        seq: u64,
        result: Result<Option<crate::txbuilder::explorer::VerifiedAbi>, String>,
    },
    /// Transaction Builder: a Read-tab `eth_call` returned `(bytes, verified)`.
    TxBuilderRead {
        seq: u64,
        result: Result<(Bytes, bool), String>,
    },
    /// Transaction Builder: a batch simulation finished. `seq` retires a run
    /// the user has since superseded by editing the queue, switching network,
    /// or switching account — its verdict drives the review's confirm button,
    /// so applying a stale one is not cosmetic.
    TxBuilderSimulated {
        seq: u64,
        result: Result<crate::wallet::sim::BatchSimResult, String>,
    },
    /// Transaction Builder: the receipt for a broadcast batch. `Ok` means mined
    /// with `status == 1` — the only thing that clears the composer.
    TxBuilderMined {
        hash: TxHash,
        fate: tx_builder::BatchFate,
    },
    /// Whether anything is deployed at `address`. `address` and `net` ride along
    /// so the pane can drop a reply for a field the user has since retyped, or
    /// for a chain it has since left — "nothing is deployed here" is a fact
    /// about a specific address on a specific chain, and applying it to either
    /// one changing is how a stale verdict becomes a spent transaction.
    TxBuilderCodeProbed {
        seq: u64,
        net: crate::chain::NetworkId,
        address: Address,
        result: Result<bool, String>,
    },
    /// Whether the acting EOA currently carries an EIP-7702 designator.
    /// `seq` drops a reply for an identity the pane has since left.
    TxBuilderDelegationProbed {
        seq: u64,
        result: Result<Option<Address>, String>,
    },
    /// A Transaction Builder address field's name resolved. `slot` says which
    /// field asked and `name` which name was looked up; the pane matches both
    /// against what that slot is still waiting for, so an answer the user has
    /// typed past is dropped rather than applied to the box that replaced it.
    TxBuilderNameResolved {
        seq: u64,
        slot: tx_builder::NameSlot,
        name: String,
        result: Result<Option<(Address, crate::names::Registry)>, String>,
    },
    /// Approvals app: the chain head its log scan walks down from.
    ApprovalsHead {
        seq: u64,
        result: Result<u64, String>,
    },
    /// Approvals app: one `[from, to]` log window's candidates. The bounds
    /// round-trip so the pane can record exactly which blocks were searched.
    ApprovalsLogs {
        seq: u64,
        from: u64,
        to: u64,
        result: Result<Vec<crate::approvals::Candidate>, String>,
    },
    /// Approvals app: every candidate read back through Helios.
    ApprovalsVerified {
        seq: u64,
        result: Result<crate::approvals::Verified, String>,
    },
    /// Names app: reverse-lookup discovery finished. `owner` is the account the
    /// scan was spawned for — the handler drops it if the active account changed.
    NameReverseScanned {
        owner: Address,
        result: Result<Vec<NameStatus>, String>,
    },
    /// Names app: a manually-added name's verified status.
    NameStatusLoaded {
        owner: Address,
        result: Result<NameStatus, String>,
    },
    /// Names app: cross-namespace availability + price search finished. `seq`
    /// round-trips so the pane can drop a reply the user has since superseded.
    NameSearched {
        owner: Address,
        seq: u64,
        result: Result<Vec<SearchHit>, String>,
    },
    /// Names app: an ENS re-quote (after a duration change) finished. `label`
    /// and `years` round-trip so the pane can drop a result the user has since
    /// superseded, even when a different name shares the same term.
    NameQuoted {
        owner: Address,
        label: String,
        years: u32,
        result: Result<crate::names::manage::RegisterQuote, String>,
    },
    /// A CoW quote returned (or errored). Routed back to the host's composer
    /// along with the request sequence so a stale result cannot be applied.
    CowQuote {
        host: CowHost,
        seq: u64,
        result: Result<crate::cow::api::QuoteResponse, String>,
    },
    /// A tracked order's status poll returned. Errors (incl. indexer-lag 404s)
    /// are ignored so a transient miss never flips an order to a wrong state.
    CowStatus {
        uid: String,
        result: Result<crate::cow::api::OrderStatusResponse, String>,
    },
    /// Pool discovery finished for `chain` (API list verified via Helios). Shown
    /// immediately; per-pool account state then syncs in the background.
    PoolsDiscovered {
        chain: crate::chain::Chain,
        result: Result<Vec<crate::pool::PoolInfo>, String>,
    },
    /// One pool's account state finished syncing (errors are ignored so the pool
    /// still shows, just without balances). Carries the refreshed note cache to
    /// persist, and `chain` so it can be keyed/stored per network.
    PoolSynced {
        pool: Address,
        chain: crate::chain::Chain,
        result: PoolSyncResult,
    },
    /// A relayer fee quote for a withdrawal returned.
    PoolQuoted {
        result: Result<crate::pool::relayer::QuoteResponse, String>,
    },
    /// Forward name resolution for the Privacy Pools withdrawal target finished
    /// (`.eth` / `.gwei` / `.wei` / `label@namespace`, or a picked contact's pinned name).
    /// `seq` drops stale lookups; `name` disambiguates when the input changed.
    PoolTargetResolved {
        seq: u64,
        name: String,
        result: Result<Option<Address>, String>,
    },
    /// ASP approval status for a pool's accounts (opt-in feed) finished: the
    /// subset of the account labels that are in the approved Association Set.
    /// Drives the per-account "approved / pending review" badges.
    PoolApproval {
        pool: Address,
        result: Result<std::collections::HashSet<[u8; 32]>, String>,
    },
    /// A pool tx (deposit / self-relay withdraw / ragequit) or a relayed
    /// withdrawal finished. On success carries an optional tx hash. `signer` is
    /// `Some` for EOA paths (parked, needs reclaim), `None` for the relayed path
    /// (the relayer submits, the user signs nothing). `kind` labels the success
    /// screen (all three ops share this one result message).
    PoolSubmitted {
        result: Result<Option<String>, String>,
        signer: Option<SignerHandoff>,
        kind: pool_app::PoolTxKind,
    },
    /// A ragequit commitment proof + calldata finished building; on success the
    /// coordinator opens the clear-sign review for the `Pool.ragequit` tx.
    PoolRagequitReady {
        result: Result<sign_review::PoolSign, String>,
    },
    /// A broadcast pool deposit finished mining — re-sync so its new pool
    /// account + anonymity set appear. The immediate re-sync `set_submitted`
    /// fires runs before the deposit is on-chain, so this second pass (gated on
    /// the receipt) is what actually reflects it, without a manual refresh.
    /// `pool` is the deposited pool (if known), so its "depositing…" card
    /// animation is cleared exactly when its confirmation lands.
    PoolResync {
        chain: crate::chain::Chain,
        pool: Option<Address>,
    },
    /// Poll tick: refresh every non-terminal tracked order. Only fires while at
    /// least one such order exists (see `subscription`).
    CowPollTick,
    /// Result of the Apps "Fetch" action: the address's CoW order history for
    /// `chain`, already mapped to `TrackedOrder`s. Upserted into
    /// `tracked_orders` (dedup by UID) so orders from past sessions appear and
    /// known orders pick up fresh status. `address` guards against an account
    /// switch landing the fetch on the wrong identity.
    CowAccountOrders {
        address: Address,
        chain: crate::chain::Chain,
        result: Result<Vec<TrackedOrder>, String>,
    },
    /// Targeted balance refresh after a swap filled. Carries the two assets
    /// the order touched (the "slots": native ETH as `None`, each ERC-20 leg
    /// as `Some(addr)`) so the handler replaces *only* those rows instead of
    /// the whole network — a drained sell token disappears, a freshly-bought
    /// token appears, every other row is left alone. `address`/`network` gate
    /// the merge the same way `PortfolioFetched` does.
    SwapTokensRefetched {
        address: Address,
        network: crate::chain::NetworkId,
        slots: Vec<Option<Address>>,
        result: Result<Vec<LiveToken>, String>,
    },
    /// WalletConnect stream items (synthetic toasts included) and runtime-start
    /// results. Debug is shape-only by type.
    Wc(wc_flow::WcMsg),
}

/// One pool's sync result ([`Message::PoolSynced`]): the synced state plus the refreshed note
/// cache, or the error. Its `Debug` is shape-only BY TYPE: the state and the notes embed each
/// recovered note's (nullifier, secret) spending keys, which the SDK types Debug-print, and both
/// the App and the dashboard trace whole messages — the App's trace runs before any dashboard arm
/// could redact.
#[derive(Clone)]
pub struct PoolSyncResult(
    pub Result<(crate::pool::sync::PoolState, crate::pool::sync::CachedNotes), String>,
);

impl std::fmt::Debug for PoolSyncResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Ok((state, _)) => write!(f, "Ok({} accounts)", state.accounts.len()),
            Err(_) => f.write_str("Err(..)"),
        }
    }
}

/// Outcomes bubbled up to the parent app.
#[derive(Debug, Clone)]
pub enum Outcome {
    Switch(usize),
    Add,
    /// User edited the active account's display name. Carries the new
    /// value (or `None` to clear back to the indexed default).
    RenameActive(Option<String>),
    /// User saved a new/edited contacts list. The App writes the vec
    /// into the shared in-memory book and dispatches a disk save.
    SaveContacts(Vec<Contact>),
    /// User asked to reconnect a hardware account whose signer is the
    /// view-only placeholder (the device wasn't connected at unlock). The
    /// App pushes the matching reconnect screen and, on success, re-enters
    /// the dashboard with the live signer. `open_send` is set when the
    /// reconnect was triggered by clicking Send (so the Send modal is
    /// re-opened afterwards); the sidebar's Reconnect button leaves it
    /// false, landing the user back on the dashboard with nothing popped.
    NeedsHardwareReconnect {
        open_send: bool,
    },
    /// User changed a Safe's transaction-service mirror in Settings →
    /// Safes. The App writes it into the Safe keyed `(address,
    /// chain_id)`, persists, and pushes the updated list back via
    /// `Message::SafesUpdated`.
    SetSafeServiceUrl {
        address: [u8; 20],
        chain_id: u64,
        url: Option<String>,
    },
    /// User renamed a Safe — from the header in Safe mode or in Settings →
    /// Safes. Applies to every chain `address` is saved on; `None` clears
    /// back to the "Safe N" default. The dashboard has already mirrored
    /// it; the App persists and pushes the list back via `SafesUpdated`.
    RenameSafe {
        address: [u8; 20],
        name: Option<String>,
    },
    /// User confirmed removing the Safe keyed `(address, chain_id)` in
    /// Settings → Safes (that chain only). The App drops it, persists, and
    /// pushes the list back via `SafesUpdated`, which leaves Safe mode if
    /// it was the active one. Never emitted for the active Safe while a
    /// signature is in flight.
    RemoveSafe {
        address: [u8; 20],
        chain_id: u64,
    },
    /// User renamed an account in Settings → Accounts — any account, not
    /// just the active one. `index` is where the dashboard's list had it and
    /// `address` which account that was; the App re-checks the pair against
    /// its own list before renaming. The dashboard has already mirrored it.
    RenameAccount {
        index: usize,
        address: Address,
        name: Option<String>,
    },
    /// User confirmed removing an account in Settings → Accounts (never the
    /// last one). The App re-checks that `index` still holds `address`,
    /// removes it, persists, and either rebuilds the dashboard (it was the
    /// active account) or pushes `AccountsUpdated`. Never emitted while a
    /// signature is in flight.
    RemoveAccount {
        index: usize,
        address: Address,
    },
    /// Generate a fresh 24-word Privacy Pools mnemonic, persist it under the
    /// wallet passphrase, derive the account, and push it back via
    /// `WalletScreen::set_pp_account` + `show_pool_backup`. Needs the App's
    /// held passphrase, which the dashboard doesn't have.
    PoolCreateIdentity,
    /// The pool-seed load failed this session; the user asked to load it again.
    PoolRetryIdentity,
    /// Persist + adopt a restored Privacy Pools mnemonic.
    PoolRestoreIdentity(secrecy::SecretString),
    /// Re-load the pool seed and hand its phrase to the backup view.
    PoolRevealBackup,
    /// The user confirmed "Reset saved history and connections" (offered while the vault couldn't
    /// read the wallet file's saved state): the App runs `wallet::reset_sealed` with the held
    /// passphrase off the UI thread and hands the vault the fresh key it mints.
    ResetSealedHistory,
    /// A neutral toast for App (`Message::Notice`).
    Notice(String),
}

impl Outcome {
    /// The screen is about to be replaced (App drops `cmd` for these) — the WC
    /// pump must not open a review.
    pub fn leaves_dashboard(&self) -> bool {
        matches!(
            self,
            Outcome::Switch(_) | Outcome::Add | Outcome::NeedsHardwareReconnect { .. }
        )
    }

    /// Variant name for the GUI state trace — never the payload, which can
    /// carry a restored pool mnemonic.
    fn name(&self) -> &'static str {
        match self {
            Outcome::Switch(_) => "Switch",
            Outcome::Add => "Add",
            Outcome::RenameActive(_) => "RenameActive",
            Outcome::SaveContacts(_) => "SaveContacts",
            Outcome::NeedsHardwareReconnect { .. } => "NeedsHardwareReconnect",
            Outcome::SetSafeServiceUrl { .. } => "SetSafeServiceUrl",
            Outcome::RenameSafe { .. } => "RenameSafe",
            Outcome::RemoveSafe { .. } => "RemoveSafe",
            Outcome::RenameAccount { .. } => "RenameAccount",
            Outcome::RemoveAccount { .. } => "RemoveAccount",
            Outcome::PoolCreateIdentity => "PoolCreateIdentity",
            Outcome::PoolRetryIdentity => "PoolRetryIdentity",
            Outcome::PoolRestoreIdentity(_) => "PoolRestoreIdentity",
            Outcome::PoolRevealBackup => "PoolRevealBackup",
            Outcome::ResetSealedHistory => "ResetSealedHistory",
            Outcome::Notice(_) => "Notice",
        }
    }
}

/// Connection state of the active account's hardware device, surfaced as a
/// status card at the bottom of the sidebar. `None` for software / view-only
/// accounts, which have no device to connect — the card is only meaningful
/// for Ledger / Trezor accounts. `connected` is false while the live signer
/// is the view-only placeholder (device not opened since unlock), which is
/// also what hides the Apps and Swap surfaces.
#[derive(Debug, Clone, Copy)]
pub enum HardwareStatus {
    Ledger { connected: bool },
    Trezor { connected: bool },
}

// ── State ───────────────────────────────────────────────────────────────────

#[derive(Debug)]
enum Modal {
    None,
    // Boxed: the unified SendPane carries EoaState/SafeState + SimulationResult
    // inline, which would otherwise dominate the enum's size
    // (clippy::large_enum_variant).
    Send(Box<SendPane>),
    Receive(ReceivePane),
    Swap(SwapPane),
    AccountDropdown(AccountDropdown),
    TxDetails(TxDetailsPane),
    // Boxed: the pane carries two inline `Option<SimulationResult>`s,
    // which would otherwise dominate the enum's size
    // (clippy::large_enum_variant).
    SafeTxDetail(Box<SafeTxDetailPane>),
}

impl Modal {
    /// Variant name for the GUI state trace.
    fn name(&self) -> &'static str {
        match self {
            Modal::None => "None",
            Modal::Send(_) => "Send",
            Modal::Receive(_) => "Receive",
            Modal::Swap(_) => "Swap",
            Modal::AccountDropdown(_) => "AccountDropdown",
            Modal::TxDetails(_) => "TxDetails",
            Modal::SafeTxDetail(_) => "SafeTxDetail",
        }
    }
}

/// Which settings pane is currently rendered. The Settings nav slot can show
/// either the root list of categories or one of the deeper category screens.
#[derive(Debug)]
enum SettingsPane {
    Root,
    NetworkWizard(NetworkSetupScreen),
    Safes(SafesPane),
    Accounts(AccountsPane),
    Appearance,
    Bundler(bundler_settings::BundlerPane),
    Contacts(ContactsPane),
    SignedMessages(SignedMessagesPane),
    Connections(ConnectionsPane),
}

impl SettingsPane {
    /// Variant name for the GUI state trace.
    fn name(&self) -> &'static str {
        match self {
            SettingsPane::Root => "Root",
            SettingsPane::NetworkWizard(_) => "NetworkWizard",
            SettingsPane::Safes(_) => "Safes",
            SettingsPane::Accounts(_) => "Accounts",
            SettingsPane::Appearance => "Appearance",
            SettingsPane::Bundler(_) => "Bundler",
            SettingsPane::Contacts(_) => "Contacts",
            SettingsPane::SignedMessages(_) => "SignedMessages",
            SettingsPane::Connections(_) => "Connections",
        }
    }
}

/// Variant name for the GUI state trace (`Nav` is defined in `nav.rs`; the
/// helper lives here with the other trace name helpers).
fn nav_name(nav: Nav) -> &'static str {
    match nav {
        Nav::Home => "Home",
        Nav::Apps => "Apps",
        Nav::Activity => "Activity",
        Nav::Settings => "Settings",
    }
}

/// What an open header rename edits, pinned when the pencil is clicked so
/// a commit can never land on a different identity than the one the input
/// was opened for (e.g. the EOA behind a Safe the user switched to).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenameTarget {
    /// `accounts[index]` — the active account when renaming started.
    Account(usize),
    /// The active Safe, by key. A rename applies to every chain the
    /// address is saved on (`WalletDescriptor::rename_safe`).
    Safe { address: [u8; 20], chain_id: u64 },
}

/// An open header rename: its target and the text typed so far.
#[derive(Debug)]
struct RenameDraft {
    target: RenameTarget,
    text: String,
}

/// The Send draft parked while Settings → Contacts is open from the Send
/// pane's "Save as contact" CTA. Saving or backing out of the contact form
/// restores this draft (and the nav it was opened from) instead of leaving
/// the user stranded in Settings.
#[derive(Debug)]
struct SendContactReturn {
    pane: Box<SendPane>,
    nav: Nav,
}

#[derive(Debug)]
pub struct WalletScreen {
    /// Live signer kept alive for the dashboard's session. Hardware variants
    /// own a USB transport so the device must remain plugged in. The Send
    /// quick action is gated on `signer.can_sign()` to lock view-only
    /// accounts out of broadcasting transactions.
    signer: KaoSigner,
    address: Address,
    /// All accounts in the unlocked wallet, used to render the account
    /// dropdown. `accounts[active_index]` corresponds to `signer`.
    accounts: Vec<AccountDescriptor>,
    /// All Safes onboarded into this wallet. Surfaced in the account
    /// dropdown alongside accounts, both for visibility and so the
    /// `Safe signer` cross-badge can be computed for accounts that are
    /// linked owners. Updated whenever the App pushes a new
    /// `WalletDescriptor` (e.g. after Safe onboarding completes).
    safes: Vec<SafeDescriptor>,
    active_index: usize,
    theme_kind: ThemeKind,
    nav: Nav,
    modal: Modal,
    /// Open/close animation state for the Send/Receive/Swap modal slot. The
    /// account dropdown bypasses chrome (instant open/close).
    chrome: ModalChrome,
    /// Shared Helios-backed RPC client; cloned into each balance fetch task.
    network: Arc<dyn BalanceFetcher>,
    /// Verification state of the most recent Mainnet Helios call. Sampled
    /// from `network.last_status(Mainnet)` after `VerificationRefreshed`
    /// lands; rendered in the header as a small "Verified by Helios /
    /// Unverified RPC" badge.
    verification: VerificationStatus,
    /// True while the sidebar's checkpoint refresh is in flight. Gates the
    /// button (prevents concurrent fetches) and drives its "Refreshing…" label.
    checkpoint_refreshing: bool,
    /// Which Settings sub-screen is currently rendered.
    settings_pane: SettingsPane,
    /// The Send draft replaced by Settings → Contacts when the user came
    /// from the Send pane's "Save as contact" CTA. Restored on save/back.
    send_contact_return: Option<SendContactReturn>,
    /// The vault revision an open history pane (Signed messages, Connection history) was last
    /// seeded at; it reseeds when the vault moves past it (`refresh_history_views`).
    settings_history_rev: Option<u64>,
    /// Live portfolio entries fetched from on-chain balances + CoinGecko.
    portfolio: Vec<LiveToken>,
    /// True while a portfolio fetch is in flight.
    portfolio_loading: bool,
    /// True while a *user-initiated* refresh is in flight. The home
    /// view shows tokens normally and renders a small busy hint on
    /// the refresh button — distinct from `portfolio_loading`, which
    /// is the cold-start path that hides the asset list entirely.
    portfolio_refreshing: bool,
    /// Process-lifetime cache shared with `App` so switching back to a
    /// previously-loaded account renders its tokens immediately while a
    /// fresh fetch refreshes them in the background.
    portfolio_cache: PortfolioCache,
    /// Inline rename draft for the active identity (account or Safe).
    /// `Some` means the header is showing the rename text input; `None`
    /// means it's showing the static name + pencil affordance. Cleared
    /// whenever the identity it targets stops being the one on screen.
    rename_draft: Option<RenameDraft>,
    /// Merged transactions across every configured chain, newest first
    /// (sorted by timestamp). Empty while every chain is still in flight
    /// or when no source returned rows.
    history: Vec<IndexedTx>,
    /// `true` while at least one per-chain history fetch is still in
    /// flight. Cleared when *every* chain has reported back.
    history_loading: bool,
    /// `true` once *any* per-chain history fetch has completed (Ok or
    /// Err) for this dashboard. Drives lazy-load: the first switch to
    /// Activity kicks off the fetch; subsequent switches re-render the
    /// cached rows. Reset to `false` only by building a fresh screen.
    history_loaded: bool,
    /// Per-chain error captured when both the indexer and the on-chain
    /// fallback failed. The activity pane shows the retry affordance
    /// only when the merged feed is empty *and* at least one chain
    /// errored — partial successes still render rows.
    history_errors: PerChain<Option<String>>,
    /// Set of chains we're still waiting on. As each chain lands the
    /// chain is removed; `history_loading` flips to `false` once empty.
    history_pending: Vec<crate::chain::Chain>,
    /// Shared contacts book. Read by the Send picker, the Send review
    /// step, the Activity feed (named counterparties), and the tx
    /// details modal; written by the Contacts settings pane on save.
    /// `Arc<RwLock<…>>` so a contact edit is visible everywhere on the
    /// next view tick without rebuilding the dashboard.
    contacts: Arc<RwLock<ContactsBook>>,
    /// When `Some(idx)`, the dashboard is in **Safe mode**: header,
    /// hero, portfolio, and quick actions key off `safes[idx]`'s
    /// address rather than the EOA `self.address`. The EOA signer
    /// stays alive for Safe-TX execution (it pays gas as the
    /// executor); only what the user *sees* re-keys. Clicking any
    /// account in the dropdown clears this back to `None`.
    active_safe: Option<usize>,
    /// The active Safe's pending multisig queue, fetched from the Safe
    /// Transaction Service and tagged with a lifecycle FSM state. Only
    /// populated in Safe mode; cleared on switch back to an EOA. Empty in
    /// EOA mode and when the active Safe has no queued transactions.
    safe_pending: Vec<crate::safe::service::PendingSafeTx>,
    /// True while the pending-queue fetch for the active Safe is in
    /// flight. Drives a muted "loading" line in the Home pane without
    /// blocking the asset list.
    safe_pending_loading: bool,
    /// The Safe whose pending-queue read is in flight, if any, and that
    /// read's `seq`. Reads go out one at a time (`reload_safe_pending`); an
    /// answer under any other `seq` is from a read since superseded — launched
    /// before the user left the Safe and came back, say — and is dropped.
    safe_pending_reading: Option<(crate::wallet::SafeKey, u64)>,
    /// The queue was asked for again while `safe_pending_reading`'s read was
    /// in flight — after a proposal or an execution it may not show. Its
    /// answer is dropped when it lands and a fresh read goes out instead.
    safe_pending_reread: bool,
    /// Last pending-queue fetch error (service unreachable, decode
    /// failure). Rendered as a muted one-liner; never blocks the rest of
    /// the Home pane.
    safe_pending_error: Option<String>,
    /// Active clipboard auto-clear, set when the user copies anything
    /// from a child modal (Send, TxDetails). Drives the bottom-right
    /// countdown chip and the deferred ownership-checked clear.
    clipboard_clear: Option<ClipboardClearState>,
    /// CoW swap orders placed this session (both surfaces share this list).
    /// In-memory for v1; the poll subscription refreshes non-terminal entries.
    /// Filtered to the active address when rendered in the Apps pane.
    tracked_orders: Vec<TrackedOrder>,
    /// True while the EOA signer is parked for an in-flight CoW order op
    /// (place or cancel). During that window `self.signer` is a view-only
    /// placeholder, which is *not* the same fact as the account being
    /// watch-only — so anything that would otherwise mistake the placeholder
    /// for the real capability ORs this in.
    ///
    /// It used to hold the Apps tab open too, back when that tab was gated on
    /// `can_swap()`. Apps is unconditional now and `swap_available()` never
    /// consults the signer, so neither can observe the placeholder and neither
    /// needs the reprieve. The two consumers that still do are
    /// [`Self::is_signing_busy`] (which gates leaving the dashboard, so the
    /// real signer can't be stranded in the task's handoff) and
    /// [`Self::hardware_status`] (so a mid-signature Ledger doesn't render as
    /// disconnected). Cleared when the op resolves, in the shared
    /// `Message::Signed` tail.
    order_op_in_flight: bool,
    /// The Apps (swap workspace) pane state — its inline swap composer. The
    /// order list it renders comes from `tracked_orders`, not the pane.
    apps: AppsPane,
    /// The clear-signing review gate, when one is open. Every in-app signature
    /// (CoW order/approval/EthFlow/cancel, name commit/register/renew/setAddr)
    /// routes through this overlay so the user reviews the decoded transaction
    /// before the key is touched. `None` means no review is pending.
    sign_review: Option<sign_review::SignReview>,
    /// The Privacy Pools account (dedicated pool mnemonic → master keys),
    /// derived by the App from the encrypted `pp` seed and pushed down here so
    /// the pool app can sync/prove. `None` until an identity exists + is loaded.
    pp_account: Option<privacy_pools::Account>,
    /// True while a Privacy Pools proof runs off-thread behind the proving
    /// screen: a relayed withdrawal (set in `pool_submit`, cleared by its
    /// `PoolSubmitted`) or a ragequit (`pool_ragequit` → `PoolRagequitReady`).
    /// Neither opens an overlay or parks the signer, so without this a dapp
    /// review would auto-open over the proving screen — and a proved ragequit
    /// landing under it could not open its own review.
    pool_proof_in_flight: bool,
    /// Next deposit index implied by deposits **confirmed this session**, keyed
    /// by pool address. Combined with the synced state's index so a second
    /// deposit never reuses one the chain scan hasn't caught up to — the pool
    /// contract rejects a reused precommitment with `PrecommitmentAlreadyUsed`.
    pool_session_deposits: std::collections::HashMap<Address, u64>,
    /// `(pool, index)` of the deposit currently under clear-sign review — set
    /// when the review opens, committed to `pool_session_deposits` only when the
    /// user confirms, so a cancelled review never burns an index.
    pending_pool_deposit: Option<(Address, u64)>,
    /// The pool of a deposit that has been dispatched to broadcast — carried
    /// from `dispatch_pool_sign` to `PoolSubmitted` (whose message doesn't name
    /// the pool) so that exact pool's card can animate until the deposit
    /// confirms. Taken on every `PoolSubmitted`.
    pool_deposit_in_flight: Option<Address>,
    /// Pool address → scope (decimal), populated at discovery. Lets the post-sync
    /// ASP approval fetch (which needs the `X-Pool-Scope` header) find a pool's
    /// scope from the `PoolSynced` message, which only names the pool by address.
    pool_scopes: std::collections::HashMap<Address, String>,
    /// Persisted note cache per `(chain_id, pool)` — the incremental-sync cursor
    /// and this account's recovered logs, loaded on identity set and refreshed
    /// on every sync so a re-open scans only new blocks (not from the deploy block).
    pool_note_cache: std::collections::HashMap<(u64, Address), crate::pool::sync::CachedNotes>,
    /// The account-derived key the note cache is encrypted under (see
    /// `pool::sync::notes_cipher_key`); `None` until an identity is loaded.
    pool_notes_key: Option<[u8; 32]>,
    /// WalletConnect, dashboard half: the App-owned slot (set by
    /// `set_wc_slot` after every build) plus pump / attention bookkeeping.
    /// The protocol state itself lives in the slot's runtime and survives
    /// every rebuild of this screen.
    wc: wc_flow::WcDashState,
}

/// Tracks an in-flight clipboard auto-clear: when it lands, what we
/// wrote so the ownership check can decide whether to clear, and the
/// generation the timer was armed against for stale-task dispatch.
#[derive(Debug, Clone)]
struct ClipboardClearState {
    /// What the wallet wrote into the system clipboard. Compared
    /// against the live clipboard contents at probe time — if they
    /// differ, the user copied something else after us and we leave
    /// their content alone.
    expected: String,
    /// Wall-clock instant the clear is scheduled to fire. The corner
    /// chip subtracts `Instant::now()` from this each frame to draw the
    /// countdown text and the progress bar.
    deadline: Instant,
    /// Generation tag matched by the ack messages. Fresh from
    /// [`next_task_seq`] on every copy, so a stale arm — this screen's or a
    /// rebuilt-away one's — can't fire against a newer copy.
    generation: u64,
}

impl WalletScreen {
    /// Build a fresh dashboard.
    ///
    /// `initial_nav` selects the tab the dashboard lands on. `None`
    /// defaults to Home (first-unlock and add-account flows);
    /// `Some(_)` is passed by `App::switch_account` so switching
    /// accounts while reading the Activity feed doesn't yank the user
    /// back to Home.
    // The constructor was already at clippy's 7-arg threshold before
    // safes were added; bundling into a config struct would be a wider
    // refactor of every WalletScreen::new caller for no real
    // readability gain (the arg names are already self-documenting).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        signer: KaoSigner,
        accounts: Vec<AccountDescriptor>,
        safes: Vec<SafeDescriptor>,
        active_index: usize,
        network: Arc<dyn BalanceFetcher>,
        portfolio_cache: PortfolioCache,
        contacts: Arc<RwLock<ContactsBook>>,
        initial_nav: Option<Nav>,
    ) -> Self {
        let address = signer.address();
        // Seed from the cache when this address has been viewed before:
        // the user sees their tokens immediately on switch and the
        // background fetch (still kicked off by the App) refreshes
        // values silently when it lands.
        // Pull every chain's cached rows so an account switch renders
        // the full multi-chain portfolio immediately; the per-chain
        // background fetches refresh values silently as they land.
        let cached: Option<Vec<LiveToken>> = portfolio_cache.lock().ok().map(|c| {
            crate::chain::Chain::ALL
                .iter()
                .filter_map(|chain| c.get(&(address, (*chain).into())).cloned())
                .flatten()
                .collect()
        });
        let cached = cached.filter(|v: &Vec<LiveToken>| !v.is_empty());
        let (portfolio, portfolio_loading) = match cached {
            Some(p) => (p, false),
            None => (Vec::new(), true),
        };
        Self {
            signer,
            address,
            accounts,
            safes,
            active_index,
            theme_kind: settings::theme(),
            nav: initial_nav.unwrap_or(Nav::Home),
            modal: Modal::None,
            chrome: ModalChrome::new(),
            network,
            verification: VerificationStatus::Connecting,
            checkpoint_refreshing: false,
            settings_pane: SettingsPane::Root,
            send_contact_return: None,
            settings_history_rev: None,
            portfolio,
            portfolio_loading,
            portfolio_refreshing: false,
            portfolio_cache,
            active_safe: None,
            safe_pending: Vec::new(),
            safe_pending_loading: false,
            safe_pending_reading: None,
            safe_pending_reread: false,
            safe_pending_error: None,
            rename_draft: None,
            history: Vec::new(),
            history_loading: false,
            history_loaded: false,
            history_errors: PerChain::default(),
            history_pending: Vec::new(),
            contacts,
            clipboard_clear: None,
            tracked_orders: Vec::new(),
            order_op_in_flight: false,
            apps: AppsPane::new(address),
            sign_review: None,
            pp_account: None,
            pool_proof_in_flight: false,
            pool_session_deposits: std::collections::HashMap::new(),
            pending_pool_deposit: None,
            pool_deposit_in_flight: None,
            pool_scopes: std::collections::HashMap::new(),
            pool_note_cache: std::collections::HashMap::new(),
            pool_notes_key: None,
            wc: wc_flow::WcDashState::default(),
        }
    }

    /// Push the Privacy Pools account (or `None`) down from the App after it
    /// loads/creates/restores the pool seed. Also flips the pool pane between its
    /// Setup and Overview states.
    pub fn set_pp_account(&mut self, account: Option<privacy_pools::Account>) {
        self.pp_account = account;
        // A different identity has its own per-scope index space — drop any
        // session deposit counters so they never cross identities.
        self.pool_session_deposits.clear();
        self.pending_pool_deposit = None;
        self.pool_deposit_in_flight = None;
        // Scopes are identity-independent (pool metadata), but re-populated on
        // the next discovery — clearing keeps the map from unbounded growth.
        self.pool_scopes.clear();

        // Refresh the note-cache key + in-memory cache for this identity. If a
        // *different* identity is now active (a real switch, not the first load
        // of the session), wipe both the persisted rows and memory — the old
        // account's notes are permanently stale.
        let new_key = account.and_then(|a| crate::pool::sync::notes_cipher_key(&a).ok());
        if let (Some(old), Some(new)) = (self.pool_notes_key, new_key)
            && old != new
        {
            if let Err(e) = crate::wallet::clear_pp_notes() {
                warn!(error = %e, "privacy pools: clearing stale note cache failed");
            }
            self.pool_note_cache.clear();
        }
        self.pool_notes_key = new_key;
        if let Some(key) = new_key {
            match crate::wallet::load_all_pp_notes(&key) {
                Ok(cache) => self.pool_note_cache = cache,
                Err(e) => warn!(error = %e, "privacy pools: loading note cache failed"),
            }
        } else {
            self.pool_note_cache.clear();
        }

        self.apps.pool_pane().set_identity(account.is_some());
    }

    /// Show the pool recovery phrase in the pool app's masked backup view (the
    /// App owns the seed and hands the phrase in only for display).
    pub fn show_pool_backup(&mut self, phrase: secrecy::SecretString) {
        self.apps.pool_pane().show_backup(phrase);
    }

    /// Whether this session's pool-seed load failed: the pool app then offers "Try again" (and a
    /// restore from the phrase, which replaces it) instead of creating an identity over one it
    /// couldn't read.
    pub fn set_pp_identity_unreadable(&mut self, unreadable: bool) {
        self.apps.pool_pane().set_identity_unreadable(unreadable);
    }

    /// Surface an App-side error (e.g. seed save failed) on the pool pane.
    pub fn set_pool_error(&mut self, e: String) {
        warn!(error = %e, "privacy pools: identity/seed error");
        self.apps.pool_pane().set_error(Some(e));
    }

    /// Move the live signer out of the dashboard. Used by the App when it
    /// transitions away from the dashboard (e.g. into the add-account flow)
    /// and wants to park the signer to return cheaply later.
    pub fn into_signer(self) -> KaoSigner {
        self.signer
    }

    /// Address the dashboard currently *displays* — the active Safe's
    /// address in Safe mode, otherwise the EOA. All portfolio /
    /// balance / activity / verification fetches key off this. The
    /// EOA signer (`self.signer` / `self.address`) stays in place for
    /// transaction signing; only the user-visible identity moves.
    fn display_address(&self) -> Address {
        match self.active_safe {
            Some(idx) => self
                .safes
                .get(idx)
                .map(|s| s.address())
                .unwrap_or(self.address),
            None => self.address,
        }
    }

    /// The active Safe descriptor when in Safe mode. `None` in EOA
    /// mode or if `active_safe` points at a stale index (defensive —
    /// shouldn't happen but cheaper than panicking).
    fn active_safe_descriptor(&self) -> Option<&SafeDescriptor> {
        self.active_safe.and_then(|i| self.safes.get(i))
    }

    /// Leave Safe mode for the EOA behind it, in place. The dashboard is
    /// NOT rebuilt, so this re-points everything the Safe identity owned:
    /// the Builder (nothing else would tell it its identity moved), the
    /// Safe's history and pending queue, and the portfolio — which still
    /// holds the Safe's single-chain rows (a Base Safe fetches Base only,
    /// via `allowed_chains`), so it re-seeds from the EOA's cache (now that
    /// `display_address` is the EOA and every chain is back in scope) and
    /// refetches so all the EOA's chains repopulate.
    ///
    /// Outside Safe mode only the Builder re-sync runs.
    fn exit_safe_mode(&mut self) -> Task<Message> {
        let was_safe = self.active_safe.take().is_some();
        self.refresh_txbuilder_context();
        let probe = self.drain_txbuilder_delegation_probe();
        if !was_safe {
            return probe;
        }
        self.clear_safe_feeds();
        self.seed_portfolio_from_cache();
        self.portfolio_loading = self.portfolio.is_empty();
        Task::batch([
            self.refresh_verification_task(),
            self.fetch_portfolio_task(),
            probe,
        ])
    }

    /// Enter Safe mode on `safes[idx]`, in place (the dashboard is not
    /// rebuilt): re-point the Builder, the portfolio (seeded from cache, then
    /// refetched), the history and the pending queue at the Safe. The account
    /// dropdown's `SelectSafe` and WalletConnect's "Switch to ⟨Safe⟩" both land
    /// here. An out-of-range `idx` changes nothing.
    fn activate_safe(&mut self, idx: usize) -> Task<Message> {
        if idx >= self.safes.len() {
            return Task::none();
        }
        // A rename open on the previous identity must not commit onto this one.
        self.rename_draft = None;
        self.active_safe = Some(idx);
        // Activating a Safe never rebuilds the dashboard, so the Builder learns
        // the new identity here.
        self.refresh_txbuilder_context();
        let probe = self.drain_txbuilder_delegation_probe();
        // Seed the Safe portfolio from cache if we've viewed it before; kick a
        // fresh fetch either way so on-chain state catches up. History resets
        // so the Activity tab lazy-loads for the Safe.
        self.seed_portfolio_from_cache();
        self.portfolio_loading = self.portfolio.is_empty();
        self.history.clear();
        self.history_loaded = false;
        self.history_errors = PerChain::default();
        // Reset the pending queue for the newly-active Safe — no cache, so show
        // the loading line until the service answers. Loading only when the
        // fetch actually launches, else the spinner would never clear.
        self.safe_pending.clear();
        self.safe_pending_error = None;
        let pending = self.reload_safe_pending(true);
        Task::batch([
            self.refresh_verification_task(),
            self.fetch_portfolio_task(),
            pending,
            probe,
        ])
    }

    /// Replace the Safe mirror with the App's full list (`SafesUpdated`,
    /// `AccountsUpdated`) and re-find the active Safe by key across it.
    /// `active_safe` is a position, and a removal shifts every later Safe
    /// down; if the active one is gone or no linked account can sign for
    /// it any more (watch-only Safes can't be active), drop to the EOA
    /// rather than leave an index pointing at the wrong Safe or at nothing.
    ///
    /// "Can sign" is `SafeDescriptor::has_signing_link` against
    /// `self.accounts`, so `AccountsUpdated` replaces those first: a
    /// leftover view-only or ex-owner link keeps no Safe active.
    fn adopt_safes(&mut self, safes: Vec<SafeDescriptor>) -> Task<Message> {
        let active_key = self.active_safe_descriptor().map(SafeDescriptor::key);
        self.safes = safes;
        let still_active = active_key.and_then(|(address, chain_id)| {
            self.safes
                .iter()
                .position(|s| s.address == address && s.chain_id == chain_id)
                .filter(|&i| self.safes[i].has_signing_link(&self.accounts))
        });
        match still_active {
            Some(i) => {
                self.active_safe = Some(i);
                Task::none()
            }
            None if self.active_safe.is_some() => self.exit_safe_mode(),
            None => Task::none(),
        }
    }

    /// Drop the Safe's history so the EOA's lazy-loads on the next
    /// Activity visit instead of showing stale Safe txs. The pending queue
    /// is Safe-only, so it clears outright.
    fn clear_safe_feeds(&mut self) {
        self.history.clear();
        self.history_loaded = false;
        self.history_errors = PerChain::default();
        self.safe_pending.clear();
        self.safe_pending_error = None;
        self.safe_pending_loading = false;
        self.safe_pending_reading = None;
        self.safe_pending_reread = false;
    }

    /// Display name for the active identity — the Safe's name with its
    /// threshold badge in Safe mode, otherwise the active account's name
    /// (falling back to a positional default). Shown in the sidebar
    /// account card; the header renders the two halves separately.
    fn display_name(&self) -> String {
        match self.safe_threshold_badge() {
            Some(badge) => format!("{} — {badge}", self.identity_name()),
            None => self.identity_name(),
        }
    }

    /// The active identity's own name, without the Safe badge: the active
    /// Safe's (or its "Safe N" default) in Safe mode, else the active
    /// account's. What the header pencil renames.
    fn identity_name(&self) -> String {
        match self.active_safe_descriptor() {
            Some(safe) => safe.display_name(self.active_safe.unwrap_or(0)),
            None => self
                .accounts
                .get(self.active_index)
                .map(|a| a.display_name(self.active_index))
                .unwrap_or_else(|| format!("Account {}", self.active_index + 1)),
        }
    }

    /// "Safe {threshold} of {owners}" in Safe mode, `None` for an account.
    fn safe_threshold_badge(&self) -> Option<String> {
        self.active_safe_descriptor().map(|safe| {
            let total_owners = safe.owners.len().max(safe.linked_signer_indices.len());
            format!("Safe {} of {}", safe.threshold, total_owners)
        })
    }

    /// The identity a header rename opened now would edit.
    fn current_rename_target(&self) -> RenameTarget {
        match self.active_safe_descriptor() {
            Some(safe) => RenameTarget::Safe {
                address: safe.address,
                chain_id: safe.chain_id,
            },
            None => RenameTarget::Account(self.active_index),
        }
    }

    /// Close a header rename whose target is no longer the identity on
    /// screen (the Safe was removed, or Safe mode was left under it), so a
    /// commit can't rename something the user isn't looking at.
    fn drop_stale_rename(&mut self) {
        if self
            .rename_draft
            .as_ref()
            .is_some_and(|d| d.target != self.current_rename_target())
        {
            self.rename_draft = None;
        }
    }

    /// Mirror a Safe rename into the dashboard's copy — every chain the
    /// address is saved on, like `WalletDescriptor::rename_safe` does for
    /// the App's — and reseed an open Settings → Safes pane from it. The
    /// App's `SafesUpdated` round-trip lands the same values.
    fn mirror_safe_rename(&mut self, address: [u8; 20], name: Option<String>) {
        for safe in self.safes.iter_mut().filter(|s| s.address == address) {
            safe.set_name(name.clone());
        }
        if let SettingsPane::Safes(p) = &mut self.settings_pane {
            p.set_safes(self.safes.clone());
        }
        // Settings → Accounts names the Safes each account signs for.
        self.reseed_accounts_pane();
    }

    /// Re-sync an open Settings → Accounts pane with the account and Safe
    /// mirrors after either changed (a rename from the header or the pane,
    /// an ENS auto-name, a Safe edit, an in-place account removal) — and the
    /// WalletConnect pane, which names its sessions' identities the same way.
    fn reseed_accounts_pane(&mut self) {
        if let SettingsPane::Accounts(p) = &mut self.settings_pane {
            p.set_accounts(&self.accounts, &self.safes, self.active_index);
        }
        self.wc_names_changed();
    }

    /// Show Settings → Accounts: from the Settings root, the account
    /// dropdown's "Manage accounts", or the App right after removing the
    /// active account rebuilt this dashboard (so the user lands back where
    /// they were).
    pub fn open_accounts_settings(&mut self) {
        self.nav = Nav::Settings;
        self.settings_pane = SettingsPane::Accounts(AccountsPane::new(
            &self.accounts,
            &self.safes,
            self.active_index,
        ));
    }

    /// Restore the Send draft parked by `OpenContactsPaneWith`, if any.
    /// Returns whether this Contacts visit actually came from Send.
    fn restore_send_after_contacts(&mut self) -> bool {
        let Some(SendContactReturn { pane, nav }) = self.send_contact_return.take() else {
            return false;
        };

        self.nav = nav;
        self.settings_pane = SettingsPane::Root;
        self.modal = Modal::Send(pane);
        self.chrome.open();

        true
    }

    /// Show Settings → Signed messages, from the vault (empty without a WalletConnect slot).
    fn open_signed_messages_settings(&mut self) {
        let vault = self.wc_vault();
        let (records, unreadable) = vault
            .as_ref()
            .map(|v| (v.signed(), v.unreadable()))
            .unwrap_or_default();
        let mut pane = SignedMessagesPane::new(records, unreadable);
        pane.set_can_persist(vault.as_ref().is_none_or(crate::vault::Vault::can_persist));
        self.settings_history_rev = vault.map(|v| v.revision());
        self.settings_pane = SettingsPane::SignedMessages(pane);
    }

    /// Show Settings → Connection history, from the vault (empty without a WalletConnect slot) —
    /// from the Settings root, or the WalletConnect pane's "See all in Settings ›".
    fn open_connection_history_settings(&mut self) -> Task<Message> {
        let vault = self.wc_vault();
        let (records, unreadable) = vault
            .as_ref()
            .map(|v| (v.connections(), v.unreadable()))
            .unwrap_or_default();
        let mut pane = ConnectionsPane::new(records, unreadable);
        pane.set_can_persist(vault.as_ref().is_none_or(crate::vault::Vault::can_persist));
        // Saved dapps a restore hasn't brought back yet aren't "Connected now";
        // `refresh_history_views` keeps this current as the restore moves on.
        pane.set_restoring(self.wc_restoring());
        self.settings_history_rev = vault.map(|v| v.revision());
        self.nav = Nav::Settings;
        self.settings_pane = SettingsPane::Connections(pane);
        Task::none()
    }

    /// After every dispatch: a history view on screen follows the vault, which also changes from
    /// the WalletConnect runtime's own tasks (a dapp's delivery ack, a session ending) — reseeded
    /// only when its revision moved. The App calls it too when the vault gets its data key (which
    /// moves the revision), so the panes stop saying records aren't kept. Connection history also
    /// follows the slot's restore (its open records wait to reconnect while one runs or waits),
    /// which changes without the vault.
    pub fn refresh_history_views(&mut self) {
        self.wc_sync_history();
        if matches!(self.settings_pane, SettingsPane::Connections(_)) {
            let restoring = self.wc_restoring();
            if let SettingsPane::Connections(p) = &mut self.settings_pane {
                p.set_restoring(restoring);
            }
        }
        let Some(vault) = self.wc_vault() else {
            return;
        };
        let rev = vault.revision();
        if self.settings_history_rev == Some(rev) {
            return;
        }
        match &mut self.settings_pane {
            SettingsPane::SignedMessages(p) => {
                p.set_records(vault.signed(), vault.unreadable());
                p.set_can_persist(vault.can_persist());
            }
            SettingsPane::Connections(p) => {
                p.set_records(vault.connections(), vault.unreadable());
                p.set_can_persist(vault.can_persist());
            }
            _ => return,
        }
        self.settings_history_rev = Some(rev);
    }

    /// Short network label for the sidebar footer — the Safe's chain in
    /// Safe mode, otherwise "Ethereum" (the EOA's primary network; the
    /// portfolio itself may span several chains).
    fn network_short_name(&self) -> &'static str {
        match self.active_safe_descriptor() {
            Some(safe) => crate::chain::Chain::ALL
                .iter()
                .find(|c| c.chain_id() == safe.chain_id)
                .map(|c| c.label())
                .unwrap_or("Unknown chain"),
            None => "Ethereum",
        }
    }

    /// Chains whose balances/history are valid for the current
    /// display identity.
    ///
    /// In EOA mode: every chain Kao supports. The same hex EOA
    /// address is a self-custodial wallet across chains, so its
    /// per-chain balances are independently meaningful.
    ///
    /// In Safe mode: just the Safe's own chain. A Safe is a contract
    /// pinned to a specific deployment; the same address on another
    /// chain is either an unrelated contract or empty space, and
    /// rendering its balance there would mislead the user.
    fn allowed_chains(&self) -> Vec<crate::chain::Chain> {
        match self.active_safe_descriptor() {
            Some(safe) => crate::chain::Chain::ALL
                .iter()
                .copied()
                .filter(|c| c.chain_id() == safe.chain_id)
                .collect(),
            None => crate::chain::Chain::ALL.to_vec(),
        }
    }

    /// Networks whose balances are valid for the current display identity,
    /// spanning both built-in chains and user-defined custom networks.
    ///
    /// In EOA mode: every built-in chain plus every *enabled* custom network
    /// — a self-custodial EOA holds an independent balance on each. In Safe
    /// mode: just the Safe's own built-in chain. A Safe is a contract pinned
    /// to one deployment, and custom networks have no Safe support, so a Safe
    /// never spans custom networks.
    fn allowed_networks(&self) -> Vec<crate::chain::NetworkId> {
        use crate::chain::NetworkId;
        let mut out: Vec<NetworkId> = self
            .allowed_chains()
            .into_iter()
            .map(NetworkId::from)
            .collect();
        if self.active_safe_descriptor().is_none() {
            out.extend(
                settings::enabled_custom_networks()
                    .into_iter()
                    .map(|n| NetworkId::Custom(n.chain_id)),
            );
        }
        out
    }

    /// Reset `history_pending` to the set of chains the dashboard
    /// will actually fetch — `allowed_chains()` intersected with
    /// "has at least one configured RPC". Single source of truth
    /// for the three callsites that kick a history refresh.
    fn reset_history_pending(&mut self) {
        self.history_pending = self
            .allowed_chains()
            .into_iter()
            .filter(|c| !settings::rpcs(*c).is_empty())
            .collect();
    }

    /// Seed `self.portfolio` from the cache for the currently
    /// displayed address. Used on Safe-mode entry so the user sees
    /// previously-fetched token rows immediately while the live
    /// fetch refreshes them. Leaves the existing portfolio alone if
    /// the cache misses entirely on this address.
    fn seed_portfolio_from_cache(&mut self) {
        let addr = self.display_address();
        let allowed = self.allowed_networks();
        let cached: Vec<LiveToken> = match self.portfolio_cache.lock() {
            Ok(c) => allowed
                .iter()
                .filter_map(|network| c.get(&(addr, *network)).cloned())
                .flatten()
                .collect(),
            Err(_) => Vec::new(),
        };
        self.portfolio = cached;
    }

    /// Write `text` to the system clipboard and arm the deferred clear.
    /// Takes a fresh generation so any older arm fires stale and
    /// no-ops. The returned task batches the write itself with a
    /// `tokio::time::sleep` that emits `ClipboardClearArmed` once the
    /// deadline passes — the ownership check happens at that point, not
    /// here.
    fn arm_clipboard_clear(&mut self, text: String) -> Task<Message> {
        // Fire the "Copied!" toast for button-driven copies too (Copy hash,
        // explorer link, Send/Swap/TxDetails). `colored_address` clicks call
        // `mark_copied` themselves; this is the matching signal for every copy
        // that routes through here. NOT in the `ClipboardWritten` handler —
        // that also fires for the 10s auto-clear write, which must stay silent.
        mark_copied();
        let generation = next_task_seq();
        self.clipboard_clear = Some(ClipboardClearState {
            expected: text.clone(),
            deadline: Instant::now() + Duration::from_secs(CLIPBOARD_CLEAR_SECS),
            generation,
        });
        let timer = Task::perform(
            async move {
                tokio::time::sleep(Duration::from_secs(CLIPBOARD_CLEAR_SECS)).await;
                generation
            },
            |generation| Message::ClipboardClearArmed { generation },
        );
        Task::batch([
            iced::clipboard::write(text).map(|_: ()| Message::ClipboardWritten),
            timer,
        ])
    }

    /// Copy `text` to the clipboard WITHOUT arming the auto-clear — for public,
    /// non-sensitive data (e.g. a Transaction-Builder read-query result) the
    /// user expects to persist until they paste it. Still fires the "Copied!"
    /// toast, and invalidates any pending clear from a prior sensitive copy so a
    /// stale timer can't wipe this value.
    fn copy_without_clear(&mut self, text: String) -> Task<Message> {
        mark_copied();
        // Both clear handlers require a live state with a matching generation,
        // so dropping the state retires any arm already in flight.
        self.clipboard_clear = None;
        iced::clipboard::write(text).map(|_: ()| Message::ClipboardWritten)
    }

    /// True while a send is in flight (the signer has been moved into a
    /// broadcast task and not yet reclaimed). Used by the App to refuse
    /// disruptive transitions like begin-add-account during a send — those
    /// would race with the in-flight broadcast on the signer cell.
    pub fn is_send_busy(&self) -> bool {
        match &self.modal {
            Modal::Send(p) => p.busy(),
            Modal::SafeTxDetail(p) => p.busy(),
            _ => false,
        }
    }

    /// True while *any* signing operation has the live signer parked — a Send /
    /// Safe broadcast ([`Self::is_send_busy`]) or a CoW / name-service write
    /// (`order_op_in_flight`). The App gates leaving the dashboard
    /// (begin-add-account) on this: `into_signer()` would otherwise hand back the
    /// `ViewOnly` placeholder and strand the real signer in the in-flight task's
    /// handoff. Name writes also refuse to start while this is true.
    pub fn is_signing_busy(&self) -> bool {
        self.is_send_busy() || self.order_op_in_flight
    }

    /// [`Self::is_signing_busy`], or a clear-sign review still open. An open
    /// review has already resolved its signer and owners by account / Safe
    /// position, so removing an account (or the active Safe) under it would
    /// leave those pointing at the wrong one. Gates both removals.
    pub fn is_signing_or_reviewing(&self) -> bool {
        self.is_signing_busy() || self.sign_review.is_some()
    }

    /// The active address in short `0xabcd…ef01` form. For diagnostic logs.
    pub fn address_for_log(&self) -> String {
        short_address(self.address)
    }

    /// Currently-selected sidebar tab. The App threads this through
    /// `enter_dashboard` on account switch so the user stays on the tab
    /// they were reading instead of being yanked back to Home.
    pub fn current_nav(&self) -> Nav {
        self.nav
    }

    /// Whether to show the Send button at all — it's **hidden**, not just
    /// disabled, when this is false. In EOA mode: true only when the active
    /// signer can sign right now, so a view-only account or a hardware account
    /// whose device is disconnected hides Send (reconnect the device via the
    /// sidebar's hardware card to bring it back). In Safe mode: true when the
    /// Safe is trusted and at least one linked owner is signable (`Local` **or**
    /// hardware) — the owner signer is built on demand at execute time, so the
    /// active EOA's connection is irrelevant.
    fn can_send(&self) -> bool {
        if let Some(safe) = self.active_safe_descriptor() {
            return safe.trust.permits_signing() && self.has_signable_linked_owner(safe);
        }
        // A security-key account signs with the key itself, at review time.
        self.signer.can_sign() || self.active_is_security_key()
    }

    /// Whether the active account is a smart account owned by a security key.
    fn active_is_security_key(&self) -> bool {
        self.accounts
            .get(self.active_index)
            .is_some_and(AccountDescriptor::is_security_key)
    }

    /// Whether the Swap **app** can function for the active identity at all —
    /// deliberately signer-independent, so it answers "is there a CoW market
    /// this identity could trade on?" and not "can we sign right now?".
    ///
    /// Safe mode: needs a valid Safe-swap context — a recognized Safe on a
    /// CoW-supported chain with ≥`threshold` signable owners linked, which
    /// places orders via EIP-1271 (see [`Self::build_safe_swap_ctx`]). CoW only
    /// runs on Mainnet/Base and a Safe is pinned to one chain, so the gate
    /// checks it directly. For an EOA there is nothing to check: the account
    /// isn't pinned to a chain, and the composer already surfaces CoW's reach
    /// by listing only swappable balances.
    ///
    /// This gates the launcher *card*. Quoting and composing need no key, so a
    /// watch-only account is free to price a swap it cannot place.
    fn swap_available(&self) -> bool {
        self.active_safe.is_none() || self.build_safe_swap_ctx().is_some()
    }

    /// Whether a swap can actually be **signed** right now — [`Self::swap_available`]
    /// plus a key. Gates the Home quick action and the Swap modal, both of
    /// which open straight onto a signature.
    ///
    /// In EOA mode the key must be present (orders are EIP-712-signed; ERC-20
    /// sells and the EthFlow path also broadcast on-chain). In Safe mode the
    /// owner signer is built on demand at signing time, so the active EOA's
    /// own signer is irrelevant — the linked-owner count `swap_available`
    /// already checked is the whole question.
    fn can_swap(&self) -> bool {
        self.swap_available() && (self.active_safe.is_some() || self.signer.can_sign())
    }

    /// The address that owns / receives CoW orders for the active identity —
    /// the Safe in Safe mode, otherwise the active EOA. Used as the quote
    /// `from`, the order `receiver`, and the scope for the order list / "Fetch".
    fn order_owner(&self) -> Address {
        self.active_safe_descriptor()
            .map(|s| s.address())
            .unwrap_or(self.address)
    }

    /// Tracked CoW orders owned by the active identity ([`Self::order_owner`]),
    /// newest-first (by `valid_to`, UID as tiebreak). Drives the Apps order
    /// list: scoping by the owner keeps a Safe's orders from leaking into the
    /// EOA's view and — crucially — makes a Safe order placed via EIP-1271
    /// (owner = the Safe, not the active EOA) actually appear in Safe mode.
    fn active_cow_orders(&self) -> Vec<&TrackedOrder> {
        let owner = self.order_owner();
        let mut orders: Vec<&TrackedOrder> = self
            .tracked_orders
            .iter()
            .filter(|o| o.owner == owner)
            .collect();
        orders.sort_by(|a, b| b.valid_to.cmp(&a.valid_to).then_with(|| b.uid.cmp(&a.uid)));
        orders
    }

    /// Assemble the context needed to place a CoW order from the active Safe,
    /// or `None` when Safe swaps aren't possible: not in Safe mode, an
    /// unrecognized implementation (signing disabled), a chain CoW doesn't
    /// serve, or fewer signable owners than the threshold. The signer owners
    /// are descriptors (built into live signers inside the place task, like the
    /// Safe send flow); the executor preference is any Local key for gas, else
    /// the first signing owner pays its own.
    fn build_safe_swap_ctx(&self) -> Option<SafeSwapCtx> {
        let safe = self.active_safe_descriptor()?;
        if !safe.trust.permits_signing() {
            return None;
        }
        let chain = crate::chain::Chain::ALL
            .into_iter()
            .find(|c| c.chain_id() == safe.chain_id)?;
        if !crate::cow::supported(chain) {
            return None;
        }
        let signer_owners: Vec<AccountDescriptor> = signable_owners_of(safe, &self.accounts)
            .into_iter()
            .map(|(_, desc)| desc)
            .take(safe.threshold as usize)
            .collect();
        if (signer_owners.len() as u32) < safe.threshold {
            return None;
        }
        Some(SafeSwapCtx {
            safe: safe.address(),
            chain,
            version: safe.version.clone(),
            trust: safe.trust.clone(),
            signer_owners,
            local_executor_key: first_local_key_of(&self.accounts),
        })
    }

    /// Context for routing a name write through the active Safe, or `None` when
    /// names-from-Safe isn't possible: not in Safe mode, an unrecognized
    /// implementation, fewer signable owners than the threshold, or — because
    /// the name registries are Mainnet-pinned — a Safe that isn't a **Mainnet**
    /// deployment. The name is owned by the Safe, so the Safe's address is the
    /// registrant and the inner `execTransaction` `msg.sender`.
    fn build_safe_name_ctx(&self) -> Option<SafeNameCtx> {
        let safe = self.active_safe_descriptor()?;
        if !safe.trust.permits_signing() {
            return None;
        }
        if safe.chain_id != crate::chain::Chain::Mainnet.chain_id() {
            return None;
        }
        let owners: Vec<AccountDescriptor> = signable_owners_of(safe, &self.accounts)
            .into_iter()
            .map(|(_, desc)| desc)
            .take(safe.threshold as usize)
            .collect();
        if (owners.len() as u32) < safe.threshold {
            return None;
        }
        Some(SafeNameCtx {
            safe: safe.address(),
            owners,
            executor_key: first_local_key_of(&self.accounts),
        })
    }

    /// Build the signer context for an EOA sign: the active account, or `Err` if
    /// it's watch-only (which [`SignerContext`] makes unrepresentable, so no review
    /// is ever built for a signer that can't sign).
    fn build_eoa_context(&self) -> Result<SignerContext, String> {
        let desc = self.active_signer_descriptor();
        if desc.is_security_key() {
            return Err("a security-key account can't sign this yet".to_string());
        }
        if !desc.can_sign() {
            return Err("this account is watch-only and can't sign".to_string());
        }
        // The active EOA's address — exactly what `order_owner()` returned for the
        // EOA case, so the decoded `from` is unchanged.
        Ok(SignerContext::Eoa {
            address: self.address,
        })
    }

    /// The single decision of who authorizes a review: the active Safe (per the
    /// flow's `need`) in Safe mode, else the active EOA. `Err` when there is no
    /// signable context — a watch-only EOA, or a Safe that can't sign here (wrong
    /// chain / unrecognized impl / too few signable owners). Being the one source
    /// of the address shown as `from`, it can't diverge from who actually signs.
    fn build_signer_context(&self, need: SafeNeed) -> Result<SignerContext, String> {
        if self.active_safe.is_some() {
            let safe = match need {
                SafeNeed::Swap => self.build_safe_swap_ctx().map(|c| c.safe),
                SafeNeed::Name => self.build_safe_name_ctx().map(|c| c.safe),
            };
            safe.map(|safe| SignerContext::Safe { safe })
                .ok_or_else(|| "this Safe can't sign here".to_string())
        } else {
            self.build_eoa_context()
        }
    }

    /// Whether the Apps launcher should offer the Names app for the active
    /// identity. EOA: always (reads work; writes gate at sign time, matching
    /// the pre-Safe behavior). Safe: only a Mainnet Safe with a signable owner,
    /// since names register/resolve against the Safe via `execTransaction`.
    fn names_available_for_active(&self) -> bool {
        match self.active_safe {
            Some(_) => self.build_safe_name_ctx().is_some(),
            None => true,
        }
    }

    /// Spawn the right order-placement task for the active identity, parking
    /// the active signer for the async path (Safe swaps don't use it, but
    /// parking keeps `order_op_in_flight` / the busy gate consistent and
    /// the same `CowPlaced` handler restores it). Surfaces a clear error on the
    /// host pane if a Safe swap is somehow no longer placeable.
    /// Surface a CoW placement error. The place overlay is kept open across the
    /// async sign + submit, so put the error on the overlay — clearing the
    /// waiting phase so Confirm re-enables for a retry (e.g. after reconnecting a
    /// device). Falls back to the host pane if the overlay was already dismissed
    /// — or is another flow's (a result landing on a rebuilt dashboard), which
    /// must not have its signing phase cleared.
    fn resolve_cow_error(&mut self, host: CowHost, msg: String) {
        if let Some(r) = self
            .sign_review
            .as_mut()
            .filter(|r| matches!(r.action, sign_review::SignAction::Cow { .. }))
        {
            r.signing_since = None;
            r.error = Some(msg);
        } else {
            match host {
                CowHost::Modal => {
                    if let Modal::Swap(p) = &mut self.modal {
                        p.placement_failed(msg);
                    }
                }
                CowHost::Apps => self.apps.placement_failed(msg),
            }
        }
    }

    fn place_order_task(
        &mut self,
        host: CowHost,
        draft: SwapDraft,
        quote: crate::cow::api::QuoteResponse,
        pin: Option<sign_review::CowSafePin>,
    ) -> Task<Message> {
        if self.active_safe.is_some() {
            let Some(ctx) = self.build_safe_swap_ctx() else {
                let msg = "This Safe can't place swaps — it needs a recognized \
                           implementation, a signable owner, and a CoW-supported chain."
                    .to_string();
                // The overlay is kept open across placement, so resolve it here
                // (no result message is coming); fall back to the host pane if it
                // was already dismissed.
                self.resolve_cow_error(host, msg);
                return Task::none();
            };
            let history = self.cow_history(true);
            let handoff = self.park_signer_for_order();
            spawn_cow_place_safe(
                self.network.clone(),
                host,
                handoff,
                draft,
                quote,
                ctx,
                pin,
                history,
            )
        } else {
            let desc = self.active_signer_descriptor();
            let history = self.cow_history(false);
            let handoff = self.park_signer_for_order();
            spawn_cow_place(
                self.network.clone(),
                host,
                handoff,
                desc,
                draft,
                quote,
                self.address,
                history,
            )
        }
    }

    /// Where a CoW sign task records what it signs, for Settings → Signed messages (`None` before
    /// the App hands the dashboard its vault): the active Safe — its owners sign for it — when
    /// `safe`, else the active account itself. Named as Kao names them now.
    fn cow_history(&self, safe: bool) -> Option<CowHistory> {
        let vault = self.wc_vault()?;
        let account = match self.active_safe_descriptor().filter(|_| safe) {
            Some(s) => crate::vault::AccountRef::Safe {
                address: s.address(),
                chain_id: s.chain_id,
                label: wc_flow::identity_label(&s.display_name(self.active_safe.unwrap_or(0))),
            },
            None => crate::vault::AccountRef::Eoa {
                address: self.address,
                label: wc_flow::identity_label(
                    &self
                        .accounts
                        .get(self.active_index)
                        .map(|a| a.display_name(self.active_index))
                        .unwrap_or_else(|| format!("Account {}", self.active_index + 1)),
                ),
            },
        };
        Some(CowHistory::new(vault.session(), account))
    }

    /// Spawn the right off-chain cancel task for `uid`. A Safe-owned order
    /// cancels via EIP-1271 (the active Safe's owners sign the cancellation
    /// digest); an EOA order cancels with the parked EOA signer. Either path
    /// resolves through the same `CowCancel` handler. No-op if the order isn't
    /// tracked, or (for a Safe order) if a valid signing context can't be built.
    fn cancel_order_task(&mut self, host: CowHost, uid: String) -> Task<Message> {
        let Some((chain, owner, order)) = self
            .tracked_orders
            .iter()
            .find(|o| o.uid == uid)
            .map(|o| (o.chain, o.owner, cow_order_record(o)))
        else {
            return Task::none();
        };
        if self
            .active_safe_descriptor()
            .is_some_and(|s| s.address() == owner)
        {
            let Some(ctx) = self.build_safe_swap_ctx() else {
                warn!(%uid, "cow: cannot cancel Safe order — no valid signing context");
                return Task::none();
            };
            let history = self.cow_history(true);
            let handoff = self.park_signer_for_order();
            spawn_cow_cancel_safe(
                self.network.clone(),
                handoff,
                host,
                chain,
                uid,
                ctx,
                history,
                order,
            )
        } else {
            let desc = self.active_signer_descriptor();
            let history = self.cow_history(false);
            let handoff = self.park_signer_for_order();
            spawn_cow_cancel(handoff, desc, host, chain, uid, history, order)
        }
    }

    /// Hardware-device status for the active account, used to render the
    /// sidebar's connection card. `None` for software / view-only accounts.
    /// "Connected" means we hold a live signer: either it can sign, or it's
    /// momentarily parked as a placeholder for an in-flight order
    /// (`order_op_in_flight`) — the same reasoning that keeps the Apps
    /// surface up mid-order applies here, so the card doesn't flicker to
    /// "disconnected" while a swap is being signed.
    fn hardware_status(&self) -> Option<HardwareStatus> {
        let connected = self.signer.can_sign() || self.order_op_in_flight;
        match self.accounts.get(self.active_index) {
            Some(AccountDescriptor::Ledger { .. }) => Some(HardwareStatus::Ledger { connected }),
            Some(AccountDescriptor::Trezor { .. }) => Some(HardwareStatus::Trezor { connected }),
            _ => None,
        }
    }

    /// The active account's descriptor — the reconnect source for EOA hardware
    /// signing (`ensure_connected` rebuilds a dropped Ledger/Trezor from its HD
    /// path). Falls back to a view-only descriptor (which makes `ensure_connected`
    /// a no-op) if the index is ever out of range.
    fn active_signer_descriptor(&self) -> AccountDescriptor {
        self.accounts
            .get(self.active_index)
            .cloned()
            .unwrap_or(AccountDescriptor::ViewOnly {
                name: None,
                address: self.address.into_array(),
            })
    }

    /// Park the live EOA signer for an in-flight signing op, returning the
    /// handoff cell the async task signs with — the analogue of the Send
    /// broadcast handoff for every flow that has no host modal to mark busy
    /// (CoW place/cancel, name-service writes, Privacy Pools, the Transaction
    /// Builder's EOA send). Flags [`Self::order_op_in_flight`] so the busy gate
    /// and the hardware card keep reading the *real* signer while this one is
    /// momentarily a view-only placeholder; the flag is cleared when the signer
    /// is reclaimed in the shared `Message::Signed` tail.
    ///
    /// Prefer this over a bare `mem::replace`: the replace alone parks the
    /// signer without raising the flag, which leaves [`Self::is_signing_busy`]
    /// reading `false` for the whole window and lets `begin_add_account` strand
    /// the real signer in the in-flight task.
    fn park_signer_for_order(&mut self) -> SignerHandoff {
        self.order_op_in_flight = true;
        let signer = mem::replace(&mut self.signer, KaoSigner::ViewOnly(self.address));
        handoff_with(signer)
    }

    /// Safely restore a signer parked for an in-flight signing op: install it
    /// only if it's a *real* signer for the *current* account. This is the
    /// invariant that keeps the shared signer-park machinery (Send / CoW /
    /// name-service writes) safe under overlap — a `ViewOnly` placeholder (from a
    /// concurrent double-park) or a different account's key (from a mid-op
    /// account switch) is dropped rather than overwriting the live signer, so no
    /// overlap can silently strand the wallet as view-only.
    fn install_reclaimed_signer(&mut self, signer: &SignerHandoff) {
        if let Ok(mut g) = signer.lock()
            && let Some(s) = g.take()
            && s.can_sign()
            && s.address() == self.address
        {
            self.signer = s;
        }
    }

    /// Service a request bubbled up from the Names app: read-only ones spawn a
    /// verified-read task; write ones park the signer first (so the Apps surface
    /// survives the in-flight window) and mint the commit secret here, where the
    /// RNG lives.
    /// Service a Privacy Pools app request. Identity ops (create/restore/backup)
    /// need the App's passphrase, so they bubble up as an [`Outcome`]; everything
    /// else is serviced here with the network client + pool account.
    fn handle_pool_outcome(&mut self, o: pool_app::Outcome) -> (Task<Message>, Option<Outcome>) {
        use pool_app::Outcome as O;
        match o {
            O::CreateIdentity => (Task::none(), Some(Outcome::PoolCreateIdentity)),
            O::RetryIdentity => (Task::none(), Some(Outcome::PoolRetryIdentity)),
            O::RestoreIdentity(phrase) => {
                (Task::none(), Some(Outcome::PoolRestoreIdentity(phrase)))
            }
            O::RevealBackup => (Task::none(), Some(Outcome::PoolRevealBackup)),
            O::CopyText(s) => (self.arm_clipboard_clear(s), None),
            O::Sync(chain) => {
                let base_url = self.apps.pool_pane().asp_endpoint();
                self.apps.pool_pane().set_syncing(true);
                self.apps.pool_pane().set_error(None);
                (
                    spawn_pool_discover(self.network.clone(), base_url, chain),
                    None,
                )
            }
            O::Quote(req) => (spawn_pool_quote(self.network.clone(), req), None),
            O::Deposit { info, amount } => (self.open_pool_deposit_review(info, amount), None),
            O::Submit { req, quote } => (self.pool_submit(req, quote), None),
            O::Ragequit { info, account } => (self.pool_ragequit(info, account), None),
            // Handled inside the Apps pane (steps back to the launcher); never
            // reaches the dashboard, but the match must stay exhaustive.
            O::Close => (Task::none(), None),
        }
    }

    /// Build a deposit transaction and route it through the clear-sign gate.
    /// Native deposits are one leg; ERC-20 deposits prepend an `approve`. The
    /// calldata is final (deposits need no proof), so the reviewed bytes are
    /// exactly what gets signed.
    fn open_pool_deposit_review(
        &mut self,
        info: crate::pool::PoolInfo,
        amount: U256,
    ) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        // Privacy Pools has no Safe path: the deposit is signed and paid by the
        // active EOA, not the Safe. Offering it in Safe mode would show the Safe
        // as `from` (via `order_owner`) while silently spending the EOA — refuse
        // instead of misleading the user or funding from the wrong account.
        if self.active_safe.is_some() {
            warn!("privacy pools: deposit blocked — Safe mode has no pool signing path");
            self.apps.pool_pane().set_error(Some(
                "Privacy Pools deposits are signed by your account, not a Safe — \
                 switch to an account to deposit."
                    .into(),
            ));
            return Task::none();
        }
        let Some(account) = self.pp_account else {
            warn!("privacy pools: deposit blocked — no pool identity");
            self.apps
                .pool_pane()
                .set_error(Some("create a pool identity first".into()));
            return Task::none();
        };
        if amount < info.min_deposit {
            warn!(
                symbol = %info.symbol,
                "privacy pools: deposit below the pool minimum"
            );
            self.apps
                .pool_pane()
                .set_error(Some("amount is below this pool's minimum deposit".into()));
            return Task::none();
        }
        // The deposit index must be strictly beyond every index already on-chain
        // for this (account, scope) — reusing one reverts with
        // `PrecommitmentAlreadyUsed`. Take the max of the synced history and any
        // deposit already confirmed this session (the log scan can lag a
        // just-sent deposit). If neither is known we don't have the history yet:
        // block and kick a sync rather than guess index 0 over an existing note.
        let synced = self.apps.pool_pane().next_deposit_index(info.pool);
        let session = self.pool_session_deposits.get(&info.pool).copied();
        let index = match (synced, session) {
            (None, None) => {
                warn!(
                    symbol = %info.symbol,
                    "privacy pools: deposit blocked — pool history not synced yet"
                );
                self.apps.pool_pane().set_error(Some(
                    "still syncing this pool's history — try again in a moment".into(),
                ));
                let cached = self
                    .pool_note_cache
                    .get(&(info.chain.chain_id(), info.pool))
                    .cloned();
                return spawn_pool_account_sync(self.network.clone(), account, info, cached);
            }
            (s, se) => s.unwrap_or(0).max(se.unwrap_or(0)),
        };
        let dep = if info.is_native {
            crate::pool::flow::native_deposit(&account, &info, index, amount)
        } else {
            crate::pool::flow::erc20_deposit(&account, &info, index, amount)
        };
        let dep = match dep {
            Ok(d) => d,
            Err(e) => {
                error!(symbol = %info.symbol, error = %e, "privacy pools: building deposit failed");
                self.apps.pool_pane().set_error(Some(e.to_string()));
                return Task::none();
            }
        };
        let approve = (!info.is_native).then(|| {
            (
                info.asset,
                crate::pool::flow::erc20_approve_calldata(&info, amount),
            )
        });
        let sign = sign_review::PoolSign::Deposit {
            chain: info.chain,
            symbol: info.symbol.clone(),
            to: dep.to,
            value: dep.value,
            calldata: dep.calldata,
            approve,
        };
        // Remember which index this review is for; committed on confirm (see
        // `dispatch_pool_sign`) so a later deposit advances past it.
        self.pending_pool_deposit = Some((info.pool, index));
        self.open_pool_review(sign)
    }

    /// Open the clear-sign overlay for a pool EOA tx and spawn the decode.
    fn open_pool_review(&mut self, sign: sign_review::PoolSign) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        // A pool tx is always signed by the active EOA — its context is the single
        // source of the decoded `from`, so the panel can't show a different address
        // than the one that signs. Deposits/ragequits are refused in Safe mode
        // upstream, and watch-only is unrepresentable, so a non-signing account
        // can't open a pool review.
        let from = match self.build_eoa_context() {
            Ok(ctx) => ctx.display_from(),
            Err(msg) => {
                self.apps.pool_pane().set_error(Some(msg));
                return Task::none();
            }
        };
        let seq = next_task_seq();
        let (title, subtitle, note) = pool_review_labels(&sign);
        let action = sign_review::SignAction::PrivacyPool { sign: sign.clone() };
        self.sign_review = Some(sign_review::SignReview::pending(
            title,
            subtitle,
            Vec::new(),
            note,
            seq,
            action,
        ));
        let local_names = build_local_names(&self.accounts, &self.safes, &self.contacts);
        spawn_pool_prepare(self.network.clone(), seq, from, sign, local_names)
    }

    /// User confirmed a pool EOA tx — park the signer and broadcast.
    fn dispatch_pool_sign(&mut self, sign: sign_review::PoolSign) -> Task<Message> {
        if self.is_signing_busy() {
            warn!("privacy pools: sign dispatch blocked — another signing op in progress");
            // We won't run this signature, so close the overlay (rather than
            // leaving it stuck waiting) and surface the refusal on the pane.
            self.sign_review = None;
            self.apps.pool_pane().set_error(Some(
                "another signing operation is in progress — try again in a moment".into(),
            ));
            return Task::none();
        }
        // The user confirmed — commit the reviewed deposit's index so a
        // subsequent deposit advances past it even before the re-scan lands.
        // (Ragequits carry no deposit index; a failed broadcast at worst leaves a
        // one-index gap, which note recovery tolerates.)
        if matches!(sign, sign_review::PoolSign::Deposit { .. })
            && let Some((pool, index)) = self.pending_pool_deposit.take()
        {
            let next = self.pool_session_deposits.entry(pool).or_insert(0);
            *next = (*next).max(index + 1);
            // Remember which pool this deposit is for; `PoolSubmitted` reads it
            // back to animate that exact card until the deposit confirms.
            self.pool_deposit_in_flight = Some(pool);
        }
        // Keep the review overlay up in its "waiting for a signature" phase for
        // the duration of the sign + broadcast; `PoolSubmitted` clears it once
        // the task resolves (success, rejected tx, or error).
        if let Some(review) = self.sign_review.as_mut() {
            review.signing_since = Some(Instant::now());
        }
        let desc = self.active_signer_descriptor();
        let handoff = self.park_signer_for_order();
        spawn_pool_send(self.network.clone(), handoff, desc, sign)
    }

    /// Open the unified sign-review overlay for an EOA send. The pane keeps
    /// collecting recipient/amount underneath; this snapshots the plan + recipient
    /// display metadata, spawns the quote + decode prepare, and shows the full
    /// review once it lands. Confirm dispatches the broadcast with the overlay
    /// kept open in its waiting phase (like Privacy Pools). Reviewed == signed:
    /// the prepared quote is exactly what the broadcast signs.
    fn open_send_review(
        &mut self,
        plan: SendPlan,
        amount: String,
        token_idx: usize,
        resolved_name: Option<String>,
    ) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        // Only a signable EOA can open a send review — Send is gated on this
        // upstream, so this is a fail-closed backstop, not a reachable path.
        if let Err(e) = self.build_eoa_context() {
            warn!(error = %e, "send review: refused — active account can't sign");
            return Task::none();
        }
        let Some(tk) = self.portfolio.get(token_idx) else {
            warn!("send review: refused — token index out of range");
            return Task::none();
        };
        let symbol = tk.symbol.clone();
        let recipient = plan.recipient;
        let picker = self.recipient_picker(Some(self.active_index), None);
        let contact_name = picker.name_for(recipient).map(|s| s.to_string());
        let recipient_in_book = contact_name.is_some();
        let entry = picker.entries.iter().find(|e| e.address == recipient);
        let recipient_kao = entry
            .map(|e| e.kaomoji.clone())
            .unwrap_or_else(|| "(◕‿◕)".to_string());
        let recipient_chip = entry.and_then(|e| e.chip);
        // Prefer a saved-contact name; else the ENS name the pane resolved.
        let recipient_name = contact_name.or(resolved_name);

        let eth_balance_wei = self
            .portfolio
            .iter()
            .find(|p| p.chain == plan.chain && p.contract.is_none())
            .map(|p| p.balance_raw);
        let eth_usd_price = self.portfolio.first().map(|p| p.usd_price).unwrap_or(0.0);

        let seed = SendReviewSeed {
            recipient,
            recipient_name: recipient_name.clone(),
            recipient_in_book,
            recipient_kao,
            recipient_chip,
            amount: amount.clone(),
            token_symbol: symbol.clone(),
            token_contract: tk.contract,
            token_decimals: tk.decimals,
            token_balance_before: tk.balance_f64,
            usd_price: tk.usd_price,
            eth_usd_price,
            eth_balance_wei,
            plan: plan.clone(),
        };
        // `tk`'s borrow of `self.portfolio` ends here (last use above), so the
        // mutable overlay assignment below is free of it.

        let seq = next_task_seq();
        let title = format!("Send {amount} {symbol}");
        let subtitle = Some(format!(
            "to {}",
            recipient_name.unwrap_or_else(|| short_address(recipient))
        ));
        let action = sign_review::SignAction::Send { plan, quote: None };
        self.sign_review = Some(sign_review::SignReview::pending(
            title,
            subtitle,
            Vec::new(),
            None,
            seq,
            action,
        ));
        let local_names = build_local_names(&self.accounts, &self.safes, &self.contacts);
        spawn_send_prepare(self.network.clone(), seq, seed, local_names)
    }

    /// Open the review of a send from a security-key smart account: the same
    /// overlay, showing the ERC-4337 operation that will carry it. Prepare
    /// reads the chain and asks the user's bundler for gas limits; nothing is
    /// signed until the key is touched.
    fn open_user_op_review(
        &mut self,
        plan: SendPlan,
        amount: String,
        token_idx: usize,
        resolved_name: Option<String>,
    ) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        let Some(tk) = self.portfolio.get(token_idx) else {
            warn!("user operation review: refused — token index out of range");
            return Task::none();
        };
        let symbol = tk.symbol.clone();
        let recipient = plan.recipient;
        let picker = self.recipient_picker(Some(self.active_index), None);
        let recipient_name = picker
            .name_for(recipient)
            .map(|s| s.to_string())
            .or(resolved_name);
        let (to, value, data) = plan.tx_target();
        self.open_user_op_review_for(
            plan.chain,
            plan.from,
            vec![crate::aa::erc7579::Call { to, value, data }],
            format!("Send {amount} {symbol}"),
            Some(format!(
                "to {}",
                recipient_name.unwrap_or_else(|| short_address(recipient))
            )),
            None,
            sign_review::UserOpOrigin::Send,
        )
    }

    /// Open the review of `calls` made by the active security-key account as
    /// one operation on `net`. Every flow that has such an account do
    /// something on-chain comes through here: the calls are all it brings.
    /// `note` leads the review's note (a failed preflight, say).
    #[allow(clippy::too_many_arguments)]
    fn open_user_op_review_for(
        &mut self,
        net: crate::chain::NetworkId,
        from: Address,
        calls: Vec<crate::aa::erc7579::Call>,
        title: String,
        subtitle: Option<String>,
        note: Option<String>,
        origin: sign_review::UserOpOrigin,
    ) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        let key_note = "Your security key signs this operation's hash. It can't show you what \
                        it signs, so this screen is the check.";
        let seq = next_task_seq();
        self.sign_review = Some(sign_review::SignReview::pending(
            title,
            subtitle,
            Vec::new(),
            Some(match note {
                Some(n) => format!("{n} {key_note}"),
                None => key_note.to_string(),
            }),
            seq,
            sign_review::SignAction::UserOp {
                account_index: self.active_index,
                prepared: None,
                origin,
            },
        ));
        let desc = self.active_signer_descriptor();
        let local_names = build_local_names(&self.accounts, &self.safes, &self.contacts);
        spawn_user_op_prepare(
            self.network.clone(),
            seq,
            desc,
            net,
            from,
            calls,
            local_names,
        )
    }

    /// Confirm on a smart account's operation: take the PIN out of the review,
    /// have the key sign the pinned operation, and hand it to the bundler.
    fn dispatch_user_op_sign(&mut self) -> Task<Message> {
        let Some(review) = self.sign_review.as_ref() else {
            return Task::none();
        };
        let sign_review::SignAction::UserOp {
            account_index,
            prepared: Some(prepared),
            origin,
        } = &review.action
        else {
            warn!("user operation: confirm dropped — not prepared yet");
            return Task::none();
        };
        let (account_index, prepared, origin) = (*account_index, prepared.clone(), *origin);
        if review.confirm_disabled || review.key_pin.expose().is_empty() {
            return Task::none();
        }
        // The review pinned an account by position; it must still be the
        // active one, and still derive the address the operation is from.
        let account = match self
            .accounts
            .get(account_index)
            .filter(|_| account_index == self.active_index)
            .and_then(crate::wallet::security_key_account_of)
        {
            Some(Ok(a)) if a.address() == prepared.op.sender => a,
            Some(Err(e)) => return self.user_op_error(e.to_string()),
            Some(Ok(_)) | None => {
                return self.user_op_error("the active account changed — review again".to_string());
            }
        };
        if self.is_signing_busy() {
            return self.user_op_error(
                "another signing operation is in progress — try again in a moment".to_string(),
            );
        }
        let url = match crate::settings::bundler().endpoint(prepared.chain_id) {
            Ok(u) => u,
            Err(e) => return self.user_op_error(e.to_string()),
        };
        let bundler =
            crate::aa::bundler::Bundler::new(url, prepared.entry_point, prepared.chain_id);
        // Serializes signing: the Send pane's own busy flag for a send, the
        // shared in-flight flag (cleared when the result lands) for the rest.
        match origin {
            sign_review::UserOpOrigin::Send => {
                if let Modal::Send(p) = &mut self.modal {
                    p.mark_busy();
                }
            }
            sign_review::UserOpOrigin::TxBuilder => self.order_op_in_flight = true,
        }
        let pin: secrecy::SecretString = match self.sign_review.as_mut() {
            Some(r) => {
                r.signing_since = Some(Instant::now());
                r.signing_progress = Some(sign_review::SigningKind::SecurityKey);
                r.error = None;
                // The field is emptied either way: a retry types the PIN again.
                let pin = mem::replace(&mut r.key_pin, "".into());
                pin.expose().to_string().into()
            }
            None => return Task::none(),
        };
        info!(
            chain_id = prepared.chain_id,
            sender = %prepared.op.sender,
            hash = %format!("{:#x}", prepared.hash),
            "user operation: signing with the security key",
        );
        Task::perform(
            async move {
                let signed = tokio::task::spawn_blocking(move || {
                    crate::aa::send::sign(&prepared, account.as_ref(), &pin)
                })
                .await
                .map_err(|_| "signing with the security key stopped unexpectedly".to_string())?
                .map_err(|e| e.to_string())?;
                let hash = crate::aa::send::submit(&bundler, &signed)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>((hash, bundler))
            },
            |result| match result {
                Ok((hash, bundler)) => Message::UserOpSubmitted {
                    hash,
                    bundler: Box::new(bundler),
                },
                Err(e) => Message::Signed {
                    tag: SignTag::UserOp,
                    signer: None,
                    result: Err(e),
                },
            },
        )
    }

    /// Put `message` on the open review and leave it in its confirm phase.
    fn user_op_error(&mut self, message: String) -> Task<Message> {
        warn!(error = %message, "user operation: not signed");
        if let Some(r) = self.sign_review.as_mut() {
            r.error = Some(message);
        }
        Task::none()
    }

    /// The bundler has the signed operation. From here it can't be signed
    /// again from this review, whatever the wait for a block turns up.
    fn on_user_op_submitted(
        &mut self,
        hash: B256,
        bundler: crate::aa::bundler::Bundler,
    ) -> Task<Message> {
        info!(hash = %format!("{hash:#x}"), "user operation: accepted by the bundler");
        if let Some(r) = self.sign_review.as_mut()
            && matches!(r.action, sign_review::SignAction::UserOp { .. })
        {
            r.signing_progress = Some(sign_review::SigningKind::UserOpPending { hash });
            r.broadcast = Some(hash);
            r.error = None;
        }
        Task::perform(
            async move {
                let receipt = crate::aa::send::wait_for_receipt(
                    &bundler,
                    hash,
                    USER_OP_POLL_INTERVAL,
                    USER_OP_WAIT,
                )
                .await
                .map_err(|e| e.to_string())?;
                if receipt.success {
                    Ok(SignOutcome::Tx(receipt.transaction_hash))
                } else {
                    Err(match receipt.reason {
                        Some(reason) => {
                            format!("the operation was included but its call failed: {reason}")
                        }
                        None => "the operation was included but its call failed; the fee \
                                 was still paid"
                            .to_string(),
                    })
                }
            },
            |result| Message::Signed {
                tag: SignTag::UserOp,
                signer: None,
                result,
            },
        )
    }

    /// User confirmed an EOA send review — park the signer, mark the host pane
    /// busy (so the dashboard-leave / concurrent-signing gates see it), keep the
    /// overlay up in its "waiting for a signature" phase, and broadcast. The
    /// `SendBroadcastReturn` handler resolves the overlay (success closes it and
    /// drives the pane to its success screen; a failure keeps it up with the
    /// error so the user can retry Confirm). Mirrors `dispatch_pool_sign`.
    fn dispatch_send_sign(&mut self) -> Task<Message> {
        let (plan, quote) = match self.sign_review.as_ref().map(|r| &r.action) {
            Some(sign_review::SignAction::Send {
                plan,
                quote: Some(q),
            }) => (plan.clone(), q.clone()),
            _ => {
                warn!("send: confirm dropped — quote not prepared yet");
                return Task::none();
            }
        };
        if self.is_signing_busy() {
            warn!("send: sign dispatch blocked — another signing op in progress");
            if let Some(r) = self.sign_review.as_mut() {
                r.error = Some(
                    "another signing operation is in progress — try again in a moment".to_string(),
                );
            }
            return Task::none();
        }
        // Mark the host pane busy (drives `is_send_busy`) and keep the overlay in
        // its waiting phase for the duration of the sign + broadcast.
        if let Modal::Send(p) = &mut self.modal {
            p.mark_busy();
        }
        if let Some(r) = self.sign_review.as_mut() {
            r.signing_since = Some(Instant::now());
            r.error = None;
        }
        info!(
            chain_id = plan.chain.chain_id(),
            from = %plan.from,
            recipient = %plan.recipient,
            "send: dispatching broadcast via sign_review overlay",
        );
        let desc = self.active_signer_descriptor();
        let signer = mem::replace(&mut self.signer, KaoSigner::ViewOnly(self.address));
        let handoff = handoff_with(signer);
        spawn_broadcast_task(self.network.clone(), handoff, desc, plan, quote)
    }

    /// Open the unified sign-review overlay for a **Safe** send. Mirrors
    /// `open_send_review` but for the Safe execTransaction ceremony: the pane
    /// hosts recipient/amount underneath, this snapshots the request + display
    /// metadata and spawns the combined hash-prepare + inner-sim, and the review
    /// shows the exact `safeTxHash` once it lands. Confirm/secondary then execute
    /// or propose against that pinned hash. `can_execute` = the wallet holds a
    /// threshold of signable owners (so both actions are offered).
    fn open_safe_send_review(
        &mut self,
        req: SafeSendRequest,
        token_idx: usize,
        can_execute: bool,
        resolved_name: Option<String>,
    ) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        let Some(tk) = self.portfolio.get(token_idx) else {
            warn!("safe-send review: refused — token index out of range");
            return Task::none();
        };
        let symbol = tk.symbol.clone();
        let token_contract = tk.contract;
        let amount_str = alloy::primitives::utils::format_units(req.amount_units, tk.decimals)
            .map(|v| trim_trailing_decimal_zeros(&v))
            .unwrap_or_else(|_| "?".to_string());

        let recipient = req.recipient;
        let picker = self.recipient_picker(None, self.active_safe);
        let contact_name = picker.name_for(recipient).map(|s| s.to_string());
        let recipient_in_book = contact_name.is_some();
        let recipient_name = contact_name.or(resolved_name);

        // The owners that will sign now (execute path) — the first `threshold`
        // signable, mapped to addresses for the "Signing with" card.
        let signing_addresses: Vec<Address> = req
            .signable_indices
            .iter()
            .filter_map(|&idx| self.accounts.get(idx as usize).and_then(account_address))
            .take(req.threshold as usize)
            .collect();
        let owner_count = self
            .active_safe_descriptor()
            .map(|d| d.owners.len())
            .unwrap_or(req.threshold as usize);

        let seed = SafeReviewSeed {
            amount_str: amount_str.clone(),
            symbol: symbol.clone(),
            token_contract,
            recipient_name: recipient_name.clone(),
            recipient_in_book,
            owner_count,
            signing_addresses,
        };

        let seq = next_task_seq();
        let title = format!("Send {amount_str} {symbol}");
        let subtitle = Some(format!(
            "from Safe {} to {}",
            short_address(req.safe_address),
            recipient_name.unwrap_or_else(|| short_address(recipient))
        ));
        let note = Some(
            "A Safe transaction — each owner signs the safeTxHash shown above. Verify it on \
             every device."
                .to_string(),
        );
        let action = sign_review::SignAction::SafeSend {
            req: req.clone(),
            can_execute,
        };
        self.sign_review = Some(sign_review::SignReview::pending(
            title,
            subtitle,
            Vec::new(),
            note,
            seq,
            action,
        ));
        spawn_safe_send_prepare(self.network.clone(), seq, req, seed)
    }

    /// User confirmed a Safe send review — collect the signing owners (or the
    /// single proposer), keep the overlay open in its waiting phase, and dispatch
    /// the (unchanged) execute / propose task against the reviewed `(nonce,
    /// hash)` pin. `execute` = "sign & execute now"; else "propose to co-signers".
    /// Mirrors the pane's old Confirm/Propose intercepts.
    fn dispatch_safe_send(&mut self, execute: bool) -> Task<Message> {
        let (req, can_execute) = match self.sign_review.as_ref().map(|r| &r.action) {
            Some(sign_review::SignAction::SafeSend { req, can_execute })
                if req.prepared.is_some() =>
            {
                (req.clone(), *can_execute)
            }
            _ => {
                warn!("safe-send: dispatch dropped — reviewed hash not ready");
                return Task::none();
            }
        };
        if self.is_signing_busy() {
            if let Some(r) = self.sign_review.as_mut() {
                r.error = Some(
                    "another signing operation is in progress — try again in a moment".to_string(),
                );
            }
            return Task::none();
        }
        // Build the dispatch task first (owner collection can fail); only commit
        // to the waiting state once we know we can proceed. Each branch also
        // returns the ceremony plan the waiting card lays out (per-owner device
        // prompts) once signing is in flight.
        let (task, signing_kind) = if execute && can_execute {
            // Keep the account index alongside each descriptor: `filter_map` may
            // drop dangling/view-only indices, so `signable_indices[i]` no longer
            // aligns with the kept owners — the index is needed for the label.
            let signer_pairs: Vec<(usize, AccountDescriptor)> = req
                .signable_indices
                .iter()
                .filter_map(|&idx| {
                    self.accounts
                        .get(idx as usize)
                        .cloned()
                        .map(|d| (idx as usize, d))
                })
                .take(req.threshold as usize)
                .collect();
            if (signer_pairs.len() as u32) < req.threshold {
                if let Some(r) = self.sign_review.as_mut() {
                    r.error = Some(
                        "Not enough signable owners linked to this Safe to meet its threshold — \
                         propose to co-signers instead."
                            .to_string(),
                    );
                }
                return Task::none();
            }
            let executor = first_local_account_of(&self.accounts);
            let executor_key = executor.map(|(_, key)| key);
            let owners = signer_pairs
                .iter()
                .map(|(i, d)| signing_owner_of(*i, d))
                .collect();
            let kind = sign_review::SigningKind::SafeExecute {
                owners,
                gas_payer: executor
                    .and_then(|(idx, _)| self.accounts.get(idx).map(|d| signing_owner_of(idx, d))),
            };
            let signer_owners: Vec<AccountDescriptor> =
                signer_pairs.into_iter().map(|(_, d)| d).collect();
            info!(
                safe = %req.safe_address,
                to = %req.recipient,
                threshold = req.threshold,
                "safe-send: dispatching execute via sign_review overlay",
            );
            (
                spawn_safe_broadcast_task(self.network.clone(), req, signer_owners, executor_key),
                kind,
            )
        } else {
            let Some((idx, owner_desc)) = req.signable_indices.first().and_then(|&idx| {
                self.accounts
                    .get(idx as usize)
                    .cloned()
                    .map(|d| (idx as usize, d))
            }) else {
                if let Some(r) = self.sign_review.as_mut() {
                    r.error = Some("no signable owner linked to this Safe".to_string());
                }
                return Task::none();
            };
            let kind = sign_review::SigningKind::SafePropose {
                owner: signing_owner_of(idx, &owner_desc),
            };
            info!(
                safe = %req.safe_address,
                to = %req.recipient,
                "safe-send: dispatching propose via sign_review overlay",
            );
            (
                spawn_safe_propose_task(self.network.clone(), owner_desc, req),
                kind,
            )
        };
        if let Modal::Send(p) = &mut self.modal {
            p.mark_busy();
        }
        if let Some(r) = self.sign_review.as_mut() {
            r.signing_since = Some(Instant::now());
            r.signing_progress = Some(signing_kind);
            r.error = None;
        }
        task
    }

    // ── Transaction Builder ──────────────────────────────────────────────

    /// Identity + chain context for the Transaction Builder:
    /// `(address, chain, is_safe, safe_version, eoa_can_batch)`.
    ///
    /// `address` is who the batch executes **as** — the active Safe, or the
    /// plain EOA. The builder compares it against the previous refresh and
    /// drops the queue when it moves, so a batch composed as one account can
    /// never be re-shaped under another. `eoa_can_batch` is whether the active
    /// plain-EOA signer can authorize an EIP-7702 delegation (Local / Ledger)
    /// — the gate for atomic EOA batching.
    /// `(identity, chain, is_safe, safe_version, eoa_can_batch, can_sign)` for
    /// the Builder pane.
    fn txbuilder_identity(&self) -> (Address, Chain, bool, Option<String>, bool, bool) {
        match self.active_safe_descriptor() {
            Some(d) => (
                Address::from(d.address),
                Chain::from_chain_id(d.chain_id).unwrap_or(Chain::Mainnet),
                true,
                Some(d.version.clone()),
                false,
                // A Safe's signing capability is a question about which owner
                // keys are linked, which the review's own copy answers.
                true,
            ),
            None => (
                self.address,
                Chain::Mainnet,
                false,
                None,
                // A security-key account batches natively (one operation, any
                // number of calls) and signs at review time.
                self.signer.supports_7702() || self.active_is_security_key(),
                self.build_eoa_context().is_ok() || self.active_is_security_key(),
            ),
        }
    }

    /// Push the live identity into the Transaction Builder pane.
    ///
    /// Called before the pane processes a message, and again the moment a Safe
    /// is activated or stepped out of. That second call used to be missing, and
    /// was invisible while a non-swappable Safe also bounced the user off the
    /// Apps tab entirely: now that Apps is always reachable, the user stays on
    /// the Builder across the switch, and without this the pane would keep
    /// rendering the previous identity's chip, refusal banner and queue over the
    /// new one. The pane drops the queue itself when the identity moves.
    fn refresh_txbuilder_context(&mut self) {
        let (addr, chain, is_safe, version, can_batch, can_sign) = self.txbuilder_identity();
        let customs: Vec<(u64, String)> = settings::enabled_custom_networks()
            .into_iter()
            .map(|n| (n.chain_id, n.name))
            .collect();
        self.apps
            .set_txbuilder_context(addr, chain, is_safe, version, can_batch, can_sign, customs);
        self.apps
            .set_approvals_identity(addr, is_safe.then_some(chain));
    }

    fn handle_approvals_step(&mut self, next: Option<approvals_app::Outcome>) -> Task<Message> {
        next.map_or_else(Task::none, |o| self.handle_approvals_outcome(o))
    }

    fn handle_approvals_outcome(&mut self, o: approvals_app::Outcome) -> Task<Message> {
        use approvals_app::Outcome as O;
        crate::trace::outcome("approvals", o.name());
        let network = self.network.clone();
        match o {
            // Both handled inside the Apps pane; neither reaches here.
            O::Close | O::Revoke { .. } => Task::none(),
            O::Head { seq, chain } => Task::perform(
                async move { crate::approvals::head(&*network, chain).await },
                move |result| Message::ApprovalsHead { seq, result },
            ),
            O::Logs {
                seq,
                chain,
                owner,
                from,
                to,
            } => Task::perform(
                async move { crate::approvals::scan_window(&*network, chain, owner, from, to).await },
                move |result| Message::ApprovalsLogs {
                    seq,
                    from,
                    to,
                    result,
                },
            ),
            O::Verify {
                seq,
                chain,
                owner,
                mut candidates,
            } => {
                // The portfolio is the active identity's, so its held tokens
                // on this chain are the ones worth checking without a log.
                let held: Vec<Address> = self
                    .portfolio
                    .iter()
                    .filter(|t| {
                        t.chain == crate::chain::NetworkId::Builtin(chain)
                            && !t.balance_raw.is_zero()
                    })
                    .filter_map(|t| t.contract)
                    .collect();
                candidates.extend(crate::approvals::seed_candidates(chain, &held));
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                Task::perform(
                    async move {
                        crate::approvals::verify(&*network, chain, owner, candidates, now).await
                    },
                    move |result| Message::ApprovalsVerified { seq, result },
                )
            }
        }
    }

    fn drain_txbuilder_delegation_probe(&mut self) -> Task<Message> {
        match self.apps.txbuilder_pane().take_pending_delegation_probe() {
            Some((seq, chain, address)) => {
                spawn_txbuilder_delegation_probe(self.network.clone(), seq, chain, address)
            }
            None => Task::none(),
        }
    }

    fn handle_txbuilder_outcome(&mut self, o: tx_builder::Outcome) -> Task<Message> {
        use tx_builder::Outcome as O;
        match o {
            O::Close => Task::none(),
            O::CopyText(s) => self.arm_clipboard_clear(s),
            O::CopyPlain(s) => self.copy_without_clear(s),
            O::ResolveContract {
                seq,
                chain,
                address,
            } => spawn_txbuilder_resolve(self.network.clone(), seq, chain, address),
            O::FetchVerifiedAbi {
                seq,
                chain_id,
                address,
                walked,
            } => spawn_txbuilder_verified_abi(seq, chain_id, address, walked),
            O::Read { seq, net, to, data } => {
                spawn_txbuilder_read(self.network.clone(), seq, net, to, data)
            }
            O::ProbeCode { seq, net, address } => {
                spawn_txbuilder_code_probe(self.network.clone(), seq, net, address)
            }
            O::ResolveName { seq, slot, name } => {
                spawn_txbuilder_name_resolve(self.network.clone(), seq, slot, name)
            }
            O::Simulate { seq, chain, calls } => {
                let from = self
                    .active_safe_descriptor()
                    .map_or(self.address, |d| Address::from(d.address));
                spawn_txbuilder_simulate(self.network.clone(), seq, chain, from, calls)
            }
            O::Review {
                calls,
                queue_map,
                preflight,
                sim,
                fee_caveats,
            } => self.open_txbuilder_review(
                calls,
                queue_map,
                preflight,
                sim.map(|s| *s),
                fee_caveats,
            ),
            O::PersistTemplates { list, rollback } => {
                if let Err(e) = crate::txbuilder::templates::save(&list) {
                    // The pane already applied the change optimistically. Put
                    // its list back and say so: a `warn!` alone left a deleted
                    // template on screen until the next session resurrected it,
                    // and a rename that never reached disk looked like it had.
                    warn!(error = %e, "tx-builder: failed to persist templates");
                    let pane = self.apps.txbuilder_pane();
                    // Complete by construction: `persist` only emits this
                    // outcome when the loaded list was whole, so its
                    // pre-mutation snapshot is whole too.
                    pane.set_templates(crate::txbuilder::templates::Loaded {
                        templates: rollback,
                        dropped: 0,
                    });
                    pane.set_error(format!(
                        "Couldn't save your templates: {e}. The list has been put back the way \
                         it was — nothing changed on disk."
                    ));
                }
                Task::none()
            }
            O::RevokeDelegation => self.open_txbuilder_revoke_review(),
        }
    }

    /// Snapshot the batch request from the active identity and open the
    /// sign-review overlay (reviewed == signed).
    fn open_txbuilder_review(
        &mut self,
        calls: Vec<crate::txbuilder::QueuedCall>,
        queue_map: tx_builder::QueueMap,
        preflight: tx_builder::Preflight,
        sim: Option<crate::txbuilder::sim::BatchSimResult>,
        fee_caveats: Vec<String>,
    ) -> Task<Message> {
        if self.sign_review.is_some() || calls.is_empty() {
            return Task::none();
        }
        // A security-key account runs the queue as one operation: its own
        // `execute` makes every call, all or nothing, with no delegation and no
        // MultiSend in between.
        if self.active_safe_descriptor().is_none() && self.active_is_security_key() {
            let net = self.apps.txbuilder_selected_net();
            let mut fee_caveats = fee_caveats;
            fee_caveats.push(
                "excludes what a smart account adds: signature verification and the \
                 bundler's share. The Network fee card above is the ceiling."
                    .to_string(),
            );
            let economics = build_batch_economics(
                &calls,
                sim.as_ref(),
                matches!(preflight, tx_builder::Preflight::Passed { stale: true, .. }),
                self.address,
                net,
                &self.portfolio,
                fee_caveats,
            );
            let title = if calls.len() == 1 {
                calls[0].title.clone()
            } else {
                format!("Batch of {} calls", calls.len())
            };
            let subtitle = (calls.len() > 1)
                .then(|| "one operation — every call succeeds, or none does".to_string());
            let task = self.open_user_op_review_for(
                net,
                self.address,
                calls
                    .iter()
                    .map(|c| crate::aa::erc7579::Call {
                        to: c.to,
                        value: c.value,
                        data: c.data.clone(),
                    })
                    .collect(),
                title,
                subtitle,
                preflight.warning(),
                sign_review::UserOpOrigin::TxBuilder,
            );
            if let Some(r) = self.sign_review.as_mut() {
                r.economics = Some(economics);
            }
            return task;
        }
        let req = match self.build_txbuilder_request(&calls, queue_map) {
            Ok(r) => r,
            Err(e) => {
                // Drive the reason onto the pane the user is looking at. A bare
                // `warn!` here meant the primary button registered the click and
                // nothing on screen changed — indistinguishable from a hang, and
                // permanent for a Safe too old to have a MultiSend deployment.
                warn!(error = %e, "tx-builder: refusing to open review");
                self.apps.txbuilder_pane().set_error(e);
                return Task::none();
            }
        };
        let seq = next_task_seq();
        // What this batch leaves standing in allowance terms. A verdict, not a
        // count: the count could not distinguish a revoke that closes one of
        // *this batch's* grants from an unrelated one, so it printed the
        // flash-approval guarantee over batches that left MAX standing.
        let allowances = crate::txbuilder::flash_approval::allowance_verdict(&calls);
        let (title, subtitle, note, can_execute) = txbuilder_review_copy(&req, &allowances);
        // A failed or absent preflight leads the note: it's the one thing here
        // that says this batch is expected not to work.
        let note = match (preflight.warning(), note) {
            (Some(w), Some(n)) => Some(format!("{w} {n}")),
            (Some(w), None) => Some(w),
            (None, n) => n,
        };
        let action = sign_review::SignAction::TxBuilder {
            req: req.clone(),
            can_execute,
            preflight: preflight.clone(),
        };
        // Signer-relative economics: the calls execute as the Safe on the
        // MultiSend path and as the account itself on the EOA path, and that is
        // the balance the user is reasoning about.
        let (sender, net) = match &req {
            tx_builder::BatchSignRequest::Safe(s) => (s.safe, s.chain.into()),
            tx_builder::BatchSignRequest::Eoa(e) => (e.from, e.net),
        };
        let economics = build_batch_economics(
            &calls,
            sim.as_ref(),
            // The one verdict that carries staleness. Every other shape either
            // has no numbers to go stale or is already refused.
            matches!(preflight, tx_builder::Preflight::Passed { stale: true, .. }),
            sender,
            net,
            &self.portfolio,
            fee_caveats,
        );
        let mut review =
            sign_review::SignReview::pending(title, subtitle, Vec::new(), note, seq, action);
        review.economics = Some(economics);
        // The Safe arm re-derives its label once the prepare pins the hash (it
        // needs the execute/propose fork); the EOA arm has no such pass, so its
        // override is set here and never revisited.
        if matches!(req, tx_builder::BatchSignRequest::Eoa(_)) && preflight.softens_confirm() {
            review.confirm_label = Some("Sign anyway ⚠".to_string());
        }
        self.sign_review = Some(review);
        let local_names = build_local_names(&self.accounts, &self.safes, &self.contacts);
        spawn_txbuilder_prepare(self.network.clone(), seq, req, local_names)
    }

    /// Open the sign-review overlay for an EIP-7702 revocation: one
    /// authorization to the zero address and no calls.
    fn open_txbuilder_revoke_review(&mut self) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        if self.active_safe_descriptor().is_some() {
            self.apps.txbuilder_pane().set_error(
                "a Safe is not an EIP-7702 account — there is no delegation to remove".into(),
            );
            return Task::none();
        }
        if let Err(e) = self.build_eoa_context() {
            self.apps.txbuilder_pane().set_error(e);
            return Task::none();
        }
        if !self.signer.supports_7702() {
            self.apps.txbuilder_pane().set_error(
                "Removing a delegation needs a software key or a Ledger (EIP-7702)".into(),
            );
            return Task::none();
        }
        let net = self.apps.txbuilder_selected_net();
        if net.is_custom() {
            self.apps
                .txbuilder_pane()
                .set_error("Removing a delegation isn't available on a custom network".into());
            return Task::none();
        }
        let req = tx_builder::BatchSignRequest::Eoa(tx_builder::EoaBatchRequest {
            net,
            from: self.address,
            calls: Vec::new(),
            queue_map: tx_builder::QueueMap {
                prepends: 0,
                queued: 0,
            },
            prepared: None,
        });
        let seq = next_task_seq();
        let allowances = crate::txbuilder::flash_approval::allowance_verdict(&[]);
        let (title, subtitle, note, can_execute) = txbuilder_review_copy(&req, &allowances);
        let action = sign_review::SignAction::TxBuilder {
            req: req.clone(),
            can_execute,
            preflight: tx_builder::Preflight::NotApplicable,
        };
        let economics = build_batch_economics(
            &[],
            None,
            false,
            self.address,
            net,
            &self.portfolio,
            vec![
                "This transaction only clears the account's EIP-7702 delegation — it moves no \
                 tokens. Gas is a fixed budget (the authorization's intrinsic cost), not an \
                 estimate of executed code."
                    .into(),
            ],
        );
        let mut review =
            sign_review::SignReview::pending(title, subtitle, Vec::new(), note, seq, action);
        review.economics = Some(economics);
        self.sign_review = Some(review);
        let local_names = build_local_names(&self.accounts, &self.safes, &self.contacts);
        spawn_txbuilder_prepare(self.network.clone(), seq, req, local_names)
    }
}

/// Build the review's "what this moves and what it costs" block.
///
/// Pure, so the whole economics surface can be pinned by tests without a live
/// dashboard — same reason [`txbuilder_review_copy`] is.
///
/// Two independent sources, deliberately kept distinguishable:
/// - **native value** comes from the calls themselves and is always known, so
///   an unsimulated batch (a custom network, or a preflight never run) still
///   states the ETH it moves;
/// - **token movement** comes from the simulation's `Transfer` logs, and is
///   only claimed when a simulation actually succeeded. `simulated: false`
///   makes the card say the list is partial rather than let an empty list read
///   as "moves no tokens".
///
/// Everything is signer-relative: `sender` is the address the calls execute as
/// — the Safe for a MultiSend delegatecall, the account itself for an EOA —
/// which is the account whose balance the user is reasoning about.
///
/// **Fungible transfers are netted per token, not listed per log.**
/// `BatchSimResult::transfers` is the concatenation of every `Transfer` event
/// across every step, so a single swap arrives here as the hop into the pool,
/// the hop out of it, and whatever the router did in between. Rendered raw that
/// is eight rows the user has to reconcile by hand, several of them between two
/// third parties; netted it is the two lines they actually asked for. Transfers
/// touching neither side of the signer cancel out of the sum by construction,
/// which is the correct treatment: they are not a change to this account's
/// balance, and every one of them is already on a leg above.
///
/// NFTs are exempt from the netting — token ids don't sum — so they are listed
/// individually, and only when the signer is a party.
fn build_batch_economics(
    calls: &[crate::txbuilder::QueuedCall],
    sim: Option<&crate::txbuilder::sim::BatchSimResult>,
    stale: bool,
    sender: Address,
    net: crate::chain::NetworkId,
    portfolio: &[crate::portfolio::LiveToken],
    fee_caveats: Vec<String>,
) -> sign_review::BatchEconomics {
    use sign_review::{MoveDirection, MovedAmount};

    let mut moves = Vec::new();

    // Native value the calls carry. Summed across the batch: one line for "this
    // transaction moves 0.4 ETH" beats N lines the user has to add up, and the
    // per-call figure is already on each leg.
    let native: U256 = calls
        .iter()
        .fold(U256::ZERO, |acc, c| acc.saturating_add(c.value));
    if !native.is_zero() {
        let symbol = net.builtin().map_or("native coin", |c| c.native_symbol());
        moves.push(MovedAmount {
            amount: format!(
                "{} {symbol}",
                crate::portfolio::format_token_balance(native, 18).0
            ),
            direction: MoveDirection::Out,
        });
    }

    // Token movement, only from a simulation that actually succeeded. A revert
    // performs no net transfer, and `simulate_batch` clears the list on one —
    // so treating any non-success as "no token rows, and say the list is
    // partial" is both correct and the safe direction to be wrong in.
    let simulated = sim.is_some_and(|s| s.is_success());
    if let Some(s) = sim.filter(|s| s.is_success()) {
        // Net per token, in first-seen order so the rows keep the batch's own
        // narrative (what you spent, then what you got) rather than an address
        // sort. `(in, out)` accumulators rather than a signed integer: U256 has
        // no negative, and the pair is what the sign is derived from anyway.
        let mut order: Vec<Address> = Vec::new();
        let mut totals: std::collections::HashMap<Address, (U256, U256)> =
            std::collections::HashMap::new();
        for tr in s.transfers.iter().filter(|tr| !tr.is_nft) {
            let incoming = tr.to == sender;
            let outgoing = tr.from == sender;
            // A self-transfer nets to nothing and a third-party hop is not this
            // account's balance; both fall out here rather than at render time.
            if incoming == outgoing {
                continue;
            }
            let e = totals.entry(tr.token).or_insert_with(|| {
                order.push(tr.token);
                (U256::ZERO, U256::ZERO)
            });
            if incoming {
                e.0 = e.0.saturating_add(tr.value);
            } else {
                e.1 = e.1.saturating_add(tr.value);
            }
        }
        for token in order {
            let (inc, out) = totals[&token];
            // Exactly equal in and out is a round trip that left the balance
            // where it started — a row reading "0 USDC" states a change that
            // did not happen.
            let (value, direction) = match inc.cmp(&out) {
                std::cmp::Ordering::Equal => continue,
                std::cmp::Ordering::Greater => (inc - out, MoveDirection::In),
                std::cmp::Ordering::Less => (out - inc, MoveDirection::Out),
            };
            moves.push(MovedAmount {
                amount: format_token_amount(token, value, false, net, portfolio),
                direction,
            });
        }
        // NFTs: token ids don't sum, so each one the signer is a party to gets
        // its own row.
        for tr in s.transfers.iter().filter(|tr| tr.is_nft) {
            let direction = if tr.to == sender {
                MoveDirection::In
            } else if tr.from == sender {
                MoveDirection::Out
            } else {
                continue;
            };
            moves.push(MovedAmount {
                amount: format_token_amount(tr.token, tr.value, true, net, portfolio),
                direction,
            });
        }
    }

    sign_review::BatchEconomics {
        moves,
        simulated,
        verified: sim.is_some_and(|s| s.verified),
        stale,
        // Gas and the base fee are only meaningful off a run that executed.
        gas_used: sim.filter(|s| s.is_success()).map_or(0, |s| s.gas_used),
        base_fee_per_gas: sim
            .filter(|s| s.is_success())
            .map_or(0, |s| s.base_fee_per_gas),
        fee_caveats,
    }
}

/// Denominate a token amount for display, resolving the contract against the
/// live portfolio for a symbol and decimals.
///
/// Mirrors `sim_view::transfer_row`'s fallback exactly: an unknown contract
/// renders raw base units against a shortened address rather than guessing 18
/// decimals, because a guessed denomination is a wrong number stated with
/// confidence.
fn format_token_amount(
    token: Address,
    value: U256,
    is_nft: bool,
    net: crate::chain::NetworkId,
    portfolio: &[crate::portfolio::LiveToken],
) -> String {
    // Match on (chain, contract): the portfolio is multi-chain, and the same
    // contract address on L1 and an L2 is not the same token.
    let known = portfolio
        .iter()
        .find(|p| p.chain == net && p.contract == Some(token));
    match known {
        Some(tk) if is_nft => format!("#{value} {}", tk.symbol),
        Some(tk) => format!(
            "{} {}",
            crate::portfolio::format_token_balance(value, tk.decimals).0,
            tk.symbol
        ),
        None => {
            let bytes = token.as_slice();
            let head = alloy::hex::encode(&bytes[..4]);
            let tail = alloy::hex::encode(&bytes[bytes.len() - 4..]);
            if is_nft {
                format!("#{value} of 0x{head}…{tail}")
            } else {
                format!("{value} units of 0x{head}…{tail}")
            }
        }
    }
}

/// The review overlay's header copy for a batch: `(title, subtitle, note,
/// can_execute)`. Pure — the whole "what does the user read before signing"
/// surface, so it can be pinned by tests without a live dashboard.
fn txbuilder_review_copy(
    req: &tx_builder::BatchSignRequest,
    allowances: &crate::txbuilder::flash_approval::AllowanceVerdict,
) -> (String, Option<String>, Option<String>, bool) {
    let (title, subtitle, note, can_execute) = match req {
        tx_builder::BatchSignRequest::Safe(s) => {
            let can_execute = (s.signable_indices.len() as u32) >= s.threshold;
            (
                format!("Batch · {} → 1 atomic transaction", s.call_count),
                Some(format!(
                    "from Safe {} · {}-of-{} multisig",
                    short_address(s.safe),
                    s.threshold,
                    s.owner_count
                )),
                Some(if can_execute {
                    "Bundled via MultiSendCallOnly — all-or-nothing; if one call reverts, the \
                     whole batch reverts. Verify the safeTxHash on every device."
                        .to_string()
                } else if s.signable_indices.is_empty() {
                    // Below the threshold *and* holding no owner key at all —
                    // this wallet can't even sign the one confirmation a
                    // proposal needs, so it must not promise to queue anything.
                    "Bundled via MultiSendCallOnly — all-or-nothing; if one call reverts, the \
                     whole batch reverts. This wallet holds none of this Safe's owner keys, \
                     so it can neither execute nor propose the batch — link an owner account \
                     first."
                        .to_string()
                } else {
                    format!(
                        "Bundled via MultiSendCallOnly — all-or-nothing; if one call reverts, \
                         the whole batch reverts. This wallet holds {} of the {} owner keys \
                         needed, so the batch is signed once and queued for the remaining \
                         co-signers to confirm. Verify the safeTxHash on every device.",
                        s.signable_indices.len(),
                        s.threshold,
                    )
                }),
                can_execute,
            )
        }
        tx_builder::BatchSignRequest::Eoa(e) => (
            e.title(),
            Some(format!(
                "from {} · on {}",
                short_address(e.from),
                e.net.display_name()
            )),
            Some(if e.is_revoke() {
                "This signs an EIP-7702 authorization to the zero address, which clears the \
                 account's code. After it mines, this account is a plain EOA again. Read the \
                 authorization shown first: unlike the empty transaction that carries it, the \
                 authorization is what actually changes the account."
                    .to_string()
            } else if e.is_batch() {
                // Deliberately does NOT state how many signatures this costs.
                // That depends on whether the account is already delegated,
                // which isn't known until the async prepare reads its code —
                // and this copy is baked at review-open and never revised. The
                // delegation card, which does know, carries the count.
                format!(
                    "{} calls executed atomically from your account via EIP-7702 — \
                     all-or-nothing. Read the account delegation shown first: \
                     unlike the batch, it persists after this transaction.",
                    e.calls.len()
                )
            } else if e.net.is_custom() {
                format!(
                    "A single transaction from your account, broadcast on {} — an \
                     unverified custom network. Kao can't light-client-verify this \
                     chain, so double-check the call below.",
                    e.net.display_name()
                )
            } else {
                format!(
                    "A single transaction from your account, broadcast on {}.",
                    e.net.display_name()
                )
            }),
            true,
        ),
    };
    // Allowance disclosure. Appended for a standing allowance as well as a
    // reset one — the note used to speak up only when something was revoked,
    // which meant the batches worth warning about were the quiet ones.
    let note = match (note, allowances.disclosure()) {
        (Some(n), Some(d)) => Some(format!("{n} {d}")),
        (Some(n), None) => Some(n),
        (None, d) => d,
    };
    (title, subtitle, note, can_execute)
}

/// The Safe execute-or-propose labelling: `(confirm label, secondary label,
/// confirm disabled)`. The same fork the Safe send offers — with the threshold
/// covered locally (`can_execute`), Confirm signs and executes and the second
/// action queues it for co-signers instead; without it, proposing is the only
/// thing this wallet can do, so it becomes the primary action rather than a
/// dead Confirm. `soften` (a preflight that reverted, or none) turns each into
/// an explicit override.
fn safe_exec_labels(
    can_execute: bool,
    no_owner_key: bool,
    soften: bool,
) -> (String, Option<String>, bool) {
    let propose = if soften {
        "Propose anyway ⚠"
    } else {
        "Propose to co-signers"
    };
    if can_execute {
        let execute = if soften {
            "Execute anyway ⚠"
        } else {
            "Sign & execute now"
        };
        (execute.to_string(), Some(propose.to_string()), false)
    } else if no_owner_key {
        // Proposing still costs one owner signature. With no owner key at all,
        // offering the button would promise something the dispatch can only
        // refuse.
        ("No owner key for this Safe".to_string(), None, true)
    } else {
        (propose.to_string(), None, false)
    }
}

/// Who pays for and broadcasts a Safe `execTransaction` that this wallet's own
/// owners execute. The account is the transaction's sender on chain, so it is
/// tied to the Safe publicly and for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecutorPolicy {
    /// The first Local account anywhere in the wallet, or without one the first
    /// signing owner — the Transaction Builder's and the Safe send's rule.
    FirstLocal,
    /// An account already tied to this Safe first: a Local signing owner (it
    /// signs anyway), then a Local account linked to the Safe; only then
    /// [`Self::FirstLocal`]'s choice. For a dapp's transaction (WalletConnect),
    /// where the executor's transaction hash is what the dapp receives.
    SafeLinkedFirst,
}

/// Who signs a confirmed Safe batch, from [`WalletScreen::plan_safe_batch_dispatch`]:
/// the owner that proposes, or the owners that sign (plus the optional Local
/// gas payer) for an execute. `kind` is the waiting card's ceremony plan.
#[derive(Debug)]
enum SafeBatchPlan {
    Propose {
        owner_desc: AccountDescriptor,
        kind: sign_review::SigningKind,
    },
    Execute {
        signer_owners: Vec<AccountDescriptor>,
        executor_key: Option<B256>,
        kind: sign_review::SigningKind,
    },
}

impl WalletScreen {
    /// Build the sign request: a Safe MultiSend batch (active Safe) or an EOA
    /// single call.
    fn build_txbuilder_request(
        &self,
        calls: &[crate::txbuilder::QueuedCall],
        queue_map: tx_builder::QueueMap,
    ) -> Result<tx_builder::BatchSignRequest, String> {
        match self.active_safe_descriptor() {
            Some(d) => {
                // Checked ahead of the MultiSend encoding, as it always was, so
                // an unsupported chain is the reason reported.
                Chain::from_chain_id(d.chain_id)
                    .ok_or_else(|| "Safe is on an unsupported chain".to_string())?;
                let input = crate::txbuilder::multisend::build_multisend_input(calls, &d.version)
                    .map_err(|e| e.to_string())?;
                self.active_safe_batch_request(input, calls.len(), queue_map)
                    .map(tx_builder::BatchSignRequest::Safe)
            }
            None => {
                if calls.is_empty() {
                    return Err("empty batch".to_string());
                }
                // The gate `build_eoa_context`'s own doc claims is universal —
                // "no review is ever built for a signer that can't sign" — and
                // which this arm was the one caller not to apply. Without it a
                // watch-only account got the whole ceremony (overlay, decode,
                // delegation card, three RPC round-trips) before the signer
                // finally refused. The pane refuses first; this is the wall
                // behind it, in case its context is stale.
                self.build_eoa_context()?;
                // The active network the Builder is composing against — a
                // built-in chain, or (single call only) a custom network.
                let net = self.apps.txbuilder_selected_net();
                // A multi-call EOA batch needs a 7702-capable signer *and* a
                // built-in chain; the UI cap already enforces this, but guard
                // here too so a stale request can't reach the delegation path
                // with a hardware/view-only key or on an unverified network.
                if calls.len() > 1 {
                    if !self.signer.supports_7702() {
                        return Err(
                            "atomic batching needs a software key or a Ledger (EIP-7702)"
                                .to_string(),
                        );
                    }
                    if net.is_custom() {
                        return Err(
                            "atomic batching isn't available on custom networks".to_string()
                        );
                    }
                }
                Ok(tx_builder::BatchSignRequest::Eoa(
                    tx_builder::EoaBatchRequest {
                        net,
                        from: self.address,
                        calls: calls.to_vec(),
                        queue_map,
                        // Filled in from the prepared Delegation card; a
                        // multi-call dispatch with this still `None` is refused.
                        prepared: None,
                    },
                ))
            }
        }
    }

    /// The active Safe's signing request for one `SafeTxInput`: the Safe's
    /// identity, version and trust, the owners this wallet can actually sign
    /// with ([`strict_signable_indices`]), and what it knows about the
    /// Transaction Service queue. The Transaction Builder passes its MultiSend
    /// wrapper (`DelegateCall`); WalletConnect passes the dapp's single call
    /// (`Call`). `Err` outside Safe mode or on an unsupported chain.
    fn active_safe_batch_request(
        &self,
        input: crate::safe::tx::SafeTxInput,
        call_count: usize,
        queue_map: tx_builder::QueueMap,
    ) -> Result<tx_builder::SafeBatchRequest, String> {
        let d = self
            .active_safe_descriptor()
            .ok_or_else(|| "no Safe is active".to_string())?;
        let chain = Chain::from_chain_id(d.chain_id)
            .ok_or_else(|| "Safe is on an unsupported chain".to_string())?;
        Ok(tx_builder::SafeBatchRequest {
            safe: Address::from(d.address),
            chain,
            version: d.version.clone(),
            trust: d.trust.clone(),
            threshold: d.threshold,
            owner_count: d.owners.len(),
            signable_indices: strict_signable_indices(d, &self.accounts),
            input,
            queue_map,
            call_count,
            prepared: None,
            // `None` when this wallet has not actually established what is in
            // the Safe's queue — the fetch is still in flight, it errored, or
            // it was never launched. An empty `Vec` used to stand for all
            // four, so "nothing is queued" and "I don't know" chose the same
            // nonce, and only one of those is a fact.
            queued_nonces: (!self.safe_pending_loading && self.safe_pending_error.is_none())
                .then(|| self.safe_pending.iter().map(|p| p.nonce).collect()),
            service_base: d.tx_service_base().to_string(),
        })
    }

    /// Decide who signs a confirmed Safe batch — the `dispatch_txbuilder` Safe
    /// arm minus its side effects. `execute`: the first `threshold` strict
    /// signable owners sign and the first Local account (if any) pays the gas;
    /// otherwise the first signable owner proposes. `Err` carries the
    /// user-facing refusal the overlay shows.
    ///
    /// Does **not** check `sreq.prepared` — callers refuse an unpinned batch
    /// themselves (the Builder drops it silently).
    fn plan_safe_batch_dispatch(
        &self,
        sreq: &tx_builder::SafeBatchRequest,
        execute: bool,
    ) -> Result<SafeBatchPlan, String> {
        self.plan_safe_batch_dispatch_with(sreq, execute, ExecutorPolicy::FirstLocal)
    }

    /// The owners an execute of `sreq` signs with — the first `threshold`
    /// strict signable owners this wallet holds — with their account indices.
    fn safe_exec_signer_pairs(
        &self,
        sreq: &tx_builder::SafeBatchRequest,
    ) -> Vec<(usize, AccountDescriptor)> {
        sreq.signable_indices
            .iter()
            .filter_map(|&idx| {
                self.accounts
                    .get(idx as usize)
                    .cloned()
                    .map(|d| (idx as usize, d))
            })
            .take(sreq.threshold as usize)
            .collect()
    }

    /// Who pays for and broadcasts an execute of `sreq` signed by
    /// `signer_pairs`, under `policy`: `Some((account index, key))` for a Local
    /// account, `None` when the first signing owner re-signs to broadcast.
    fn safe_executor(
        &self,
        sreq: &tx_builder::SafeBatchRequest,
        signer_pairs: &[(usize, AccountDescriptor)],
        policy: ExecutorPolicy,
    ) -> Option<(usize, B256)> {
        let local = |idx: usize| match self.accounts.get(idx) {
            Some(AccountDescriptor::Local { key_bytes, .. }) => Some((idx, key_bytes.to_b256())),
            _ => None,
        };
        let tied = match policy {
            ExecutorPolicy::FirstLocal => None,
            ExecutorPolicy::SafeLinkedFirst => signer_pairs
                .iter()
                .find_map(|(i, _)| local(*i))
                .or_else(|| {
                    self.safes
                        .iter()
                        .find(|d| d.address() == sreq.safe && d.chain_id == sreq.chain.chain_id())
                        .and_then(|d| {
                            d.linked_signer_indices
                                .iter()
                                .find_map(|&i| local(i as usize))
                        })
                }),
        };
        tied.or_else(|| first_local_account_of(&self.accounts))
    }

    /// The account an execute of `sreq` would be paid for and sent from under
    /// `policy`, as the review names it — `None` when this wallet can't
    /// execute it (fewer owner keys than the threshold).
    fn safe_executor_owner(
        &self,
        sreq: &tx_builder::SafeBatchRequest,
        policy: ExecutorPolicy,
    ) -> Option<sign_review::SigningOwner> {
        let pairs = self.safe_exec_signer_pairs(sreq);
        if (pairs.len() as u32) < sreq.threshold {
            return None;
        }
        match self.safe_executor(sreq, &pairs, policy) {
            Some((idx, _)) => self.accounts.get(idx).map(|d| signing_owner_of(idx, d)),
            None => pairs.first().map(|(i, d)| signing_owner_of(*i, d)),
        }
    }

    /// Name, on the open Safe review's `SafeExec` step, the account that would
    /// send and pay for executing it: the Transaction Builder's executor
    /// ([`ExecutorPolicy::FirstLocal`] — its choice unchanged, only shown), or a
    /// WalletConnect dapp's ([`ExecutorPolicy::SafeLinkedFirst`]). Cleared
    /// while execution isn't on offer.
    fn name_safe_executor(&mut self) {
        let Some(r) = self.sign_review.as_ref() else {
            return;
        };
        let (sreq, can_execute, policy) = match &r.action {
            sign_review::SignAction::TxBuilder {
                req: tx_builder::BatchSignRequest::Safe(sreq),
                can_execute,
                ..
            } => (sreq, *can_execute, ExecutorPolicy::FirstLocal),
            sign_review::SignAction::WalletConnect {
                plan:
                    sign_review::WcSignPlan::SafeTx {
                        req, can_execute, ..
                    },
                ..
            } => (req, *can_execute, ExecutorPolicy::SafeLinkedFirst),
            _ => return,
        };
        let executor = if can_execute {
            self.safe_executor_owner(sreq, policy)
        } else {
            None
        };
        if let Some(r) = self.sign_review.as_mut() {
            for step in &mut r.steps {
                if let sign_review::SignStep::SafeExec(x) = step {
                    x.executor = executor.clone();
                }
            }
        }
    }

    /// [`Self::plan_safe_batch_dispatch`] with the executor chosen by `policy`.
    fn plan_safe_batch_dispatch_with(
        &self,
        sreq: &tx_builder::SafeBatchRequest,
        execute: bool,
        policy: ExecutorPolicy,
    ) -> Result<SafeBatchPlan, String> {
        if !execute {
            // Proposing pins a nonce and walks away. If this wallet never
            // established what is already queued, that pin is a guess, and a
            // wrong guess files a transaction that is mutually exclusive with a
            // co-signer's — discovered only when one of them executes and voids
            // the other, after every owner has signed both.
            //
            // Deliberately not applied to execute: `execTransaction` takes the
            // live nonce and nothing else, so a stale pin there fails loudly at
            // the broadcast rather than quietly months later.
            if sreq.queued_nonces.is_none() {
                return Err(
                    "Kao couldn't read this Safe's pending queue, so it can't tell which nonce \
                     is free. Proposing now risks filing a transaction that competes with one \
                     a co-signer already queued. Reopen the Safe's queue to refresh it, then \
                     try again."
                        .to_string(),
                );
            }
            let Some((idx, owner_desc)) = sreq.signable_indices.first().and_then(|&idx| {
                self.accounts
                    .get(idx as usize)
                    .cloned()
                    .map(|d| (idx as usize, d))
            }) else {
                return Err("no signable owner linked to this Safe".to_string());
            };
            let kind = sign_review::SigningKind::SafePropose {
                owner: signing_owner_of(idx, &owner_desc),
            };
            return Ok(SafeBatchPlan::Propose { owner_desc, kind });
        }
        let signer_pairs = self.safe_exec_signer_pairs(sreq);
        if (signer_pairs.len() as u32) < sreq.threshold {
            return Err(
                "Not enough signable owners linked to this Safe to meet its \
                 threshold — propose to co-signers instead."
                    .to_string(),
            );
        }
        let executor = self.safe_executor(sreq, &signer_pairs, policy);
        let executor_key = executor.map(|(_, key)| key);
        let owners = signer_pairs
            .iter()
            .map(|(i, d)| signing_owner_of(*i, d))
            .collect();
        let kind = sign_review::SigningKind::SafeExecute {
            owners,
            gas_payer: executor
                .and_then(|(idx, _)| self.accounts.get(idx).map(|d| signing_owner_of(idx, d))),
        };
        let signer_owners: Vec<AccountDescriptor> =
            signer_pairs.into_iter().map(|(_, d)| d).collect();
        Ok(SafeBatchPlan::Execute {
            signer_owners,
            executor_key,
            kind,
        })
    }

    /// User confirmed the batch review — sign + execute (Safe) or broadcast
    /// (EOA). Overlay stays open in its waiting phase.
    fn dispatch_txbuilder(&mut self, execute: bool) -> Task<Message> {
        let req = match self.sign_review.as_ref().map(|r| &r.action) {
            Some(sign_review::SignAction::TxBuilder { req, .. }) => req.clone(),
            _ => {
                warn!("tx-builder: dispatch dropped — no review");
                return Task::none();
            }
        };
        if self.is_signing_busy() {
            if let Some(r) = self.sign_review.as_mut() {
                r.error = Some(
                    "another signing operation is in progress — try again in a moment".to_string(),
                );
            }
            return Task::none();
        }
        match req {
            tx_builder::BatchSignRequest::Safe(sreq) => {
                if sreq.prepared.is_none() {
                    warn!("tx-builder: safe dispatch dropped — reviewed hash not ready");
                    return Task::none();
                }
                // Not enough locally-held owner keys to meet the threshold (or
                // the user chose the secondary action): sign with one owner and
                // queue the batch on the Transaction Service for the rest.
                let plan = match self.plan_safe_batch_dispatch(&sreq, execute) {
                    Ok(p) => p,
                    Err(e) => {
                        if let Some(r) = self.sign_review.as_mut() {
                            r.error = Some(e);
                        }
                        return Task::none();
                    }
                };
                match plan {
                    SafeBatchPlan::Propose { owner_desc, kind } => {
                        info!(safe = %sreq.safe, calls = sreq.call_count, "tx-builder: proposing Safe batch to co-signers");
                        if let Some(r) = self.sign_review.as_mut() {
                            r.signing_since = Some(Instant::now());
                            r.signing_progress = Some(kind);
                            r.error = None;
                        }
                        spawn_txbuilder_propose_task(self.network.clone(), owner_desc, sreq)
                    }
                    SafeBatchPlan::Execute {
                        signer_owners,
                        executor_key,
                        kind,
                    } => {
                        info!(safe = %sreq.safe, calls = sreq.call_count, "tx-builder: dispatching Safe batch execute");
                        if let Some(r) = self.sign_review.as_mut() {
                            r.signing_since = Some(Instant::now());
                            r.signing_progress = Some(kind);
                            r.error = None;
                        }
                        spawn_txbuilder_safe_execute(
                            self.network.clone(),
                            sreq,
                            signer_owners,
                            executor_key,
                        )
                    }
                }
            }
            tx_builder::BatchSignRequest::Eoa(ereq) => {
                // A plain account has no propose path — there are no co-signers
                // to queue for. `can_execute` is always true for an EOA request
                // so Confirm can't land here with `false`, but a stray secondary
                // action must not fall through into a silent broadcast.
                if !execute {
                    warn!("tx-builder: EOA dispatch dropped — no propose path for a plain account");
                    return Task::none();
                }
                // Same gate the Safe arm applies to its pinned hash: a batch
                // that delegates must not dispatch before the review has told
                // us which delegation decision the user actually saw.
                if (ereq.is_batch() || ereq.is_revoke()) && ereq.prepared.is_none() {
                    warn!("tx-builder: EOA batch dispatch dropped — delegation not prepared");
                    if let Some(r) = self.sign_review.as_mut() {
                        r.error =
                            Some("still preparing the delegation — try again in a moment".into());
                    }
                    return Task::none();
                }
                let desc = self.active_signer_descriptor();
                // Park through the shared helper, not by hand: it also raises
                // `order_op_in_flight`, which is the only thing that makes
                // `is_signing_busy` true for this flow. The Send path gets away
                // with a bare `mem::replace` because `Modal::Send::mark_busy`
                // covers it; the Builder has no host modal — `sign_review` is a
                // separate overlay field, not a `Modal` variant — so a hand-rolled
                // park leaves the gate reading `false` for the whole sign +
                // broadcast window, and `begin_add_account` would tear the
                // dashboard down and hand `into_signer()` the `ViewOnly`
                // placeholder. The reclaim tail already clears the flag for every
                // `Message::Signed`, so this was asymmetric by omission.
                let handoff = self.park_signer_for_order();
                info!(
                    from = %ereq.from,
                    calls = ereq.calls.len(),
                    batch = ereq.is_batch(),
                    "tx-builder: dispatching EOA send",
                );
                // A fresh delegation costs two prompts. The waiting card said
                // "waiting for a signature" either way, so the second one
                // arrived with nothing on the host having predicted it.
                let kind = if ereq.is_revoke() {
                    Some(sign_review::SigningKind::Eip7702Revoke)
                } else {
                    ereq.is_batch()
                        .then(|| sign_review::SigningKind::Eip7702Batch {
                            fresh_authorization: !ereq.prepared.is_some_and(|p| p.already_active),
                        })
                };
                if let Some(r) = self.sign_review.as_mut() {
                    r.signing_since = Some(Instant::now());
                    r.signing_progress = kind;
                    r.error = None;
                }
                spawn_txbuilder_eoa_send(self.network.clone(), handoff, desc, ereq)
            }
        }
    }

    /// Whether the sign-review overlay currently hosts a Safe send — the
    /// `SafeSend*Return` handlers use this to resolve the overlay (close on
    /// success, keep-with-error on failure) instead of the legacy pane pump.
    fn overlay_is_safe_send(&self) -> bool {
        self.sign_review
            .as_ref()
            .is_some_and(|r| matches!(r.action, sign_review::SignAction::SafeSend { .. }))
    }

    /// Prove + submit a withdrawal through the relayer: it POSTs the proof, the
    /// relayer submits on-chain and pays the gas — the user signs nothing.
    fn pool_submit(
        &mut self,
        req: pool_app::WithdrawRequest,
        quote: crate::pool::relayer::QuoteResponse,
    ) -> Task<Message> {
        let Some(account) = self.pp_account else {
            self.apps
                .pool_pane()
                .set_error(Some("create a pool identity first".into()));
            return Task::none();
        };
        let asp = self.apps.pool_pane().asp_url();
        let cached = self
            .pool_note_cache
            .get(&(req.info.chain.chain_id(), req.info.pool))
            .cloned();
        self.apps.pool_pane().set_proving("Private withdrawal");
        self.pool_proof_in_flight = true;
        spawn_pool_relayed_withdraw(self.network.clone(), account, req, quote, asp, cached)
    }

    /// Ragequit a deposit — the original-depositor exit (no ASP needed): prove
    /// the commitment off-thread, then route the `Pool.ragequit` tx through the
    /// clear-sign gate as an EOA transaction.
    fn pool_ragequit(&mut self, info: crate::pool::PoolInfo, account: usize) -> Task<Message> {
        // Same as deposits: the ragequit tx is signed by the active EOA, so it
        // has no meaning in Safe mode — refuse rather than spend the EOA behind a
        // Safe-labelled review.
        if self.active_safe.is_some() {
            warn!("privacy pools: ragequit blocked — Safe mode has no pool signing path");
            self.apps.pool_pane().set_error(Some(
                "Privacy Pools exits are signed by your account, not a Safe — \
                 switch to an account to continue."
                    .into(),
            ));
            return Task::none();
        }
        let Some(pp) = self.pp_account else {
            self.apps
                .pool_pane()
                .set_error(Some("create a pool identity first".into()));
            return Task::none();
        };
        self.apps.pool_pane().set_proving("Ragequit exit");
        self.pool_proof_in_flight = true;
        spawn_pool_ragequit_prove(self.network.clone(), pp, info, account)
    }

    fn handle_name_outcome(&mut self, o: names_app::Outcome) -> Task<Message> {
        // Serialize signing: refuse a new write-op while one is already in
        // flight, so a second park can't strand the real signer in the first
        // op's handoff. Reads (Scan/Status/Check) don't park the signer, so
        // they're exempt.
        let is_write = matches!(
            o,
            names_app::Outcome::Commit { .. }
                | names_app::Outcome::Register { .. }
                | names_app::Outcome::RegisterXns { .. }
                | names_app::Outcome::Renew { .. }
                | names_app::Outcome::SetRecipient { .. }
        );
        if is_write && self.is_signing_busy() {
            // Another signing op already holds the signer. Refuse — but the pane
            // has already flipped to a busy phase, so feed the error back so it
            // reverts (rather than stranding it, or letting a second park strand
            // the signer).
            let msg =
                "another signing operation is in progress — try again in a moment".to_string();
            let pane = self.apps.names_pane();
            match o {
                names_app::Outcome::Commit { .. } => pane.on_commit(Err(msg)),
                // Both the legacy reveal and the XNS one-shot resolve via `on_register`.
                names_app::Outcome::Register { .. } | names_app::Outcome::RegisterXns { .. } => {
                    pane.on_register(Err(msg))
                }
                names_app::Outcome::Renew { .. } => pane.on_renew(Err(msg)),
                names_app::Outcome::SetRecipient { .. } => pane.on_set_recipient(Err(msg)),
                _ => {}
            }
            return Task::none();
        }
        // A name write from a Safe routes through the Safe (the registries are
        // Mainnet-pinned and the name is owned by the Safe). If we're in Safe
        // mode but can't build that context — a non-Mainnet Safe, or no signable
        // owner — refuse rather than silently registering against the active EOA.
        let safe_name = self.build_safe_name_ctx();
        if is_write && self.active_safe.is_some() && safe_name.is_none() {
            let msg = "Names from this Safe aren't available — they need a Mainnet \
                       Safe with a signable owner. Switch to an EOA or a Mainnet Safe."
                .to_string();
            let pane = self.apps.names_pane();
            match o {
                names_app::Outcome::Commit { .. } => pane.on_commit(Err(msg)),
                names_app::Outcome::Register { .. } | names_app::Outcome::RegisterXns { .. } => {
                    pane.on_register(Err(msg))
                }
                names_app::Outcome::Renew { .. } => pane.on_renew(Err(msg)),
                names_app::Outcome::SetRecipient { .. } => pane.on_set_recipient(Err(msg)),
                _ => {}
            }
            return Task::none();
        }
        // Reads and the registrant are scoped to the active identity ([`order_owner`])
        // — the Safe in Safe mode, else the EOA. Async results are tagged with
        // this owner and dropped on arrival if the identity has since changed.
        let owner = self.order_owner();
        match o {
            names_app::Outcome::ReverseScan => spawn_name_reverse_scan(self.network.clone(), owner),
            names_app::Outcome::Status { registry, label } => {
                spawn_name_status(self.network.clone(), owner, registry, label)
            }
            names_app::Outcome::Search {
                seq,
                label,
                registries,
            } => spawn_name_search(self.network.clone(), owner, seq, label, registries),
            names_app::Outcome::Quote {
                namespace,
                label,
                years,
            } => spawn_name_quote(self.network.clone(), owner, namespace, label, years),
            // ── Write ops: prepare a clear-signing review instead of signing.
            // Each builds the exact bytes it will authorize, decodes them, and
            // opens the review overlay; the signer is parked (and the existing
            // spawn_* task run) only when the user confirms. `safe_name` was
            // validated above and is re-derived at confirm in `dispatch_name_sign`.
            names_app::Outcome::RegisterXns { namespace, label } => self.open_name_review(
                sign_review::NameSign::RegisterXns { namespace, label },
                owner,
            ),
            names_app::Outcome::Commit {
                namespace,
                label,
                years,
            } => {
                // Fresh commit/reveal nonce — never reused, kept in the plan. The
                // name is registered to `owner` (the active identity): GNS/WNS
                // reveal to `msg.sender` and ENS takes `owner` as a param, so for
                // a Safe both the commitment and the reveal's `msg.sender` are it.
                // Minted here (where the RNG lives) at review time so the reviewed
                // commitment is the one later revealed.
                let secret = B256::from(rand::random::<[u8; 32]>());
                let plan = RegisterPlan {
                    namespace,
                    label,
                    owner,
                    duration_secs: crate::names::registrar::ens_duration_secs(years),
                    secret,
                };
                self.open_name_review(sign_review::NameSign::Commit(plan), owner)
            }
            names_app::Outcome::Register { plan } => {
                self.open_name_review(sign_review::NameSign::Register(plan), owner)
            }
            names_app::Outcome::Renew {
                namespace,
                label,
                years,
            } => self.open_name_review(
                sign_review::NameSign::Renew {
                    namespace,
                    label,
                    years,
                },
                owner,
            ),
            names_app::Outcome::SetRecipient {
                namespace,
                label,
                recipient,
            } => self.open_name_review(
                sign_review::NameSign::SetRecipient {
                    namespace,
                    label,
                    recipient,
                },
                owner,
            ),
        }
    }

    // ── Clear-signing review gate ─────────────────────────────────────────────

    /// Open the review overlay for a prepared name write and spawn the task that
    /// builds + decodes its registrar call. The signer is *not* parked yet — that
    /// happens only when the user confirms (`dispatch_name_sign`).
    fn open_name_review(&mut self, sign: sign_review::NameSign, from: Address) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        // The name write is authorized by the active identity's signer context (the
        // Safe in Safe mode, else the EOA). Verify the caller's `from` is exactly
        // that address and refuse a watch-only signer — the shown `from` can't
        // diverge from who signs. (A non-Mainnet / unsignable Safe is already
        // refused upstream in `handle_name_outcome`.)
        // Both refusals below have to reach the pane, not just the log. They
        // used to `return Task::none()` bare, which was survivable while the
        // Apps tab was hidden from every keyless identity — the second arm was
        // simply unreachable. With Apps always open, a watch-only account gets
        // the full Names app and a live Register / Renew / Set-recipient
        // button, and a bare return makes pressing it do nothing at all: no
        // overlay, no error, no spinner, nothing to read. `fail_name_pane`
        // routes the reason to the pane handler for this specific write, which
        // is where the user is looking.
        match self.build_signer_context(SafeNeed::Name) {
            Ok(ctx) if ctx.display_from() == from => {}
            Ok(ctx) => {
                warn!(
                    shown = %from,
                    signer = %ctx.display_from(),
                    "name review: shown from != signer — refusing",
                );
                self.fail_name_pane(
                    &sign,
                    "This name write is addressed to a different account than the one that would \
                     sign it. Switch accounts and try again."
                        .into(),
                );
                return Task::none();
            }
            Err(msg) => {
                warn!(%msg, "name review: no signable context — refusing");
                self.fail_name_pane(&sign, msg);
                return Task::none();
            }
        }
        let seq = next_task_seq();
        let (title, subtitle, note) = name_review_labels(&sign);
        let action = sign_review::SignAction::Name { sign: sign.clone() };
        self.sign_review = Some(sign_review::SignReview::pending(
            title,
            subtitle,
            Vec::new(),
            note,
            seq,
            action,
        ));
        let local_names = build_local_names(&self.accounts, &self.safes, &self.contacts);
        spawn_name_prepare(self.network.clone(), seq, from, sign, local_names)
    }

    /// Open the review overlay for a CoW order and spawn the task that decodes its
    /// on-chain legs (ERC-20 approval, or the native EthFlow `createOrder`). The
    /// EIP-712 order itself is shown as a dedicated panel (it's typed data, not
    /// calldata, so there's nothing for `function_panel` to decode).
    fn open_cow_review(
        &mut self,
        host: CowHost,
        draft: SwapDraft,
        quote: crate::cow::api::QuoteResponse,
    ) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        let seq = next_task_seq();
        let user = match self.build_signer_context(SafeNeed::Swap) {
            Ok(ctx) => ctx.display_from(),
            Err(msg) => {
                // The swap surface is gated on a signable context, so this is
                // unreachable in practice — but refuse cleanly rather than open a
                // review that can't be signed.
                match host {
                    CowHost::Modal => {
                        if let Modal::Swap(p) = &mut self.modal {
                            p.placement_failed(msg);
                        }
                    }
                    CowHost::Apps => self.apps.placement_failed(msg),
                }
                return Task::none();
            }
        };
        let order = build_order_review(&draft, &quote, user);
        let title = format!(
            "Swap {} {} → {}",
            order.sell_amount, order.sell_symbol, order.buy_symbol
        );
        // The Safe signing mechanism is now shown *visually* by the SafeExec /
        // SafeMessage steps, so the note is just the gasless/gas disclosure.
        let note = Some(
            if draft.is_native {
                "Selling native ETH is an on-chain order — you'll also pay gas."
            } else {
                "ERC-20 orders are gasless — CoW solvers pay the settlement gas."
            }
            .to_string(),
        );
        // In Safe mode the prepare task emits SafeExec / SafeMessage steps that
        // render the real execTransaction + safeTxHash (and the EIP-1271 order), so
        // it needs the Safe's public context. `build_signer_context` above already
        // proved this is a signable Safe swap.
        let safe_prep = if self.active_safe.is_some() {
            self.active_safe_descriptor().and_then(|d| {
                let chain = crate::chain::Chain::ALL
                    .into_iter()
                    .find(|c| c.chain_id() == d.chain_id)?;
                Some(SafePrepCtx {
                    safe: d.address(),
                    chain,
                    version: d.version.clone(),
                    threshold: d.threshold as u8,
                    owner_count: d.owners.len() as u8,
                })
            })
        } else {
            None
        };
        // EOA: the order is the leading typed step. Safe: the SafeExec/SafeMessage
        // steps (built in prepare) carry the order, so there's no separate step.
        let initial_steps = if safe_prep.is_some() {
            Vec::new()
        } else {
            vec![sign_review::SignStep::Typed(order)]
        };
        let action = sign_review::SignAction::Cow {
            host,
            draft: draft.clone(),
            quote: quote.clone(),
            prepared: None,
        };
        self.sign_review = Some(sign_review::SignReview::pending(
            title,
            None,
            initial_steps,
            note,
            seq,
            action,
        ));
        let local_names = build_local_names(&self.accounts, &self.safes, &self.contacts);
        spawn_cow_prepare(
            self.network.clone(),
            seq,
            draft,
            quote,
            user,
            local_names,
            safe_prep,
        )
    }

    /// Open a confirm gate for an off-chain order cancellation. It's an EIP-712
    /// signature (no calldata, no value), so there are no legs to decode — just a
    /// "this is what you're cancelling" panel the user confirms.
    fn open_cow_cancel_review(&mut self, host: CowHost, uid: String) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        // Refuse before opening, exactly as `open_cow_review` does. A
        // cancellation is a signature like any other, and this was the one CoW
        // write path that never asked. It didn't show while the Apps tab was
        // hidden from every keyless identity — but "Fetch" pulls an address's
        // full order history without a key, so a watch-only account that once
        // held these orders can now reach a Cancel button for each of them.
        // Without this the overlay opened with Confirm live over a signature
        // that cannot be produced, and confirming parked the view-only signer
        // (blocking add-account) to buy an alloy `UnsupportedOperation` string.
        if let Err(msg) = self.build_signer_context(SafeNeed::Swap) {
            self.resolve_cow_error(host, msg);
            return Task::none();
        }
        let Some(o) = self.tracked_orders.iter().find(|o| o.uid == uid) else {
            return Task::none();
        };
        let (sell_s, _) = crate::portfolio::format_token_balance(o.sell_amount, o.sell_decimals);
        let sell_s = trim_trailing_decimal_zeros(&sell_s);
        let seq = next_task_seq();
        let title = format!(
            "Cancel order — {} {} → {}",
            sell_s, o.sell_symbol, o.buy_symbol
        );
        let subtitle = Some(format!("Order {}", short_order_uid(&uid)));
        let note = Some(
            "Off-chain gasless cancellation — you sign an EIP-712 message; no transaction is sent."
                .to_string(),
        );
        let action = sign_review::SignAction::CowCancel { host, uid };
        let mut review =
            sign_review::SignReview::pending(title, subtitle, Vec::new(), note, seq, action);
        // Nothing to prepare/decode — enable Confirm immediately.
        review.legs_loading = false;
        self.sign_review = Some(review);
        Task::none()
    }

    /// User confirmed the review — run the (unchanged) signing task for the
    /// prepared action. Most actions close the overlay here and drive their own
    /// originating surface (Swap modal / Apps composer / Names pane) into a busy
    /// phase; Privacy Pools has no such surface, so its overlay is kept open in a
    /// "waiting for a signature" state (cleared by the `PoolSubmitted` handler).
    fn confirm_sign_review(&mut self) -> Task<Message> {
        // Ignore a stray re-confirm once a signature is already in flight.
        if self
            .sign_review
            .as_ref()
            .is_some_and(|r| r.signing_since.is_some())
        {
            return Task::none();
        }
        // The anti-clickjack arming window (WalletConnect reviews only — every
        // other review has `armed_at: None`). The view already renders Confirm
        // dead inside it; this is the boundary behind the presentation.
        if self
            .sign_review
            .as_ref()
            .is_some_and(|r| !r.confirm_ready(Instant::now()))
        {
            debug!("sign review: confirm ignored inside the arming window");
            return Task::none();
        }
        // The broadcast-once latch. The view already renders Confirm dead once
        // this review has put a transaction on the wire, but a disabled button
        // is a presentation detail and this is the boundary that matters: the
        // failure mode is signing a second transaction that does the same thing
        // as one still sitting in the mempool.
        if let Some(r) = self.sign_review.as_ref()
            && let Some(hash) = r.broadcast
        {
            warn!(
                hash = %format!("{hash:#x}"),
                "refusing to re-confirm a review that already broadcast",
            );
            return Task::none();
        }
        // Privacy Pools keeps its overlay open across the sign + broadcast.
        if let Some(review) = self.sign_review.as_ref()
            && let sign_review::SignAction::PrivacyPool { sign } = &review.action
        {
            let sign = sign.clone();
            return self.dispatch_pool_sign(sign);
        }
        // The EOA send does too — the review stays up in its waiting phase and is
        // resolved by `SendBroadcastReturn`, so don't take() it here.
        if self
            .sign_review
            .as_ref()
            .is_some_and(|r| matches!(r.action, sign_review::SignAction::Send { .. }))
        {
            return self.dispatch_send_sign();
        }
        // A smart account's operation keeps its overlay open the same way,
        // through the key's touch, the bundler, and the wait for a block.
        if self
            .sign_review
            .as_ref()
            .is_some_and(|r| matches!(r.action, sign_review::SignAction::UserOp { .. }))
        {
            return self.dispatch_user_op_sign();
        }
        // Safe send: Confirm is the primary action — "sign & execute now" when the
        // wallet can execute, else "propose to co-signers". Overlay stays open.
        if let Some(review) = self.sign_review.as_ref()
            && let sign_review::SignAction::SafeSend { can_execute, .. } = &review.action
        {
            let execute = *can_execute;
            return self.dispatch_safe_send(execute);
        }
        // Transaction Builder: Confirm signs + executes the Safe MultiSend batch
        // (or broadcasts the EOA single call). Overlay stays open in its waiting
        // phase; resolved by the `SignTag::TxBuilder*` result arms.
        if let Some(review) = self.sign_review.as_ref()
            && let sign_review::SignAction::TxBuilder { can_execute, .. } = &review.action
        {
            let execute = *can_execute;
            return self.dispatch_txbuilder(execute);
        }
        // WalletConnect keeps its overlay open across the signature too: the
        // dapp is answered from the `SignTag::WalletConnect` result arm, and a
        // retryable failure lands back on this review. For a Safe transaction
        // Confirm is the primary action (execute when the Safe can, else
        // propose); `dispatch_wc` re-checks every gate itself.
        if self
            .sign_review
            .as_ref()
            .is_some_and(sign_review::SignReview::is_walletconnect)
        {
            return self.dispatch_wc(true);
        }
        // CoW placement keeps its overlay open across the sign + submit too (like
        // the EOA send): a slow hardware sign shows the "waiting" card, and a
        // connect/sign failure surfaces on the overlay with a retry instead of the
        // window just closing and the error landing on a pane the user isn't
        // looking at. Resolved by the `SignTag::Cow` result arm.
        let cow = match self.sign_review.as_ref().map(|r| &r.action) {
            Some(sign_review::SignAction::Cow {
                host,
                draft,
                quote,
                prepared,
            }) => Some((*host, draft.clone(), quote.clone(), *prepared)),
            _ => None,
        };
        if let Some((host, draft, quote, prepared)) = cow {
            if let Some(r) = self.sign_review.as_mut() {
                r.signing_since = Some(Instant::now());
                r.error = None;
            }
            return self.place_order_task(host, draft, quote, prepared);
        }
        let Some(review) = self.sign_review.take() else {
            return Task::none();
        };
        match review.action {
            // Handled by the keep-open early return above (the overlay stays open
            // across placement); this take-path is unreachable but keeps the match
            // exhaustive.
            sign_review::SignAction::Cow { .. } => Task::none(),
            sign_review::SignAction::CowCancel { host, uid } => self.cancel_order_task(host, uid),
            sign_review::SignAction::Name { sign } => self.dispatch_name_sign(sign),
            // Normally handled above (overlay kept open); the take() fallback here
            // keeps the match exhaustive and still signs if the guard ever moves.
            sign_review::SignAction::PrivacyPool { sign } => self.dispatch_pool_sign(sign),
            // Handled by the keep-open early returns above; these take-paths are
            // unreachable but keep the match exhaustive.
            sign_review::SignAction::Send { .. } => Task::none(),
            sign_review::SignAction::SafeSend { .. } => Task::none(),
            sign_review::SignAction::UserOp { .. } => Task::none(),
            // Handled by the keep-open early return above.
            sign_review::SignAction::TxBuilder { .. } => Task::none(),
            // Handled by the keep-open early return above. Unreachable; should
            // a review ever land here, its request goes back to Waiting so the
            // pump reopens it rather than leave it in review with no overlay.
            sign_review::SignAction::WalletConnect { key, .. } => {
                error!("wc: confirm reached the take-path — request released");
                if let Some(rt) = self.wc_runtime() {
                    rt.with_book(|b| b.release(&key));
                }
                Task::none()
            }
        }
    }

    /// User cancelled (Cancel button / Esc / backdrop). The panes were never
    /// flipped to a busy phase (that's deferred to confirm), so there's nothing to
    /// revert — just drop the pending review. Returns a task because a
    /// WalletConnect cancel answers the dapp and re-runs the queue pump
    /// (`wc_on_cancel`).
    fn cancel_sign_review(&mut self) -> Task<Message> {
        // Once a signature is in flight the overlay can't be dismissed — it can't
        // be aborted from here, so keep the "waiting for a signature" notice up
        // until the task resolves and clears it.
        if self
            .sign_review
            .as_ref()
            .is_some_and(|r| r.signing_since.is_some())
        {
            return Task::none();
        }
        if self
            .sign_review
            .as_ref()
            .is_some_and(sign_review::SignReview::is_walletconnect)
        {
            // 4001 (or −32603 after a prepare failure; nothing for a request
            // that is already gone), then the pump.
            return self.wc_on_cancel();
        }
        self.sign_review = None;
        Task::none()
    }

    /// A prepare task failed to build/decode the transaction — abandon the review
    /// and surface the error on the originating pane.
    fn fail_sign_review(&mut self, e: String) -> Task<Message> {
        // WalletConnect keeps its overlay up showing the error (handled inline in
        // `SignReviewPrepared`), so this is a fallback. A dapp request can't just
        // be dropped — it would sit in review with no overlay — so it is refused
        // as a wallet-side failure (−32603), exactly as a Cancel of that
        // disabled review would.
        if self
            .sign_review
            .as_ref()
            .is_some_and(sign_review::SignReview::is_walletconnect)
        {
            error!(error = %e, "wc: clear-sign review prepare failed");
            if let Some(r) = self.sign_review.as_mut() {
                r.error = Some(e);
                r.legs_loading = false;
                r.confirm_disabled = true;
            }
            return self.wc_on_cancel();
        }
        let Some(review) = self.sign_review.take() else {
            return Task::none();
        };
        match review.action {
            sign_review::SignAction::Cow { host, .. } => match host {
                CowHost::Modal => {
                    if let Modal::Swap(p) = &mut self.modal {
                        p.placement_failed(e);
                    }
                }
                CowHost::Apps => self.apps.placement_failed(e),
            },
            // Cancellation has no prepare step, so this branch is unreachable in
            // practice; drop the review silently if it ever lands here.
            sign_review::SignAction::CowCancel { .. } => {}
            sign_review::SignAction::Name { sign } => self.fail_name_pane(&sign, e),
            sign_review::SignAction::PrivacyPool { .. } => {
                error!(error = %e, "privacy pools: clear-sign review failed");
                self.apps.pool_pane().set_error(Some(e));
            }
            // Send / SafeSend prepare failures keep the overlay up showing the
            // error (handled inline in the `SignReviewPrepared` handler), so these
            // are unreachable; the already-taken review is dropped as a fallback.
            sign_review::SignAction::Send { .. } => {
                error!(error = %e, "send: clear-sign review prepare failed");
            }
            sign_review::SignAction::UserOp { .. } => {
                error!(error = %e, "user operation: clear-sign review prepare failed");
            }
            sign_review::SignAction::SafeSend { .. } => {
                error!(error = %e, "safe-send: clear-sign review prepare failed");
            }
            // TxBuilder keeps its overlay up showing the error (handled inline in
            // `SignReviewPrepared`), so this is a fallback; the review is dropped.
            sign_review::SignAction::TxBuilder { .. } => {
                error!(error = %e, "tx-builder: clear-sign review prepare failed");
            }
            // Answered above, before the review is taken.
            sign_review::SignAction::WalletConnect { .. } => {}
        }
        Task::none()
    }

    /// Dispatch a confirmed name write to the existing (unchanged) sign+broadcast
    /// task. Re-validates the serialization + Safe-context guards at confirm time,
    /// since state may have shifted while the review was open.
    fn dispatch_name_sign(&mut self, sign: sign_review::NameSign) -> Task<Message> {
        if self.is_signing_busy() {
            self.fail_name_pane(
                &sign,
                "another signing operation is in progress — try again in a moment".to_string(),
            );
            return Task::none();
        }
        let safe_name = self.build_safe_name_ctx();
        if self.active_safe.is_some() && safe_name.is_none() {
            self.fail_name_pane(
                &sign,
                "Names from this Safe aren't available — they need a Mainnet Safe with a \
                 signable owner. Switch to an EOA or a Mainnet Safe."
                    .to_string(),
            );
            return Task::none();
        }
        // Flip the pane to its busy phase only now that we're really signing.
        self.begin_name_pane(&sign);
        // EOA hardware reconnect source (Safe paths rebuild owner signers
        // themselves, so they don't need it).
        let desc = self.active_signer_descriptor();
        let handoff = self.park_signer_for_order();
        let net = self.network.clone();
        match sign {
            sign_review::NameSign::Commit(plan) => match safe_name {
                Some(ctx) => spawn_name_commit_safe(net, handoff, ctx, plan),
                None => spawn_name_commit(net, handoff, desc, plan),
            },
            sign_review::NameSign::Register(plan) => match safe_name {
                Some(ctx) => spawn_name_register_safe(net, handoff, ctx, plan),
                None => spawn_name_register(net, handoff, desc, plan),
            },
            sign_review::NameSign::RegisterXns { namespace, label } => match safe_name {
                Some(ctx) => spawn_name_register_xns_safe(net, handoff, ctx, namespace, label),
                None => spawn_name_register_xns(net, handoff, desc, namespace, label),
            },
            sign_review::NameSign::Renew {
                namespace,
                label,
                years,
            } => match safe_name {
                Some(ctx) => spawn_name_renew_safe(net, handoff, ctx, namespace, label, years),
                None => spawn_name_renew(net, handoff, desc, namespace, label, years),
            },
            sign_review::NameSign::SetRecipient {
                namespace,
                label,
                recipient,
            } => match safe_name {
                Some(ctx) => {
                    spawn_name_set_recipient_safe(net, handoff, ctx, namespace, label, recipient)
                }
                None => spawn_name_set_recipient(net, handoff, desc, namespace, label, recipient),
            },
        }
    }

    /// Flip the Names pane into the busy phase matching `sign`, mirroring the
    /// phase the pane used to enter the instant its action button was pressed.
    fn begin_name_pane(&mut self, sign: &sign_review::NameSign) {
        let pane = self.apps.names_pane();
        match sign {
            sign_review::NameSign::Commit(_) => pane.begin_commit(),
            sign_review::NameSign::Register(_) | sign_review::NameSign::RegisterXns { .. } => {
                pane.begin_reveal()
            }
            sign_review::NameSign::Renew { .. } | sign_review::NameSign::SetRecipient { .. } => {
                pane.begin_manage()
            }
        }
    }

    /// Push an error onto the Names pane for the op `sign` would have run.
    fn fail_name_pane(&mut self, sign: &sign_review::NameSign, msg: String) {
        let pane = self.apps.names_pane();
        match sign {
            sign_review::NameSign::Commit(_) => pane.on_commit(Err(msg)),
            sign_review::NameSign::Register(_) | sign_review::NameSign::RegisterXns { .. } => {
                pane.on_register(Err(msg))
            }
            sign_review::NameSign::Renew { .. } => pane.on_renew(Err(msg)),
            sign_review::NameSign::SetRecipient { .. } => pane.on_set_recipient(Err(msg)),
        }
    }

    /// Whether `safe` has at least one linked owner this wallet can
    /// sign with — `Local` **or** hardware (Ledger / Trezor), excluding
    /// view-only. Determines whether Safe-mode Send is reachable: the
    /// solo sign-and-execute path drives the owner signer through
    /// `KaoSigner::sign_eip712` (hardware-capable) and can use the owner
    /// itself as gas-paying executor when the wallet holds no Local key.
    fn has_signable_linked_owner(&self, safe: &SafeDescriptor) -> bool {
        !signable_owners_of(safe, &self.accounts).is_empty()
    }

    /// `(address, descriptor)` for every linked owner this wallet can
    /// sign with — Local or hardware, excluding view-only. The Safe-tx
    /// detail modal uses these to drive Confirm/Reject.
    fn safe_signable_owners(&self, safe: &SafeDescriptor) -> Vec<(Address, AccountDescriptor)> {
        signable_owners_of(safe, &self.accounts)
    }

    /// The account descriptor whose address matches `addr`, if this wallet
    /// holds it. Used to rebuild a signer for a chosen owner.
    fn owner_desc_for(&self, addr: Address) -> Option<AccountDescriptor> {
        owner_desc_by_address(addr, &self.accounts)
    }

    /// First Local account key in the wallet — the gas-paying executor for
    /// execute-from-queue. `None` when the wallet is hardware/view-only
    /// only (execution then needs an external relayer).
    fn first_local_key(&self) -> Option<B256> {
        first_local_key_of(&self.accounts)
    }

    /// Mark the open Safe-tx detail modal busy (no-op if a different modal
    /// is showing). Wrapped so the action handlers can mutate the pane
    /// without holding its borrow across `self` helper calls.
    fn mark_safe_detail_busy(&mut self) {
        if let Modal::SafeTxDetail(p) = &mut self.modal {
            p.mark_busy();
        }
    }

    /// Push an action result into the open Safe-tx detail modal.
    fn set_safe_detail_result(&mut self, result: Result<String, String>) {
        if let Modal::SafeTxDetail(p) = &mut self.modal {
            p.set_action_result(result);
        }
    }

    /// Re-check the active SafeDescriptor immediately before any queued
    /// Safe action spawns. The modal carries a trust snapshot from open,
    /// but refresh-on-open can replace descriptors while the modal remains
    /// visible.
    fn active_safe_signing_block(
        &self,
        safe: Address,
        chain: crate::chain::Chain,
    ) -> Option<String> {
        let Some(desc) = self.active_safe_descriptor() else {
            return Some(
                "Safe selection changed; reopen transaction details before signing.".into(),
            );
        };
        if desc.address() != safe || desc.chain_id != chain.chain_id() {
            return Some(
                "Safe selection changed; reopen transaction details before signing.".into(),
            );
        }
        desc.trust.signing_block_reason().map(str::to_string)
    }

    /// Spawn the preflight tasks for the Safe-tx detail modal's loaded
    /// detail. `inner`/`exec` select the subset (the targeted automatic
    /// retries re-run only the sim that came back unverified);
    /// `delayed` waits out the helios fallback cooldown first. No-op
    /// when the modal is gone or the detail never loaded.
    ///
    /// Inner sim only fires for plain calls (the view renders the
    /// delegatecall skip note without a task); exec sim only when the
    /// tx is next-up and this wallet holds a local gas payer — and only
    /// the executor *address* crosses into the task, derived
    /// synchronously here.
    fn safe_detail_sim_tasks(&self, inner: bool, exec: bool, delayed: bool) -> Task<Message> {
        let Modal::SafeTxDetail(p) = &self.modal else {
            return Task::none();
        };
        let Some(d) = p.loaded_detail() else {
            return Task::none();
        };
        let (safe, chain, hash) = (p.safe(), p.chain(), p.safe_tx_hash());
        let tx = d.tx.clone();
        let mut tasks: Vec<Task<Message>> = Vec::new();
        if inner && tx.operation == 0 {
            tasks.push(spawn_safe_inner_sim_task(
                self.network.clone(),
                safe,
                chain,
                hash,
                tx.clone(),
                delayed,
            ));
        }
        let next_up = matches!(
            d.state,
            crate::safe::service::SafeTxState::AwaitingExecution { is_next: true, .. }
        );
        if exec
            && next_up
            && !p.exec_submitted()
            && let Some(key) = self.first_local_key()
            && let Ok(signer) = crate::wallet::signer_from_bytes(&key)
        {
            let confirmations: Vec<(Address, Bytes)> = d
                .confirmations
                .iter()
                .map(|c| (c.owner, c.signature.clone()))
                .collect();
            tasks.push(spawn_safe_exec_sim_task(
                self.network.clone(),
                ExecSimSpec {
                    executor: signer.address(),
                    safe,
                    chain,
                    safe_tx_hash: hash,
                    tx,
                    confirmations,
                },
                delayed,
            ));
        }
        Task::batch(tasks)
    }

    /// Issue a Mainnet `network.balance` call purely to refresh the
    /// Helios verification badge — the result is discarded; only the
    /// side-effect on `last_status(Mainnet)` matters. Without this the
    /// badge would never leave "Connecting…": `get_code`,
    /// `get_storage_at`, and `call` deliberately don't touch
    /// `last_status` so the proxy walker can't flicker the badge on
    /// every clear-signing probe, and the portfolio fetch goes through
    /// the raw fallback provider rather than helios.
    pub fn refresh_verification_task(&self) -> Task<Message> {
        // Helios verification probes the displayed address — in Safe
        // mode that's the Safe's address, which is the right thing
        // to probe because that's what the user is looking at.
        let address = self.display_address();
        let network = self.network.clone();
        Task::perform(
            async move {
                debug!(addr = %short_address(address), "dashboard: refresh helios verification");
                let started = std::time::Instant::now();
                let ok = network
                    .balance(address, crate::chain::Chain::Mainnet)
                    .await
                    .is_ok();
                debug!(
                    elapsed = ?started.elapsed(),
                    ok,
                    "dashboard: helios verification refresh completed",
                );
            },
            |_| Message::VerificationRefreshed,
        )
    }

    /// Issue one history fetch per configured chain in parallel. Mirrors
    /// the portfolio fan-out: each chain emits its own
    /// `HistoryFetched { address, chain, result }`, and the handler
    /// merges the result so a slow L2 RPC can't block Mainnet rows from
    /// rendering. Each chain tries the configured indexer first; on
    /// `IndexerProvider::None` or any error, falls back to the on-chain
    /// `eth_getLogs` walk.
    pub fn fetch_history_task(&self) -> Task<Message> {
        let address = self.display_address();
        let provider_kind = settings::indexer_provider();
        let mut tasks: Vec<Task<Message>> = Vec::new();
        for chain in self.allowed_chains() {
            if settings::rpcs(chain).is_empty() {
                // L2 chain that the user never configured — skip silently.
                continue;
            }
            let network = self.network.clone();
            tasks.push(Task::perform(
                async move {
                    debug!(
                        addr = %short_address(address),
                        chain = %chain.label(),
                        indexer = ?provider_kind,
                        "fetching history",
                    );
                    let started = std::time::Instant::now();
                    // NoopIndexer always returns Ok([]), which would never
                    // trigger the fallback. Skip it explicitly so the on-chain
                    // walk runs.
                    let primary = if matches!(provider_kind, IndexerProvider::None) {
                        Err("indexer disabled".to_string())
                    } else {
                        crate::indexer::build_indexer_for(chain)
                            .transactions(address, HISTORY_LIMIT)
                            .await
                    };
                    let result = match primary {
                        Ok(v) => Ok(v),
                        Err(primary_err) => {
                            debug!(
                                chain = %chain.label(),
                                error = %primary_err,
                                "indexer failed; falling back to on-chain",
                            );
                            match network.provider(chain).await {
                                Some(p) => crate::indexer::onchain::fetch_onchain_history(
                                    &p,
                                    address,
                                    chain,
                                    HISTORY_LIMIT,
                                )
                                .await
                                .map_err(|e| format!("indexer: {primary_err}; on-chain: {e}")),
                                None => Err(primary_err),
                            }
                        }
                    };
                    // Stamp the chain on every row regardless of source —
                    // indexer impls default to Mainnet, the on-chain walk
                    // already sets it, but stamping unconditionally keeps
                    // the merged feed honest if any source forgets.
                    let result = result.map(|mut v| {
                        for r in v.iter_mut() {
                            r.chain = chain;
                        }
                        v
                    });
                    debug!(
                        elapsed = ?started.elapsed(),
                        chain = %chain.label(),
                        ok = result.is_ok(),
                        count = result.as_ref().map(|v| v.len()).unwrap_or(0),
                        "history fetch completed",
                    );
                    (address, chain, result)
                },
                |(address, chain, result)| Message::HistoryFetched {
                    address,
                    chain,
                    result,
                },
            ));
        }
        Task::batch(tasks)
    }

    /// Issue one portfolio fetch per configured chain in parallel.
    ///
    /// A chain is "configured" when its execution RPC list in settings
    /// is non-empty — Mainnet is always configured (the built-in default
    /// seeds it); L2 chains are only configured if the user opted in
    /// via the setup flow's Alchemy / Custom RPCs path or the Networks
    /// pane. Each chain emits its own `PortfolioFetched { address, chain, result }`
    /// message; the handler merges by chain so a slow Optimism RPC
    /// can't stall the Mainnet rows from rendering.
    pub fn fetch_portfolio_task(&self) -> Task<Message> {
        let address = self.display_address();
        let provider_kind = settings::indexer_provider();
        let mut tasks: Vec<Task<Message>> = Vec::new();
        for chain in self.allowed_chains() {
            if settings::rpcs(chain).is_empty() {
                // L2 chain that the user never configured — skip silently.
                continue;
            }
            let network = self.network.clone();
            tasks.push(Task::perform(
                async move {
                    debug!(
                        addr = %short_address(address),
                        chain = %chain.label(),
                        indexer = ?provider_kind,
                        "fetching portfolio",
                    );
                    let started = std::time::Instant::now();
                    // Routing:
                    //
                    // * Mainnet uses the indexer for *discovery only* — it
                    //   enumerates the ERC-20 contracts this address holds,
                    //   then balances and Uniswap prices are read on-chain
                    //   via Multicall3. The indexer's own balance/price
                    //   fields are dropped, so a malicious or stale indexer
                    //   can't fake what the user sees. When the indexer is
                    //   `NoopIndexer` or fails, we fall back to the curated
                    //   `MAINNET_OVERLAY` (still over Multicall3).
                    // * L2 chains keep the current indexer-as-source flow:
                    //   one HTTP round-trip vs. two Multicall3 batches, and
                    //   the on-chain walk's L2 token list (overlay + bundled
                    //   Superchain tokenlist) is already its fallback.
                    let indexer = crate::indexer::build_indexer_for(chain);
                    let result = if chain == crate::chain::Chain::Mainnet {
                        let discovered = indexer
                            .balances(address)
                            .await
                            .ok()
                            .map(crate::indexer::into_discovered_tokens)
                            .unwrap_or_default();
                        match network.provider(chain).await {
                            Some(p) => {
                                crate::portfolio::fetch_portfolio_with_discovery(
                                    address,
                                    chain,
                                    &p,
                                    &discovered,
                                )
                                .await
                            }
                            None => Err(format!(
                                "no execution RPCs configured for {}",
                                chain.label()
                            )),
                        }
                    } else {
                        let from_indexer = indexer
                            .balances(address)
                            .await
                            .ok()
                            .filter(|v| !v.is_empty());
                        if let Some(tokens) = from_indexer {
                            Ok(crate::indexer::into_live_tokens(chain, tokens))
                        } else {
                            match network.provider(chain).await {
                                Some(p) => {
                                    crate::portfolio::fetch_portfolio(address, chain, &p).await
                                }
                                None => Err(format!(
                                    "no execution RPCs configured for {}",
                                    chain.label()
                                )),
                            }
                        }
                    };
                    debug!(
                        elapsed = ?started.elapsed(),
                        chain = %chain.label(),
                        ok = result.is_ok(),
                        count = result.as_ref().map(|v: &Vec<LiveToken>| v.len()).unwrap_or(0),
                        "portfolio fetch completed",
                    );
                    (address, chain, result)
                },
                |(address, chain, result)| Message::PortfolioFetched {
                    address,
                    network: crate::chain::NetworkId::Builtin(chain),
                    result,
                },
            ));
        }
        // Custom networks: native-coin-only, unverified, served by a raw
        // provider built straight from the user's RPC URL. Skipped entirely
        // in Safe mode (custom networks have no Safe support), matching
        // `allowed_networks`. Each emits its own `PortfolioFetched` so a slow
        // or dead custom RPC never stalls the built-in rows.
        if self.active_safe_descriptor().is_none() {
            for net in settings::enabled_custom_networks() {
                let network = self.network.clone();
                tasks.push(Task::perform(
                    async move {
                        let started = std::time::Instant::now();
                        let result = match network.custom_provider(net.chain_id, &net.rpc_url).await
                        {
                            Some(p) => {
                                crate::portfolio::fetch_native_balance(address, &net, &p).await
                            }
                            None => Err(format!("invalid RPC URL for {}", net.name)),
                        };
                        debug!(
                            elapsed = ?started.elapsed(),
                            chain_id = net.chain_id,
                            custom = true,
                            ok = result.is_ok(),
                            "custom network portfolio fetch completed",
                        );
                        (address, net.chain_id, result)
                    },
                    |(address, chain_id, result)| Message::PortfolioFetched {
                        address,
                        network: crate::chain::NetworkId::Custom(chain_id),
                        result,
                    },
                ));
            }
        }
        Task::batch(tasks)
    }

    /// Fetch the active Safe's pending multisig queue from the Safe
    /// Transaction Service. Returns `None` in EOA mode, when the Safe
    /// sits on a chain Kao doesn't recognize, or when that chain has no
    /// configured RPC (the queue's FSM needs the Safe's on-chain nonce,
    /// read through `network`). `Option` rather than `Task::none()` so
    /// callers can tie `safe_pending_loading` to whether a
    /// `SafePendingFetched` will actually arrive to clear it — setting
    /// the flag for a fetch that never launches leaves the queue spinner
    /// stuck forever. Mirrors `fetch_portfolio_task`'s shape otherwise:
    /// clone the shared fetcher into the task, log timing, tag the result
    /// with the `(safe, chain)` it was issued against so a late landing
    /// can't pollute another identity.
    pub fn fetch_safe_pending_task(&self, seq: u64) -> Option<Task<Message>> {
        let safe = self.active_safe_descriptor()?;
        let chain = crate::chain::Chain::from_chain_id(safe.chain_id)?;
        if settings::rpcs(chain).is_empty() {
            return None;
        }
        let address = safe.address();
        let threshold = safe.threshold;
        let service_base = safe.tx_service_base().to_string();
        let network = self.network.clone();
        Some(Task::perform(
            async move {
                debug!(
                    safe = %short_address(address),
                    chain = %chain.label(),
                    "fetching safe pending queue",
                );
                let started = std::time::Instant::now();
                let result = crate::safe::service::fetch_pending(
                    &*network,
                    &service_base,
                    address,
                    chain,
                    threshold,
                )
                .await;
                debug!(
                    elapsed = ?started.elapsed(),
                    ok = result.is_ok(),
                    count = result.as_ref().map(Vec::len).unwrap_or(0),
                    "safe pending fetch completed",
                );
                (address, chain, result)
            },
            move |(safe, chain, result)| Message::SafePendingFetched {
                safe,
                chain,
                seq,
                result,
            },
        ))
    }

    /// Read the active Safe's pending queue again, one read at a time. A read
    /// already in flight for this Safe may predate whatever asks again (a
    /// proposal, an execution): rather than race a second read against it —
    /// whichever lands last would win, possibly the older — it is marked
    /// stale, dropped when it lands, and a fresh read goes out in its place
    /// (`SafePendingFetched`). The queue a nonce is pinned against is then
    /// never older than the last change Kao made to it.
    ///
    /// `loading` marks the queue loading until that read lands — the Home
    /// pane's line, and the gate a Safe transaction's nonce pin waits on — or
    /// clears it when no read can launch (EOA mode, unknown chain, no RPCs).
    /// Without it the loading flag is left as it is.
    fn reload_safe_pending(&mut self, loading: bool) -> Task<Message> {
        let key = self.active_safe_descriptor().map(SafeDescriptor::key);
        if key.is_some() && self.safe_pending_reading.map(|(k, _)| k) == key {
            self.safe_pending_reread = true;
            self.safe_pending_loading |= loading;
            return Task::none();
        }
        let seq = next_task_seq();
        let pending = self.fetch_safe_pending_task(seq);
        self.safe_pending_reading = key.filter(|_| pending.is_some()).map(|k| (k, seq));
        self.safe_pending_reread = false;
        if loading {
            self.safe_pending_loading = pending.is_some();
        }
        pending.unwrap_or_else(Task::none)
    }

    /// Reverse-resolve the active address against ENS (forward-verified)
    /// and use the result as a default account name when none is set yet.
    /// Skipped when the user has already named the account: we never
    /// overwrite an explicit choice with an inferred one. Also skipped for
    /// inputs that look like they were just imported with an ENS name —
    /// the import flow already set the name, so a second lookup is wasted
    /// work (and would noisily reapply it).
    pub fn fetch_ens_name_task(&self) -> Task<Message> {
        let address = self.address;
        let network = self.network.clone();
        let already_named = self
            .accounts
            .get(self.active_index)
            .and_then(|a| a.name())
            .is_some();
        if already_named {
            return Task::none();
        }
        Task::perform(
            async move {
                debug!(addr = %short_address(address), "name reverse lookup");
                let started = std::time::Instant::now();
                // Verified (Helios, mainnet-only) reverse lookup across ENS /
                // GNS / WNS. An unverified read fails closed inside
                // `lookup_address`, so the address simply shows without a name
                // rather than a name a hostile RPC could fabricate.
                let result = crate::names::lookup_address(network.as_ref(), address).await;
                debug!(
                    elapsed = ?started.elapsed(),
                    found = matches!(&result, Ok(Some(_))),
                    "name reverse lookup completed",
                );
                (address, result)
            },
            |(address, result)| Message::EnsAutoNameResolved { address, result },
        )
    }

    pub fn update(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        match &message {
            // Skipped: `Tick` is the 16 ms animation-frame timer (modal
            // chrome / clipboard chip / copy toast; see `subscription`) —
            // tracing it would drown the stream.
            Message::Tick => {}
            // Shape only: the payload is every account's name and address
            // (keys are redacted by type, but the lot clamps to noise).
            Message::AccountsUpdated {
                accounts,
                safes,
                active_index,
            } => {
                crate::trace_msg!(
                    "dashboard",
                    &format_args!(
                        "AccountsUpdated {{ accounts: {}, safes: {}, active_index: {active_index} }}",
                        accounts.len(),
                        safes.len()
                    )
                );
            }
            _ => crate::trace_msg!("dashboard", &message),
        }
        // Diff the coarse dashboard state across the dispatch so every
        // transition is logged no matter which arm (or helper) performed it.
        let nav_before = nav_name(self.nav);
        let modal_before = self.modal.name();
        let pane_before = self.settings_pane.name();
        let review_before = self.sign_review.is_some();
        let rename_before = self.rename_draft.is_some();
        let wc_identity_before = self.wc_active_identity();

        let (mut task, outcome) = self.update_inner(message);
        self.refresh_history_views();

        // A WalletConnect runtime that retired itself left its reason in the
        // slot: iced may have cancelled its stream before delivering it.
        // Shown once, when no other outcome is going out.
        let outcome = match outcome {
            None => self.wc_take_retired(),
            some => some,
        };

        // WalletConnect, after every dispatch. An in-place identity change
        // (Safe ⇄ EOA, a Safe or account update) releases an open review that
        // no longer belongs to the active identity. Then the pump — the only
        // opener of WC reviews — runs, except when the outcome is about to
        // replace this dashboard: App drops `task` for those, and a review
        // opened here would die with the screen.
        let wc_identity_after = self.wc_active_identity();
        if wc_identity_after != wc_identity_before {
            let shape = |i: Option<crate::walletconnect::WcIdentity>| match i {
                Some(crate::walletconnect::WcIdentity::Eoa { .. }) => "eoa",
                Some(crate::walletconnect::WcIdentity::Safe { .. }) => "safe",
                None => "none",
            };
            crate::trace::state(
                "dashboard",
                "wc_identity",
                shape(wc_identity_before),
                shape(wc_identity_after),
            );
            task = Task::batch([task, self.wc_on_identity_changed()]);
        }
        if !outcome.as_ref().is_some_and(Outcome::leaves_dashboard) {
            // Batched only when it did something: this runs on every update,
            // the 16 ms animation tick included.
            let pump = self.pump_wc_queue();
            if pump.units() > 0 {
                task = Task::batch([task, pump]);
            }
        }
        self.wc_trace_latches();

        let nav_after = nav_name(self.nav);
        if nav_before != nav_after {
            crate::trace::state("dashboard", "nav", nav_before, nav_after);
        }
        let modal_after = self.modal.name();
        if modal_before != modal_after {
            crate::trace::state("dashboard", "modal", modal_before, modal_after);
        }
        let pane_after = self.settings_pane.name();
        if pane_before != pane_after {
            crate::trace::state("dashboard", "settings_pane", pane_before, pane_after);
        }
        let review_after = self.sign_review.is_some();
        if review_before != review_after {
            let s = |open: bool| if open { "open" } else { "none" };
            crate::trace::state(
                "dashboard",
                "sign_review",
                s(review_before),
                s(review_after),
            );
        }
        let rename_after = self.rename_draft.is_some();
        if rename_before != rename_after {
            crate::trace::state("dashboard", "renaming", rename_before, rename_after);
        }
        if let Some(o) = &outcome {
            crate::trace::outcome("dashboard", o.name());
        }
        (task, outcome)
    }

    fn update_inner(&mut self, message: Message) -> (Task<Message>, Option<Outcome>) {
        match message {
            Message::VerificationRefreshed => {
                self.verification = self.network.last_status(crate::chain::Chain::Mainnet);
            }
            Message::RefreshPortfolio => {
                // Drop rows for networks no longer in scope — e.g. a custom
                // network the user just disabled or deleted. Those won't get a
                // fresh `PortfolioFetched`, so without this their stale rows
                // would linger until the next account switch.
                let allowed = self.allowed_networks();
                self.portfolio.retain(|t| allowed.contains(&t.chain));
                // Don't reset `portfolio_loading` if the portfolio is
                // already populated — the rendered tokens stay
                // visible during refresh, and the home view's
                // refresh button carries its own busy hint. Setting
                // `loading` only when empty preserves the existing
                // first-render skeleton path.
                self.portfolio_loading = self.portfolio.is_empty();
                self.portfolio_refreshing = true;
                // In Safe mode the refresh chip also reloads the pending
                // queue so freshly-signed/executed txs surface promptly.
                // The loading flag tracks whether a fetch was actually
                // issued — `None` (EOA mode, unknown chain, no RPCs)
                // means no `SafePendingFetched` will arrive to clear it.
                let pending = self.reload_safe_pending(true);
                return (
                    Task::batch([
                        self.refresh_verification_task(),
                        self.fetch_portfolio_task(),
                        pending,
                    ]),
                    None,
                );
            }
            Message::RefreshCheckpoint => {
                // Guard against a second fetch while one is in flight (the
                // button also hides its own on-press when refreshing).
                if self.checkpoint_refreshing {
                    return (Task::none(), None);
                }
                self.checkpoint_refreshing = true;
                // Flip the badge to "Connecting…" immediately so the user sees
                // the action took, even though the actual rebuild only happens
                // once a fresh checkpoint lands and the client is invalidated.
                self.verification = VerificationStatus::Connecting;
                // Route the fetch through the configured proxy when one is set,
                // so resolving the checkpoint doesn't leak the real IP — same
                // posture the wizard's Refresh button uses.
                let proxy = settings::proxy_enabled().then(settings::proxy_address);
                return (
                    Task::perform(
                        crate::net::fetch_latest_checkpoint(proxy),
                        Message::CheckpointRefreshed,
                    ),
                    None,
                );
            }
            Message::CheckpointRefreshed(result) => {
                self.checkpoint_refreshing = false;
                match result {
                    Ok(cp) => {
                        info!(checkpoint = %cp, "dashboard: checkpoint refreshed — rebuilding Helios");
                        // Persist as the override so the fresh root survives
                        // restart, then invalidate every cached client so the
                        // next fetch rebuilds Helios against it (the checkpoint
                        // is deliberately excluded from `built_with`, so a plain
                        // refresh would reuse the stale-bootstrapped client).
                        settings::set_checkpoint_override(Some(cp));
                        let network = self.network.clone();
                        return (
                            Task::perform(async move { network.invalidate().await }, |()| {
                                Message::RefreshPortfolio
                            }),
                            None,
                        );
                    }
                    Err(e) => {
                        warn!(error = %e, "dashboard: checkpoint refresh failed");
                        // Re-probe so the badge returns to reality rather than
                        // lingering on the optimistic "Connecting…".
                        return (self.refresh_verification_task(), None);
                    }
                }
            }
            Message::SafesUpdated(safes) => {
                // Wholesale replace — the App sends its complete list, so
                // there's nothing to merge; the active Safe is re-found by
                // key (Safe mode exits if it's gone or turned watch-only).
                let exit = self.adopt_safes(safes);
                // A header rename opened for a Safe that's now gone (or no
                // longer active) must not commit onto whatever is shown.
                self.drop_stale_rename();
                // Keep the Settings → Safes pane (if open) in sync so
                // its drafts reseed from what actually persisted.
                if let SettingsPane::Safes(p) = &mut self.settings_pane {
                    p.set_safes(self.safes.clone());
                }
                // …and Settings → Accounts, which lists each account's Safes.
                self.reseed_accounts_pane();
                // One of the places the active identity's facts can move
                // under the Builder (with Safe entry/exit and
                // `AccountsUpdated`). A re-fetch can revise the active Safe's
                // *version*, which is the one ctx field not re-read live at
                // build time — leaving the pane's standing refusal banner
                // silent about a version that is now outside the signable
                // range. The write path still refuses correctly; this is so the
                // screen says so before the user composes a batch for it.
                self.refresh_txbuilder_context();
                let pending = self.reload_safe_pending(true);
                // A removed Safe (or one no key here can sign for any more)
                // ends its WalletConnect sessions: the dapp hears 6000 rather
                // than waiting on an identity that's gone.
                let wc = self.wc_reconcile();
                return (
                    Task::batch([exit, pending, self.drain_txbuilder_delegation_probe(), wc]),
                    None,
                );
            }
            Message::AccountsUpdated {
                accounts,
                safes,
                active_index,
            } => {
                // Same identity, new positions: the signer, nav, open pane
                // and feeds all stay. Only the mirrors move, together.
                let old_active = self.active_index;
                self.accounts = accounts;
                self.active_index = active_index;
                if self.accounts.get(active_index).and_then(account_address) != Some(self.address) {
                    // The App only takes this path when the active account
                    // survived; a mismatch means its index math is off.
                    error!(
                        active_index,
                        "accounts update: the active position no longer holds the signer's account"
                    );
                }
                // An open header rename of the active account follows it to
                // its new position instead of being dropped as stale.
                if let Some(draft) = &mut self.rename_draft
                    && draft.target == RenameTarget::Account(old_active)
                {
                    draft.target = RenameTarget::Account(active_index);
                }
                // A Safe Send resolved its signers by account position when
                // it opened. (It can't really be open here — removal happens
                // in Settings, under no modal — but stale positions would be
                // signed with, so close it rather than trust that.)
                if matches!(&self.modal, Modal::Send(p) if p.is_safe() && !p.busy()) {
                    self.modal = Modal::None;
                }
                // The removed account may have been the last key that could
                // sign for the active Safe: re-find it by key, leaving Safe
                // mode if it turned watch-only (a view-only link left
                // behind doesn't count — `adopt_safes`).
                let exit = self.adopt_safes(safes);
                self.drop_stale_rename();
                if let SettingsPane::Safes(p) = &mut self.settings_pane {
                    p.set_safes(self.safes.clone());
                }
                self.reseed_accounts_pane();
                // Which owners can sign for the active Safe moved with the
                // accounts — the Builder reads that from its context.
                self.refresh_txbuilder_context();
                // …and WalletConnect: a removed account's sessions, and those
                // of a Safe it was the last signing key for, are disconnected.
                let wc = self.wc_reconcile();
                return (
                    Task::batch([exit, self.drain_txbuilder_delegation_probe(), wc]),
                    None,
                );
            }
            Message::PortfolioFetched {
                address,
                network,
                result,
            } => {
                // Always write the (address, network) we issued the fetch
                // for into the cache — it's still the correct slot for
                // that address's data even if the user has since
                // switched away. Only the live portfolio merge is
                // gated on `address == display_address` (which in
                // Safe mode is the Safe's address).
                if let Ok(tokens) = &result
                    && let Ok(mut cache) = self.portfolio_cache.lock()
                {
                    // Only cache rows that belong to the network we fetched — a
                    // buggy/malicious provider could tag a token with another
                    // network, which would pollute this slot (and, via the
                    // merge below, the live portfolio).
                    let scoped: Vec<LiveToken> = tokens
                        .iter()
                        .filter(|t| t.chain == network)
                        .cloned()
                        .collect();
                    cache.insert((address, network), scoped);
                }
                if address != self.display_address() {
                    return (Task::none(), None);
                }
                // Cross-network rows that are no longer in scope: a stale
                // fetch issued before a Safe switch (or before a custom
                // network was disabled) can land afterwards carrying a
                // network that's no longer allowed. Drop it before merging
                // so the user never sees out-of-scope balances.
                if !self.allowed_networks().contains(&network) {
                    return (Task::none(), None);
                }
                // Loading flag clears once *any* chain lands; the user
                // sees results stream in rather than wait for the
                // slowest chain. Refresh flag follows the same
                // first-wins rule so the button's busy hint clears
                // as soon as anything new arrives.
                self.portfolio_loading = false;
                self.portfolio_refreshing = false;
                match result {
                    Ok(tokens) => {
                        // Merge by network: replace the rows belonging to
                        // `network` with the new ones, leave other networks'
                        // rows untouched. Re-sort ETH-first then by USD
                        // value descending so a late-landing network
                        // doesn't shuffle a stable row order — the
                        // original portfolio sort already maintained this.
                        self.portfolio.retain(|t| t.chain != network);
                        // Same network-scoping as the cache write: never merge
                        // a token whose `chain` differs from the one we
                        // fetched, or a stale row would survive the retain.
                        self.portfolio
                            .extend(tokens.into_iter().filter(|t| t.chain == network));
                        sort_portfolio_rows(&mut self.portfolio);
                    }
                    Err(e) => warn!(
                        chain_id = network.chain_id(),
                        error = %e,
                        "portfolio fetch failed",
                    ),
                }
            }
            Message::SafePendingFetched {
                safe,
                chain,
                seq,
                result,
            } => {
                // Staleness guard: drop if the user has left this Safe
                // (switched to an EOA or a different Safe) or if the
                // active Safe has since moved off this chain. Mirrors the
                // `PortfolioFetched` address/chain guards.
                let still_active = self
                    .active_safe_descriptor()
                    .is_some_and(|s| s.address() == safe && s.chain_id == chain.chain_id());
                if !still_active {
                    return (Task::none(), None);
                }
                let key = (safe.into_array(), chain.chain_id());
                // Only the read in flight is an answer: any other was launched
                // before this one (the user left the Safe and came back) and
                // may predate what Kao has done to the queue since.
                if self.safe_pending_reading != Some((key, seq)) {
                    debug!(
                        safe = %short_address(safe),
                        "safe pending queue read superseded — dropped",
                    );
                    return (Task::none(), None);
                }
                self.safe_pending_reading = None;
                if std::mem::take(&mut self.safe_pending_reread) {
                    // Asked for again since this read went out: its answer
                    // may not show what changed. Read again; until that
                    // lands, the queue (and its loading flag) stays as is.
                    debug!(
                        safe = %short_address(safe),
                        "safe pending queue read predates a change — reading again",
                    );
                    let seq = next_task_seq();
                    if let Some(again) = self.fetch_safe_pending_task(seq) {
                        self.safe_pending_reading = Some((key, seq));
                        return (again, None);
                    }
                }
                self.safe_pending_loading = false;
                match result {
                    Ok(pending) => {
                        self.safe_pending = pending;
                        self.safe_pending_error = None;
                    }
                    Err(e) => {
                        warn!(
                            safe = %short_address(safe),
                            chain = %chain.label(),
                            error = %e,
                            "safe pending fetch failed",
                        );
                        self.safe_pending_error = Some(e);
                    }
                }
            }
            Message::HistoryFetched {
                address,
                chain,
                result,
            } => {
                if address != self.display_address() {
                    return (Task::none(), None);
                }
                if !self.allowed_chains().contains(&chain) {
                    // Same staleness guard as PortfolioFetched — a
                    // pre-Safe-mode history fetch on a different chain
                    // shouldn't pollute the Safe's activity feed.
                    return (Task::none(), None);
                }
                self.history_loaded = true;
                // Drop this chain from the pending set; once empty,
                // history_loading flips to false. The user sees the
                // fastest chain's rows appear immediately while slower
                // chains keep loading in the background.
                self.history_pending.retain(|c| *c != chain);
                if self.history_pending.is_empty() {
                    self.history_loading = false;
                }
                match result {
                    Ok(txs) => {
                        self.history_errors.set(chain, None);
                        // Replace this chain's rows in the merged feed
                        // and re-sort newest-first by timestamp (block
                        // numbers aren't comparable across chains).
                        self.history.retain(|r| r.chain != chain);
                        self.history.extend(txs);
                        self.history.sort_by(|a, b| {
                            b.timestamp
                                .cmp(&a.timestamp)
                                .then_with(|| b.hash.cmp(&a.hash))
                        });
                        // Cap to HISTORY_LIMIT after merging so a quiet
                        // chain doesn't get squeezed out by a busy one
                        // (each chain fetched up to HISTORY_LIMIT; the
                        // merged view shows the top N by recency).
                        self.history.truncate(HISTORY_LIMIT);
                    }
                    Err(e) => {
                        warn!(
                            chain = %chain.label(),
                            error = %e,
                            "history fetch failed",
                        );
                        self.history_errors.set(chain, Some(e));
                    }
                }
            }
            Message::RetryHistory => {
                if self.history_loading {
                    return (Task::none(), None);
                }
                self.history_loading = true;
                self.history_errors = PerChain::default();
                self.reset_history_pending();
                return (self.fetch_history_task(), None);
            }
            Message::SelectNav(nav) => {
                if self.nav != nav {
                    self.settings_pane = SettingsPane::Root;
                    // Leaving the contacts form abandons the parked Send
                    // draft rather than letting it reappear much later.
                    self.send_contact_return = None;
                }
                self.nav = nav;
                // Lazy-load the activity feed on the first switch into
                // the Activity tab so the dashboard doesn't pay the
                // indexer (and on-chain fallback) round-trips on every
                // account switch.
                if matches!(nav, Nav::Activity) && !self.history_loaded && !self.history_loading {
                    self.history_loading = true;
                    self.reset_history_pending();
                    return (self.fetch_history_task(), None);
                }
            }
            Message::SelectTheme(k) => {
                self.theme_kind = k;
                settings::set_theme(k);
            }
            Message::ReconnectHardware => {
                // The sidebar only shows the Reconnect button for a
                // disconnected hardware account, but guard anyway so a
                // stray message is a no-op rather than a spurious connect
                // screen for a software / view-only identity.
                if matches!(
                    self.accounts.get(self.active_index),
                    Some(AccountDescriptor::Ledger { .. } | AccountDescriptor::Trezor { .. })
                ) {
                    return (
                        Task::none(),
                        Some(Outcome::NeedsHardwareReconnect { open_send: false }),
                    );
                }
            }
            Message::OpenSend => {
                // A fresh Send supersedes any contact-save round-trip.
                self.send_contact_return = None;
                // Safe mode: route Send to the unified SendPane in
                // Safe mode. The EOA signer stays alive in
                // `self.signer` and gets moved into the broadcast
                // task at Confirm time — it pays gas as the executor.
                if let Some(safe) = self.active_safe_descriptor() {
                    self.modal = Modal::Send(Box::new(SendPane::new_safe(safe, &self.accounts)));
                    self.chrome.open();
                    return (Task::none(), None);
                }
                if !self.signer.can_sign() && !self.active_is_security_key() {
                    // Hardware accounts can sign — they just need the device
                    // reconnected. Escalate so the App can push the matching
                    // connect screen and come back with a live signer +
                    // Send modal opened. True view-only accounts have no
                    // signing material at all, so they stay no-op here.
                    if matches!(
                        self.accounts.get(self.active_index),
                        Some(AccountDescriptor::Ledger { .. } | AccountDescriptor::Trezor { .. })
                    ) {
                        return (
                            Task::none(),
                            Some(Outcome::NeedsHardwareReconnect { open_send: true }),
                        );
                    }
                    info!("send disabled: active account is view-only");
                    return (Task::none(), None);
                }
                self.modal = Modal::Send(Box::new(SendPane::new_eoa(self.address)));
                self.chrome.open();
                // Refresh portfolio + hero balance as the modal opens so
                // the token tabs and Max button work off fresh numbers
                // instead of whatever was last cached.
                return (
                    Task::batch([
                        self.refresh_verification_task(),
                        self.fetch_portfolio_task(),
                    ]),
                    None,
                );
            }
            Message::Send(child_msg) => {
                let Modal::Send(p) = &mut self.modal else {
                    return (Task::none(), None);
                };
                // ── Coordinator-side intercepts ────────────────────────
                //
                // Some pane messages need data the pane doesn't carry
                // (portfolio entries, the live signer, the network
                // provider). Handle those here, then either short-circuit
                // or forward to the pane.

                // Max: compute the largest sendable amount for the active
                // token. EOA mode subtracts the loaded gas cost for
                // native ETH; Safe mode uses the raw balance (no gas
                // deduction — the executor pays gas separately).
                if let send::Message::Max = &child_msg {
                    if let Some(tk) = self.portfolio.get(p.token_idx()) {
                        let max_str = compute_max_amount(tk, p);
                        p.apply_max(max_str);
                    }
                    return (Task::none(), None);
                }

                // Step(2): user clicked "Review →". Both modes now open the
                // unified `sign_review` overlay (which stacks over this pane and
                // runs the prepare) instead of advancing the pane to its own
                // (removed) inline review step.
                if let send::Message::Step(2) = &child_msg {
                    let resolved_name = p.recipient_display_name();
                    let token_idx = p.token_idx();
                    if p.is_eoa() {
                        let plan = p.build_plan(&self.portfolio);
                        let amount = p.amount_str().to_string();
                        let security_key = self.active_is_security_key();
                        return match plan {
                            Some(pl) if security_key => (
                                self.open_user_op_review(pl, amount, token_idx, resolved_name),
                                None,
                            ),
                            Some(pl) => (
                                self.open_send_review(pl, amount, token_idx, resolved_name),
                                None,
                            ),
                            None => (Task::none(), None),
                        };
                    }
                    // Safe: build the outgoing request + capture whether the
                    // wallet can execute now (holds a threshold of signable
                    // owners), then open the Safe review overlay.
                    let req = p.outgoing_request(&self.portfolio);
                    let can_execute = p.has_enough_signable_signers();
                    return match req {
                        Some(req) => (
                            self.open_safe_send_review(req, token_idx, can_execute, resolved_name),
                            None,
                        ),
                        None => (Task::none(), None),
                    };
                }

                let (task, outcome) = p.update(child_msg);

                // After pumping the pane, check whether the recipient
                // input now points at an ENS-shaped value that hasn't been
                // dispatched yet. The pane bumps a sequence on each
                // change; `take_pending_ens` returns Some exactly once
                // per sequence so a no-op repaint won't refire the lookup.
                let ens_task = match p.take_pending_ens() {
                    Some((seq, name)) => spawn_ens_resolve_task(self.network.clone(), seq, name),
                    None => Task::none(),
                };

                let task = task.map(Message::Send);
                match outcome {
                    Some(send::Outcome::Closed) => {
                        // Safe mode closes instantly; EOA animates.
                        if p.is_safe() {
                            self.modal = Modal::None;
                        } else {
                            self.chrome.start_close();
                        }
                        return (Task::batch([task, ens_task]), None);
                    }
                    Some(send::Outcome::CopyText(s)) => {
                        let copy_task = self.arm_clipboard_clear(s);
                        return (Task::batch([task, copy_task, ens_task]), None);
                    }
                    Some(send::Outcome::SaveAsContact { address, ens }) => {
                        let open_task = Task::done(Message::OpenContactsPaneWith { address, ens });
                        return (Task::batch([task, ens_task, open_task]), None);
                    }
                    None => {
                        return (Task::batch([task, ens_task]), None);
                    }
                }
            }
            Message::Signed {
                tag,
                signer,
                result,
            } => {
                // ── Shared tail ── reclaim the parked signer and clear the
                // in-flight flag. Signing is serialized (`is_signing_busy`), so at
                // most one op is ever live — clearing `order_op_in_flight` here is
                // correct for every flow (a no-op for the ones, Send / Safe, that
                // never set it). Safe sends carry `signer: None` (their owner
                // signers are built inside the task, nothing was parked). This is
                // the single reclaim site the whole point of P4 centralized.
                if let Some(s) = &signer {
                    self.install_reclaimed_signer(s);
                }
                self.order_op_in_flight = false;

                match tag {
                    SignTag::UserOp => {
                        let result = result.and_then(SignOutcome::tx);
                        match &result {
                            Ok(hash) => {
                                info!(hash = %format!("{hash:#x}"), "user operation included")
                            }
                            Err(e) => warn!(error = %e, "user operation failed"),
                        }
                        let origin = self.sign_review.as_ref().and_then(|r| match &r.action {
                            sign_review::SignAction::UserOp { origin, .. } => Some(*origin),
                            _ => None,
                        });
                        let Some(origin) = origin else {
                            // The review is gone (the dashboard was rebuilt under
                            // it); the operation's fate is on chain either way.
                            return (Task::none(), None);
                        };
                        let hash = match result {
                            Err(e) => {
                                // The review stays up with the reason. Whether
                                // Confirm is live again is the `broadcast` latch's
                                // call: set once the bundler has the operation.
                                if let Some(r) = self.sign_review.as_mut() {
                                    r.signing_since = None;
                                    r.signing_progress = None;
                                    r.error = Some(e.clone());
                                }
                                if origin == sign_review::UserOpOrigin::Send
                                    && let Modal::Send(p) = &mut self.modal
                                {
                                    let _ = p.update(send::Message::BroadcastDone(Err(e)));
                                }
                                return (Task::none(), None);
                            }
                            Ok(hash) => hash,
                        };
                        self.sign_review = None;
                        let mut tasks = vec![
                            self.refresh_verification_task(),
                            self.fetch_portfolio_task(),
                        ];
                        match origin {
                            sign_review::UserOpOrigin::Send => {
                                if let Modal::Send(p) = &mut self.modal {
                                    let _ = p.update(send::Message::BroadcastDone(Ok(hash)));
                                    let _ = p.update(send::Message::AdvanceToDone);
                                }
                            }
                            sign_review::UserOpOrigin::TxBuilder => {
                                self.apps.txbuilder_pane().on_executed(hash);
                                tasks.push(self.drain_txbuilder_delegation_probe());
                            }
                        }
                        if self.history_loaded {
                            self.history_loading = true;
                            self.reset_history_pending();
                            tasks.push(self.fetch_history_task());
                        }
                        return (Task::batch(tasks), None);
                    }
                    SignTag::Send => {
                        let result = result.and_then(SignOutcome::tx);
                        match &result {
                            Ok(hash) => info!(hash = %format!("{hash:#x}"), "broadcast ok"),
                            Err(e) => warn!(error = %e, "broadcast failed"),
                        }
                        // Refresh balance + portfolio + history after a successful
                        // send. History is gated on `history_loaded` — no point
                        // fetching a tab the user never opened.
                        let refresh_on_success = |s: &mut Self| -> Task<Message> {
                            let mut tasks =
                                vec![s.refresh_verification_task(), s.fetch_portfolio_task()];
                            if s.history_loaded {
                                s.history_loading = true;
                                s.reset_history_pending();
                                tasks.push(s.fetch_history_task());
                            }
                            Task::batch(tasks)
                        };
                        let overlay_send = self.sign_review.as_ref().is_some_and(|r| {
                            matches!(r.action, sign_review::SignAction::Send { .. })
                        });
                        if overlay_send {
                            match result {
                                Err(e) => {
                                    // Keep the review up so the user can read the
                                    // failure and retry; clear the pane busy flag.
                                    if let Some(r) = self.sign_review.as_mut() {
                                        r.signing_since = None;
                                        r.error = Some(e.clone());
                                    }
                                    if let Modal::Send(p) = &mut self.modal {
                                        let _ = p.update(send::Message::BroadcastDone(Err(e)));
                                    }
                                    return (Task::none(), None);
                                }
                                Ok(hash) => {
                                    // Close the overlay and drive the host pane
                                    // straight to its success screen.
                                    self.sign_review = None;
                                    if let Modal::Send(p) = &mut self.modal {
                                        let _ = p.update(send::Message::BroadcastDone(Ok(hash)));
                                        let _ = p.update(send::Message::AdvanceToDone);
                                    }
                                    return (refresh_on_success(self), None);
                                }
                            }
                        }
                        // No overlay (modal closed mid-broadcast): pump the pane if
                        // still open, else drop it — the tx was still sent.
                        if let Modal::Send(p) = &mut self.modal {
                            let success = result.is_ok();
                            let (task, _outcome) = p.update(send::Message::BroadcastDone(result));
                            let advance_task = if success {
                                Task::perform(
                                    async {
                                        tokio::time::sleep(Duration::from_millis(2200)).await;
                                    },
                                    |_| Message::Send(send::Message::AdvanceToDone),
                                )
                            } else {
                                Task::none()
                            };
                            let refresh = if success {
                                refresh_on_success(self)
                            } else {
                                Task::none()
                            };
                            return (
                                Task::batch([task.map(Message::Send), refresh, advance_task]),
                                None,
                            );
                        }
                    }
                    SignTag::SafeSendExecute => {
                        let result = result.and_then(SignOutcome::tx);
                        match &result {
                            Ok(hash) => {
                                info!(hash = %format!("{hash:#x}"), "safe-send broadcast ok")
                            }
                            Err(e) => warn!(error = %e, "safe-send broadcast failed"),
                        }
                        if self.overlay_is_safe_send() {
                            match result {
                                Err(e) => {
                                    if let Some(r) = self.sign_review.as_mut() {
                                        r.signing_since = None;
                                        r.signing_progress = None;
                                        r.error = Some(e.clone());
                                    }
                                    if let Modal::Send(p) = &mut self.modal {
                                        let _ = p.update(send::Message::BroadcastDone(Err(e)));
                                    }
                                    return (Task::none(), None);
                                }
                                Ok(hash) => {
                                    self.sign_review = None;
                                    if let Modal::Send(p) = &mut self.modal {
                                        let _ = p.update(send::Message::BroadcastDone(Ok(hash)));
                                    }
                                    return (
                                        Task::batch([
                                            self.refresh_verification_task(),
                                            self.fetch_portfolio_task(),
                                        ]),
                                        None,
                                    );
                                }
                            }
                        }
                        if let Modal::Send(p) = &mut self.modal {
                            let success = result.is_ok();
                            let (task, _outcome) = p.update(send::Message::BroadcastDone(result));
                            let refresh = if success {
                                Task::batch([
                                    self.refresh_verification_task(),
                                    self.fetch_portfolio_task(),
                                ])
                            } else {
                                Task::none()
                            };
                            return (Task::batch([task.map(Message::Send), refresh]), None);
                        }
                    }
                    SignTag::SafeSendPropose => {
                        let result = result.map(|_| ());
                        match &result {
                            Ok(()) => info!("safe-send propose ok"),
                            Err(e) => warn!(error = %e, "safe-send propose failed"),
                        }
                        if self.overlay_is_safe_send() {
                            match result {
                                Err(e) => {
                                    if let Some(r) = self.sign_review.as_mut() {
                                        r.signing_since = None;
                                        r.signing_progress = None;
                                        r.error = Some(e.clone());
                                    }
                                    if let Modal::Send(p) = &mut self.modal {
                                        let _ = p.update(send::Message::ProposeDone(Err(e)));
                                    }
                                    return (Task::none(), None);
                                }
                                Ok(()) => {
                                    self.sign_review = None;
                                    if let Modal::Send(p) = &mut self.modal {
                                        let _ = p.update(send::Message::ProposeDone(Ok(())));
                                    }
                                    return (self.reload_safe_pending(false), None);
                                }
                            }
                        }
                        if let Modal::Send(p) = &mut self.modal {
                            let success = result.is_ok();
                            let (task, _outcome) = p.update(send::Message::ProposeDone(result));
                            let refresh = if success {
                                self.reload_safe_pending(false)
                            } else {
                                Task::none()
                            };
                            return (Task::batch([task.map(Message::Send), refresh]), None);
                        }
                    }
                    SignTag::TxBuilderPropose => {
                        let result = result.map(|_| ());
                        match &result {
                            Ok(()) => info!("tx-builder propose ok"),
                            Err(e) => warn!(error = %e, "tx-builder propose failed"),
                        }
                        let is_txb = self.sign_review.as_ref().is_some_and(|r| {
                            matches!(r.action, sign_review::SignAction::TxBuilder { .. })
                        });
                        if is_txb {
                            match result {
                                Err(e) => {
                                    // Keep the overlay up with the reason, as the
                                    // execute path does — the owner already signed.
                                    if let Some(r) = self.sign_review.as_mut() {
                                        r.signing_since = None;
                                        r.signing_progress = None;
                                        r.error = Some(e);
                                    }
                                    return (Task::none(), None);
                                }
                                Ok(()) => {
                                    // Queued, not executed: the batch now lives on
                                    // the Transaction Service awaiting co-signers,
                                    // so clear the composer and refresh the pending
                                    // list rather than the portfolio. The nonce it
                                    // was filed at is the receipt for this action —
                                    // without it, a successful propose looked
                                    // exactly like a dismissed overlay.
                                    let nonce = match &self.sign_review.as_ref().map(|r| &r.action)
                                    {
                                        Some(sign_review::SignAction::TxBuilder {
                                            req: tx_builder::BatchSignRequest::Safe(s),
                                            ..
                                        }) => s.prepared.map(|(n, _)| n).unwrap_or_default(),
                                        _ => 0,
                                    };
                                    self.sign_review = None;
                                    self.apps.txbuilder_pane().on_proposed(nonce);
                                    return (self.reload_safe_pending(false), None);
                                }
                            }
                        }
                    }
                    SignTag::TxBuilderExecute | SignTag::TxBuilderEoa => {
                        let result = result.and_then(SignOutcome::tx);
                        match &result {
                            Ok(hash) => {
                                info!(hash = %format!("{hash:#x}"), "tx-builder broadcast ok")
                            }
                            Err(e) => warn!(error = %e, "tx-builder broadcast failed"),
                        }
                        let is_txb = self.sign_review.as_ref().is_some_and(|r| {
                            matches!(r.action, sign_review::SignAction::TxBuilder { .. })
                        });
                        if is_txb {
                            match result {
                                Err(e) => {
                                    // Keep the overlay up so the user can read the
                                    // failure (a Safe ceremony can't be retried, but
                                    // the reason must be visible).
                                    if let Some(r) = self.sign_review.as_mut() {
                                        r.signing_since = None;
                                        r.signing_progress = None;
                                        r.error = Some(e);
                                    }
                                    return (Task::none(), None);
                                }
                                Ok(hash) => {
                                    // Broadcast, not done. Hold the overlay in a
                                    // waiting state and go and read the receipt —
                                    // a status-0 receipt, a guard rejection and a
                                    // GS013 all broadcast as cleanly as a win, and
                                    // this used to report all four identically
                                    // while destroying the batch.
                                    let net = self
                                        .sign_review
                                        .as_ref()
                                        .and_then(|r| match &r.action {
                                            sign_review::SignAction::TxBuilder { req, .. } => {
                                                Some(match req {
                                                    tx_builder::BatchSignRequest::Safe(s) => {
                                                        s.chain.into()
                                                    }
                                                    tx_builder::BatchSignRequest::Eoa(e) => e.net,
                                                })
                                            }
                                            _ => None,
                                        })
                                        .unwrap_or(crate::chain::NetworkId::Builtin(
                                            Chain::Mainnet,
                                        ));
                                    if let Some(r) = self.sign_review.as_mut() {
                                        r.signing_progress =
                                            Some(sign_review::SigningKind::Broadcasting { hash });
                                        r.error = None;
                                        // Latch it here, at the only point in
                                        // the flow that knows a transaction is
                                        // on the wire — not in the receipt
                                        // handler, which may never run.
                                        r.broadcast = Some(hash);
                                    }
                                    return (
                                        spawn_txbuilder_receipt_task(
                                            self.network.clone(),
                                            net,
                                            hash,
                                        ),
                                        None,
                                    );
                                }
                            }
                        }
                    }
                    SignTag::Cow { host } => {
                        match result.and_then(SignOutcome::order) {
                            Ok(order) => {
                                // Close the overlay kept open across placement, then
                                // drive the host pane to its tracking / done state.
                                // Only that overlay: a result landing on a rebuilt
                                // dashboard must not close another flow's review.
                                if self.sign_review.as_ref().is_some_and(|r| {
                                    matches!(r.action, sign_review::SignAction::Cow { .. })
                                }) {
                                    self.sign_review = None;
                                }
                                let order = *order;
                                let uid = order.uid.clone();
                                let chain = order.chain;
                                if !self.tracked_orders.iter().any(|o| o.uid == uid) {
                                    self.tracked_orders.push(order);
                                }
                                match host {
                                    CowHost::Modal => {
                                        if let Modal::Swap(p) = &mut self.modal {
                                            p.begin_tracking(uid.clone());
                                        }
                                    }
                                    CowHost::Apps => self.apps.placement_done(),
                                }
                                // Immediate status fetch so the UI isn't blank
                                // until the 10s poll tick.
                                return (spawn_cow_status(chain, uid), None);
                            }
                            Err(e) => {
                                warn!(error = %e, "cow: order placement failed");
                                // Keep the overlay open showing the error so the user
                                // can reconnect a device and retry Confirm.
                                self.resolve_cow_error(host, e);
                            }
                        }
                    }
                    SignTag::CowCancel { host, uid } => {
                        match result.map(|_| ()) {
                            Ok(()) => {
                                if let Some(o) =
                                    self.tracked_orders.iter_mut().find(|o| o.uid == uid)
                                {
                                    o.status = OrderStatus::Cancelled;
                                }
                            }
                            Err(e) => {
                                warn!(error = %e, "cow: cancel failed");
                                // Surface the failure on the originating pane rather
                                // than swallowing it (reuses the placement channel).
                                match host {
                                    CowHost::Modal => {
                                        if let Modal::Swap(p) = &mut self.modal {
                                            p.placement_failed(e);
                                        }
                                    }
                                    CowHost::Apps => self.apps.placement_failed(e),
                                }
                            }
                        }
                    }
                    SignTag::NameCommit { plan } => {
                        // `on_commit` uses only the plan (for the reveal step), not
                        // the hash — so `Tx(_)` collapses to the plan.
                        self.apps.names_pane().on_commit(result.map(|_| plan));
                    }
                    SignTag::NameRegister => {
                        // `on_register` reads the label from its own retained state,
                        // so the outcome collapses to `Ok(())` / `Err`.
                        self.apps.names_pane().on_register(result.map(|_| ()));
                    }
                    SignTag::NameRenew { name } => {
                        self.apps.names_pane().on_renew(result.map(|_| name));
                    }
                    SignTag::NameSetRecipient { name } => {
                        self.apps
                            .names_pane()
                            .on_set_recipient(result.map(|_| name));
                    }
                    // Answered to the dapp whether or not its overlay is still
                    // open (it may have died with a rebuild); the parked signer
                    // was reclaimed by the shared tail above either way.
                    SignTag::WalletConnect { key, kind } => {
                        return (self.wc_on_signed(key, kind, result), None);
                    }
                }
            }
            Message::EnsAutoNameResolved { address, result } => {
                // The lookup was issued against `self.address` at the time
                // it was kicked off; if the user switched accounts before
                // it landed, drop it.
                if address != self.address {
                    return (Task::none(), None);
                }
                let name = match result {
                    Ok(Some(n)) => n,
                    Ok(None) => return (Task::none(), None),
                    Err(e) => {
                        warn!(error = %e, "auto-name lookup failed");
                        return (Task::none(), None);
                    }
                };
                // Re-check the name slot — the user could have renamed
                // since we kicked off the lookup, and we never overwrite
                // an explicit choice with an inferred one.
                let acc = match self.accounts.get_mut(self.active_index) {
                    Some(a) if a.name().is_none() => a,
                    _ => return (Task::none(), None),
                };
                acc.set_name(Some(name.clone()));
                self.reseed_accounts_pane();
                // Bubble up so the App persists the rename to disk via
                // its existing rename pipeline.
                return (Task::none(), Some(Outcome::RenameActive(Some(name))));
            }
            Message::ClipboardWritten => {}
            Message::ClipboardClearArmed { generation } => {
                // Stale arm — a fresher copy bumped the counter — drop.
                if self
                    .clipboard_clear
                    .as_ref()
                    .is_none_or(|s| s.generation != generation)
                {
                    return (Task::none(), None);
                }
                // Read the live clipboard so the next handler can decide
                // whether the value is still ours. Doing the check at
                // probe time (instead of unconditionally clearing) keeps
                // us from clobbering content the user copied in the
                // meantime from outside the wallet.
                let task =
                    iced::clipboard::read().map(move |actual| Message::ClipboardClearProbe {
                        generation,
                        actual: actual.map(Into::into),
                    });
                return (task, None);
            }
            Message::ClipboardClearProbe { generation, actual } => {
                let Some(state) = &self.clipboard_clear else {
                    return (Task::none(), None);
                };
                if state.generation != generation {
                    return (Task::none(), None);
                }
                let still_ours =
                    actual.as_ref().map(|s| s.expose()) == Some(state.expected.as_str());
                self.clipboard_clear = None;
                if still_ours {
                    let clear = iced::clipboard::write(String::new())
                        .map(|_: ()| Message::ClipboardWritten);
                    return (clear, None);
                }
                return (Task::none(), None);
            }
            Message::OpenReceive => {
                // In Safe mode, hand the Safe's address to the
                // existing Receive pane — it's address-agnostic.
                self.modal = Modal::Receive(ReceivePane::new(self.display_address()));
                self.chrome.open();
            }
            Message::Receive(child_msg) => {
                let Modal::Receive(p) = &mut self.modal else {
                    return (Task::none(), None);
                };
                let (task, outcome) = p.update(child_msg);
                let task = task.map(Message::Receive);
                match outcome {
                    Some(receive::Outcome::Closed) => {
                        self.chrome.start_close();
                        return (task, None);
                    }
                    None => return (task, None),
                }
            }
            Message::OpenSwap => {
                // The quick-action button is disabled when `can_swap()` is
                // false (view-only or Safe mode); guard here too so a stray
                // message can't open a modal that can't sign.
                if !self.can_swap() {
                    return (Task::none(), None);
                }
                self.modal = Modal::Swap(SwapPane::new());
                self.chrome.open();
            }
            Message::Swap(child_msg) => {
                let Modal::Swap(p) = &mut self.modal else {
                    return (Task::none(), None);
                };
                let (task, outcome) = p.update(child_msg);
                let task = task.map(Message::Swap);
                match outcome {
                    Some(swap::Outcome::Closed) => {
                        self.chrome.start_close();
                        return (task, None);
                    }
                    Some(swap::Outcome::RequestQuote(draft)) => {
                        let q = spawn_cow_quote(CowHost::Modal, draft, self.order_owner());
                        return (Task::batch([task, q]), None);
                    }
                    Some(swap::Outcome::RequestPlace { draft, quote }) => {
                        // Don't sign yet — open the clear-signing review. The
                        // signer is parked and the order placed only on confirm.
                        let review = self.open_cow_review(CowHost::Modal, draft, quote);
                        return (Task::batch([task, review]), None);
                    }
                    Some(swap::Outcome::RequestCancel { uid }) => {
                        let review = self.open_cow_cancel_review(CowHost::Modal, uid);
                        return (Task::batch([task, review]), None);
                    }
                    Some(swap::Outcome::CopyText(s)) => {
                        let copy = self.arm_clipboard_clear(s);
                        return (Task::batch([task, copy]), None);
                    }
                    None => return (task, None),
                }
            }
            Message::Apps(child) => {
                // Refresh the Transaction Builder's identity context before it
                // processes a message, so batch-cap / known-contract lookup see
                // the live chain and whether a Safe is active. Cheap.
                self.refresh_txbuilder_context();
                let outcome = self.apps.update(child);
                // After pumping the pane, dispatch a forward name resolution if
                // the Privacy Pools withdrawal target now points at a name-shaped
                // value not yet looked up. `take_pending_resolve` returns Some
                // exactly once per change, so a no-op repaint won't refire it
                // (mirrors the Send flow's post-pump `take_pending_ens`).
                let resolve_task = match self.apps.pool_pane().take_pending_resolve() {
                    Some((seq, name)) => spawn_pool_resolve_task(self.network.clone(), seq, name),
                    None => Task::none(),
                };
                let (task, out): (Task<Message>, Option<Outcome>) = match outcome {
                    Some(apps::Outcome::RequestQuote(draft)) => (
                        spawn_cow_quote(CowHost::Apps, draft, self.order_owner()),
                        None,
                    ),
                    Some(apps::Outcome::RequestPlace { draft, quote }) => {
                        (self.open_cow_review(CowHost::Apps, draft, quote), None)
                    }
                    Some(apps::Outcome::RequestCancel { uid }) => {
                        (self.open_cow_cancel_review(CowHost::Apps, uid), None)
                    }
                    Some(apps::Outcome::RefreshOrders) => {
                        // "Fetch" pulls the address's full CoW order history —
                        // this session's orders plus any from past sessions —
                        // from every chain CoW runs on, upserting each page into
                        // `tracked_orders`. (The 10s background tick still does
                        // the lightweight per-order status poll between fetches.)
                        // Scoped to the active identity — the Safe in Safe mode,
                        // else the EOA.
                        let address = self.order_owner();
                        let tasks: Vec<Task<Message>> = crate::chain::Chain::ALL
                            .into_iter()
                            .filter(|c| crate::cow::supported(*c))
                            .map(|chain| spawn_cow_account_orders(chain, address))
                            .collect();
                        (Task::batch(tasks), None)
                    }
                    Some(apps::Outcome::CopyText(s)) => (self.arm_clipboard_clear(s), None),
                    Some(apps::Outcome::Name(o)) => (self.handle_name_outcome(o), None),
                    Some(apps::Outcome::Pool(o)) => self.handle_pool_outcome(o),
                    Some(apps::Outcome::TxBuilder(o)) => (self.handle_txbuilder_outcome(o), None),
                    Some(apps::Outcome::Approvals(o)) => (self.handle_approvals_outcome(o), None),
                    Some(apps::Outcome::Wc(o)) => self.handle_wc_outcome(o),
                    None => (Task::none(), None),
                };
                return (
                    Task::batch([resolve_task, task, self.drain_txbuilder_delegation_probe()]),
                    out,
                );
            }
            Message::TxBuilderResolved { seq, result } => {
                self.apps.txbuilder_pane().on_contract_resolved(seq, result);
            }
            Message::TxBuilderVerifiedAbi { seq, result } => {
                self.apps.txbuilder_pane().on_verified_abi(seq, result);
            }
            Message::TxBuilderCodeProbed {
                seq,
                net,
                address,
                result,
            } => {
                self.apps
                    .txbuilder_pane()
                    .on_code_probed(seq, net, address, result);
                return (Task::none(), None);
            }
            Message::TxBuilderDelegationProbed { seq, result } => {
                self.apps.txbuilder_pane().on_delegation_probed(seq, result);
                return (Task::none(), None);
            }
            Message::TxBuilderNameResolved {
                seq,
                slot,
                name,
                result,
            } => {
                // A resolved name can have follow-on work — the contract box
                // still needs its ABI, the raw target still needs its code
                // probed — so this one routes back through the outcome
                // dispatcher rather than ending here.
                let out = self
                    .apps
                    .txbuilder_pane()
                    .on_name_resolved(seq, slot, name, result);
                let task = match out {
                    Some(o) => self.handle_txbuilder_outcome(o),
                    None => Task::none(),
                };
                return (task, None);
            }
            Message::TxBuilderRead { seq, result } => {
                self.apps.txbuilder_pane().on_read(seq, result);
            }
            Message::TxBuilderSimulated { seq, result } => {
                self.apps.txbuilder_pane().on_sim(seq, result);
            }
            Message::TxBuilderMined { hash, fate } => {
                // Only a mined, status-1 receipt clears the composer. Anything
                // else keeps the overlay up with the reason and the hash, so
                // the batch is still there to inspect and the transaction is
                // still there to look up — and Confirm stays latched off by
                // `review.broadcast`, which was set the moment this went out.
                let is_txb = self
                    .sign_review
                    .as_ref()
                    .is_some_and(|r| matches!(r.action, sign_review::SignAction::TxBuilder { .. }));
                if !is_txb {
                    return (Task::none(), None);
                }
                if matches!(fate, tx_builder::BatchFate::Mined) {
                    info!(hash = %format!("{hash:#x}"), "tx-builder: batch mined");
                    let is_revoke = self.sign_review.as_ref().is_some_and(|r| {
                        matches!(
                            &r.action,
                            sign_review::SignAction::TxBuilder {
                                req: tx_builder::BatchSignRequest::Eoa(e),
                                ..
                            } if e.is_revoke()
                        )
                    });
                    self.sign_review = None;
                    if is_revoke {
                        self.apps.txbuilder_pane().on_revoked(hash);
                    } else {
                        self.apps.txbuilder_pane().on_executed(hash);
                    }
                    return (
                        Task::batch([
                            self.refresh_verification_task(),
                            self.fetch_portfolio_task(),
                            self.drain_txbuilder_delegation_probe(),
                        ]),
                        None,
                    );
                }
                // Not a success. The two remaining shapes need different words:
                // one is a verdict the user can act on, the other is the
                // absence of one, and telling them apart is the difference
                // between "fix the batch" and "do not touch anything yet".
                let message = match &fate {
                    tx_builder::BatchFate::Reverted => {
                        "This batch reverted on chain — every call in it was rolled back, and \
                         the gas was spent. The batch is still in the composer; fix it and \
                         review again."
                            .to_string()
                    }
                    tx_builder::BatchFate::Unknown { reason } => format!(
                        "Broadcast, but {reason}. This transaction may still be pending and may \
                         mine at any moment — do NOT rebuild this batch until you have looked \
                         the hash up, or you risk running it twice."
                    ),
                    tx_builder::BatchFate::Mined => unreachable!("handled above"),
                };
                warn!(
                    hash = %format!("{hash:#x}"),
                    decided = fate.is_decided(),
                    "tx-builder: batch did not succeed",
                );
                self.apps
                    .txbuilder_pane()
                    .on_broadcast_unsuccessful(hash, &fate);
                if let Some(r) = self.sign_review.as_mut() {
                    r.signing_since = None;
                    r.signing_progress = None;
                    r.error = Some(message);
                }
                return (Task::none(), None);
            }
            Message::SignReview(child) => match child {
                sign_review::Message::Confirm => {
                    return (self.confirm_sign_review(), None);
                }
                sign_review::Message::Cancel
                | sign_review::Message::Key(iced::keyboard::Event::KeyPressed {
                    key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
                    ..
                }) => {
                    return (self.cancel_sign_review(), None);
                }
                sign_review::Message::BoxClickIgnored | sign_review::Message::Key(_) => {}
                sign_review::Message::PinInput(pin) => {
                    if let Some(r) = self.sign_review.as_mut()
                        && r.signing_since.is_none()
                    {
                        r.key_pin = pin;
                    }
                }
                // Copy-toast kick — the widget already copied + marked the toast;
                // processing this message is enough to start its animation tick.
                sign_review::Message::AddressCopied => {}
                // Expand/collapse the Send step's decoded-calldata block.
                sign_review::Message::ToggleCalldata => {
                    if let Some(r) = self.sign_review.as_mut() {
                        r.show_calldata = !r.show_calldata;
                    }
                }
                sign_review::Message::ToggleFingerprints => {
                    if let Some(r) = self.sign_review.as_mut() {
                        r.show_fingerprints = !r.show_fingerprints;
                    }
                }
                sign_review::Message::ToggleFeeDetails => {
                    if let Some(r) = self.sign_review.as_mut() {
                        r.show_fee_details = !r.show_fee_details;
                    }
                }
                sign_review::Message::ToggleDelegation => {
                    if let Some(r) = self.sign_review.as_mut() {
                        r.show_delegation = !r.show_delegation;
                    }
                }
                // The overlay's optional second action ("Propose to co-signers",
                // on a Safe send or a Transaction Builder batch). Ignore once a
                // signature is already in flight, and inside a review's arming
                // window (gated like Confirm).
                sign_review::Message::Secondary => {
                    if self.sign_review.as_ref().is_some_and(|r| {
                        r.signing_since.is_none() && r.confirm_ready(Instant::now())
                    }) {
                        match self.sign_review.as_ref().map(|r| &r.action) {
                            Some(sign_review::SignAction::SafeSend { .. }) => {
                                return (self.dispatch_safe_send(false), None);
                            }
                            Some(sign_review::SignAction::TxBuilder { .. }) => {
                                return (self.dispatch_txbuilder(false), None);
                            }
                            // A dapp's transaction whose prepare failed — or a Safe one
                            // reopened on its execution already sent: "Re-check".
                            Some(sign_review::SignAction::WalletConnect {
                                plan:
                                    sign_review::WcSignPlan::EoaTx { .. }
                                    | sign_review::WcSignPlan::SafeTx {
                                        unconfirmed: Some(_),
                                        ..
                                    },
                                ..
                            }) => {
                                return (self.wc_recheck(), None);
                            }
                            // A dapp's Safe transaction: "Propose to co-signers".
                            Some(sign_review::SignAction::WalletConnect {
                                plan: sign_review::WcSignPlan::SafeTx { .. },
                                ..
                            }) => {
                                return (self.dispatch_wc(false), None);
                            }
                            _ => {}
                        }
                    }
                }
            },
            Message::SignReviewPrepared { seq, steps } => {
                // Drop a decode result for a review the user has since cancelled
                // or replaced (the seq guard mirrors the Send decode pipeline) —
                // or one a rebuilt-away dashboard opened, whose tasks still land
                // here; `next_task_seq` keeps its seqs disjoint from ours.
                let Some(review) = self.sign_review.as_mut() else {
                    return (Task::none(), None);
                };
                if review.seq != seq {
                    debug!(
                        seq,
                        open = review.seq,
                        "sign review: dropping a stale prepare"
                    );
                    return (Task::none(), None);
                }
                let mut focus_pin = false;
                match steps {
                    Ok(new_steps) => {
                        // Append the prepared steps after any leading typed step
                        // (an EOA swap's order); the reviewed set == the signed set.
                        review.steps.extend(new_steps);
                        review.legs_loading = false;
                        // Pin the reviewed Safe artifacts so the sign path signs
                        // exactly what was shown (see `cow_place_order_safe`).
                        if let sign_review::SignAction::Cow { prepared, .. } = &mut review.action {
                            *prepared = cow_pin_from_steps(&review.steps);
                        }
                        // Send: pin the quote that drives the broadcast (reviewed ==
                        // signed) and derive the button label / disabled state from
                        // the reviewed figures (insufficient-ETH / unverified reads).
                        if let Some((label, disabled, quote)) =
                            review.steps.iter().find_map(|s| match s {
                                sign_review::SignStep::Send(sr) => Some((
                                    sr.confirm_label(),
                                    sr.confirm_disabled(),
                                    sr.quote.clone(),
                                )),
                                _ => None,
                            })
                        {
                            review.confirm_label = Some(label);
                            review.confirm_disabled = disabled;
                            if let sign_review::SignAction::Send { quote: aq, .. } =
                                &mut review.action
                            {
                                *aq = Some(quote);
                            }
                        }
                        // A smart account's operation: pin the very operation the
                        // card was drawn from. A shortfall blocks Confirm, since
                        // the bundler would refuse it after the PIN and the touch.
                        if let Some(pinned) = review.steps.iter().find_map(|s| match s {
                            sign_review::SignStep::UserOp(r) => Some(r.prepared.clone()),
                            _ => None,
                        }) && let sign_review::SignAction::UserOp { prepared, .. } =
                            &mut review.action
                        {
                            review.confirm_label = Some("Sign & send".to_string());
                            review.confirm_disabled = pinned.shortfall().is_some();
                            *prepared = Some(pinned);
                            focus_pin = true;
                        }
                        // Safe send: pin the reviewed `(nonce, safeTxHash)` into the
                        // request (so the ceremony signs exactly what was shown) and
                        // set the execute/propose labels from the reviewed sim.
                        let safe_info = review.steps.iter().find_map(|s| match s {
                            sign_review::SignStep::SafeSend(sr) => Some((
                                sr.nonce,
                                sr.safe_tx_hash,
                                // Soften on a reverting sim OR an unverifiable
                                // amount (untrusted indexer decimals) — see #16.
                                sr.needs_confirm_override(),
                                format!("Send {} {}", sr.amount_str, sr.symbol),
                            )),
                            _ => None,
                        });
                        if let Some((nonce, hash, soften, title)) = safe_info {
                            // The reviewed amount may have been re-derived from a
                            // verified read after the pending title was set, so
                            // keep the header in sync with the body.
                            review.title = title;
                            let can_exec = matches!(
                                &review.action,
                                sign_review::SignAction::SafeSend {
                                    can_execute: true,
                                    ..
                                }
                            );
                            if let sign_review::SignAction::SafeSend { req, .. } =
                                &mut review.action
                            {
                                req.prepared = Some(send::PreparedSafeTx {
                                    nonce,
                                    safe_tx_hash: hash,
                                });
                            }
                            if can_exec {
                                review.confirm_label = Some(
                                    if soften {
                                        "Execute anyway ⚠"
                                    } else {
                                        "Sign & execute now"
                                    }
                                    .to_string(),
                                );
                                review.secondary_label = Some(
                                    if soften {
                                        "Propose anyway ⚠"
                                    } else {
                                        "Propose to co-signers"
                                    }
                                    .to_string(),
                                );
                            } else {
                                review.confirm_label = Some(
                                    if soften {
                                        "Propose anyway ⚠"
                                    } else {
                                        "Propose to co-signers"
                                    }
                                    .to_string(),
                                );
                            }
                        }
                        // Transaction Builder EOA batch: pin the delegation
                        // decision the Delegation card just showed, so the send
                        // task checks it against chain instead of deciding it a
                        // second time from a different data source.
                        let txb_delegation = review.steps.iter().find_map(|s| match s {
                            sign_review::SignStep::Delegation(d) => {
                                Some(tx_builder::PreparedDelegation {
                                    delegate: d.delegate,
                                    incumbent: d.incumbent,
                                    already_active: d.already_active,
                                    auth_nonce: d.auth_nonce,
                                })
                            }
                            _ => None,
                        });
                        if let Some(pin) = txb_delegation
                            && let sign_review::SignAction::TxBuilder {
                                req: tx_builder::BatchSignRequest::Eoa(ereq),
                                ..
                            } = &mut review.action
                        {
                            ereq.prepared = Some(pin);
                        }
                        // Transaction Builder Safe batch: pin the reviewed
                        // `(nonce, safeTxHash)` from the SafeExec step into the
                        // request so the owners sign exactly what was shown.
                        let txb_pin = review.steps.iter().find_map(|s| match s {
                            sign_review::SignStep::SafeExec(x) => {
                                Some((x.nonce, x.safe_tx_hash, x.queued_ahead()))
                            }
                            _ => None,
                        });
                        if let Some((nonce, hash, queued_ahead)) = txb_pin
                            && let sign_review::SignAction::TxBuilder {
                                req: tx_builder::BatchSignRequest::Safe(sreq),
                                can_execute,
                                preflight,
                            } = &mut review.action
                        {
                            sreq.prepared = Some((nonce, hash));
                            // Pinned behind proposals already on the queue: the
                            // Safe will only accept its current nonce, so this
                            // batch is not executable now no matter how many
                            // owner keys are linked. Offering "Sign & execute
                            // now" would be offering a guaranteed revert.
                            if queued_ahead > 0 {
                                *can_execute = false;
                            }
                            // Same softening the Safe send applies: a batch the
                            // user watched revert must not offer a button that
                            // reads like routine confirmation.
                            let soften = preflight.softens_confirm();
                            let (confirm, secondary, disabled) = safe_exec_labels(
                                *can_execute,
                                sreq.signable_indices.is_empty(),
                                soften,
                            );
                            review.confirm_label = Some(confirm);
                            if secondary.is_some() {
                                review.secondary_label = secondary;
                            }
                            if disabled {
                                review.confirm_disabled = true;
                            }
                        }
                        // WalletConnect: pin the reviewed quote / `(nonce,
                        // safeTxHash)` into the plan, set the labels, and start
                        // the anti-clickjack arming window.
                        if review.is_walletconnect() {
                            self.wc_on_prepared();
                            focus_pin |= self
                                .sign_review
                                .as_ref()
                                .is_some_and(|r| r.needs_pin() && !r.confirm_disabled);
                        }
                        // Whoever would send and pay for a Safe execution is
                        // named before Confirm, in both flows that execute one.
                        self.name_safe_executor();
                    }
                    Err(e) => {
                        // A Send / SafeSend keeps its overlay up showing the failure
                        // (there's no inline review to fall back to) so the user can
                        // cancel back to the amount step — and so do the Builder and
                        // WalletConnect, whose dapp is still waiting for an answer;
                        // other flows drive the error onto their originating pane and
                        // drop the review.
                        let keeps_overlay = matches!(
                            review.action,
                            sign_review::SignAction::Send { .. }
                                | sign_review::SignAction::SafeSend { .. }
                                | sign_review::SignAction::UserOp { .. }
                                | sign_review::SignAction::TxBuilder { .. }
                                | sign_review::SignAction::WalletConnect { .. }
                        );
                        if keeps_overlay {
                            // A WalletConnect review that can't be confirmed
                            // and says why: Cancel answers −32603, not 4001.
                            review.error = Some(e);
                            review.legs_loading = false;
                            review.confirm_disabled = true;
                            if review.is_walletconnect() {
                                self.wc_on_prepare_failed();
                            }
                        } else {
                            return (self.fail_sign_review(e), None);
                        }
                    }
                }
                if focus_pin {
                    return (
                        iced::widget::operation::focus(sign_review::PIN_INPUT_ID),
                        None,
                    );
                }
            }
            Message::UserOpSubmitted { hash, bundler } => {
                return (self.on_user_op_submitted(hash, *bundler), None);
            }
            Message::ApprovalsHead { seq, result } => {
                let next = self.apps.approvals_pane().on_head(seq, result);
                return (self.handle_approvals_step(next), None);
            }
            Message::ApprovalsLogs {
                seq,
                from,
                to,
                result,
            } => {
                let next = self.apps.approvals_pane().on_logs(seq, from, to, result);
                return (self.handle_approvals_step(next), None);
            }
            Message::ApprovalsVerified { seq, result } => {
                self.apps.approvals_pane().on_verified(seq, result);
            }
            Message::NameReverseScanned { owner, result } => {
                if owner == self.order_owner() {
                    self.apps.names_pane().on_reverse_scan(result);
                }
            }
            Message::NameStatusLoaded { owner, result } => {
                if owner == self.order_owner() {
                    self.apps.names_pane().on_status(result);
                }
            }
            Message::NameSearched { owner, seq, result } => {
                if owner == self.order_owner() {
                    self.apps.names_pane().on_search(seq, result);
                }
            }
            Message::NameQuoted {
                owner,
                label,
                years,
                result,
            } => {
                if owner == self.order_owner() {
                    self.apps.names_pane().on_quote(&label, years, result);
                }
            }
            Message::CowQuote { host, seq, result } => match host {
                CowHost::Modal => {
                    if let Modal::Swap(p) = &mut self.modal {
                        p.on_quote(seq, result);
                    }
                }
                CowHost::Apps => self.apps.on_quote(seq, result),
            },
            Message::PoolsDiscovered { chain, result } => {
                let pools = match result {
                    Ok(pools) => pools,
                    Err(e) => {
                        warn!(%chain, error = %e, "privacy pools: pool discovery failed");
                        let pane = self.apps.pool_pane();
                        pane.set_syncing(false);
                        pane.set_error(Some(e));
                        return (Task::none(), None);
                    }
                };
                {
                    let pane = self.apps.pool_pane();
                    pane.set_syncing(false);
                    pane.set_pools(
                        chain,
                        pools.clone(),
                        crate::pool::relayer::default_relayers(),
                    );
                }
                // Remember each pool's scope so the post-sync ASP approval fetch
                // can find it from the pool address alone.
                for p in &pools {
                    self.pool_scopes.insert(p.pool, p.scope_decimal());
                }
                // Fill in each pool's account state in the background (getLogs
                // scan) so the pools + their metadata show immediately.
                let Some(account) = self.pp_account else {
                    return (Task::none(), None);
                };
                let tasks: Vec<Task<Message>> = pools
                    .into_iter()
                    .map(|info| {
                        let cached = self
                            .pool_note_cache
                            .get(&(chain.chain_id(), info.pool))
                            .cloned();
                        spawn_pool_account_sync(self.network.clone(), account, info, cached)
                    })
                    .collect();
                return (Task::batch(tasks), None);
            }
            Message::PoolSynced {
                pool,
                chain,
                result: PoolSyncResult(result),
            } => {
                match result {
                    Ok((state, notes)) => {
                        // The account labels for the ASP approval check, captured
                        // before `state` is handed to the pane.
                        let labels: Vec<privacy_pools::Field> =
                            state.accounts.iter().map(|a| a.label).collect();
                        self.apps.pool_pane().set_state(pool, state);
                        // Persist only when the cache actually changed (first
                        // scan, or new activity) — a routine re-open finds
                        // nothing new, so most syncs skip the encrypt+write.
                        let key = (chain.chain_id(), pool);
                        if self.pool_note_cache.get(&key) != Some(&notes) {
                            self.pool_note_cache.insert(key, notes.clone());
                            if let Some(cipher_key) = &self.pool_notes_key
                                && let Err(e) = crate::wallet::save_pp_notes(
                                    chain.chain_id(),
                                    pool,
                                    &notes,
                                    cipher_key,
                                )
                            {
                                warn!(%pool, error = %e, "privacy pools: persisting note cache failed");
                            }
                        }
                        // Once balances are shown, chase them with the per-account
                        // ASP approval status (opt-in feed only, and only for a
                        // pool the user actually holds notes in). Decoupled so a
                        // slow/down feed never delays the balance display.
                        if !labels.is_empty()
                            && let Some(asp_url) = self.apps.pool_pane().asp_url()
                            && let Some(scope) = self.pool_scopes.get(&pool).cloned()
                        {
                            return (
                                spawn_pool_approval(asp_url, chain.chain_id(), scope, pool, labels),
                                None,
                            );
                        }
                    }
                    Err(e) => warn!(%pool, error = %e, "privacy pools: pool account sync failed"),
                }
                return (Task::none(), None);
            }
            Message::PoolApproval { pool, result } => {
                match result {
                    Ok(approved) => self.apps.pool_pane().set_pool_approvals(pool, approved),
                    Err(e) => {
                        warn!(%pool, error = %e, "privacy pools: ASP approval-status fetch failed")
                    }
                }
                return (Task::none(), None);
            }
            Message::PoolQuoted { result } => {
                let pane = self.apps.pool_pane();
                match result {
                    Ok(q) => pane.set_quote(q),
                    Err(e) => {
                        warn!(error = %e, "privacy pools: relayer fee quote failed");
                        pane.set_error(Some(e));
                    }
                }
                return (Task::none(), None);
            }
            Message::PoolTargetResolved { seq, name, result } => {
                self.apps
                    .pool_pane()
                    .set_target_resolution(seq, name, result);
                return (Task::none(), None);
            }
            Message::PoolSubmitted {
                result,
                signer,
                kind,
            } => {
                // The signing task resolved — drop the "waiting for a signature"
                // overlay that was kept open across the whole sign + broadcast.
                // Only the pool's own: a relayed withdrawal (`signer: None`)
                // never had one, and whatever review is up when it finishes —
                // a dapp's, say — isn't this flow's to close.
                if signer.is_some()
                    && self.sign_review.as_ref().is_some_and(|r| {
                        matches!(r.action, sign_review::SignAction::PrivacyPool { .. })
                    })
                {
                    self.sign_review = None;
                }
                if signer.is_none() {
                    // The relayed withdrawal's proof is over, one way or the other.
                    self.pool_proof_in_flight = false;
                }
                if let Some(s) = &signer {
                    self.install_reclaimed_signer(s);
                    // The parked EOA signer is back — clear the in-flight flag,
                    // exactly like `reclaim_order_signer` / `CowPlaced`. Without
                    // this the flag stays stuck `true` after the first pool sign
                    // (success, failure, or a rejected tx), and the next
                    // `dispatch_pool_sign` is wrongly blocked as "another signing
                    // op in progress". Relayed withdrawals carry `signer: None`
                    // and never parked, so they leave the flag untouched.
                    self.order_op_in_flight = false;
                }
                // A just-broadcast deposit is one leg, sent-and-forgotten (unlike
                // the ragequit/withdraw the pane can't reflect it until it mines).
                // Capture its hash before `result` is consumed so we can re-sync
                // once it lands — the immediate re-sync below scans a chain that
                // doesn't include it yet.
                let deposit_hash = matches!(kind, pool_app::PoolTxKind::Deposit)
                    .then(|| result.as_ref().ok().and_then(|h| h.clone()))
                    .flatten()
                    .and_then(|h| h.parse::<TxHash>().ok());
                // Which pool the just-dispatched deposit funded (set in
                // `dispatch_pool_sign`). Always taken so it can't leak into a
                // later op; used below to animate that exact card until it mines.
                let deposit_pool = self.pool_deposit_in_flight.take();
                let next = {
                    let pane = self.apps.pool_pane();
                    match result {
                        // Land on the durable success screen (tx hash + explorer
                        // link) and kick a background re-sync so balances are
                        // fresh whichever way the user leaves it.
                        Ok(tx) => pane.set_submitted(kind, tx),
                        Err(e) => {
                            error!(error = %e, "privacy pools: withdrawal/deposit submission failed");
                            // Leave the proving screen first (the relayed-withdraw
                            // path is still on it) so the error isn't shown under a
                            // still-animating "Generating the ZK proof" spinner.
                            pane.reset_to_overview();
                            pane.set_error(Some(e));
                            None
                        }
                    }
                };
                if let Some(o) = next {
                    // The chain the immediate re-sync targets (Chain is Copy),
                    // captured before `o` is consumed.
                    let sync_chain = match &o {
                        pool_app::Outcome::Sync(c) => Some(*c),
                        _ => None,
                    };
                    let (task, out) = self.handle_pool_outcome(o);
                    // For a deposit, chase that immediate (premature) re-sync with
                    // one gated on the deposit mining, so the new note + anonymity
                    // set show up automatically once it's on-chain.
                    if let (Some(hash), Some(chain)) = (deposit_hash, sync_chain) {
                        // Animate exactly this pool's card until that gated
                        // re-sync lands and clears the marker (`PoolResync`).
                        if let Some(pool) = deposit_pool {
                            self.apps.pool_pane().set_pool_depositing(pool, true);
                        }
                        return (
                            Task::batch([
                                task,
                                spawn_pool_wait_and_resync(
                                    self.network.clone(),
                                    chain,
                                    hash,
                                    deposit_pool,
                                ),
                            ]),
                            out,
                        );
                    }
                    return (task, out);
                }
                return (Task::none(), None);
            }
            Message::PoolRagequitReady { result } => {
                self.pool_proof_in_flight = false;
                self.apps.pool_pane().reset_to_overview();
                match result {
                    // Another review got the overlay while the proof ran:
                    // `open_pool_review` would drop the proved exit without a
                    // word, so say so rather than leave the user waiting.
                    Ok(_) if self.sign_review.is_some() => {
                        warn!(
                            "privacy pools: ragequit proved under another open review — not opened"
                        );
                        self.apps.pool_pane().set_error(Some(
                            "Another review is open — finish it, then start the exit again.".into(),
                        ));
                        return (Task::none(), None);
                    }
                    Ok(sign) => return (self.open_pool_review(sign), None),
                    Err(e) => {
                        error!(error = %e, "privacy pools: ragequit proof failed");
                        self.apps.pool_pane().set_error(Some(e));
                        return (Task::none(), None);
                    }
                }
            }
            Message::PoolResync { chain, pool } => {
                // The deposit has mined — stop that pool's "depositing…"
                // animation, then re-discover + re-scan so its note + anonymity
                // set land. Safe under the success screen: sync only mutates
                // pool/account state, never `view` (see `set_submitted`).
                if let Some(pool) = pool {
                    self.apps.pool_pane().set_pool_depositing(pool, false);
                }
                return self.handle_pool_outcome(pool_app::Outcome::Sync(chain));
            }
            Message::CowStatus { uid, result } => {
                // A just-filled order's legs, captured so the borrow on
                // `tracked_orders` is dropped before we touch `self` again.
                let mut filled: Option<SwapFillRefresh> = None;
                if let Ok(resp) = result
                    && let Some(o) = self.tracked_orders.iter_mut().find(|o| o.uid == uid)
                {
                    let was_terminal = o.status.is_terminal();
                    o.apply_status(resp.status, resp.executed());
                    // A non-terminal → Fulfilled edge is the only point where the
                    // swapped balances become stale; once terminal the poll stops,
                    // so this fires at most once per order.
                    if !was_terminal && o.status == OrderStatus::Fulfilled {
                        // Sell leg: native ETH (None) for an EthFlow order — the
                        // user spent ETH, not an ERC-20 — else the token sold.
                        let sell_slot = if o.is_ethflow {
                            None
                        } else {
                            Some(o.sell_token)
                        };
                        let slots = vec![Some(o.buy_token), sell_slot];
                        let mut fetch = vec![DiscoveredToken {
                            symbol: o.buy_symbol.clone(),
                            name: o.buy_symbol.clone(),
                            address: o.buy_token,
                            decimals: o.buy_decimals,
                        }];
                        if let Some(addr) = sell_slot {
                            fetch.push(DiscoveredToken {
                                symbol: o.sell_symbol.clone(),
                                name: o.sell_symbol.clone(),
                                address: addr,
                                decimals: o.sell_decimals,
                            });
                        }
                        filled = Some(SwapFillRefresh {
                            chain: o.chain,
                            owner: o.owner,
                            slots,
                            fetch,
                        });
                    }
                }
                if let Some(r) = filled
                    && r.owner == self.display_address()
                {
                    // Refetch just the two assets the order touched rather than
                    // the whole portfolio — see `spawn_swap_token_refresh`.
                    return (
                        spawn_swap_token_refresh(
                            self.network.clone(),
                            r.owner,
                            r.chain,
                            r.slots,
                            r.fetch,
                        ),
                        None,
                    );
                }
            }
            Message::CowPollTick => {
                let tasks: Vec<Task<Message>> = self
                    .tracked_orders
                    .iter()
                    .filter(|o| !o.status.is_terminal())
                    .map(|o| spawn_cow_status(o.chain, o.uid.clone()))
                    .collect();
                if !tasks.is_empty() {
                    return (Task::batch(tasks), None);
                }
            }
            Message::CowAccountOrders {
                address,
                chain,
                result,
            } => {
                // Stale guard: a fetch landing after an account switch.
                if address != self.address {
                    return (Task::none(), None);
                }
                match result {
                    Ok(fetched) => {
                        for o in fetched {
                            match self.tracked_orders.iter_mut().find(|e| e.uid == o.uid) {
                                // Known order (incl. this session's): refresh its
                                // status/fill, keep the richer in-session metadata.
                                Some(existing) => existing.apply_status(o.status, o.executed),
                                // New (a past-session order): add it.
                                None => self.tracked_orders.push(o),
                            }
                        }
                    }
                    Err(e) => warn!(
                        chain = %chain.label(),
                        error = %e,
                        "cow: account orders fetch failed",
                    ),
                }
            }
            Message::SwapTokensRefetched {
                address,
                network,
                slots,
                result,
            } => {
                let tokens = match result {
                    Ok(t) => t,
                    Err(e) => {
                        warn!(
                            chain_id = network.chain_id(),
                            error = %e,
                            "post-swap token refresh failed",
                        );
                        return (Task::none(), None);
                    }
                };
                // Keep this address's cache slot consistent so a later
                // switch-away-and-back reflects the post-swap balances. The
                // slot holds only `network`'s rows, so a slot match on
                // `contract` is enough. Done regardless of the live guards
                // below — it's still the right slot for that address.
                if let Ok(mut cache) = self.portfolio_cache.lock()
                    && let Some(slot) = cache.get_mut(&(address, network))
                {
                    slot.retain(|t| !slots.contains(&t.contract));
                    slot.extend(
                        tokens
                            .iter()
                            .filter(|t| t.chain == network && slots.contains(&t.contract))
                            .cloned(),
                    );
                    sort_portfolio_rows(slot);
                }
                // Same staleness/scope guards as `PortfolioFetched`: a fill that
                // lands after the user switched identity (or off this network)
                // must not pollute what's now on screen.
                if address != self.display_address() || !self.allowed_networks().contains(&network)
                {
                    return (Task::none(), None);
                }
                // Replace only the refreshed slots; every other row stays put.
                self.portfolio
                    .retain(|t| !(t.chain == network && slots.contains(&t.contract)));
                self.portfolio.extend(
                    tokens
                        .into_iter()
                        .filter(|t| t.chain == network && slots.contains(&t.contract)),
                );
                sort_portfolio_rows(&mut self.portfolio);
            }
            Message::Wc(m) => return self.handle_wc_msg(m),
            Message::OpenAccountDropdown => {
                // Picking from the dropdown changes the identity under the
                // header, so an open rename is abandoned up front.
                self.rename_draft = None;
                self.modal = Modal::AccountDropdown(AccountDropdown::new());
            }
            Message::OpenTxDetails(idx) => {
                let Some(tx) = self.history.get(idx).cloned() else {
                    // History refreshed in the gap between view and click;
                    // silently ignore — the user will retry against the
                    // newer list.
                    return (Task::none(), None);
                };
                self.modal = Modal::TxDetails(TxDetailsPane::new(tx));
                self.chrome.open();
            }
            Message::TxDetails(child_msg) => {
                let Modal::TxDetails(p) = &mut self.modal else {
                    return (Task::none(), None);
                };
                let (task, outcome) = p.update(child_msg);
                let task = task.map(Message::TxDetails);
                match outcome {
                    Some(tx_details::Outcome::Closed) => {
                        self.chrome.start_close();
                        return (task, None);
                    }
                    Some(tx_details::Outcome::CopyText(s)) => {
                        let copy = self.arm_clipboard_clear(s);
                        return (Task::batch([task, copy]), None);
                    }
                    None => return (task, None),
                }
            }
            Message::AccountDropdown(child_msg) => {
                let Modal::AccountDropdown(d) = &mut self.modal else {
                    return (Task::none(), None);
                };
                let (task, outcome) = d.update(child_msg);
                let task = task.map(Message::AccountDropdown);
                match outcome {
                    Some(account_dropdown::Outcome::Switch(idx)) => {
                        self.modal = Modal::None;
                        self.rename_draft = None;
                        // Switching to an EOA exits Safe mode in the
                        // same gesture.
                        if idx != self.active_index && idx < self.accounts.len() {
                            // Different account: the App rebuilds the
                            // dashboard and kicks the multi-chain
                            // portfolio fetch for the new EOA there, so
                            // only the Safe identity needs dropping here.
                            let was_safe = self.active_safe.take().is_some();
                            self.refresh_txbuilder_context();
                            let probe = self.drain_txbuilder_delegation_probe();
                            if was_safe {
                                self.clear_safe_feeds();
                            }
                            return (Task::batch([task, probe]), Some(Outcome::Switch(idx)));
                        }
                        // Same underlying EOA — the App does NOT rebuild.
                        let exit = self.exit_safe_mode();
                        return (Task::batch([task, exit]), None);
                    }
                    Some(account_dropdown::Outcome::SelectSafe(idx)) => {
                        self.modal = Modal::None;
                        self.rename_draft = None;
                        if idx < self.safes.len() {
                            let refresh = self.activate_safe(idx);
                            return (Task::batch([task, refresh]), None);
                        }
                        return (task, None);
                    }
                    Some(account_dropdown::Outcome::Add) => {
                        self.modal = Modal::None;
                        return (task, Some(Outcome::Add));
                    }
                    Some(account_dropdown::Outcome::Manage) => {
                        self.modal = Modal::None;
                        self.open_accounts_settings();
                        return (task, None);
                    }
                    Some(account_dropdown::Outcome::Closed) => {
                        self.modal = Modal::None;
                        return (task, None);
                    }
                    None => return (task, None),
                }
            }
            Message::OpenSafeTxDetails(idx) => {
                let Some(pending) = self.safe_pending.get(idx).cloned() else {
                    // Queue refreshed between view and click — ignore.
                    return (Task::none(), None);
                };
                let Some(safe) = self.active_safe_descriptor() else {
                    return (Task::none(), None);
                };
                let Some(chain) = crate::chain::Chain::from_chain_id(safe.chain_id) else {
                    return (Task::none(), None);
                };
                let safe_addr = safe.address();
                let threshold = safe.threshold;
                let version = safe.version.clone();
                let trust = safe.trust.clone();
                let service_base = safe.tx_service_base().to_string();
                let owners: Vec<Address> = safe.owners.iter().map(|o| Address::from(*o)).collect();
                let signable: Vec<Address> = self
                    .safe_signable_owners(safe)
                    .into_iter()
                    .map(|(a, _)| a)
                    .collect();
                let has_local_executor = self.first_local_key().is_some();
                let hash = pending.safe_tx_hash;
                self.modal = Modal::SafeTxDetail(Box::new(SafeTxDetailPane::new(
                    safe_addr,
                    chain,
                    version,
                    trust,
                    service_base.clone(),
                    pending,
                    owners,
                    signable,
                    has_local_executor,
                )));
                self.chrome.open();
                return (
                    spawn_safe_detail_load_task(
                        self.network.clone(),
                        service_base,
                        safe_addr,
                        chain,
                        hash,
                        threshold,
                        /* delayed */ false,
                    ),
                    None,
                );
            }
            Message::SafeTxDetailLoaded(result) => {
                // Scope the modal borrow before calling the spawn
                // helper (which re-borrows immutably). Only the loaded
                // `detail.tx` is the authoritative SafeTx, so sims are
                // spawned here — post-action reloads re-run them for
                // free.
                {
                    let Modal::SafeTxDetail(p) = &mut self.modal else {
                        return (Task::none(), None);
                    };
                    // Staleness guard: the delayed post-action reload
                    // can land after the user opened a *different*
                    // queued tx — only apply a payload describing the
                    // tx this modal is showing.
                    if let Ok(d) = &result
                        && d.safe_tx_hash != p.safe_tx_hash()
                    {
                        return (Task::none(), None);
                    }
                    p.set_detail(result);
                }
                return (
                    self.safe_detail_sim_tasks(true, true, /* delayed */ false),
                    None,
                );
            }
            Message::SafeTxInnerSimLoaded {
                safe_tx_hash,
                result,
            } => {
                let auto = if let Modal::SafeTxDetail(p) = &mut self.modal
                    && p.safe_tx_hash() == safe_tx_hash
                {
                    p.set_inner_sim(result)
                } else {
                    false
                };
                // Succeeded on fallback state → one automatic re-run
                // once the helios cooldown has passed.
                if auto {
                    return (
                        self.safe_detail_sim_tasks(true, false, /* delayed */ true),
                        None,
                    );
                }
            }
            Message::SafeTxExecSimLoaded {
                safe_tx_hash,
                result,
            } => {
                let auto = if let Modal::SafeTxDetail(p) = &mut self.modal
                    && p.safe_tx_hash() == safe_tx_hash
                {
                    p.set_exec_sim(result)
                } else {
                    false
                };
                if auto {
                    return (
                        self.safe_detail_sim_tasks(false, true, /* delayed */ true),
                        None,
                    );
                }
            }
            Message::SafeTxActionDone(result) => {
                let Modal::SafeTxDetail(p) = &mut self.modal else {
                    return (Task::none(), None);
                };
                let ok = result.is_ok();
                match &result {
                    Ok(msg) => info!(msg, "safe-tx action ok"),
                    Err(e) => warn!(error = %e, "safe-tx action failed"),
                }
                let (safe, chain, hash, service_base) = (
                    p.safe(),
                    p.chain(),
                    p.safe_tx_hash(),
                    p.service_base().to_string(),
                );
                p.set_action_result(result);
                if !ok {
                    return (Task::none(), None);
                }
                // Reload the queue and this tx's detail so the FSM badge
                // and owner checklist reflect the new state. Twice: once
                // immediately (confirm/reject land in the service
                // synchronously) and once after a delay — an *execution*
                // only shows up after the service indexes the mined tx,
                // so the immediate reload returns the stale state and
                // the pane bridges the gap with its optimistic
                // "Execution submitted" presentation.
                let threshold = self
                    .active_safe_descriptor()
                    .map(|s| s.threshold)
                    .unwrap_or(0);
                let reload = spawn_safe_detail_load_task(
                    self.network.clone(),
                    service_base.clone(),
                    safe,
                    chain,
                    hash,
                    threshold,
                    /* delayed */ false,
                );
                let delayed_reload = spawn_safe_detail_load_task(
                    self.network.clone(),
                    service_base,
                    safe,
                    chain,
                    hash,
                    threshold,
                    /* delayed */ true,
                );
                let refresh = self.reload_safe_pending(false);
                return (Task::batch([reload, delayed_reload, refresh]), None);
            }
            Message::SafeTxDetail(child) => {
                // Pump the child with a scoped &mut borrow so the rest of
                // the arm can call `self` helpers (owner lookup) without
                // overlapping the pane's borrow.
                let (task, outcome) = {
                    let Modal::SafeTxDetail(p) = &mut self.modal else {
                        return (Task::none(), None);
                    };
                    let (t, o) = p.update(child);
                    (t.map(Message::SafeTxDetail), o)
                };
                match outcome {
                    Some(safe_tx_detail::Outcome::Closed) => {
                        self.chrome.start_close();
                        return (task, None);
                    }
                    Some(safe_tx_detail::Outcome::Confirm) => {
                        // Sign with the first linked owner that hasn't
                        // signed yet, then POST the confirmation.
                        let prep = if let Modal::SafeTxDetail(p) = &self.modal {
                            p.loaded_detail().map(|d| {
                                (
                                    d.tx.clone(),
                                    d.safe_tx_hash,
                                    p.unsigned_signable().first().copied(),
                                    p.safe(),
                                    p.chain(),
                                    p.version().to_string(),
                                    p.service_base().to_string(),
                                )
                            })
                        } else {
                            None
                        };
                        let Some((tx, hash, owner, safe, chain, version, service_base)) = prep
                        else {
                            return (task, None);
                        };
                        if let Some(e) = self.active_safe_signing_block(safe, chain) {
                            self.mark_safe_detail_busy();
                            self.set_safe_detail_result(Err(e));
                            return (task, None);
                        }
                        // Version gate before any signer is built: a
                        // pre-1.3 (or unknown-shape) domain must refuse
                        // with the explainable error, not a late
                        // on-chain mismatch.
                        if let Err(e) = crate::safe::tx::ensure_signable_version(&version) {
                            self.mark_safe_detail_busy();
                            self.set_safe_detail_result(Err(e));
                            return (task, None);
                        }
                        let owner_desc = owner.and_then(|a| self.owner_desc_for(a));
                        self.mark_safe_detail_busy();
                        let Some(owner_desc) = owner_desc else {
                            self.set_safe_detail_result(Err(
                                "no linked owner left to sign with".to_string()
                            ));
                            return (task, None);
                        };
                        let confirm = spawn_safe_confirm_task(
                            self.network.clone(),
                            service_base,
                            owner_desc,
                            safe,
                            chain,
                            tx,
                            hash,
                        );
                        return (Task::batch([task, confirm]), None);
                    }
                    Some(safe_tx_detail::Outcome::Execute) => {
                        let prep = if let Modal::SafeTxDetail(p) = &self.modal {
                            p.loaded_detail().map(|d| {
                                let confs: Vec<(Address, Bytes)> = d
                                    .confirmations
                                    .iter()
                                    .map(|c| (c.owner, c.signature.clone()))
                                    .collect();
                                (d.tx.clone(), confs, p.safe(), p.chain())
                            })
                        } else {
                            None
                        };
                        let Some((tx, confirmations, safe, chain)) = prep else {
                            return (task, None);
                        };
                        if let Some(e) = self.active_safe_signing_block(safe, chain) {
                            self.mark_safe_detail_busy();
                            self.set_safe_detail_result(Err(e));
                            return (task, None);
                        }
                        let executor_key = self.first_local_key();
                        self.mark_safe_detail_busy();
                        let Some(executor_key) = executor_key else {
                            self.set_safe_detail_result(Err(
                                "need a Local account to pay gas for execution".to_string(),
                            ));
                            return (task, None);
                        };
                        let exec = spawn_safe_execute_task(
                            self.network.clone(),
                            executor_key,
                            safe,
                            chain,
                            tx,
                            confirmations,
                        );
                        return (Task::batch([task, exec]), None);
                    }
                    Some(safe_tx_detail::Outcome::Reject) => {
                        let prep = if let Modal::SafeTxDetail(p) = &self.modal {
                            Some((
                                p.safe(),
                                p.chain(),
                                p.nonce(),
                                p.signable_owner(),
                                p.version().to_string(),
                                p.service_base().to_string(),
                            ))
                        } else {
                            None
                        };
                        let Some((safe, chain, nonce, owner, version, service_base)) = prep else {
                            return (task, None);
                        };
                        if let Some(e) = self.active_safe_signing_block(safe, chain) {
                            self.mark_safe_detail_busy();
                            self.set_safe_detail_result(Err(e));
                            return (task, None);
                        }
                        // Same version gate as Confirm — a rejection is
                        // a SafeTx signature too.
                        if let Err(e) = crate::safe::tx::ensure_signable_version(&version) {
                            self.mark_safe_detail_busy();
                            self.set_safe_detail_result(Err(e));
                            return (task, None);
                        }
                        let owner_desc = owner.and_then(|a| self.owner_desc_for(a));
                        self.mark_safe_detail_busy();
                        let Some(owner_desc) = owner_desc else {
                            self.set_safe_detail_result(Err(
                                "no linked owner available to reject".to_string()
                            ));
                            return (task, None);
                        };
                        let reject = spawn_safe_reject_task(
                            self.network.clone(),
                            service_base,
                            owner_desc,
                            safe,
                            chain,
                            nonce,
                        );
                        return (Task::batch([task, reject]), None);
                    }
                    Some(safe_tx_detail::Outcome::RetrySims) => {
                        // The pane already cleared its sim state; just
                        // re-spawn both tasks immediately.
                        return (
                            Task::batch([
                                task,
                                self.safe_detail_sim_tasks(true, true, /* delayed */ false),
                            ]),
                            None,
                        );
                    }
                    None => return (task, None),
                }
            }
            Message::Tick => {
                if self.chrome.tick_settled() {
                    self.modal = Modal::None;
                }
            }
            Message::OpenNetworksSettings => {
                self.settings_pane =
                    SettingsPane::NetworkWizard(NetworkSetupScreen::new(WizardMode::Settings));
            }
            Message::OpenSafesSettings => {
                self.settings_pane = SettingsPane::Safes(SafesPane::new(self.safes.clone()));
            }
            Message::SafesSettings(child_msg) => {
                let SettingsPane::Safes(p) = &mut self.settings_pane else {
                    return (Task::none(), None);
                };
                let (task, outcome) = p.update(child_msg);
                let task = task.map(Message::SafesSettings);
                match outcome {
                    Some(safes_settings::Outcome::Closed) => {
                        self.settings_pane = SettingsPane::Root;
                        return (task, None);
                    }
                    Some(safes_settings::Outcome::SetServiceUrl {
                        address,
                        chain_id,
                        url,
                    }) => {
                        // Bubble to the App, which owns the wallet and
                        // the disk write; it pushes the updated list
                        // back via `SafesUpdated` (reseeding the pane).
                        return (
                            task,
                            Some(Outcome::SetSafeServiceUrl {
                                address,
                                chain_id,
                                url,
                            }),
                        );
                    }
                    Some(safes_settings::Outcome::Rename { address, name }) => {
                        self.mirror_safe_rename(address, name.clone());
                        return (task, Some(Outcome::RenameSafe { address, name }));
                    }
                    Some(safes_settings::Outcome::Remove { address, chain_id }) => {
                        // Removing the Safe a signature is in flight for
                        // would yank the identity out from under it (Safe
                        // mode exits on the `SafesUpdated` round-trip).
                        // Any other Safe can go.
                        let is_active = self
                            .active_safe_descriptor()
                            .is_some_and(|s| s.key() == (address, chain_id));
                        if is_active && self.is_signing_or_reviewing() {
                            warn!("safe removal refused: signing with it in flight");
                            if let SettingsPane::Safes(p) = &mut self.settings_pane {
                                p.refuse_remove(
                                    (address, chain_id),
                                    "Kao is signing with this Safe right now — finish or \
                                     cancel that first, then remove it."
                                        .to_string(),
                                );
                            }
                            return (task, None);
                        }
                        return (task, Some(Outcome::RemoveSafe { address, chain_id }));
                    }
                    None => return (task, None),
                }
            }
            Message::OpenAccountsSettings => self.open_accounts_settings(),
            Message::AccountsSettings(child_msg) => {
                let SettingsPane::Accounts(p) = &mut self.settings_pane else {
                    return (Task::none(), None);
                };
                let (task, outcome) = p.update(child_msg);
                let task = task.map(Message::AccountsSettings);
                match outcome {
                    Some(accounts_settings::Outcome::Closed) => {
                        self.settings_pane = SettingsPane::Root;
                        return (task, None);
                    }
                    Some(accounts_settings::Outcome::Rename {
                        index,
                        address,
                        name,
                    }) => {
                        // Mirror first, so the header (when it's the active
                        // account), the sidebar and the dropdown show it on
                        // this frame; the App persists the same edit.
                        let Some(account) = self
                            .accounts
                            .get_mut(index)
                            .filter(|a| account_address(a) == Some(address))
                        else {
                            warn!(
                                index,
                                "account rename dropped: the list moved under the pane"
                            );
                            self.reseed_accounts_pane();
                            return (task, None);
                        };
                        account.set_name(name.clone());
                        self.reseed_accounts_pane();
                        return (
                            task,
                            Some(Outcome::RenameAccount {
                                index,
                                address,
                                name,
                            }),
                        );
                    }
                    Some(accounts_settings::Outcome::Remove { index, address }) => {
                        // A signature in flight (or under review) has its
                        // signer and owners resolved by account position —
                        // removing any account would shift them under it.
                        if self.is_signing_or_reviewing() {
                            warn!("account removal refused: signing op in flight");
                            if let SettingsPane::Accounts(p) = &mut self.settings_pane {
                                p.refuse_remove(
                                    address,
                                    "Kao is signing right now — finish or cancel that first, \
                                     then remove the account."
                                        .to_string(),
                                );
                            }
                            return (task, None);
                        }
                        return (task, Some(Outcome::RemoveAccount { index, address }));
                    }
                    None => return (task, None),
                }
            }
            Message::OpenAppearanceSettings => {
                self.settings_pane = SettingsPane::Appearance;
            }
            Message::CloseAppearanceSettings => {
                self.settings_pane = SettingsPane::Root;
            }
            Message::OpenBundlerSettings => {
                self.settings_pane = SettingsPane::Bundler(bundler_settings::BundlerPane::new(
                    crate::settings::bundler(),
                ));
            }
            Message::BundlerSettings(child_msg) => {
                let SettingsPane::Bundler(pane) = &mut self.settings_pane else {
                    return (Task::none(), None);
                };
                match pane.update(child_msg) {
                    Some(bundler_settings::Outcome::Closed) => {
                        self.settings_pane = SettingsPane::Root;
                    }
                    Some(bundler_settings::Outcome::Save(settings)) => {
                        crate::settings::set_bundler(settings);
                    }
                    None => {}
                }
            }
            Message::OpenContactsSettings => {
                // Reached from Settings, not from a Send draft.
                self.send_contact_return = None;
                self.settings_pane =
                    SettingsPane::Contacts(ContactsPane::new(self.contacts.clone()));
            }
            Message::OpenSignedMessagesSettings => self.open_signed_messages_settings(),
            Message::SignedMessagesSettings(child_msg) => {
                let SettingsPane::SignedMessages(p) = &mut self.settings_pane else {
                    return (Task::none(), None);
                };
                let (task, outcome) = p.update(child_msg);
                let task = task.map(Message::SignedMessagesSettings);
                match outcome {
                    Some(signed_messages_settings::Outcome::Closed) => {
                        self.settings_pane = SettingsPane::Root;
                    }
                    // Straight to the vault (its writer clears the table on disk); the pane
                    // reseeds from it after this dispatch.
                    Some(signed_messages_settings::Outcome::Clear) => {
                        if let Some(vault) = self.wc_vault() {
                            info!("signed-message history cleared by the user");
                            vault.clear_signed();
                        }
                    }
                    Some(signed_messages_settings::Outcome::CopyText(s)) => {
                        return (Task::batch([task, self.arm_clipboard_clear(s)]), None);
                    }
                    // Needs the App's passphrase: the App runs it.
                    Some(signed_messages_settings::Outcome::Reset) => {
                        return (task, Some(Outcome::ResetSealedHistory));
                    }
                    None => {}
                }
                return (task, None);
            }
            Message::OpenConnectionHistorySettings => {
                return (self.open_connection_history_settings(), None);
            }
            Message::ConnectionHistorySettings(child_msg) => {
                let SettingsPane::Connections(p) = &mut self.settings_pane else {
                    return (Task::none(), None);
                };
                let (task, outcome) = p.update(child_msg);
                let task = task.map(Message::ConnectionHistorySettings);
                match outcome {
                    Some(connection_history_settings::Outcome::Closed) => {
                        self.settings_pane = SettingsPane::Root;
                    }
                    Some(connection_history_settings::Outcome::Clear) => {
                        if let Some(vault) = self.wc_vault() {
                            info!("connection history cleared by the user (open ones kept)");
                            vault.clear_ended_connections();
                        }
                    }
                    Some(connection_history_settings::Outcome::Reset) => {
                        return (task, Some(Outcome::ResetSealedHistory));
                    }
                    None => {}
                }
                return (task, None);
            }
            Message::OpenContactsPaneWith { address, ens } => {
                // From the Send pane's "Save as contact" CTA. Park the
                // Send draft (so saving or backing out can return to it),
                // switch the nav to Settings, and open the contacts pane
                // in Add mode pre-filled.
                let return_nav = self.nav;
                let send_pane = match std::mem::replace(&mut self.modal, Modal::None) {
                    Modal::Send(pane) => Some(pane),
                    other => {
                        self.modal = other;
                        None
                    }
                };
                self.send_contact_return = send_pane.map(|pane| SendContactReturn {
                    pane,
                    nav: return_nav,
                });

                self.nav = Nav::Settings;
                self.settings_pane = SettingsPane::Contacts(ContactsPane::new_with_prefill(
                    self.contacts.clone(),
                    address,
                    ens,
                ));
                self.chrome.start_close();
                // Drop the user straight onto the NAME input — they
                // came here to type one.
                return (
                    ContactsPane::focus_initial_task().map(Message::Contacts),
                    None,
                );
            }
            Message::Contacts(child_msg) => {
                let SettingsPane::Contacts(p) = &mut self.settings_pane else {
                    return (Task::none(), None);
                };
                let (task, outcome) = p.update(child_msg);
                // Same dispatch pattern as the Send pane: after pumping
                // the pane we ask if it has a fresh ENS-shaped input
                // that hasn't been resolved yet, and spawn a task tagged
                // with the pane's seq so stale results are dropped.
                let ens_task = match p.take_pending_ens() {
                    Some((seq, name)) => {
                        spawn_contacts_ens_resolve_task(self.network.clone(), seq, name)
                    }
                    None => Task::none(),
                };
                let task = task.map(Message::Contacts);
                match outcome {
                    Some(contacts_settings::Outcome::Closed) => {
                        if !self.restore_send_after_contacts() {
                            self.settings_pane = SettingsPane::Root;
                        }
                        return (Task::batch([task, ens_task]), None);
                    }
                    Some(contacts_settings::Outcome::SaveRequested(vec)) => {
                        // On the CTA path, saving returns to the Send draft
                        // (the App still persists the new book via the
                        // `SaveContacts` outcome).
                        self.restore_send_after_contacts();
                        return (
                            Task::batch([task, ens_task]),
                            Some(Outcome::SaveContacts(vec)),
                        );
                    }
                    None => return (Task::batch([task, ens_task]), None),
                }
            }
            Message::BeginRenameAccount => {
                // Seed from the RAW name ("" when unnamed), never the
                // rendered one — that would save "Safe 2" (or "Account 1")
                // as a real name on an untouched commit.
                let target = self.current_rename_target();
                let current = match self.active_safe_descriptor() {
                    Some(safe) => safe.name().unwrap_or("").to_string(),
                    None => self
                        .accounts
                        .get(self.active_index)
                        .map(|a| a.name().unwrap_or("").to_string())
                        .unwrap_or_default(),
                };
                self.rename_draft = Some(RenameDraft {
                    target,
                    text: current,
                });
                return (focus_widget(header::RENAME_INPUT_ID), None);
            }
            Message::RenameInput(s) => {
                if let Some(draft) = &mut self.rename_draft {
                    draft.text = s;
                }
            }
            Message::CommitRename => {
                let Some(draft) = self.rename_draft.take() else {
                    return (Task::none(), None);
                };
                // Every identity change clears the draft, so this only
                // trips if one was missed — drop it rather than rename
                // whatever is on screen now.
                if draft.target != self.current_rename_target() {
                    warn!("rename dropped: its target is no longer on screen");
                    return (Task::none(), None);
                }
                // Match `AccountDescriptor::set_name`'s trim-and-collapse rule
                // so the in-memory copy and the persisted copy agree on what
                // counts as "no name set".
                let trimmed = draft.text.trim();
                let cleaned = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                };
                // Unchanged → just close, like the settings panes' Save. A
                // Safe rename writes every chain of its address, so an
                // untouched commit of an unnamed Safe would clear the
                // default names `remove_safe` froze on its siblings.
                let current = match draft.target {
                    RenameTarget::Account(idx) => self.accounts.get(idx).and_then(|a| a.name()),
                    RenameTarget::Safe { .. } => {
                        self.active_safe_descriptor().and_then(SafeDescriptor::name)
                    }
                };
                if cleaned.as_deref() == current {
                    return (Task::none(), None);
                }
                match draft.target {
                    RenameTarget::Account(idx) => {
                        if let Some(acc) = self.accounts.get_mut(idx) {
                            acc.set_name(cleaned.clone());
                        }
                        self.reseed_accounts_pane();
                        return (Task::none(), Some(Outcome::RenameActive(cleaned)));
                    }
                    RenameTarget::Safe { address, .. } => {
                        self.mirror_safe_rename(address, cleaned.clone());
                        return (
                            Task::none(),
                            Some(Outcome::RenameSafe {
                                address,
                                name: cleaned,
                            }),
                        );
                    }
                }
            }
            Message::CancelRename => {
                self.rename_draft = None;
            }
            Message::NetworkWizard(child_msg) => {
                let SettingsPane::NetworkWizard(p) = &mut self.settings_pane else {
                    return (Task::none(), None);
                };
                let (task, outcome) = p.update(child_msg);
                let task = task.map(Message::NetworkWizard);
                match outcome {
                    Some(
                        outcome @ (network_setup::Outcome::Completed
                        | network_setup::Outcome::Closed
                        | network_setup::Outcome::Back),
                    ) => {
                        self.settings_pane = SettingsPane::Root;
                        // The wizard may have changed RPC endpoints and/or
                        // added, edited, toggled, or removed custom networks.
                        // Endpoint changes rebuild lazily (they're part of the
                        // network client's `built_with` comparison) and custom
                        // providers are built per-fetch, so a portfolio refresh
                        // reflects those (e.g. a freshly-added custom network).
                        //
                        // A checkpoint change is the exception: it's
                        // deliberately excluded from that comparison (see
                        // `NetworkClient::get`), so a plain refresh would reuse
                        // the already-synced client and the new checkpoint would
                        // never take effect until restart. `Completed` is the
                        // only outcome that applied the draft, so on it we
                        // `invalidate()` first — dropping every cached client —
                        // and refresh once the tasks are stopped, forcing a
                        // rebuild against the new checkpoint. Closed/Back didn't
                        // write settings, so a refresh alone suffices there.
                        let refresh = if matches!(outcome, network_setup::Outcome::Completed) {
                            // Flip the badge to "Connecting…" now, synchronously.
                            // `invalidate()` resets the network client's internal
                            // status, but the dashboard's `self.verification` copy
                            // only refreshes on `VerificationRefreshed`, which
                            // doesn't fire until the (multi-second) helios rebuild
                            // finishes — so without this the badge would keep
                            // showing the stale prior state for the whole rebuild
                            // and the user gets no sign anything is happening.
                            self.verification = VerificationStatus::Connecting;
                            let network = self.network.clone();
                            Task::perform(async move { network.invalidate().await }, |()| {
                                Message::RefreshPortfolio
                            })
                        } else {
                            Task::done(Message::RefreshPortfolio)
                        };
                        return (Task::batch([task, refresh]), None);
                    }
                    None => return (task, None),
                }
            }
        }
        (Task::none(), None)
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let mut subs: Vec<Subscription<Message>> = Vec::new();
        // WalletConnect's event stream comes first, before the review early
        // return: iced keeps a subscription running only while every
        // evaluation still yields it, so pushing it here keeps one stream alive
        // across every review, modal and nav change (a restart is harmless —
        // its `recv` is cancel-safe — but pointless churn).
        subs.extend(self.wc_subscriptions());
        // The clear-signing overlay owns the keyboard while it's open (Esc =
        // Cancel) and suppresses the layers beneath it, so Esc can't
        // simultaneously close the modal/step back in the Apps pane underneath.
        if self.sign_review.is_some() {
            subs.push(
                iced::keyboard::listen().map(|e| Message::SignReview(sign_review::Message::Key(e))),
            );
            // The arming window rides the same tick, so a WalletConnect
            // review's Confirm visibly comes alive the moment it ends rather
            // than on the next unrelated event.
            let now = Instant::now();
            if self.chrome.is_animating()
                || self.clipboard_clear.is_some()
                || copy_toast_progress().is_some()
                || self
                    .sign_review
                    .as_ref()
                    .is_some_and(|r| r.signing_since.is_some() || r.arming(now))
            {
                subs.push(iced::time::every(Duration::from_millis(16)).map(|_| Message::Tick));
            } else if self
                .sign_review
                .as_ref()
                .is_some_and(sign_review::SignReview::shows_countdown)
            {
                // The early return below drops the Apps pane's own 1 s tick, so without this a
                // WalletConnect review's age and deadline only redraw when some unrelated event
                // happens to arrive.
                subs.push(iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick));
            }
            if self.tracked_orders.iter().any(|o| !o.status.is_terminal()) {
                subs.push(iced::time::every(Duration::from_secs(10)).map(|_| Message::CowPollTick));
            }
            return Subscription::batch(subs);
        }
        match &self.modal {
            Modal::AccountDropdown(d) => {
                subs.push(d.subscription().map(Message::AccountDropdown));
            }
            Modal::Swap(p) => {
                subs.push(p.subscription().map(Message::Swap));
            }
            Modal::Receive(p) => {
                subs.push(p.subscription().map(Message::Receive));
            }
            Modal::Send(p) => {
                subs.push(p.subscription().map(Message::Send));
            }
            Modal::TxDetails(p) => {
                subs.push(p.subscription().map(Message::TxDetails));
            }
            Modal::SafeTxDetail(p) => {
                subs.push(p.subscription().map(Message::SafeTxDetail));
            }
            Modal::None => {}
        }
        match &self.settings_pane {
            SettingsPane::NetworkWizard(p) => {
                subs.push(p.subscription().map(Message::NetworkWizard))
            }
            SettingsPane::Contacts(p) => subs.push(p.subscription().map(Message::Contacts)),
            _ => {}
        }
        // Apps tab with no modal over it: let the pane listen for Esc so the
        // Swap app can step back to its launcher. Gated on `Modal::None` so an
        // open modal keeps Esc for closing itself (never both at once).
        if matches!(self.modal, Modal::None) && matches!(self.nav, Nav::Apps) {
            subs.push(self.apps.subscription().map(Message::Apps));
        }
        if self.chrome.is_animating()
            || self.clipboard_clear.is_some()
            || copy_toast_progress().is_some()
        {
            // `time::every` actively drives ticks (and therefore redraws)
            // on a timer; `window::frames()` only observes redraws the
            // runtime already decided to do, which left the animation idle
            // between unrelated events. 16 ms (~60 Hz) is plenty for the
            // 220 ms ease — going faster just burns CPU during the modal
            // open/close transition. The clipboard countdown chip and the
            // transient "Copied!" toast ride the same subscription so they
            // animate and dismiss smoothly. The toast's window is started by
            // the address widget's `copy_kick` message (which re-runs `update`
            // and thus re-evaluates this subscription); the tick then drives
            // the fade until `copy_toast_progress` returns `None`.
            subs.push(iced::time::every(Duration::from_millis(16)).map(|_| Message::Tick));
        }
        // Poll open CoW orders every 10s while any is non-terminal. This is the
        // only background network activity in the swap feature, and it exists
        // only because the user explicitly placed an order — nothing polls
        // before that.
        if self.tracked_orders.iter().any(|o| !o.status.is_terminal()) {
            subs.push(iced::time::every(Duration::from_secs(10)).map(|_| Message::CowPollTick));
        }
        Subscription::batch(subs)
    }

    fn theme(&self) -> KaoTheme {
        KaoTheme::for_kind(self.theme_kind)
    }

    // ── View ────────────────────────────────────────────────────────────────

    pub fn view(&self) -> Element<'_, Message> {
        let t = self.theme();

        let sidebar = sidebar::view(
            t,
            self.nav,
            self.active_index,
            self.display_name(),
            self.display_address(),
            self.active_safe.is_some(),
            self.hardware_status(),
            self.network_short_name(),
            self.verification,
            self.checkpoint_refreshing,
            self.wc_badge(),
        );
        let app = row![sidebar, self.main_pane(t)]
            .width(Length::Fill)
            .height(Length::Fill);

        let background: Element<'_, Message> = container(app)
            .style(move |_| fill_style(t.bg))
            .width(Length::Fill)
            .height(Length::Fill)
            .into();

        // Snapshot the contacts book to an owned `ContactsView` for
        // any modal/pane that wants borrow-free contact data. iced
        // views are synchronous so the lock is uncontested; this
        // sidesteps the lifetime issue of holding a read guard across
        // Always render the same `stack![background, modal_layer]` tree
        // shape so iced doesn't reset child widget state when a modal
        // opens or closes. Without this, opening a modal changes the
        // tree from `Container` to `Stack(Container, Modal)`, and the
        // activity feed's scroll position (and any other internal
        // widget state below) snaps back to its default.
        let modal_layer: Element<'_, Message> = match &self.modal {
            Modal::None => Space::new().width(0).height(0).into(),
            Modal::Send(p) => {
                // Mode-aware picker: EOA excludes the active account;
                // Safe excludes the active Safe but keeps all EOAs
                // visible (withdraw-to-signer is a common flow).
                let picker = if p.is_safe() {
                    self.recipient_picker(None, self.active_safe)
                } else {
                    self.recipient_picker(Some(self.active_index), None)
                };
                p.view(t, &self.portfolio, picker, self.chrome.progress())
                    .map(Message::Send)
            }
            Modal::Receive(p) => p.view(t, self.chrome.progress()).map(Message::Receive),
            Modal::Swap(p) => {
                let tracked = p
                    .tracking_uid()
                    .and_then(|uid| self.tracked_orders.iter().find(|o| o.uid == uid));
                p.view(t, &self.portfolio, tracked, self.chrome.progress())
                    .map(Message::Swap)
            }
            Modal::AccountDropdown(d) => d
                .view(
                    t,
                    &self.accounts,
                    &self.safes,
                    self.active_index,
                    self.active_safe,
                )
                .map(Message::AccountDropdown),
            Modal::TxDetails(p) => {
                let tx_book = match self.contacts.read() {
                    Ok(g) => g.clone(),
                    Err(_) => ContactsBook::new(),
                };
                p.view(t, self.chrome.progress(), &tx_book)
                    .map(Message::TxDetails)
            }
            Modal::SafeTxDetail(p) => p
                .view(t, &self.portfolio, self.chrome.progress())
                .map(Message::SafeTxDetail),
        };
        // Clear-signing review overlay — the top-most app layer, drawn over
        // whatever modal/pane is active (Swap modal, Apps composer, or Names
        // pane) so the same gate serves them all without any of them losing
        // their own state when the user cancels. Constant tree shape (empty
        // `Space` when no review is pending), like the modal/chip layers below.
        let sign_review_layer: Element<'_, Message> = match &self.sign_review {
            None => Space::new().width(0).height(0).into(),
            // Fully opaque (progress 1.0): the overlay can sit over the Apps
            // pane where there's no modal-chrome animation to ride, so it just
            // appears rather than fading with the modal layer beneath it.
            Some(review) => sign_review::view(t, review, 1.0).map(Message::SignReview),
        };
        let composed: Element<'_, Message> =
            stack![background, modal_layer, sign_review_layer].into();

        // Bottom-right clipboard auto-clear chip rides on top of
        // whatever modal layer is currently visible. The chip is a
        // pointer-event sink only over its own card area; the rest of
        // the overlay is `Space`, so clicks on the screen below pass
        // through to the active modal/dashboard.
        //
        // Keep the tree shape constant — `stack![composed, chip_layer]`
        // whether or not a chip is showing (an empty `Space` stands in when
        // it isn't), for the same reason the modal layer above does: if the
        // root flips between `composed` and a 2-child stack, iced treats it
        // as a different widget and resets all state below — notably the
        // Apps/Activity scroll offset would jump back to the top the moment
        // a copy armed the chip.
        let chip_layer: Element<'_, Message> = match &self.clipboard_clear {
            None => Space::new().width(0).height(0).into(),
            Some(state) => clipboard_clear_chip(t, state),
        };
        // Transient bottom-right "Copied!" toast, shown briefly after an address
        // is click-copied. Top-most layer (above the clipboard chip and any
        // sign-review overlay) and a constant `Space` placeholder otherwise, so
        // the tree shape stays stable (same reasoning as the chip layer).
        let copied_layer: Element<'_, Message> = match copy_toast_progress() {
            Some(progress) => copied_toast(t, progress),
            None => Space::new().width(0).height(0).into(),
        };
        stack![composed, chip_layer, copied_layer].into()
    }

    // ── Send-flow helpers used by the broadcast Tasks ──────────────────────

    /// Build the merged recipient picker view for the Send /
    /// SafeSend modals. Combines saved contacts with the user's own
    /// accounts and Safes, dropping the active sender so the user
    /// doesn't see themselves as a destination. Lock-poisoned books
    /// degrade to the merged-without-contacts variant so own-account
    /// picking still works.
    fn recipient_picker(
        &self,
        exclude_account: Option<usize>,
        exclude_safe: Option<usize>,
    ) -> send::ContactsView {
        let empty = ContactsBook::new();
        match self.contacts.read() {
            Ok(g) => send::ContactsView::merged(
                &g,
                &self.accounts,
                &self.safes,
                exclude_account,
                exclude_safe,
            ),
            Err(_) => send::ContactsView::merged(
                &empty,
                &self.accounts,
                &self.safes,
                exclude_account,
                exclude_safe,
            ),
        }
    }

    // ── Main pane (header + body) ──────────────────────────────────────────

    fn main_pane<'a>(&'a self, t: KaoTheme) -> Element<'a, Message> {
        // Hold the read guard for the duration of `main_pane`. iced
        // views are synchronous and the lock is uncontested, so the
        // guard's lifetime safely outlives the returned Element.
        let contacts_guard = self.contacts.read().ok();
        let empty_book = ContactsBook::new();
        let contacts: &ContactsBook = match &contacts_guard {
            Some(g) => g,
            None => &empty_book,
        };
        // Apps is always reachable, so there is no nav fallback: switching
        // identity while standing in an app leaves the user where they were,
        // holding whatever they had composed. The per-app cards below decide
        // what that identity can actually reach.
        let body: Element<'_, Message> = match self.nav {
            Nav::Home => home::view(
                t,
                self.can_send(),
                self.can_swap(),
                &self.portfolio,
                self.portfolio_loading,
                self.portfolio_refreshing,
                &self.safe_pending,
                self.safe_pending_loading,
                self.safe_pending_error.as_deref(),
            ),
            Nav::Apps => {
                // Scoped to the active identity (the Safe in Safe mode, else the
                // EOA) so a switch never shows another identity's orders and a
                // Safe's EIP-1271 orders surface in Safe mode. Names is hidden
                // for Safes — it operates on the active EOA, not the Safe.
                let orders = self.active_cow_orders();
                let names_available = self.names_available_for_active();
                // Reach, not keys: a Safe with no CoW market hides the Swap
                // card, while a watch-only account keeps every card and is
                // refused at the write action instead.
                let swap_available = self.swap_available();
                // The Privacy Pools withdrawal picker lists saved contacts plus
                // the wallet's own Kao accounts and Safes. Built from the
                // already-held guard rather than re-locking.
                let pool_recipients =
                    send::ContactsView::merged(contacts, &self.accounts, &self.safes, None, None);
                self.apps
                    .view(
                        t,
                        &self.portfolio,
                        &orders,
                        names_available,
                        swap_available,
                        pool_recipients,
                    )
                    .map(Message::Apps)
            }
            Nav::Activity => {
                // Show the error placeholder only when every configured
                // chain failed *and* nothing rendered. Otherwise partial
                // successes carry the feed even with one source down.
                let any_err = crate::chain::Chain::ALL
                    .iter()
                    .any(|c| self.history_errors.get(*c).is_some());
                let merged_error: Option<&str> = if any_err && self.history.is_empty() {
                    crate::chain::Chain::ALL
                        .iter()
                        .find_map(|c| self.history_errors.get(*c).as_deref())
                } else {
                    None
                };
                activity::view(
                    t,
                    self.display_address(),
                    &self.history,
                    self.history_loading,
                    merged_error,
                    contacts,
                )
            }
            Nav::Settings => match &self.settings_pane {
                SettingsPane::Root => settings_root::view(t),
                SettingsPane::NetworkWizard(p) => p.view().map(Message::NetworkWizard),
                SettingsPane::Safes(p) => p.view(t, &self.accounts).map(Message::SafesSettings),
                SettingsPane::Accounts(p) => p.view(t).map(Message::AccountsSettings),
                SettingsPane::Appearance => appearance::view(t, self.theme_kind),
                SettingsPane::Bundler(p) => p.view(t).map(Message::BundlerSettings),
                SettingsPane::Contacts(p) => p.view(t).map(Message::Contacts),
                SettingsPane::SignedMessages(p) => p.view(t).map(Message::SignedMessagesSettings),
                SettingsPane::Connections(p) => p.view(t).map(Message::ConnectionHistorySettings),
            },
        };

        column![
            header::view(
                t,
                self.verification,
                self.identity_name(),
                self.safe_threshold_badge(),
                self.rename_draft.as_ref().map(|d| d.text.as_str()),
            ),
            body
        ]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }
}

// ── "Copied!" toast ─────────────────────────────────────────────────────────

/// Small bottom-right "✓ Copied!" pill shown briefly after an address is
/// click-copied (see [`crate::ui::kao_widgets::copy_toast_progress`]). `progress`
/// runs 0→1 across the toast window; it fades in, holds, then fades out.
fn copied_toast<'a>(t: KaoTheme, progress: f32) -> Element<'a, Message> {
    // Quick fade-in over the first 12%, hold, fade-out over the final 30%.
    let alpha = if progress < 0.12 {
        progress / 0.12
    } else if progress > 0.70 {
        ((1.0 - progress) / 0.30).max(0.0)
    } else {
        1.0
    };

    let card = container(
        row![
            text("✓").size(12).color(with_alpha(t.up, alpha)),
            Space::new().width(6),
            text("Copied!")
                .size(12)
                .color(with_alpha(t.text, alpha))
                .font(bold()),
        ]
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([8, 14]))
    .style(move |_| container::Style {
        background: Some(Background::Color(with_alpha(t.card_alt, alpha))),
        border: Border {
            color: with_alpha(t.up, 0.4 * alpha),
            width: 1.0,
            radius: Radius::from(10),
        },
        text_color: Some(with_alpha(t.text, alpha)),
        ..container::Style::default()
    });

    // Pin to bottom-right, matching the clipboard chip's 16 px insets.
    let bottom_row = row![
        Space::new().width(Length::Fill),
        card,
        Space::new().width(16),
    ]
    .width(Length::Fill);
    column![
        Space::new().height(Length::Fill),
        bottom_row,
        Space::new().height(16),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

// ── Clipboard auto-clear chip ──────────────────────────────────────────────

/// Bottom-right chip rendered while the clipboard auto-clear is armed.
/// Two stacked rows: the countdown text on top, a thin progress bar
/// below. The bar drains as time elapses; when the bar reaches zero
/// the `ClipboardClearArmed` task fires, the ownership check runs, and
/// the clipboard is cleared if its contents still match what we wrote.
fn clipboard_clear_chip<'a>(t: KaoTheme, state: &'a ClipboardClearState) -> Element<'a, Message> {
    let now = Instant::now();
    let total = Duration::from_secs(CLIPBOARD_CLEAR_SECS);
    let remaining = state.deadline.saturating_duration_since(now);
    // `as_secs()` truncates; the +1 unless exactly on a second boundary
    // means the user reads "10…" the moment the chip lands and
    // counts down through "1…" for the final second instead of seeing
    // a flash of "0…" before the chip disappears.
    let secs_label = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
    let fraction = (remaining.as_secs_f32() / total.as_secs_f32()).clamp(0.0, 1.0);

    // Custom progress bar built from two fixed-width inner containers
    // in a row so we can theme it without leaning on the iced default.
    // 160 px is wide enough to read at-a-glance and narrow enough that
    // the chip stays compact on small windows.
    const BAR_WIDTH: f32 = 160.0;
    const BAR_HEIGHT: f32 = 4.0;
    let filled_px = BAR_WIDTH * fraction;
    let rest_px = BAR_WIDTH - filled_px;
    let filled = container(Space::new())
        .width(Length::Fixed(filled_px))
        .height(Length::Fixed(BAR_HEIGHT))
        .style(move |_| container::Style {
            background: Some(Background::Color(t.a1)),
            border: Border {
                color: iced::Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(2),
            },
            ..container::Style::default()
        });
    let rest = container(Space::new())
        .width(Length::Fixed(rest_px))
        .height(Length::Fixed(BAR_HEIGHT))
        .style(move |_| container::Style {
            background: Some(Background::Color(with_alpha(t.border, 0.6))),
            border: Border {
                color: iced::Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(2),
            },
            ..container::Style::default()
        });
    let bar = row![filled, rest]
        .width(Length::Fixed(BAR_WIDTH))
        .align_y(Alignment::Center);

    let label = text(format!("autoclear in {secs_label}…"))
        .size(11)
        .color(t.sub)
        .font(mono());

    let card = container(
        column![
            row![text("📋").size(11), Space::new().width(6), label].align_y(Alignment::Center),
            Space::new().height(6),
            bar,
        ]
        .width(Length::Shrink),
    )
    .padding(Padding::from([8, 12]))
    .style(move |_| container::Style {
        background: Some(Background::Color(t.card_alt)),
        border: Border {
            color: with_alpha(t.border, 0.7),
            width: 1.0,
            radius: Radius::from(10),
        },
        text_color: Some(t.text),
        ..container::Style::default()
    });

    // Pin to bottom-right: column[Space::Fill, row[Space::Fill, card]]
    // with 16 px of breathing room on the right and bottom edges.
    let bottom_row = row![
        Space::new().width(Length::Fill),
        card,
        Space::new().width(16),
    ]
    .width(Length::Fill);
    column![
        Space::new().height(Length::Fill),
        bottom_row,
        Space::new().height(16),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

// ── Send-flow helpers ──────────────────────────────────────────────────────

/// Format the largest amount the user can send for `tk` — the full held
/// balance. Native-ETH gas headroom isn't reserved here: the send review's
/// insufficient-ETH guard (which sees the actual quote) blocks a Max-everything
/// native send that can't cover gas, so Max can safely offer the whole balance.
fn compute_max_amount(tk: &LiveToken, _p: &SendPane) -> String {
    use alloy::primitives::utils::format_units;
    let raw = tk.balance_raw;
    let max_raw = raw;
    let raw_str =
        format_units(max_raw, tk.decimals).unwrap_or_else(|_| tk.balance.replace(',', ""));
    trim_trailing_decimal_zeros(&raw_str)
}

/// Strip trailing zeros (and the dangling decimal point) from a decimal
/// string. `format_units` always pads to `decimals` fractional digits, so
/// "1.000000000000000000" comes back from a 1 ETH balance — pumping that
/// into the amount input shows the user a wall of zeros after the value
/// they actually care about.
fn trim_trailing_decimal_zeros(s: &str) -> String {
    if !s.contains('.') {
        return s.to_string();
    }
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if trimmed.is_empty() {
        "0".into()
    } else {
        trimmed.to_string()
    }
}

/// Spawn a forward ENS resolution task for the Send recipient input.
/// Returns a `Task` that resolves to a `Send::EnsResolved(...)` message
/// tagged with `seq` so the pane can drop stale lookups.
fn spawn_ens_resolve_task(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    name: String,
) -> Task<Message> {
    Task::perform(
        async move {
            // Verified (Helios, mainnet-only) forward resolution: the
            // resolved address becomes the signed send recipient, so an
            // unverified RPC answer fails closed rather than being trusted.
            let result = crate::names::resolve_name(network.as_ref(), &name).await;
            (seq, name, result)
        },
        |(seq, name, result)| Message::Send(send::Message::EnsResolved { seq, name, result }),
    )
}

/// Forward ENS resolve for the Settings → Contacts add/edit form. Same
/// shape as `spawn_ens_resolve_task`; differs only in the message
/// constructor it routes the result through.
fn spawn_contacts_ens_resolve_task(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    name: String,
) -> Task<Message> {
    Task::perform(
        async move {
            // Verified (Helios, mainnet-only) forward resolution; the
            // resolved address is saved as a contact and later reused as a
            // send recipient, so unverified answers fail closed.
            let result = crate::names::resolve_name(network.as_ref(), &name).await;
            (seq, name, result)
        },
        |(seq, name, result)| {
            Message::Contacts(contacts_settings::Message::EnsResolved { seq, name, result })
        },
    )
}

/// Forward name resolution for the Privacy Pools withdrawal target. Same shape
/// as `spawn_ens_resolve_task`; the resolved address becomes the relayer-signed
/// withdrawal recipient, so an unverified RPC answer fails closed rather than
/// being trusted.
fn spawn_pool_resolve_task(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    name: String,
) -> Task<Message> {
    Task::perform(
        async move {
            let result = crate::names::resolve_name(network.as_ref(), &name).await;
            (seq, name, result)
        },
        |(seq, name, result)| Message::PoolTargetResolved { seq, name, result },
    )
}

// ── Transaction Builder task functions ──────────────────────────────────

/// Fetch a contract's runtime bytecode so the composer can recover its ABI,
/// following any proxy indirection first.
fn spawn_txbuilder_resolve(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    chain: Chain,
    address: Address,
) -> Task<Message> {
    Task::perform(
        async move { resolve_contract_code(network.as_ref(), chain, address).await },
        move |result| Message::TxBuilderResolved { seq, result },
    )
}

fn spawn_txbuilder_verified_abi(
    seq: u64,
    chain_id: u64,
    address: Address,
    walked: Option<Address>,
) -> Task<Message> {
    Task::perform(
        async move { crate::txbuilder::explorer::fetch_verified_abi(chain_id, address, walked).await },
        move |result| Message::TxBuilderVerifiedAbi { seq, result },
    )
}

/// Walk `address` through the known proxy slots, then fetch the runtime code of
/// whatever will actually execute when a call lands there. A proxy stub's own
/// code carries almost no selectors, so introspecting it directly is what makes
/// most proxied contracts look like "no ABI found".
///
/// The walker refuses to follow a slot it could only read over unverified RPC;
/// in that case `implementation` comes back equal to `address` and
/// `all_verified` is false, so the composer can say why the ABI is thin instead
/// of silently trusting an RPC-supplied pointer.
async fn resolve_contract_code(
    network: &dyn BalanceFetcher,
    chain: Chain,
    address: Address,
) -> Result<tx_builder::ResolvedCode, String> {
    let res = crate::decode::proxy::resolve_implementation(network, chain, address).await;
    // Keep the read's own verification flag. During a Helios cooldown
    // `get_code` falls through to raw RPC for every call in the window, and the
    // whole method list — names, argument types, the write/read split — is then
    // authored by an untrusted endpoint. `decode::render` already treats that
    // as `Warning::UnverifiedBytecode`; the composer used to drop it on the
    // floor and badge such a menu identically to a light-client-proved one.
    let read = network.get_code(res.implementation, chain).await?;

    // An ERC-1167 clone has no implementation *slot* — its target is 20 literal
    // bytes inside a fixed 45-byte runtime, so the walk above could never find
    // one, and the clone's own dispatcher exposes no selectors. Every
    // OpenZeppelin `Clones` deployment therefore came back as "no ABI found".
    // Read the target out of the code already in hand and hop once more.
    //
    // Deliberately here rather than inside `resolve_implementation`: the walker
    // is shared with the Send flow's descriptor decode, which does not fetch
    // code, and folding a `get_code` into it would put an extra round trip on
    // every clear-sign. This costs one read, only when the code really is a
    // clone — the exact case that is broken today.
    if let Some(target) = crate::decode::proxy::erc1167_target(&read.value) {
        let inner = network.get_code(target, chain).await?;
        return Ok(tx_builder::ResolvedCode {
            code: inner.value,
            implementation: target,
            all_verified: res.all_verified,
            code_verified: read.verified && inner.verified,
            beacon: false,
            // A clone was read *out of* the requested address's own code, so
            // there is certainly something deployed there.
            nothing_deployed: false,
        });
    }

    // Only worth asking when there is nothing to show anyway: a beacon proxy's
    // own code carries no selectors, and naming the limitation beats an empty
    // method list the user can't account for.
    let beacon = read.value.is_empty()
        && crate::decode::proxy::is_beacon_proxy(network, chain, res.implementation).await;

    Ok(tx_builder::ResolvedCode {
        // Only when the address the user typed is the thing we read: behind a
        // proxy the address has the proxy's code by definition, and a beacon
        // has been recognised as a contract even though its own runtime carries
        // no selectors.
        nothing_deployed: res.implementation == address && read.value.is_empty() && !beacon,
        code: read.value,
        implementation: res.implementation,
        all_verified: res.all_verified,
        code_verified: read.verified,
        beacon,
    })
}

/// Run a Read-tab `eth_call`. Built-in chains go through the Helios-verified
/// `call` (the returned `verified` flag drives the badge); a custom network
/// issues a raw `eth_call` against its configured RPC (never verified).
/// Ask whether anything is deployed at `address` — nothing more.
///
/// Separate from [`spawn_txbuilder_resolve`], which walks proxies and recovers
/// an ABI, because the two callers here don't want an ABI. The Raw-hex tab
/// composes calldata by hand and the custom-network composer can't introspect
/// anything, and both were free to aim a call at an address with no contract on
/// it — the wrong-chain paste, where the call succeeds, does nothing, and takes
/// any attached ETH with it.
///
/// Verification is deliberately not required. On a built-in chain the read goes
/// through the light client; on a custom network it is a raw `eth_getCode` over
/// a configured RPC. An untrusted endpoint could lie in both directions, but
/// "an RPC might be lying about there being no contract here" is still a better
/// position than never asking.
/// Forward name resolution for one of the Transaction Builder's address fields.
///
/// Same shape as `spawn_ens_resolve_task`; differs in carrying the `slot` so the
/// pane can tell which of its four address boxes the answer belongs to.
///
/// Mainnet-pinned, like every other caller of `crate::names::resolve_name` — the
/// registries live there whatever chain the Builder is composing for, which is a
/// fact the pane discloses rather than hides (`resolves_off_mainnet`). Verified
/// through the light client, so an unverified answer arrives as `Err` and
/// resolves to no address at all: the resolved value becomes a call target or an
/// ABI argument, so it has to fail closed.
///
/// Through the **tagged** resolver, so the pane can badge the name with the
/// registry that actually vouched for it. v2's `@` vs `.` split means the
/// syntax already says which service to ask: `alice@crops` is XNS,
/// `alice.eth` is ENS.
fn spawn_txbuilder_name_resolve(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    slot: tx_builder::NameSlot,
    name: String,
) -> Task<Message> {
    Task::perform(
        async move {
            let result = crate::names::resolve_name_tagged(network.as_ref(), &name).await;
            (name, result)
        },
        move |(name, result)| Message::TxBuilderNameResolved {
            seq,
            slot,
            name,
            result,
        },
    )
}

fn spawn_txbuilder_code_probe(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    net: crate::chain::NetworkId,
    address: Address,
) -> Task<Message> {
    use alloy::providers::Provider;
    Task::perform(
        async move {
            match net.builtin() {
                Some(chain) => network
                    .get_code(address, chain)
                    .await
                    .map(|r| !r.value.is_empty()),
                None => {
                    let provider = provider_for(&network, net)
                        .await
                        .ok_or_else(|| "no RPC configured for this network".to_string())?;
                    provider
                        .get_code_at(address)
                        .await
                        .map(|c| !c.is_empty())
                        .map_err(|e| crate::net::redact_urls(&e.to_string()))
                }
            }
        },
        move |result| Message::TxBuilderCodeProbed {
            seq,
            net,
            address,
            result,
        },
    )
}

/// Read the acting EOA's code and recover an EIP-7702 designator, if any.
fn spawn_txbuilder_delegation_probe(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    chain: Chain,
    address: Address,
) -> Task<Message> {
    Task::perform(
        async move {
            network
                .get_code(address, chain)
                .await
                .map(|r| crate::txbuilder::eip7702::delegated_to(&r.value))
        },
        move |result| Message::TxBuilderDelegationProbed { seq, result },
    )
}

fn spawn_txbuilder_read(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    net: crate::chain::NetworkId,
    to: Address,
    data: Bytes,
) -> Task<Message> {
    use alloy::providers::Provider;
    use alloy::rpc::types::{TransactionInput, TransactionRequest};
    Task::perform(
        async move {
            match net.builtin() {
                Some(chain) => network
                    .call(to, data, chain)
                    .await
                    .map(|r| (r.value, r.verified)),
                None => {
                    let provider = provider_for(&network, net)
                        .await
                        .ok_or_else(|| "no RPC configured for this network".to_string())?;
                    let req = TransactionRequest::default()
                        .to(to)
                        .input(TransactionInput::new(data));
                    provider
                        .call(req)
                        .await
                        .map(|bytes| (bytes, false))
                        .map_err(|e| crate::net::redact_urls(&e.to_string()))
                }
            }
        },
        move |result| Message::TxBuilderRead { seq, result },
    )
}

/// How long to keep asking for a batch's receipt before giving up on it. Three
/// seconds a poll, so ~2.5 minutes — long enough for a busy Mainnet block, and
/// a timeout here reports "not confirmed", never "succeeded".
const TXBUILDER_RECEIPT_POLLS: u32 = 50;

/// Wait for a broadcast batch to be mined, and report whether it *worked*.
fn spawn_txbuilder_receipt_task(
    network: Arc<dyn BalanceFetcher>,
    net: crate::chain::NetworkId,
    hash: TxHash,
) -> Task<Message> {
    use tx_builder::BatchFate;
    Task::perform(
        async move {
            let Some(provider) = provider_for(&network, net).await else {
                // No verdict, not a failure: the transaction is on the wire.
                return BatchFate::Unknown {
                    reason: "no RPC is configured to read the receipt".to_string(),
                };
            };
            match crate::cow::onchain::wait_for_receipt(&provider, hash, TXBUILDER_RECEIPT_POLLS)
                .await
            {
                Ok(()) => BatchFate::Mined,
                // The one error `wait_for_receipt` returns that is a verdict.
                // Matching on its text is fragile, so anything else is treated
                // as "no verdict" — the direction that keeps the latch closed.
                Err(e) if e == "transaction reverted" => BatchFate::Reverted,
                Err(e) => BatchFate::Unknown { reason: e },
            }
        },
        move |fate| Message::TxBuilderMined { hash, fate },
    )
}

/// Simulate a batch (from the Safe / EOA) against Helios-verified state.
fn spawn_txbuilder_simulate(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    chain: Chain,
    from: Address,
    calls: Vec<crate::txbuilder::QueuedCall>,
) -> Task<Message> {
    Task::perform(
        async move {
            let steps = crate::txbuilder::sim::to_steps(&calls);
            crate::txbuilder::sim::simulate_batch(network, chain, from, steps)
                .await
                .map_err(|e| e.to_string())
        },
        move |result| Message::TxBuilderSimulated { seq, result },
    )
}

/// Build the review steps for a batch: a Safe `execTransaction` wrapping the
/// MultiSend (with the pinned safeTxHash + digests), or an EOA raw-tx leg.
fn spawn_txbuilder_prepare(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    req: tx_builder::BatchSignRequest,
    local_names: std::collections::HashMap<Address, String>,
) -> Task<Message> {
    Task::perform(
        async move {
            // The nonce the *broadcast* will use, read from the same source the
            // broadcast reads it from.
            //
            // `BalanceFetcher::get_transaction_count` is a verified read at the
            // latest head and says so in its own doc: it is explicitly not the
            // pending nonce. Prepare pinned the authorization at `latest + 1`
            // while `send_eoa_batch` computes `pending + 1`, so an account with
            // one transaction still in the mempool got a reviewed digest over a
            // nonce the send would never use — and the send's reviewed==signed
            // check, correctly, refused it. Fail-closed, and unusable: the first
            // delegation could not be sent at all until the mempool drained.
            //
            // `None` when there is no provider or the read fails; the EOA arm
            // then falls back to the verified head exactly as before, and the
            // send-side check still stands behind it.
            let pending_nonce = match &req {
                tx_builder::BatchSignRequest::Eoa(e) if e.is_batch() || e.is_revoke() => {
                    resolve_pending_nonce(&network, e.net, e.from).await
                }
                _ => None,
            };
            (
                seq,
                build_txbuilder_steps(network.as_ref(), req, local_names, pending_nonce).await,
            )
        },
        |(seq, steps)| Message::SignReviewPrepared { seq, steps },
    )
}

/// The account's pending nonce — mempool included — or `None` if it can't be
/// read. Mirrors `send_eoa_batch`'s own `.pending()` read so the two halves of
/// the 7702 ceremony agree about which nonce the authorization commits to.
async fn resolve_pending_nonce(
    network: &Arc<dyn BalanceFetcher>,
    net: crate::chain::NetworkId,
    from: Address,
) -> Option<u64> {
    use alloy::providers::Provider;
    let provider = provider_for(network, net).await?;
    match provider.get_transaction_count(from).pending().await {
        Ok(n) => Some(n),
        Err(e) => {
            warn!(
                error = %crate::net::redact_urls(&e.to_string()),
                "tx-builder: pending nonce unavailable at prepare, falling back to the verified head",
            );
            None
        }
    }
}

/// Human label for an EIP-7702 delegate address.
///
/// [`EF_SIMPLE_7702_ACCOUNT`](crate::txbuilder::eip7702::EF_SIMPLE_7702_ACCOUNT)
/// is the only delegate this wallet installs and the only one a Ledger
/// clear-signs by name. Anything else found on an account got there from
/// somewhere else, and is labelled as exactly that — a delegate the review
/// can't vouch for reads like a wallet feature unless it is named as one it
/// isn't.
fn delegate_label(delegate: Address, chain: Chain) -> String {
    use crate::txbuilder::eip7702;
    if delegate == eip7702::EF_SIMPLE_7702_ACCOUNT {
        "Ethereum Foundation · Simple7702Account".to_string()
    } else if let Some(name) = eip7702::third_party_delegate_name(delegate) {
        format!("{name} · not a delegate this wallet installs")
    } else {
        match crate::txbuilder::abi::known_by_address(chain, delegate) {
            Some(c) => format!("{} · not a delegate this wallet installs", c.name),
            None => "UNRECOGNISED — not a delegate this wallet installs".to_string(),
        }
    }
}

/// Clear-sign one call for a review leg, or [`DecodeResult::Empty`] when the
/// network isn't a verified built-in chain (the ERC-7730 registry lookup and
/// the proxy walk both need one). Shared by every Builder leg — the outer EOA
/// call and each decoded sub-call of a batch.
async fn decode_leg(
    network: &dyn BalanceFetcher,
    net: crate::chain::NetworkId,
    from: Address,
    to: Address,
    calldata: Bytes,
    value: U256,
    local_names: &std::collections::HashMap<Address, String>,
) -> crate::decode::clear_sign::DecodeResult {
    match net.builtin() {
        Some(chain) => {
            crate::decode::clear_sign::decode_transaction(
                network,
                chain,
                from,
                to,
                calldata,
                value,
                local_names.clone(),
            )
            .await
        }
        None => crate::decode::clear_sign::DecodeResult::Empty,
    }
}

/// How many batch sub-calls [`decode_batch_sub_legs`] decodes at once.
const BATCH_DECODE_CONCURRENCY: usize = 4;

/// Recover a batch's sub-calls from the outer calldata that is about to be
/// signed — `multiSend(bytes)` or `executeBatch(Call[])`, picked by selector —
/// and clear-sign each one into its own [`ReviewLeg`].
///
/// Deriving the panels from the signed bytes (rather than from the
/// [`QueuedCall`](crate::txbuilder::QueuedCall)s they were encoded from) is the
/// point: a bug in the encoder, or any drift between the queue and the blob,
/// shows up in the review instead of hiding behind it. `sender` is the address
/// each sub-call executes as — the Safe for a MultiSend delegatecall, the
/// account itself for a 7702 self-call — so decoders that care about `from`
/// (allowance framing, self-transfer detection) see the truth.
///
/// `safe_library` is the MultiSend library a Safe batch delegatecalls, `None`
/// for a 7702 account. It decides where each sub-call lands: through
/// `MultiSendCallOnly` 1.5.0 a call addressed to `0x0` runs as a call to the
/// Safe itself, and is reviewed as one.
///
/// A blob that won't parse is a hard error: the overlay must never present a
/// batch it can only partly account for.
async fn decode_batch_sub_legs(
    network: &dyn BalanceFetcher,
    net: crate::chain::NetworkId,
    sender: Address,
    safe_library: Option<Address>,
    calldata: &Bytes,
    local_names: &std::collections::HashMap<Address, String>,
) -> Result<Vec<sign_review::ReviewLeg>, String> {
    use crate::txbuilder::{eip7702, multisend};
    let is_safe = safe_library.is_some();

    // (to, value, data, redirected-from-0x0) per sub-call, however this batch
    // shape encodes them.
    let calls: Vec<(Address, U256, Bytes, bool)> =
        if calldata.len() >= 4 && calldata[..4] == eip7702::EXECUTE_BATCH_SELECTOR {
            eip7702::decode_execute_batch(calldata)?
                .into_iter()
                .map(|(to, value, data)| (to, value, data, false))
                .collect()
        } else {
            let packed = match safe_library {
                Some(library) => multisend::decode_batch(library, sender, calldata),
                None => multisend::decode_multisend_calldata(calldata),
            }
            .map_err(|e| e.to_string())?;
            // `PackedCall.operation` is decoded so a foreign blob can be shown
            // for what it is — and was then dropped here, its only consumer.
            // A sub-call with operation != 0 is a nested delegatecall running
            // as the Safe, which the leg card does not and should not try to
            // render as an ordinary call. Refuse the whole review: a batch the
            // overlay can only partly account for must not reach a device.
            if let Some(c) = packed.iter().find(|c| c.operation != 0) {
                return Err(format!(
                    "batch contains a sub-call to {} with operation {} (delegatecall) — refusing \
                     to review a nested delegatecall",
                    short_address(c.to),
                    c.operation,
                ));
            }
            packed
                .into_iter()
                .map(|c| (c.to, c.value, c.data, c.redirected_to_self))
                .collect()
        };

    // Decode the sub-calls a few at a time: each is a chain of verified reads
    // that needs nothing from its neighbours, but an unbounded fan-out over a
    // long batch would hammer the execution RPC into rate-limiting, and one
    // failed read drops every read in the cooldown onto the unverified path.
    // `buffered` keeps the results in batch order.
    use futures::StreamExt;
    let decodes: Vec<_> = calls
        .iter()
        .map(|(to, value, data, _)| {
            decode_leg(network, net, sender, *to, data.clone(), *value, local_names)
        })
        .collect();
    let decoded: Vec<_> = futures::stream::iter(decodes)
        .buffered(BATCH_DECODE_CONCURRENCY)
        .collect()
        .await;

    let total = calls.len();
    let mut legs = Vec::with_capacity(total);
    for (i, ((to, value, data, redirected), decoded)) in calls.into_iter().zip(decoded).enumerate()
    {
        let self_admin = self_admin_warning(sender, is_safe, to, &data).map(|w| {
            if redirected {
                // The dapp, or another wallet, may show this call as going to
                // `0x0`. Say why this review shows the Safe instead.
                format!(
                    "{w} It is encoded as a call to the zero address, which MultiSendCallOnly \
                     1.5.0 sends to the Safe itself."
                )
            } else {
                w
            }
        });
        legs.push(sign_review::ReviewLeg {
            title: format!("{} of {}", i + 1, total),
            to,
            value,
            net,
            self_admin,
            calldata: data,
            decoded: Box::new(decoded),
            sub_legs: Vec::new(),
        });
    }
    Ok(legs)
}

/// Describe a batch sub-call that targets the account executing the batch.
///
/// `None` for the ordinary case, which is every call in a normal batch. The
/// case this exists for is a sub-call whose `to` is the Safe itself: reached by
/// `DELEGATECALL` through `MultiSendCallOnly`, it runs with the Safe as
/// `msg.sender`, which is the only way to get past the `authorized` modifier
/// guarding `addOwnerWithThreshold`, `changeThreshold`, `setGuard` and
/// `enableModule`. An imported bundle can carry one, and it renders as an
/// ordinary leg addressed to a plain hex address.
///
/// A self-call whose selector isn't recognised still warns, deliberately: the
/// wallet not knowing what a call to your own multisig does is a worse position
/// to sign from, not a better one.
fn self_admin_warning(sender: Address, is_safe: bool, to: Address, data: &Bytes) -> Option<String> {
    if to != sender {
        return None;
    }
    if !is_safe {
        // A 7702-delegated account calling itself. Odd — the delegate's
        // `executeBatch` is already the outer call — but there is no
        // `authorized`-style vocabulary to name an effect with, so say only
        // what is known.
        return Some(
            "This call targets the very account executing the batch. Nothing in this wallet \
             composes that — check where this batch came from."
                .to_string(),
        );
    }
    warn!(
        safe = %short_address(sender),
        method = crate::safe::admin::authorized_signature(data).unwrap_or("unrecognised"),
        "tx-builder: batch contains a call to the Safe itself",
    );
    Some(match crate::safe::admin::authorized_effect(data) {
        Some(effect) => format!(
            "This call reconfigures the Safe that is signing it — it {effect}. Verify it against \
             what you meant to do: a call like this one hands over control of the multisig."
        ),
        None => "This call targets the Safe that is signing it, and this wallet does not \
                 recognise what it does. Executed this way it runs as the Safe itself, which is \
                 how the multisig's own settings get changed."
            .to_string(),
    })
}

/// The prepare step's whole body, split out from the [`Task`] wrapper so it can
/// be driven directly against a mock chain in tests: what the user sees on the
/// review overlay is exactly what this returns.
async fn build_txbuilder_steps(
    network: &dyn BalanceFetcher,
    req: tx_builder::BatchSignRequest,
    local_names: std::collections::HashMap<Address, String>,
    pending_nonce: Option<u64>,
) -> Result<Vec<sign_review::SignStep>, String> {
    use crate::safe::tx::{
        build_safe_tx_with_nonce, current_safe_nonce, ensure_signable_version, safe_domain,
        safe_tx_hash, verify_safe_tx_before_signing,
    };
    match req {
        tx_builder::BatchSignRequest::Safe(s) => {
            // A single `Call` (a WalletConnect transaction) executes `input`
            // directly; everything else here is a MultiSend `DelegateCall`.
            let single_call = s.input.operation == crate::safe::tx::Operation::Call;
            let build = async {
                if let Some(reason) = s.trust.signing_block_reason() {
                    return Err(reason.to_string());
                }
                ensure_signable_version(&s.version)?;
                // A delegatecall to a code-less address silently succeeds
                // and burns the Safe's nonce — refuse if the MultiSend
                // library isn't actually deployed on this chain. (A plain
                // `Call` delegates nothing, so there is no library to check.)
                if !single_call {
                    let ms = s.input.to;
                    let code = network.get_code(ms, s.chain).await?.value;
                    if code.is_empty() {
                        return Err(format!(
                            "MultiSend contract {} is not deployed on {} — cannot batch",
                            short_address(ms),
                            s.chain.label(),
                        ));
                    }
                }
                let onchain = current_safe_nonce(network, s.safe, s.chain).await?;
                // Pin past anything already queued for this Safe. `execTransaction`
                // takes the current nonce and nothing else, so two proposals at one
                // slot are mutually exclusive by construction — the second one to
                // execute reverts, having cost every owner a signature. Only
                // proposals at or beyond the live nonce count: the service keeps
                // showing ones the Safe has already executed past.
                // An unknown queue pins at the live nonce — the same place it
                // always did — but records that it was a guess, so the propose
                // path can refuse rather than file a competitor blind.
                let nonce = s
                    .queued_nonces
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .copied()
                    .filter(|n| *n >= onchain)
                    .max()
                    .map_or(onchain, |m| m + 1);
                let tx = build_safe_tx_with_nonce(s.input.clone(), nonce);
                let domain = safe_domain(s.safe, s.chain);
                let local = safe_tx_hash(&tx, &domain);
                verify_safe_tx_before_signing(network, &tx, s.safe, s.chain, local).await?;
                // Live, not off the descriptor: that one learns about guards
                // once, at unlock, and the guard a user most needs named is the
                // one installed since — silence here reads as "no guard", and
                // the preflight can't see one either.
                let guard = crate::safe::read_guard_live(network, s.chain, s.safe).await?;
                Ok::<_, String>((onchain, nonce, local, guard))
            }
            .await;
            let (onchain_nonce, nonce, hash, guard) = build?;
            let tx = build_safe_tx_with_nonce(s.input.clone(), nonce);
            let domain = safe_domain(s.safe, s.chain);
            let eip712 = crate::sign::digest::Eip712Digests::of(&tx, &domain);
            let inner = if single_call {
                // One call, executed as the Safe: clear-sign it directly, the
                // way the EOA single-call leg is. A call to the Safe itself is
                // the multisig reconfiguring itself — flagged exactly as a
                // batch sub-leg would be.
                let decoded = decode_leg(
                    network,
                    s.chain.into(),
                    s.safe,
                    s.input.to,
                    s.input.data.clone(),
                    s.input.value,
                    &local_names,
                )
                .await;
                sign_review::ReviewLeg {
                    title: format!("Call to {}", short_address(s.input.to)),
                    to: s.input.to,
                    value: s.input.value,
                    net: s.chain.into(),
                    calldata: s.input.data.clone(),
                    decoded: Box::new(decoded),
                    sub_legs: Vec::new(),
                    self_admin: self_admin_warning(s.safe, true, s.input.to, &s.input.data),
                }
            } else {
                // Clear-sign the batch by unpacking the blob the Safe will
                // delegatecall and decoding each sub-call. Recovered from
                // `s.input.data` — the signed bytes — not from the queue it was
                // packed from, so a desync between the two can't hide a call.
                // The outer `multiSend(bytes)` itself stays undecoded: its own
                // decode ("1 argument, N bytes") tells the user nothing.
                let sub_legs = decode_batch_sub_legs(
                    network,
                    s.chain.into(),
                    s.safe,
                    Some(s.input.to),
                    &s.input.data,
                    &local_names,
                )
                .await?;
                sign_review::ReviewLeg {
                    title: format!(
                        "MultiSend · {} call{}",
                        s.call_count,
                        if s.call_count == 1 { "" } else { "s" }
                    ),
                    to: s.input.to,
                    value: s.input.value,
                    net: s.chain.into(),
                    calldata: s.input.data.clone(),
                    decoded: Box::new(crate::decode::clear_sign::DecodeResult::Empty),
                    sub_legs,
                    // The outer MultiSend leg is addressed to the library, not
                    // to the Safe — the self-calls it can carry are on its
                    // sub-legs.
                    self_admin: None,
                }
            };
            let review = sign_review::SafeExecReview {
                safe: s.safe,
                nonce,
                threshold: s.threshold.min(u8::MAX as u32) as u8,
                owner_count: s.owner_count.min(u8::MAX as usize) as u8,
                safe_tx_hash: hash,
                eip712,
                inner: Box::new(inner),
                // The byte the device will show. A MultiSend batch is always
                // DELEGATECALL — that is what makes the Safe, rather than the
                // library, the `msg.sender` of every sub-call — and the review
                // has to say so out loud rather than let the user meet it for
                // the first time on a Ledger screen. A single call is CALL (0).
                operation: s.input.operation as u8,
                guard,
                // Equal on an empty queue. Higher means this batch is being
                // appended behind proposals that are already filed, which the
                // overlay has to say — and which rules out executing it now,
                // since the Safe will only accept `onchain_nonce`.
                onchain_nonce,
                preflight: None,
                executor: None,
            };
            Ok(vec![sign_review::SignStep::SafeExec(review)])
        }
        tx_builder::BatchSignRequest::Eoa(e) => {
            use crate::txbuilder::eip7702;
            if e.is_revoke() {
                let chain = e.net.builtin().ok_or_else(|| {
                    "removing a delegation is only available on built-in chains".to_string()
                })?;
                let code = network.get_code(e.from, chain).await?.value;
                let current = eip7702::delegated_to(&code).ok_or_else(|| {
                    "this account has no EIP-7702 delegation to remove".to_string()
                })?;
                let tx_nonce = match pending_nonce {
                    Some(n) => n,
                    None => network.get_transaction_count(e.from, chain).await?.value,
                };
                let n = tx_nonce + 1;
                let auth = eip7702::build_revocation(chain.chain_id(), n);
                let delegation = sign_review::DelegationReview {
                    delegate: Address::ZERO,
                    delegate_label: "none — restore a plain EOA".into(),
                    authority: e.from,
                    chain_id: chain.chain_id(),
                    net: e.net,
                    already_active: false,
                    incumbent: Some(current),
                    auth_nonce: Some(n),
                    auth_digest: Some(auth.signature_hash()),
                };
                let leg = sign_review::ReviewLeg {
                    title: "Clear account code".into(),
                    to: e.from,
                    value: U256::ZERO,
                    net: e.net,
                    calldata: Bytes::new(),
                    decoded: Box::new(crate::decode::clear_sign::DecodeResult::Empty),
                    sub_legs: Vec::new(),
                    self_admin: None,
                };
                Ok(vec![
                    sign_review::SignStep::Delegation(delegation),
                    sign_review::SignStep::RawTx(leg),
                ])
            } else if e.calls.len() > 1 {
                // Atomic batch → executeBatch on the (to-be-)delegated
                // account. Only built-in chains verify + delegate; the
                // UI never queues >1 call on a custom network, but guard
                // here too so a stale request can't reach the 7702 path.
                let chain = e.net.builtin().ok_or_else(|| {
                    "atomic batching is only available on built-in chains".to_string()
                })?;
                // If not already delegated to the EF contract, a fresh
                // authorization will be signed — refuse early if that
                // delegate isn't deployed (a delegation to a code-less
                // address would brick the account), mirroring the
                // MultiSend deployment check above.
                let code = network.get_code(e.from, chain).await?.value;
                let current_delegate = eip7702::delegated_to(&code);
                let already_ef = current_delegate == Some(eip7702::EF_SIMPLE_7702_ACCOUNT);
                if !already_ef {
                    let dcode = network
                        .get_code(eip7702::EF_SIMPLE_7702_ACCOUNT, chain)
                        .await?
                        .value;
                    if dcode.is_empty() {
                        return Err(format!(
                            "EIP-7702 delegate {} is not deployed on {} — cannot batch",
                            short_address(eip7702::EF_SIMPLE_7702_ACCOUNT),
                            chain.label(),
                        ));
                    }
                }
                // As with the Safe batch: the sub-calls the user reads are
                // decoded back out of the `executeBatch` calldata being signed,
                // and the outer self-call stays undecoded.
                let calldata = eip7702::encode_execute_batch(&e.calls);
                let sub_legs =
                    decode_batch_sub_legs(network, e.net, e.from, None, &calldata, &local_names)
                        .await?;
                let leg = sign_review::ReviewLeg {
                    title: format!("executeBatch · {} calls", e.calls.len()),
                    to: e.from, // self-call into the delegated account
                    value: U256::ZERO,
                    net: e.net,
                    calldata,
                    decoded: Box::new(crate::decode::clear_sign::DecodeResult::Empty),
                    sub_legs,
                    // `executeBatch` is a self-call *by construction* — that is
                    // what EIP-7702 delegation is. Flagging it would cry wolf on
                    // every batch and teach the user to ignore the one that
                    // matters, which is a sub-leg.
                    self_admin: None,
                };
                // The authorization is a second signature over
                // `(chain_id, delegate, nonce)` — the transaction panel can't
                // show it (its `to` is the user's own address), and its effect
                // outlives the transaction. It gets its own card, ahead of the
                // batch, whether or not a fresh one will be signed: an account
                // that is *already* delegated is running contract code, which
                // is worth stating before it executes a batch.
                // Resolve the nonce the authorization will commit to, so it has
                // a digest the user can hold against their device. Self-sponsored:
                // the outer transaction consumes `tx_nonce`, so the authorization
                // is at `tx_nonce + 1`. Pinned, and re-checked before signing —
                // if the account's nonce moves in between, the digest shown here
                // would no longer be the one signed, and the send aborts.
                let (auth_nonce, auth_digest) = if already_ef {
                    (None, None)
                } else {
                    // Prefer the pending nonce: it is what the broadcast will
                    // consume, and pinning anything else guarantees the
                    // reviewed digest is not the one signed whenever this
                    // account has a transaction in flight. The verified head is
                    // the fallback for when it can't be read.
                    let tx_nonce = match pending_nonce {
                        Some(n) => n,
                        None => network.get_transaction_count(e.from, chain).await?.value,
                    };
                    let n = tx_nonce + 1;
                    let auth = eip7702::build_authorization(chain.chain_id(), n);
                    (Some(n), Some(auth.signature_hash()))
                };
                let delegation = sign_review::DelegationReview {
                    delegate: eip7702::EF_SIMPLE_7702_ACCOUNT,
                    delegate_label: delegate_label(eip7702::EF_SIMPLE_7702_ACCOUNT, chain),
                    authority: e.from,
                    chain_id: chain.chain_id(),
                    net: e.net,
                    already_active: already_ef,
                    // Unfiltered: `replacing()` does the display-side reading,
                    // and the send path needs the raw three-way answer so it
                    // can tell "nothing installed" from "someone else's
                    // contract installed" when it re-checks against chain.
                    incumbent: current_delegate,
                    auth_nonce,
                    auth_digest,
                };
                Ok(vec![
                    sign_review::SignStep::Delegation(delegation),
                    sign_review::SignStep::RawTx(leg),
                ])
            } else {
                let call = e.calls.first().ok_or_else(|| "empty batch".to_string())?;
                // Clear-sign the call the same way the Send flow does: ERC-7730
                // descriptor first, heuristic fallback. Custom networks stay
                // undecoded — the registries and the proxy walk are keyed by a
                // verified built-in chain (same guard as `spawn_send_prepare`).
                let decoded = decode_leg(
                    network,
                    e.net,
                    e.from,
                    call.to,
                    call.data.clone(),
                    call.value,
                    &local_names,
                )
                .await;
                let leg = sign_review::ReviewLeg {
                    title: call.title.clone(),
                    to: call.to,
                    value: call.value,
                    net: e.net,
                    calldata: call.data.clone(),
                    decoded: Box::new(decoded),
                    sub_legs: Vec::new(),
                    self_admin: None,
                };
                // An account carrying a 7702 delegation designator is not a
                // plain EOA: the `from` of this transaction runs whatever
                // contract the designator points at, and the callbacks and
                // reentrancy paths that exist only because of it are live for
                // the duration of this call. Nothing here changes that and
                // nothing extra is signed — but the single-call path used to
                // say nothing at all, so an account another wallet delegated
                // read exactly like an undelegated one. Read live, like the
                // batch arm does, so what is disclosed is a fact about the
                // chain rather than about the composer.
                let mut steps = Vec::with_capacity(2);
                if let Some(chain) = e.net.builtin() {
                    let code = network.get_code(e.from, chain).await?.value;
                    if let Some(current) = eip7702::delegated_to(&code) {
                        steps.push(sign_review::SignStep::Delegation(
                            sign_review::DelegationReview {
                                delegate: current,
                                delegate_label: delegate_label(current, chain),
                                authority: e.from,
                                chain_id: chain.chain_id(),
                                net: e.net,
                                // A disclosure, not a decision: the delegation
                                // is already in place and this transaction
                                // neither installs nor replaces it, so there is
                                // no authorization and no digest to compare
                                // against a device.
                                already_active: true,
                                incumbent: Some(current),
                                auth_nonce: None,
                                auth_digest: None,
                            },
                        ));
                    }
                }
                steps.push(sign_review::SignStep::RawTx(leg));
                Ok(steps)
            }
        }
    }
}

/// Sign the MultiSend `SafeTx` with each owner over the pinned hash, assemble,
/// and broadcast `execTransaction`. Mirrors `spawn_safe_broadcast_task`.
fn spawn_txbuilder_safe_execute(
    network: Arc<dyn BalanceFetcher>,
    sreq: tx_builder::SafeBatchRequest,
    signer_owners: Vec<AccountDescriptor>,
    local_executor_key: Option<B256>,
) -> Task<Message> {
    Task::perform(
        execute_txbuilder_safe_batch(network, sreq, signer_owners, local_executor_key, None),
        |result| Message::Signed {
            tag: SignTag::TxBuilderExecute,
            signer: None,
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// The body of [`spawn_txbuilder_safe_execute`], as a named function so tests
/// can drive it against a mock chain. Extracted for the same reason
/// `build_txbuilder_steps` was: the ordering here — that the reviewed==signed
/// gate runs *before* any owner is prompted — is the property worth pinning,
/// and it isn't observable through a `Task`.
///
/// Also executes a single `Operation::Call` request (WalletConnect): the
/// preflight then dry-runs that one call (see [`safe_batch_inner_calls`]).
/// `before_send` (WalletConnect's liveness hook) runs before the first owner
/// is prompted and again after the executor signs, immediately before the
/// broadcast ([`crate::safe::tx::execute_safe_tx_guarded`]); `None` for the
/// Builder.
///
/// Errors in the Builder's words; [`execute_safe_batch`] is the same body with
/// the preflight's verdict left typed, for a flow that words it differently.
async fn execute_txbuilder_safe_batch(
    network: Arc<dyn BalanceFetcher>,
    sreq: tx_builder::SafeBatchRequest,
    signer_owners: Vec<AccountDescriptor>,
    local_executor_key: Option<B256>,
    before_send: Option<crate::sign::broadcast::BeforeSend>,
) -> Result<TxHash, String> {
    let queue_map = sreq.queue_map;
    execute_safe_batch(
        network,
        sreq,
        signer_owners,
        local_executor_key,
        before_send,
        OwnerSignOpts::default(),
    )
    .await
    .map(|sent| sent.hash)
    .map_err(|e| match e {
        SafeExecError::Preflight(p) => p.builder_text(queue_map),
        SafeExecError::Eip712Refused(text)
        | SafeExecError::Unconfirmed(_, text)
        | SafeExecError::Other(text) => text,
    })
}

/// Why [`execute_safe_batch`] stopped: the execute-time preflight's verdict,
/// kept typed so each flow words it for its own user, or anything else as the
/// text to show.
#[derive(Debug)]
enum SafeExecError {
    Preflight(PreflightError),
    /// An owner's device showed the EIP-712 prompt and refused it, and
    /// [`OwnerSigMode::Eip712`](crate::safe::tx::OwnerSigMode::Eip712) asked
    /// for no `eth_sign` prompt after it. Nothing was broadcast.
    Eip712Refused(String),
    /// The executor's signed `execTransaction` was handed to the node and no
    /// hash came back ([`crate::safe::tx::ExecSendError::Unconfirmed`]): it may
    /// be on its way. Carries those exact bytes and the text to show.
    Unconfirmed(crate::walletconnect::UnconfirmedTx, String),
    Other(String),
}

impl From<String> for SafeExecError {
    fn from(text: String) -> Self {
        Self::Other(text)
    }
}

impl From<crate::safe::tx::OwnerSigError> for SafeExecError {
    fn from(e: crate::safe::tx::OwnerSigError) -> Self {
        if e.eip712_refused {
            Self::Eip712Refused(e.text)
        } else {
            Self::Other(e.text)
        }
    }
}

/// How a Safe ceremony opens an owner's device for signing ([`OwnerSignOpts::connect`]).
type ConnectOwner =
    for<'a> fn(&'a AccountDescriptor) -> futures::future::BoxFuture<'a, Result<KaoSigner, String>>;

/// [`crate::wallet::build_owner_signer`]: a fresh connection to `desc`'s device, its address
/// re-derived and checked.
fn connect_owner_device(
    desc: &AccountDescriptor,
) -> futures::future::BoxFuture<'_, Result<KaoSigner, String>> {
    Box::pin(crate::wallet::build_owner_signer(desc))
}

/// How the owners in a shared Safe ceremony ([`execute_safe_batch`],
/// [`propose_txbuilder_safe_batch`]) sign. The default — `Auto`, nothing parked
/// — is how the Transaction Builder has always signed.
#[derive(Debug, Clone)]
struct OwnerSignOpts {
    /// When an owner may fall back from EIP-712 to `eth_sign`.
    mode: crate::safe::tx::OwnerSigMode,
    /// The active account's live signer, parked for this ceremony. An owner
    /// that is that account signs with it — taken for each use and put back
    /// right after — rather than opening its device a second time: a Ledger
    /// refuses a second connection while the dashboard holds the first.
    parked: Option<SignerHandoff>,
    /// The parked account itself — parked too when it is a Ledger that isn't an owner, so the
    /// ceremony can let go of it while an owner's Ledger signs ([`let_go_of_parked_ledger`]).
    active: Option<AccountDescriptor>,
    /// Opens an owner's device that isn't parked: [`connect_owner_device`].
    connect: ConnectOwner,
}

impl Default for OwnerSignOpts {
    fn default() -> Self {
        Self {
            mode: crate::safe::tx::OwnerSigMode::default(),
            parked: None,
            active: None,
            connect: connect_owner_device,
        }
    }
}

/// A live signer for Safe owner `desc`, and whether it is the parked active
/// signer (which [`release_owner_signer`] puts back). A parked signer is
/// probed and reconnected if its device dropped ([`take_live_signer`]); any
/// other is opened afresh (`opts.connect`) and returned as opened.
async fn owner_signer(
    opts: &OwnerSignOpts,
    desc: &AccountDescriptor,
) -> Result<(KaoSigner, bool), String> {
    let want = account_address(desc);
    if let Some(handoff) = &opts.parked {
        let holds_owner = match handoff.lock() {
            Ok(cell) => cell
                .as_ref()
                .is_some_and(|s| s.can_sign() && Some(s.address()) == want),
            Err(_) => false,
        };
        if holds_owner {
            return take_live_signer(handoff, desc).await.map(|s| (s, true));
        }
    }
    Ok(((opts.connect)(desc).await?, false))
}

/// Hand a signer from [`owner_signer`] back: the parked one to its handoff
/// (poisoned lock or not — losing it would strand the wallet as view-only),
/// anything else dropped, closing its device.
fn release_owner_signer(parked: Option<&SignerHandoff>, signer: KaoSigner, from_parked: bool) {
    match parked {
        Some(handoff) if from_parked => match handoff.lock() {
            Ok(mut cell) => *cell = Some(signer),
            Err(poisoned) => *poisoned.into_inner() = Some(signer),
        },
        _ => drop(signer),
    }
}

/// Let go of the parked active signer when this ceremony opens another Ledger
/// owner (`opened`, the owners whose devices it opens): its connection would
/// otherwise still be held while the other one is opened — possibly to the
/// same device, which locks up once either handle closes. The handoff keeps a
/// view-only stand-in, so that owner (if it is one) is opened afresh like any
/// other, one at a time. Returns the parked account (found among `owners`, or
/// `opts.active` when it isn't one) for [`reconnect_parked`] once every device
/// is closed again; `None` when nothing was let go.
fn let_go_of_parked_ledger(
    opts: &OwnerSignOpts,
    owners: &[AccountDescriptor],
    opened: &[&AccountDescriptor],
) -> Option<AccountDescriptor> {
    let is_ledger = |d: &AccountDescriptor| matches!(d, AccountDescriptor::Ledger { .. });
    let mut cell = match opts.parked.as_ref()?.lock() {
        Ok(cell) => cell,
        Err(poisoned) => poisoned.into_inner(),
    };
    let held = cell.as_ref().filter(|s| s.can_sign())?.address();
    let desc = owners
        .iter()
        .chain(opts.active.as_ref())
        .find(|d| is_ledger(d) && account_address(d) == Some(held))?;
    let another = opened
        .iter()
        .any(|d| is_ledger(d) && account_address(d) != Some(held));
    if !another {
        return None;
    }
    debug!("safe ceremony: closing the active Ledger while another Ledger owner signs");
    *cell = Some(KaoSigner::ViewOnly(held));
    Some(desc.clone())
}

/// Put a live signer for `desc` — the account [`let_go_of_parked_ledger`] let
/// go of — back into the handoff, after the ceremony closed every device it
/// opened. Nothing when the handoff already holds one; if the device can't be
/// reached, the view-only stand-in stays and the wallet asks for the device
/// again when it next needs it, as for any device that dropped.
async fn reconnect_parked(opts: &OwnerSignOpts, desc: &AccountDescriptor) {
    let Some(handoff) = opts.parked.as_ref() else {
        return;
    };
    let live = |h: &SignerHandoff| match h.lock() {
        Ok(cell) => cell.as_ref().is_some_and(KaoSigner::can_sign),
        Err(poisoned) => poisoned
            .into_inner()
            .as_ref()
            .is_some_and(KaoSigner::can_sign),
    };
    if live(handoff) {
        return;
    }
    match (opts.connect)(desc).await {
        Ok(signer) if !live(handoff) => release_owner_signer(Some(handoff), signer, true),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "safe ceremony: couldn't reconnect the active Ledger"),
    }
}

/// The body of [`execute_txbuilder_safe_batch`], its preflight verdict typed.
async fn execute_safe_batch(
    network: Arc<dyn BalanceFetcher>,
    sreq: tx_builder::SafeBatchRequest,
    signer_owners: Vec<AccountDescriptor>,
    local_executor_key: Option<B256>,
    before_send: Option<crate::sign::broadcast::BeforeSend>,
    opts: OwnerSignOpts,
) -> Result<crate::safe::tx::ExecSent, SafeExecError> {
    use crate::safe::tx::{
        ExecSendError, assemble_signatures, execute_safe_tx_guarded, sign_owner,
    };
    {
        {
            let chain = sreq.chain;
            let Some((nonce, pinned_hash)) = sreq.prepared else {
                return Err(SafeExecError::Other("batch not prepared".into()));
            };
            // Re-read the live nonce, rebuild at the pin, and re-run the
            // on-chain cross-checks before any owner is asked to sign — the
            // same gate the Send flow uses. Comparing a rebuild-at-the-pinned-
            // nonce against the pin alone would be tautological; the check that
            // earns its keep is the live nonce, which a co-signer's transaction
            // can move between review and confirm.
            //
            // Deliberately ahead of the provider lookup: a batch that can no
            // longer execute should be refused on its own terms, not masked by
            // an RPC-configuration error.
            let (tx, domain, local_hash) = rebuild_pinned_safe_tx(
                network.as_ref(),
                PinnedSafeTx {
                    trust: &sreq.trust,
                    version: &sreq.version,
                    safe: sreq.safe,
                    chain,
                    input: sreq.input.clone(),
                    nonce,
                    hash: pinned_hash,
                    // `execTransaction` accepts only the current nonce, so a pin
                    // ahead of it is a batch that cannot execute — the review
                    // hides the execute button in that case, and this is the
                    // wall behind it.
                    queue_ahead: false,
                },
            )
            .await?;
            // The owner set and threshold the review counted against came from
            // a descriptor refreshed at unlock. A co-owner can rotate keys or
            // raise the threshold at any point in a long session, and neither
            // the pinned nonce nor the pinned hash commits to either — so
            // without this read the drift stays invisible until
            // `execTransaction` reverts, with every device already prompted and
            // the gas already spent. Also ahead of the provider lookup.
            check_safe_owner_drift(
                network.as_ref(),
                chain,
                sreq.safe,
                sreq.threshold,
                &signer_owners,
            )
            .await?;
            // The sub-calls are recovered from the blob about to be signed, not
            // from the queue it was packed from — the same discipline the review
            // uses, so what gets dry-run is what gets executed.
            let inner = safe_batch_inner_calls(&sreq)?;
            preflight_check(&network, chain, sreq.safe, &inner)
                .await
                .map_err(SafeExecError::Preflight)?;
            let provider = match network.provider(chain).await {
                Some(p) => p,
                None => {
                    return Err(SafeExecError::Other("no execution RPCs configured".into()));
                }
            };
            // Whoever pays for `execTransaction` has to be able to pay for it,
            // and that was never checked on this path — so a 3-of-5 Safe could
            // walk three hardware devices through three prompts and only then
            // have the node refuse the broadcast for insufficient funds, with
            // the signatures living in a local `Vec` that goes out of scope.
            //
            // The executor is resolved for its *address* here and rebuilt as a
            // signer after the loop; deriving the address costs nothing and
            // touches no device. Note the default: with no dedicated gas payer
            // the executor is the first signing owner, and Safe owner keys
            // routinely hold zero ETH — which makes this the common case, not
            // the exotic one.
            let executor_addr = match local_executor_key {
                Some(key) => crate::wallet::signer_from_bytes(&key)
                    .map(|s| s.address())
                    .map_err(|e| format!("derive executor: {e}"))?,
                None => signer_owners
                    .first()
                    .and_then(crate::wallet::account_address)
                    .ok_or_else(|| "no owner signer available to execute".to_string())?,
            };
            check_executor_funding(&provider, executor_addr).await?;
            // Last cheap moment to stop before any device is prompted: a
            // request that has already died must not walk the owners through a
            // ceremony whose result would be discarded.
            if let Some(check) = &before_send {
                check()?;
            }
            let needed = sreq.threshold as usize;
            let owners: Vec<&AccountDescriptor> = signer_owners.iter().take(needed).collect();
            let parked = opts.parked.as_ref();
            let is_ledger = |d: &AccountDescriptor| matches!(d, AccountDescriptor::Ledger { .. });
            // Each owner's device is let go as soon as it has signed, so two
            // owners on one Ledger never hold it at once — the parked active
            // account's included, which is closed for the ceremony when
            // another owner is a Ledger too, and reconnected after it. The
            // first owner pays the gas when no Local executor does; it stays
            // open for that unless a later owner is a Ledger too (possibly the
            // same device), in which case it is reconnected after the loop
            // instead.
            let let_go = let_go_of_parked_ledger(&opts, &signer_owners, &owners);
            let keep_first = local_executor_key.is_none()
                && !(owners.first().is_some_and(|d| is_ledger(d))
                    && owners.iter().skip(1).any(|d| is_ledger(d)));
            let sent: Result<crate::safe::tx::ExecSent, SafeExecError> = async {
                let mut sigs = Vec::with_capacity(needed);
                let mut kept_first: Option<KaoSigner> = None;
                for (i, desc) in owners.iter().enumerate() {
                    let (signer, from_parked) = owner_signer(&opts, desc).await?;
                    let signer = if from_parked {
                        signer
                    } else {
                        crate::wallet::ensure_connected(signer, desc)
                            .await
                            .map_err(|(_, e)| e)?
                    };
                    let signed = sign_owner(&signer, &tx, &domain, local_hash, opts.mode).await;
                    if i == 0 && keep_first && !from_parked && signed.is_ok() {
                        kept_first = Some(signer);
                    } else {
                        release_owner_signer(parked, signer, from_parked);
                    }
                    sigs.push(signed?);
                }
                if (sigs.len() as u32) < sreq.threshold {
                    return Err(SafeExecError::Other(
                        "not enough signable owners to meet the Safe threshold".into(),
                    ));
                }
                let packed = assemble_signatures(sigs)?;
                let (executor, executor_parked) = match (local_executor_key, kept_first) {
                    (Some(key), _) => {
                        let s = crate::wallet::signer_from_bytes(&key)
                            .map_err(|e| format!("derive executor: {e}"))?;
                        (KaoSigner::Local(s), false)
                    }
                    (None, Some(first)) => (
                        crate::wallet::ensure_connected(first, &signer_owners[0])
                            .await
                            .map_err(|(_, e)| e)?,
                        false,
                    ),
                    (None, None) => {
                        let first = owners
                            .first()
                            .ok_or_else(|| "no owner signer available to execute".to_string())?;
                        let (signer, from_parked) = owner_signer(&opts, first).await?;
                        if from_parked {
                            (signer, true)
                        } else {
                            let signer = crate::wallet::ensure_connected(signer, first)
                                .await
                                .map_err(|(_, e)| e)?;
                            // The let-go active account, opened afresh to pay:
                            // it goes back into the handoff rather than closing.
                            let returns = let_go
                                .as_ref()
                                .is_some_and(|d| account_address(d) == Some(signer.address()));
                            (signer, returns)
                        }
                    }
                };
                let sent = execute_safe_tx_guarded(
                    &provider,
                    &executor,
                    sreq.safe,
                    chain,
                    tx,
                    packed,
                    before_send.as_ref(),
                )
                .await;
                release_owner_signer(parked, executor, executor_parked);
                sent.map_err(|e| match e {
                    ExecSendError::NotSent(text) => SafeExecError::Other(text),
                    ExecSendError::Unconfirmed {
                        hash,
                        raw,
                        nonce,
                        msg,
                    } => SafeExecError::Unconfirmed(
                        crate::walletconnect::UnconfirmedTx { hash, raw, nonce },
                        msg,
                    ),
                })
            }
            .await;
            if let Some(desc) = &let_go {
                reconnect_parked(&opts, desc).await;
            }
            sent
        }
    }
}

/// The calls a Safe request executes, as the execute-time preflight dry-runs
/// them — recovered from the bytes about to be signed. `DelegateCall` (a
/// Builder batch): the MultiSend blob's sub-calls. `Call` (a WalletConnect
/// transaction): the one call itself.
fn safe_batch_inner_calls(
    sreq: &tx_builder::SafeBatchRequest,
) -> Result<Vec<crate::txbuilder::QueuedCall>, String> {
    let call = |to, value, data| crate::txbuilder::QueuedCall {
        id: 0,
        to,
        value,
        data,
        title: String::new(),
        detail: String::new(),
        signature: None,
        decoded_args: Vec::new(),
    };
    match sreq.input.operation {
        crate::safe::tx::Operation::Call => Ok(vec![call(
            sreq.input.to,
            sreq.input.value,
            sreq.input.data.clone(),
        )]),
        // Decoded against the library it targets, so the preflight runs each
        // sub-call against the account the library would really call.
        crate::safe::tx::Operation::DelegateCall => Ok(crate::txbuilder::multisend::decode_batch(
            sreq.input.to,
            sreq.safe,
            &sreq.input.data,
        )
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|c| call(c.to, c.value, c.data))
        .collect()),
    }
}

/// Dry-run a batch against **current** chain state, immediately before the
/// first device prompt.
///
/// The composer's preflight ran whenever the user last pressed Simulate, which
/// may be many blocks and one coffee ago, and nothing re-ran it on the way to a
/// signature. So the failure that gets caught here is the expensive one: three
/// hardware wallets unlocked and confirmed, and only then does the batch turn
/// out to revert — with the collected signatures living in a local `Vec` that
/// goes out of scope, so there is nothing to retry with either.
///
/// The line drawn on aborting is deliberate. A **Revert** or **Halt** is a
/// prediction about this batch against the state it is actually about to meet,
/// and one the user has not seen: that aborts. A simulator *error* is a gap in
/// what this wallet can model — an unservicable `BLOCKHASH`, a Helios outage —
/// and blocking on it would let an outage stop a legitimate batch, so it is
/// logged and waved through. Same asymmetry `simulate_batch` applies internally
/// to revm's upfront balance check.
///
/// This models the inner calls only; the `execTransaction` wrapper and any
/// transaction guard are not simulated (see `txbuilder::sim::to_steps`), which
/// is why the review names the guard separately.
///
/// Errors in the Builder's words, the revert named in the queue's numbering
/// (`queue_map`); [`preflight_check`] is the typed verdict.
async fn preflight_before_signing(
    network: &Arc<dyn BalanceFetcher>,
    chain: Chain,
    from: Address,
    calls: &[crate::txbuilder::QueuedCall],
    queue_map: tx_builder::QueueMap,
) -> Result<(), String> {
    preflight_check(network, chain, from, calls)
        .await
        .map_err(|e| e.builder_text(queue_map))
}

/// Why [`preflight_check`] refuses a batch before any signature.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PreflightError {
    /// Effective step `step` (0-based, the simulator's numbering) reverts — or
    /// halts — against the chain as it stands.
    Reverts { step: usize, reason: String },
    /// Even the lowest honest gas reading is over the block gas limit: no block
    /// can include it.
    Unmineable { floor: u64, limit: u64 },
}

impl PreflightError {
    /// The Transaction Builder's wording. The revert is named in the *queue's*
    /// numbering, not the simulator's: the two differ whenever flash approval
    /// wrapped the batch, whose prepended resets shift every position — a bare
    /// `step + 1` pointed at a call the user cannot see, inspect or remove.
    fn builder_text(&self, queue_map: tx_builder::QueueMap) -> String {
        match self {
            Self::Reverts { step, reason } => format!(
                "This batch reverts against the chain as it stands right now, at {}: \
                 {reason}. Nothing has been signed. Go back and re-simulate — the state it was \
                 composed against has moved.",
                tx_builder::describe_effective_step(*step, queue_map),
            ),
            Self::Unmineable { floor, limit } => format!(
                "This batch needs at least {floor} gas, and the block gas limit on this chain \
                 is {limit} — no block can include it, and the real figure is higher still. \
                 Nothing has been signed. Split it into smaller batches."
            ),
        }
    }
}

/// The verdict behind [`preflight_before_signing`]: `Ok` when the batch
/// succeeds against current state — or when the simulator couldn't say.
async fn preflight_check(
    network: &Arc<dyn BalanceFetcher>,
    chain: Chain,
    from: Address,
    calls: &[crate::txbuilder::QueuedCall],
) -> Result<(), PreflightError> {
    use crate::wallet::sim::BatchOutcome;
    if calls.is_empty() {
        return Ok(());
    }
    let steps = crate::txbuilder::sim::to_steps(calls);
    let result =
        match crate::txbuilder::sim::simulate_batch(network.clone(), chain, from, steps).await {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "tx-builder: execute-time preflight couldn't run — continuing");
                return Ok(());
            }
        };
    match result.outcome {
        BatchOutcome::Revert { step, reason } | BatchOutcome::Halt { step, reason } => {
            warn!(step, reason = %reason, "tx-builder: execute-time preflight failed — aborting before any signature");
            Err(PreflightError::Reverts { step, reason })
        }
        BatchOutcome::Error(reason) => {
            warn!(reason = %reason, "tx-builder: execute-time preflight couldn't run — continuing");
            Ok(())
        }
        // A run that succeeded but cannot be *mined*. The composer's own
        // `TooMuchGas` warning is advisory and stays that way — it compares the
        // raw metered sum, which over-counts, so it can only say "this looks
        // too big". `unmineable` compares the floor instead: if even the
        // lowest honest reading is over the block limit, no builder can pack
        // this transaction, and that is categorical rather than a judgement.
        //
        // Worth catching *here* specifically because nothing upstream stops
        // it. The compose-time verdict may not exist at all (Review does not
        // require a simulation, and any queue edit clears one), may have been
        // taken against state the batch will not meet, and never blocks even
        // when it is present and right. Downstream, the only real gas check is
        // the `estimate_gas` inside the broadcast helpers — which on the Safe
        // path runs after every owner has been prompted, and on the 7702 path
        // after the delegation authorization is signed. That authorization is
        // the one signature here whose effect outlives the transaction
        // carrying it, so burning it on a batch that was never mineable is the
        // expensive failure this whole function exists to prevent.
        BatchOutcome::Success => match result.unmineable(calls.len()) {
            Some((floor, limit)) => {
                warn!(
                    floor,
                    limit, "tx-builder: batch cannot be mined — aborting before any signature"
                );
                Err(PreflightError::Unmineable { floor, limit })
            }
            None => Ok(()),
        },
        BatchOutcome::Unavailable => Ok(()),
    }
}

/// Refuse a Safe batch whose owner set or threshold moved since the review.
///
/// Two things are checked against a live `getOwners()` / `getThreshold()`,
/// both before the first device prompt:
///
/// 1. The threshold the review promised to meet is still the threshold. Any
///    change aborts, including a *lower* one — the review said "2-of-3", and
///    that statement is part of what the user approved.
/// 2. Every key about to be asked for a signature is still an owner.
///
/// "Enough keys to meet the threshold" is deliberately not re-checked here:
/// `dispatch_txbuilder` already truncates `signer_owners` to exactly
/// `threshold` entries and refuses below it, and the signature loop re-checks
/// the count it actually collected.
///
/// The reviewed `(nonce, safeTxHash)` pin says nothing about any of this — the
/// owner set is not part of the signed payload — so it has to be read.
///
/// Takes the Safe's `(chain, safe, threshold)` rather than a batch request so
/// every Safe ceremony that signs against a reviewed threshold can run it —
/// a Transaction Builder batch, a WalletConnect transaction or message.
async fn check_safe_owner_drift(
    network: &dyn BalanceFetcher,
    chain: Chain,
    safe: Address,
    threshold: u32,
    signer_owners: &[AccountDescriptor],
) -> Result<(), String> {
    let (owners, live_threshold) = crate::safe::read_owner_set(network, chain, safe).await?;
    if live_threshold != threshold {
        return Err(format!(
            "This Safe's threshold changed since you reviewed ({threshold} → {live_threshold}) \
             — go back and review again",
        ));
    }
    let owner_set: std::collections::HashSet<Address> = owners.into_iter().collect();
    if let Some(gone) = signer_owners
        .iter()
        .filter_map(crate::wallet::account_address)
        .find(|a| !owner_set.contains(a))
    {
        warn!(key = %gone, safe = %safe, "tx-builder: signing key is no longer a Safe owner");
        return Err(format!(
            "{} is no longer an owner of this Safe — go back and review again",
            short_address(gone),
        ));
    }
    Ok(())
}

/// Broadcast a plain-EOA batch (one call as a normal tx, or N calls atomically
/// via EIP-7702). Parks/reclaims the active signer like the Send flow.
fn spawn_txbuilder_eoa_send(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    desc: AccountDescriptor,
    ereq: tx_builder::EoaBatchRequest,
) -> Task<Message> {
    let inner = handoff.clone();
    Task::perform(
        async move {
            // Built-in chains resolve the shared verified-path provider; a custom
            // network builds a raw provider from its configured RPC.
            let provider = match provider_for(&network, ereq.net).await {
                Some(p) => p,
                None => return Err::<TxHash, String>("no execution RPCs configured".into()),
            };
            // Ahead of `take_live_signer`, so a batch that can no longer work is
            // refused before the hardware wallet is even woken — and well ahead
            // of the EIP-7702 authorization, the one signature here whose effect
            // outlives the transaction that carries it. Custom networks have no
            // verified state to simulate against and are skipped, matching the
            // `Preflight::Unsupported` the review shows for them.
            if let Some(chain) = ereq.net.builtin()
                && !ereq.is_revoke()
            {
                preflight_before_signing(&network, chain, ereq.from, &ereq.calls, ereq.queue_map)
                    .await?;
            }
            // Not gated on the chain being built-in: a balance and a fee
            // estimate come off the provider, not off verified state, so a
            // custom network gets the same protection.
            check_gas_funding(&provider, &ereq).await?;
            let signer = match take_live_signer(&inner, &desc).await {
                Ok(s) => s,
                Err(e) => return Err(e),
            };
            let result = send_eoa_batch(&provider, &signer, &ereq).await;
            if let Ok(mut g) = inner.lock() {
                *g = Some(signer);
            }
            result
        },
        move |result| Message::Signed {
            tag: SignTag::TxBuilderEoa,
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// Refuse a Safe execution whose gas payer provably cannot pay for it, before
/// the first owner is prompted.
///
/// The Safe-side counterpart to [`check_gas_funding`], and bounded from below
/// for the same reason: `execTransaction`'s real cost can't be estimated until
/// the owner signatures exist, and collecting those is precisely what this runs
/// ahead of. The floor is the intrinsic 21 000 gas, which no transaction comes
/// in under — so it cannot false-positive, and it catches the case that
/// actually turns up, which is an executor holding nothing at all.
///
/// The value the batch moves is *not* part of the floor here: that leaves the
/// Safe, not the executor. This account pays gas only.
async fn check_executor_funding(
    provider: &alloy::providers::RootProvider<alloy::network::Ethereum>,
    executor: Address,
) -> Result<(), String> {
    use alloy::providers::Provider;
    const INTRINSIC_GAS: u64 = 21_000;
    let Ok(fees) = provider.estimate_eip1559_fees().await else {
        // A fee oracle that won't answer is not evidence the account is broke.
        return Ok(());
    };
    let Ok(balance) = provider.get_balance(executor).await else {
        return Ok(());
    };
    let floor = U256::from(INTRINSIC_GAS).saturating_mul(U256::from(fees.max_fee_per_gas));
    if balance < floor {
        return Err(format!(
            "{} is the account that would pay the gas for this execution, and it holds {} ETH — \
             not even the minimum {} ETH this transaction needs. Fund it, then try again. Nothing \
             has been signed.",
            short_address(executor),
            crate::portfolio::format_token_balance(balance, 18).0,
            crate::portfolio::format_token_balance(floor, 18).0,
        ));
    }
    Ok(())
}

/// Refuse an EOA batch the account provably cannot pay for, before the first
/// device prompt.
///
/// Bounded from below on purpose: the floor is the intrinsic 21 000 gas plus
/// the ETH the calls themselves move, which no transaction can come in under.
/// A real `estimate_gas` would be tighter, but on the 7702 path it can't run
/// honestly until the authorization is signed — `executeBatch` into an account
/// that has no code yet is a call to a code-less address, which succeeds while
/// executing nothing — and signing that authorization is precisely what this is
/// meant to happen before. So: no false positives, and it catches the case that
/// actually turns up, which is an account holding no ETH at all.
async fn check_gas_funding(
    provider: &alloy::providers::RootProvider<alloy::network::Ethereum>,
    req: &tx_builder::EoaBatchRequest,
) -> Result<(), String> {
    use alloy::providers::Provider;
    const INTRINSIC_GAS: u64 = 21_000;
    let fees = match provider.estimate_eip1559_fees().await {
        Ok(f) => f,
        // A fee oracle that won't answer is not evidence the account is broke.
        Err(e) => {
            warn!(error = %crate::net::redact_urls(&e.to_string()), "tx-builder: fee estimate unavailable for the funding check");
            return Ok(());
        }
    };
    let balance = match provider.get_balance(req.from).await {
        Ok(b) => b,
        Err(e) => {
            warn!(error = %crate::net::redact_urls(&e.to_string()), "tx-builder: balance read unavailable for the funding check");
            return Ok(());
        }
    };
    let moved: U256 = req
        .calls
        .iter()
        .fold(U256::ZERO, |acc, c| acc.saturating_add(c.value));
    let gas_floor = if req.is_revoke() {
        crate::txbuilder::eip7702::REVOKE_GAS_LIMIT
    } else {
        INTRINSIC_GAS
    };
    let floor = moved
        .saturating_add(U256::from(gas_floor).saturating_mul(U256::from(fees.max_fee_per_gas)));
    if balance < floor {
        return Err(format!(
            "{} holds {} ETH, and this transaction needs at least {} ETH to cover the value it \
             moves plus the minimum gas — the real cost will be higher. Nothing has been signed.",
            short_address(req.from),
            crate::portfolio::format_token_balance(balance, 18).0,
            crate::portfolio::format_token_balance(floor, 18).0,
        ));
    }
    Ok(())
}

/// Broadcast a plain-EOA batch. A single call goes out as an ordinary
/// EIP-1559 transaction; N calls are wrapped as
/// `Simple7702Account.executeBatch` and run atomically via EIP-7702.
///
/// The delegation decision is made here from the account's **live** on-chain
/// code (authoritative at signing time):
/// - already delegated to the EF `Simple7702Account` → a plain EIP-1559 call
///   to the delegated `executeBatch` (one signature);
/// - otherwise → a `TxEip7702` carrying a fresh authorization
///   (`nonce+1`, self-sponsored) that the account signs first, then the outer
///   tx (two signatures — two device prompts on hardware).
///
/// The `from == signer` wall (recovered signer must equal the reviewed sender)
/// is enforced before broadcast, mirroring `sign::broadcast`.
async fn send_eoa_batch(
    provider: &alloy::providers::RootProvider<alloy::network::Ethereum>,
    signer: &KaoSigner,
    req: &tx_builder::EoaBatchRequest,
) -> Result<TxHash, String> {
    use crate::txbuilder::eip7702;
    use alloy::consensus::{SignableTransaction, TxEip1559, TxEip7702, TxEnvelope};
    use alloy::eips::eip2718::Encodable2718;
    use alloy::primitives::TxKind;
    use alloy::providers::Provider;
    use alloy::rpc::types::{TransactionInput, TransactionRequest};

    let chain_id = req.net.chain_id();
    let from = signer.address();
    // Wall: the live signer must be the account the review showed as sender.
    // A mismatch (wrong key handed to this task) is refused before signing.
    if from != req.from {
        warn!(reviewed = %req.from, signer = %from, "tx-builder: EOA signer != reviewed from");
        return Err("signer does not match the reviewed sender — refusing to broadcast".into());
    }

    let nonce = provider
        .get_transaction_count(from)
        .pending()
        .await
        .map_err(|e| {
            format!(
                "get_transaction_count: {}",
                crate::net::redact_urls(&e.to_string())
            )
        })?;

    // Resolve the outer call + whether a fresh delegation authorization is
    // needed. Only a multi-call batch delegates; a single call keeps its
    // original target/value/data.
    let mut signed_auth: Option<alloy::eips::eip7702::SignedAuthorization> = None;
    let (to, value, data) = if req.is_revoke() || req.calls.len() > 1 {
        // The delegation decision was made and shown at review time. Do not
        // make it again — re-read the account's code and check the answer
        // against the pin, then act on the *reviewed* decision.
        let pinned = req
            .prepared
            .ok_or_else(|| "batch not prepared — refusing to delegate".to_string())?;
        let code = provider
            .get_code_at(from)
            .await
            .map_err(|e| format!("get_code: {}", crate::net::redact_urls(&e.to_string())))?;
        let live_delegate = eip7702::delegated_to(&code);
        // Compared as the three-way value it is, not as "is it the EF account".
        // That boolean answered `false` for an undelegated account and `false`
        // for one running someone else's smart-account implementation, so every
        // transition between those two — none → foreign, foreign → other
        // foreign, foreign → revoked — walked straight through the one gate
        // whose job is to notice the ground moved, and the review's account of
        // what this signature displaces stopped being true.
        if live_delegate != pinned.incumbent {
            // Every direction aborts. Signing an authorization the review said
            // would not be signed is the worst one — its effect outlives this
            // transaction — but a silent no-op batch and a displacement the
            // user was never shown are both wrong too, so none of them gets to
            // pick a side on the user's behalf.
            warn!(
                reviewed = ?pinned.incumbent,
                live = ?live_delegate,
                "tx-builder: 7702 delegation state changed between review and send"
            );
            return Err(
                "This account's EIP-7702 delegation changed since you reviewed this batch — go \
                 back and review again"
                    .to_string(),
            );
        }
        debug_assert_eq!(
            live_delegate == Some(pinned.delegate),
            pinned.already_active,
            "the pinned incumbent decides `already_active`; they cannot disagree",
        );
        if !pinned.already_active {
            // Self-sponsored: the outer tx consumes `nonce`, so the
            // authorization commits to `nonce + 1`. Signed first (device
            // prompt #1 on hardware, where it clear-signs the delegate).
            // `sign_authorization` verifies the recovered authority is `from`.
            //
            // The review showed an ERC-8213 digest over the nonce prepare
            // resolved. If the account has since sent a transaction, the
            // authorization signed here would commit to a different nonce than
            // the digest the user checked — a different signature from the one
            // reviewed, over the delegation that outlives this transaction.
            if let Some(reviewed) = pinned.auth_nonce
                && reviewed != nonce + 1
            {
                warn!(
                    reviewed,
                    live = nonce + 1,
                    "tx-builder: 7702 authorization nonce moved between review and send"
                );
                return Err(
                    "This account's nonce moved since you reviewed the delegation — the \
                     authorization would no longer match the digest you checked. Go back and \
                     review again."
                        .to_string(),
                );
            }
            let auth = if pinned.delegate.is_zero() {
                eip7702::build_revocation(chain_id, nonce + 1)
            } else {
                eip7702::build_authorization(chain_id, nonce + 1)
            };
            let s = signer
                .sign_authorization(&auth)
                .await
                .map_err(|e| crate::wallet::friendly_signer_error(&e))?;
            signed_auth = Some(s);
        }
        // No separate "is there code?" check: reaching here with
        // `already_active` means `live_delegate == Some(pinned.delegate)`,
        // which `delegated_to` can only return for a non-empty delegation
        // designator. The disagreement abort above is what actually stops an
        // `executeBatch` into a code-less account — and that failure is worth
        // stopping precisely because it doesn't revert: a call to an address
        // with no code succeeds having executed nothing.
        // Self-call into the (to-be-)delegated account, or — for a revocation —
        // an empty self-call that executes after the authorization has already
        // cleared the code.
        if req.is_revoke() {
            if !pinned.delegate.is_zero() {
                return Err(
                    "reviewed revocation does not target the zero address — refusing to sign"
                        .into(),
                );
            }
            if pinned.already_active {
                return Err("this revocation would sign nothing — go back and review again".into());
            }
            (from, U256::ZERO, Bytes::new())
        } else {
            (from, U256::ZERO, eip7702::encode_execute_batch(&req.calls))
        }
    } else {
        let c = req.calls.first().ok_or_else(|| "empty batch".to_string())?;
        (c.to, c.value, c.data.clone())
    };

    let gas_limit = if req.is_revoke() {
        // `estimate_gas` sees the post-authorization empty account and the
        // EIP-3529 refund cap; the constant is the budget that survives both.
        eip7702::REVOKE_GAS_LIMIT
    } else {
        let mut est = TransactionRequest::default()
            .from(from)
            .to(to)
            .value(value)
            .input(TransactionInput::new(data.clone()));
        if let Some(a) = &signed_auth {
            est.authorization_list = Some(vec![a.clone()]);
        }
        provider
            .estimate_gas(est)
            .await
            .map_err(|e| format!("estimate_gas: {}", crate::net::redact_urls(&e.to_string())))?
    };
    let fees = provider.estimate_eip1559_fees().await.map_err(|e| {
        format!(
            "estimate_eip1559_fees: {}",
            crate::net::redact_urls(&e.to_string())
        )
    })?;

    // Build + sign the outer tx (device prompt #2 on hardware), asserting the
    // recovered signer equals `from` before the envelope leaves the wallet.
    let raw = if let Some(auth) = signed_auth {
        let mut tx = TxEip7702 {
            chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas: fees.max_fee_per_gas,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
            to,
            value,
            access_list: Default::default(),
            authorization_list: vec![auth],
            input: data,
        };
        let sighash = tx.signature_hash();
        let sig = signer
            .sign_tx(&mut tx)
            .await
            .map_err(|e| crate::wallet::friendly_signer_error(&e))?;
        assert_eoa_from_equals_signer(&sig, sighash, from)?;
        TxEnvelope::from(tx.into_signed(sig)).encoded_2718()
    } else {
        let mut tx = TxEip1559 {
            chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas: fees.max_fee_per_gas,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
            to: TxKind::Call(to),
            value,
            access_list: Default::default(),
            input: data,
        };
        let sighash = tx.signature_hash();
        let sig = signer
            .sign_tx(&mut tx)
            .await
            .map_err(|e| crate::wallet::friendly_signer_error(&e))?;
        assert_eoa_from_equals_signer(&sig, sighash, from)?;
        TxEnvelope::from(tx.into_signed(sig)).encoded_2718()
    };

    let pending = provider.send_raw_transaction(&raw).await.map_err(|e| {
        format!(
            "broadcast failed: {}",
            crate::net::redact_urls(&e.to_string())
        )
    })?;
    Ok(*pending.tx_hash())
}

/// The `from == signer` wall for the EOA batch path: the address recovered
/// from the signature over `sighash` must equal the reviewed sender. Mirrors
/// `sign::broadcast::assert_from_equals_signer` (private to that module).
fn assert_eoa_from_equals_signer(
    sig: &alloy::primitives::Signature,
    sighash: B256,
    from: Address,
) -> Result<(), String> {
    let recovered = sig
        .recover_address_from_prehash(&sighash)
        .map_err(|e| format!("could not recover signer from signature: {e}"))?;
    if recovered != from {
        warn!(expected = %from, recovered = %recovered, "tx-builder: signer != reviewed from");
        return Err("signer does not match the reviewed sender — refusing to broadcast".into());
    }
    Ok(())
}

/// Take the parked signer out of `handoff` and make sure its hardware device is
/// still reachable before signing — reconnecting a dropped Ledger/Trezor from
/// `desc`. The shared front half of every EOA signing task.
///
/// On any failure (no signer, or a reconnect that didn't take) it restores a
/// usable signer to the handoff so the result handler's reclaim still finds it,
/// then returns the error — the task aborts before touching the key.
async fn take_live_signer(
    handoff: &SignerHandoff,
    desc: &AccountDescriptor,
) -> Result<KaoSigner, String> {
    let signer = handoff
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .ok_or_else(|| "signer not available".to_string())?;
    match ensure_connected(signer, desc).await {
        Ok(live) => Ok(live),
        Err((orig, msg)) => {
            if let Ok(mut g) = handoff.lock() {
                *g = Some(orig);
            }
            Err(msg)
        }
    }
}

/// Build a snapshot of locally-known address → name mappings for the
/// clear-signing `DataProvider`. Merges own accounts, Safes, and
/// contacts so `resolve_local_name` can label addresses without
/// network calls.
///
/// Free function to avoid borrowing the whole `WalletScreen` — the
/// call site has `&mut self.modal` live, so a `&self` method won't fly.
fn build_local_names(
    accounts: &[AccountDescriptor],
    safes: &[SafeDescriptor],
    contacts: &Arc<RwLock<ContactsBook>>,
) -> std::collections::HashMap<Address, String> {
    let mut map = std::collections::HashMap::new();
    // Own accounts.
    for (i, acct) in accounts.iter().enumerate() {
        if let Some(addr) = account_address(acct) {
            map.insert(addr, acct.display_name(i));
        }
    }
    // Safes.
    for (i, safe) in safes.iter().enumerate() {
        map.insert(Address::from(safe.address), safe.display_name(i));
    }
    // Contacts (highest priority — overwrite if an address is both an
    // own account/safe and a contact).
    if let Ok(book) = contacts.read() {
        for c in book.iter() {
            map.insert(c.address(), c.name.clone());
        }
    }
    map
}

// ── Sign-review prepare helpers ───────────────────────────────────────────────

/// Everything the coordinator knows at review-open time for an EOA send —
/// recipient display metadata, token figures, and the plan. The async prepare
/// fills the quote (gas / fees / nonce / sim), the decoded call, and the
/// insufficient-ETH flag to produce the final [`send::SendReview`].
struct SendReviewSeed {
    recipient: Address,
    recipient_name: Option<String>,
    recipient_in_book: bool,
    recipient_kao: String,
    recipient_chip: Option<&'static str>,
    amount: String,
    token_symbol: String,
    token_contract: Option<Address>,
    token_decimals: u8,
    token_balance_before: f64,
    usd_price: f64,
    eth_usd_price: f64,
    eth_balance_wei: Option<alloy::primitives::U256>,
    plan: SendPlan,
}

/// Prepare an EOA send review off-thread: quote (gas / 1559 fees / nonce / revm
/// sim) + clear-signing decode, then assemble the reviewable [`send::SendReview`]
/// — the quote inside drives the broadcast, so reviewed == signed. Lands via
/// `SignReviewPrepared`, exactly like the CoW / Names / Pool prepares.
fn spawn_send_prepare(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    seed: SendReviewSeed,
    local_names: std::collections::HashMap<Address, String>,
) -> Task<Message> {
    Task::perform(
        async move {
            let chain = seed.plan.chain;
            let provider = match provider_for(&network, chain).await {
                Some(p) => p,
                None => {
                    warn!(
                        chain_id = chain.chain_id(),
                        "send prepare: no execution RPC configured"
                    );
                    return (
                        seq,
                        Err::<Vec<sign_review::SignStep>, String>(
                            "no execution RPCs configured".to_string(),
                        ),
                    );
                }
            };
            let quote = match crate::wallet::tx::build_quote(&provider, network.clone(), &seed.plan)
                .await
            {
                Ok(q) => q,
                Err(e) => return (seq, Err(e)),
            };
            let (to, value, calldata) = seed.plan.tx_target();
            let decoded = match chain.builtin() {
                Some(c) => {
                    crate::decode::clear_sign::decode_transaction(
                        network.as_ref(),
                        c,
                        seed.plan.from,
                        to,
                        calldata,
                        value,
                        local_names,
                    )
                    .await
                }
                None => crate::decode::clear_sign::DecodeResult::Empty,
            };
            // Insufficient-ETH: a native send needs amount + gas; an ERC-20 send
            // just the gas. Mirrors the old inline review's guard.
            let needed = if seed.token_contract.is_none() {
                crate::wallet::tx::parse_amount_units(&seed.amount, seed.token_decimals)
                    .ok()
                    .map(|amt| amt.saturating_add(quote.eth_cost_wei))
            } else {
                Some(quote.eth_cost_wei)
            };
            let has_insufficient_eth = matches!(
                (seed.eth_balance_wei, needed),
                (Some(bal), Some(need)) if need > bal
            );
            // ERC-8213 Calldata Digest of the exact bytes being signed — `None`
            // for a native transfer (empty calldata, no digest per the standard).
            let (_, _, calldata) = quote.plan.tx_target();
            let calldata_digest =
                (!calldata.is_empty()).then(|| crate::sign::digest::calldata_digest(&calldata));
            let review = send::SendReview {
                chain,
                recipient: seed.recipient,
                recipient_name: seed.recipient_name,
                recipient_in_book: seed.recipient_in_book,
                recipient_kao: seed.recipient_kao,
                recipient_chip: seed.recipient_chip,
                amount: seed.amount,
                token_symbol: seed.token_symbol,
                token_contract: seed.token_contract,
                token_balance_before: seed.token_balance_before,
                usd_price: seed.usd_price,
                eth_usd_price: seed.eth_usd_price,
                has_insufficient_eth,
                quote,
                decoded: Box::new(decoded),
                calldata_digest,
            };
            (seq, Ok(vec![sign_review::SignStep::Send(review)]))
        },
        |(seq, steps)| Message::SignReviewPrepared { seq, steps },
    )
}

/// How often a submitted operation's receipt is asked for. A keyless bundler
/// allows few requests a minute, so this is deliberately unhurried.
const USER_OP_POLL_INTERVAL: Duration = Duration::from_secs(4);
/// How long the review waits for a block before saying it may still land.
const USER_OP_WAIT: Duration = Duration::from_secs(180);

/// Prepare a security-key account's operation making `calls` and build its
/// review step. The legs are decoded from the prepared operation's `callData`,
/// not from `calls`, so the card can't show a call the hash doesn't commit to.
fn spawn_user_op_prepare(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    desc: AccountDescriptor,
    net: crate::chain::NetworkId,
    from: Address,
    calls: Vec<crate::aa::erc7579::Call>,
    local_names: std::collections::HashMap<Address, String>,
) -> Task<Message> {
    Task::perform(
        async move {
            let steps = async {
                let account = crate::wallet::security_key_account_of(&desc)
                    .ok_or("the active account is not a security-key account")?
                    .map_err(|e| e.to_string())?;
                if account.address() != from {
                    return Err("this was drafted for a different account".to_string());
                }
                let chain_id = net.chain_id();
                if !crate::aa::send::supports_chain(chain_id) {
                    return Err(format!(
                        "security-key accounts can't send on {} yet",
                        net.display_name()
                    ));
                }
                let settings = crate::settings::bundler();
                let url = settings.endpoint(chain_id).map_err(|e| e.to_string())?;
                let bundler =
                    crate::aa::bundler::Bundler::new(url, account.entry_point(), chain_id);
                let provider = provider_for(&network, net)
                    .await
                    .ok_or("no execution RPCs configured")?;
                let prepared =
                    crate::aa::send::prepare(&provider, &bundler, account.as_ref(), &calls)
                        .await
                        .map_err(|e| e.to_string())?;

                let shown = crate::aa::erc7579::decode_execute(&prepared.op.call_data)
                    .map_err(|e| e.to_string())?;
                let total = shown.len();
                let mut legs = Vec::with_capacity(total);
                for (i, call) in shown.into_iter().enumerate() {
                    let decoded = decode_leg(
                        network.as_ref(),
                        net,
                        prepared.op.sender,
                        call.to,
                        call.data.clone(),
                        call.value,
                        &local_names,
                    )
                    .await;
                    legs.push(sign_review::ReviewLeg {
                        title: if total == 1 {
                            "Call".to_string()
                        } else {
                            format!("Call {} of {total}", i + 1)
                        },
                        to: call.to,
                        value: call.value,
                        net,
                        self_admin: self_admin_warning(
                            prepared.op.sender,
                            false,
                            call.to,
                            &call.data,
                        ),
                        calldata: call.data,
                        decoded: Box::new(decoded),
                        sub_legs: Vec::new(),
                    });
                }
                Ok(vec![sign_review::SignStep::UserOp(Box::new(
                    sign_review::UserOpReview {
                        account: prepared.op.sender,
                        implementation: account.implementation(),
                        net,
                        calls: legs,
                        prepared,
                        bundler: settings.provider.label(),
                    },
                ))])
            }
            .await;
            (seq, steps)
        },
        |(seq, steps)| Message::SignReviewPrepared { seq, steps },
    )
}

/// Display metadata the coordinator knows at review-open time for a Safe send —
/// the async prepare adds the pinned `(nonce, safeTxHash)` and the inner sim.
struct SafeReviewSeed {
    amount_str: String,
    symbol: String,
    token_contract: Option<Address>,
    recipient_name: Option<String>,
    recipient_in_book: bool,
    owner_count: usize,
    signing_addresses: Vec<Address>,
}

/// Prepare a Safe send review off-thread: build the SafeTx at the live nonce and
/// run the on-chain hash cross-checks (domain separator + `getTransactionHash`),
/// then run the inner-transfer revm sim (advisory, with one verified-retry), and
/// assemble the reviewable [`send::SafeSendReview`]. A hash-prepare failure fails
/// the whole review (surfaced on the overlay); the sim degrades to
/// `unavailable()`. Lands via `SignReviewPrepared` — the Safe analogue of
/// `spawn_send_prepare`.
fn spawn_safe_send_prepare(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    req: SafeSendRequest,
    seed: SafeReviewSeed,
) -> Task<Message> {
    use crate::safe::tx::{
        build_safe_tx_with_nonce, current_safe_nonce, ensure_signable_version, safe_domain,
        safe_tx_hash, verify_safe_tx_before_signing,
    };
    let chain = req.chain;
    Task::perform(
        async move {
            // Pinned hash — the critical part; any failure aborts the review.
            let hash_res: Result<(u64, B256), String> = async {
                if let Some(reason) = req.trust.signing_block_reason() {
                    return Err(reason.to_string());
                }
                ensure_signable_version(&req.version)?;
                let nonce = current_safe_nonce(network.as_ref(), req.safe_address, chain).await?;
                let tx = build_safe_tx_with_nonce(req.safe_tx_input(), nonce);
                let domain = safe_domain(req.safe_address, chain);
                let local = safe_tx_hash(&tx, &domain);
                verify_safe_tx_before_signing(
                    network.as_ref(),
                    &tx,
                    req.safe_address,
                    chain,
                    local,
                )
                .await?;
                Ok((nonce, local))
            }
            .await;
            let (nonce, hash) = match hash_res {
                Ok(v) => v,
                Err(e) => {
                    return (seq, Err::<Vec<sign_review::SignStep>, String>(e));
                }
            };

            // Advisory inner sim (nonce 0 — only reads to/value/data). One
            // attempt, no verified-retry: the sim is display-only (it degrades to
            // `unavailable()` and never gates signing), so it must not block the
            // review — an earlier verified-retry slept `FALLBACK_COOLDOWN + 1s`
            // (~11s) whenever the first run landed on unverified fallback state,
            // stranding the overlay on "Preparing…". The pinned safeTxHash above
            // is the artifact the review actually needs; it's already ready here.
            let sim = {
                let tx = build_safe_tx_with_nonce(req.safe_tx_input(), 0);
                crate::safe::sim::simulate_safe_inner(network.clone(), req.safe_address, &tx, chain)
                    .await
                    .unwrap_or_else(|_| SimulationResult::unavailable())
            };

            // Re-derive the reviewed amount from a Helios-verified `decimals()`
            // read rather than the untrusted indexer decimals that scaled it
            // (finding #16). For an ERC-20 send this makes a lying/stale indexer
            // visible: an honest one yields the same figure, a dishonest one the
            // true on-chain figure, and an unverifiable read tags the amount and
            // softens the action. Native sends carry no ERC-20 decimals risk.
            let verified_meta = match seed.token_contract {
                Some(contract) => {
                    crate::decode::render::read_token_meta(network.as_ref(), chain, contract).await
                }
                None => None,
            };
            let (amount_str, symbol, amount_verified) = send::resolve_safe_amount_display(
                req.amount_units,
                &req.token,
                verified_meta,
                seed.amount_str,
                seed.symbol,
            );

            // ERC-8213 digests for the fingerprints section: the `SafeTx` EIP-712
            // signature (its `.digest` == the pinned `hash`) plus the inner call's
            // Calldata Digest (`None` for a native transfer, empty inner calldata).
            let eip712 = crate::sign::digest::Eip712Digests::of(
                &build_safe_tx_with_nonce(req.safe_tx_input(), nonce),
                &safe_domain(req.safe_address, chain),
            );
            let inner_data = req.safe_tx_input().data;
            let inner_calldata_digest =
                (!inner_data.is_empty()).then(|| crate::sign::digest::calldata_digest(&inner_data));
            let review = send::SafeSendReview {
                chain,
                amount_str,
                symbol,
                amount_verified,
                token_contract: seed.token_contract,
                recipient: req.recipient,
                recipient_name: seed.recipient_name,
                recipient_in_book: seed.recipient_in_book,
                nonce,
                safe_tx_hash: hash,
                eip712,
                inner_calldata_digest,
                threshold: req.threshold,
                owner_count: seed.owner_count,
                signing_addresses: seed.signing_addresses,
                sim,
            };
            (seq, Ok(vec![sign_review::SignStep::SafeSend(review)]))
        },
        |(seq, steps)| Message::SignReviewPrepared { seq, steps },
    )
}

/// Title / subtitle / trailing-note for a name-write review card.
fn name_review_labels(sign: &sign_review::NameSign) -> (String, Option<String>, Option<String>) {
    // A hardware wallet can't decode registrar calldata, so the in-app decode
    // below is the *only* place the user can read what they're authorizing before
    // approving the device's blind-sign prompt — call that out everywhere.
    let blind = Some(
        "Verify these details here — a hardware wallet can't decode this call and will ask you to \
         blind-sign the hash."
            .to_string(),
    );
    match sign {
        sign_review::NameSign::Commit(plan) => (
            format!("Register {}{} — commit", plan.label, plan.namespace.tld()),
            Some("Step 1 of 2 · front-run-proof commitment".to_string()),
            Some(
                "The commitment is a blinded hash — it reveals nothing on-chain and sends no ETH. \
                 The fee is paid at step 2."
                    .to_string(),
            ),
        ),
        sign_review::NameSign::Register(plan) => (
            format!("Register {}{} — reveal", plan.label, plan.namespace.tld()),
            Some("Step 2 of 2 · pays the registration fee".to_string()),
            blind,
        ),
        sign_review::NameSign::RegisterXns { namespace, label } => {
            (format!("Register {label}@{namespace}"), None, blind)
        }
        sign_review::NameSign::Renew {
            namespace,
            label,
            years,
        } => (
            format!("Renew {}{}", label, namespace.tld()),
            Some(format!(
                "+{years} year{}",
                if *years == 1 { "" } else { "s" }
            )),
            blind,
        ),
        sign_review::NameSign::SetRecipient {
            namespace, label, ..
        } => (
            format!("Set recipient for {}{}", label, namespace.tld()),
            Some("Points the name at a resolution address".to_string()),
            blind,
        ),
    }
}

/// Build the CoW order-review panel from the draft + quote the user is about to
/// authorize. Mirrors [`crate::cow::order::build_sell_order`] exactly (full sell =
/// quote sell + fee; min received = slippage-reduced buy), so the review matches
/// the EIP-712 message that gets signed.
fn build_order_review(
    draft: &SwapDraft,
    quote: &crate::cow::api::QuoteResponse,
    receiver: Address,
) -> sign_review::OrderReview {
    let q = &quote.quote;
    let full_sell = q.sell_amount.saturating_add(q.fee_amount);
    let min_raw = crate::cow::order::apply_slippage(q.buy_amount, draft.slippage_bps);
    let (sell_amount, _) = crate::portfolio::format_token_balance(full_sell, draft.sell_decimals);
    let (buy_amount, _) = crate::portfolio::format_token_balance(q.buy_amount, draft.buy_decimals);
    let (min_received, _) = crate::portfolio::format_token_balance(min_raw, draft.buy_decimals);
    // `format_token_balance` pads to a fixed dp count ("0.005" → "0.005000");
    // trim the padding so the title and the order rows read cleanly.
    let sell_amount = trim_trailing_decimal_zeros(&sell_amount);
    let buy_amount = trim_trailing_decimal_zeros(&buy_amount);
    let min_received = trim_trailing_decimal_zeros(&min_received);
    // ERC-8213 EIP-712 digests of the order the wallet actually signs. Rebuild the
    // exact GPv2 `Order` the sign path builds (`build_sell_order` with full sell =
    // quote sell + fee, and the deterministic market appData for this slippage),
    // so the reviewed Digest/Domain/Message match the signature byte-for-byte.
    let (_, app_data_hash) = crate::cow::market_app_data(draft.slippage_bps);
    let order = crate::cow::order::build_sell_order(
        draft.sell_token,
        draft.buy_token,
        receiver,
        full_sell,
        q.buy_amount,
        q.valid_to,
        draft.slippage_bps,
        app_data_hash,
    );
    let eip712 =
        crate::sign::digest::Eip712Digests::of(&order, &crate::cow::order::cow_domain(draft.chain));
    sign_review::OrderReview {
        chain: draft.chain,
        sell_amount,
        sell_symbol: draft.sell_symbol.clone(),
        buy_amount,
        buy_symbol: draft.buy_symbol.clone(),
        min_received,
        receiver,
        valid_to: q.valid_to,
        slippage_bps: draft.slippage_bps,
        settlement: crate::cow::SETTLEMENT,
        native: draft.is_native,
        eip712,
    }
}

/// A tracked order as the signed-message history records the order a cancellation cancels.
fn cow_order_record(o: &TrackedOrder) -> crate::vault::CowOrderRecord {
    crate::vault::CowOrderRecord {
        uid: o.uid.clone(),
        sell_token: o.sell_token,
        sell_symbol: o.sell_symbol.clone(),
        sell_decimals: o.sell_decimals,
        sell_amount: o.sell_amount,
        buy_token: o.buy_token,
        buy_symbol: o.buy_symbol.clone(),
        buy_decimals: o.buy_decimals,
        buy_amount: o.buy_amount,
        valid_to: o.valid_to,
    }
}

/// `0xabcd…ef01` short form of a 56-byte order UID hex string, for the cancel
/// review subtitle.
fn short_order_uid(uid: &str) -> String {
    if uid.len() <= 14 {
        return uid.to_string();
    }
    format!("{}…{}", &uid[..8], &uid[uid.len() - 6..])
}

/// Build + decode the registrar call for `sign` without signing it, and route the
/// decoded leg back into the open review. Mainnet-pinned: every name registry the
/// wallet supports lives on Ethereum mainnet.
fn spawn_name_prepare(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    from: Address,
    sign: sign_review::NameSign,
    local_names: std::collections::HashMap<Address, String>,
) -> Task<Message> {
    Task::perform(
        async move {
            let (to, value, calldata, title) = build_name_call(network.as_ref(), &sign).await?;
            let decoded = crate::decode::clear_sign::decode_transaction(
                network.as_ref(),
                crate::chain::Chain::Mainnet,
                from,
                to,
                calldata.clone(),
                value,
                local_names,
            )
            .await;
            Ok(vec![sign_review::ReviewLeg {
                title,
                to,
                value,
                net: crate::chain::NetworkId::Builtin(crate::chain::Chain::Mainnet),
                calldata,
                decoded: Box::new(decoded),
                sub_legs: Vec::new(),
                self_admin: None,
            }])
        },
        move |legs| Message::SignReviewPrepared {
            seq,
            steps: legs.map(|v| v.into_iter().map(sign_review::SignStep::RawTx).collect()),
        },
    )
}

/// Compute the `(to, value, calldata)` + a human title for a name write, reusing
/// the same `*_call_for` builders the broadcast path uses — so the reviewed bytes
/// are the bytes that get signed.
async fn build_name_call(
    net: &dyn BalanceFetcher,
    sign: &sign_review::NameSign,
) -> Result<(Address, U256, alloy::primitives::Bytes, String), String> {
    use crate::names::manage;
    match sign {
        sign_review::NameSign::Commit(plan) => {
            let (to, value, cd) = manage::commit_call_for(net, plan).await?;
            Ok((
                to,
                value,
                cd,
                format!("Commit {}{}", plan.label, plan.namespace.tld()),
            ))
        }
        sign_review::NameSign::Register(plan) => {
            let (to, value, cd) = manage::register_call_for(net, plan).await?;
            Ok((
                to,
                value,
                cd,
                format!("Register {}{}", plan.label, plan.namespace.tld()),
            ))
        }
        sign_review::NameSign::RegisterXns { namespace, label } => {
            let (to, value, cd) = manage::register_xns_call_for(net, namespace, label).await?;
            Ok((to, value, cd, format!("Register {label}@{namespace}")))
        }
        sign_review::NameSign::Renew {
            namespace,
            label,
            years,
        } => {
            let dur = crate::names::registrar::ens_duration_secs(*years);
            let (to, value, cd) = manage::renew_call_for(net, *namespace, label, dur).await?;
            Ok((to, value, cd, format!("Renew {}{}", label, namespace.tld())))
        }
        sign_review::NameSign::SetRecipient {
            namespace,
            label,
            recipient,
        } => {
            let (to, value, cd) = manage::set_recipient_call_for(*namespace, label, *recipient);
            Ok((
                to,
                value,
                cd,
                format!("Set recipient for {}{}", label, namespace.tld()),
            ))
        }
    }
}

/// Decode a CoW order's on-chain legs (ERC-20 approval when allowance is short,
/// or the native EthFlow `createOrder`) for review, then route them into the open
/// review. An ERC-20 sell with sufficient allowance has no legs — only the
/// EIP-712 order panel is shown.
/// The minimal, public-data-only Safe context [`spawn_cow_prepare`] needs to
/// build the real `execTransaction` + `safeTxHash` for the review — unlike
/// [`SafeSwapCtx`], which holds signer descriptors we don't put in a prepare
/// closure. `Clone` so it rides the async task.
#[derive(Debug, Clone)]
struct SafePrepCtx {
    safe: Address,
    chain: crate::chain::Chain,
    version: String,
    threshold: u8,
    owner_count: u8,
}

fn spawn_cow_prepare(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    draft: SwapDraft,
    quote: crate::cow::api::QuoteResponse,
    user: Address,
    local_names: std::collections::HashMap<Address, String>,
    safe_prep: Option<SafePrepCtx>,
) -> Task<Message> {
    Task::perform(
        async move {
            let chain = draft.chain;
            let q = &quote.quote;
            let full_sell = q.sell_amount.saturating_add(q.fee_amount);
            let (_, app_data_hash) = cow::market_app_data(draft.slippage_bps);
            let mut steps: Vec<sign_review::SignStep> = Vec::new();

            let Some(ctx) = safe_prep else {
                // ── EOA path: sign the raw createOrder / approve directly. ──
                if draft.is_native {
                    let data = cow::ethflow::build_ethflow_data(
                        draft.buy_token,
                        user,
                        full_sell,
                        q.buy_amount,
                        q.valid_to,
                        quote.id.unwrap_or_default(),
                        draft.slippage_bps,
                        app_data_hash,
                    );
                    let calldata = cow::ethflow::create_order_calldata(&data);
                    let value = cow::ethflow::msg_value(&data);
                    let decoded = crate::decode::clear_sign::decode_transaction(
                        network.as_ref(),
                        chain,
                        user,
                        cow::ETHFLOW,
                        calldata.clone(),
                        value,
                        local_names,
                    )
                    .await;
                    steps.push(sign_review::SignStep::RawTx(sign_review::ReviewLeg {
                        title: "Place on-chain order — EthFlow createOrder".to_string(),
                        to: cow::ETHFLOW,
                        value,
                        net: chain.into(),
                        calldata,
                        decoded: Box::new(decoded),
                        sub_legs: Vec::new(),
                        self_admin: None,
                    }));
                } else {
                    let provider =
                        match provider_for(&network, crate::chain::NetworkId::Builtin(chain)).await
                        {
                            Some(p) => p,
                            None => return Err("no execution RPC configured".to_string()),
                        };
                    let allowance =
                        cow::onchain::read_allowance(&provider, draft.sell_token, user).await?;
                    if allowance < full_sell {
                        let calldata = cow::onchain::approve_calldata(U256::MAX);
                        let decoded = crate::decode::clear_sign::decode_transaction(
                            network.as_ref(),
                            chain,
                            user,
                            draft.sell_token,
                            calldata.clone(),
                            U256::ZERO,
                            local_names,
                        )
                        .await;
                        steps.push(sign_review::SignStep::RawTx(sign_review::ReviewLeg {
                            title: format!("Approve {} for CoW (vault relayer)", draft.sell_symbol),
                            to: draft.sell_token,
                            value: U256::ZERO,
                            net: chain.into(),
                            calldata,
                            decoded: Box::new(decoded),
                            sub_legs: Vec::new(),
                            self_admin: None,
                        }));
                    }
                }
                return Ok(steps);
            };

            // ── Safe path: build the REAL execTransaction(s) + EIP-1271 message and
            //    show the exact safeTxHash / SafeMessage hash each owner signs.
            //    `receiver = safe` matches what `cow_place_order_safe` signs. ──
            use crate::safe::tx::{
                Operation, SafeTxInput, build_safe_tx_with_nonce, current_safe_nonce,
                ensure_signable_version, safe_domain, safe_tx_hash, verify_safe_tx_before_signing,
            };
            // Fail-closed at review: a Safe we can't sign shouldn't render a gate.
            ensure_signable_version(&ctx.version)?;
            let safe = ctx.safe;
            let domain = safe_domain(safe, ctx.chain);

            if draft.is_native {
                let data = cow::ethflow::build_ethflow_data(
                    draft.buy_token,
                    safe,
                    full_sell,
                    q.buy_amount,
                    q.valid_to,
                    quote.id.unwrap_or_default(),
                    draft.slippage_bps,
                    app_data_hash,
                );
                let calldata = cow::ethflow::create_order_calldata(&data);
                let value = cow::ethflow::msg_value(&data);
                // Pin the nonce read here; cow_place_order_safe (P3b) signs at it.
                let nonce = current_safe_nonce(network.as_ref(), safe, ctx.chain).await?;
                let tx = ethflow_safe_tx(&data, nonce);
                let hash = safe_tx_hash(&tx, &domain);
                verify_safe_tx_before_signing(network.as_ref(), &tx, safe, ctx.chain, hash).await?;
                let decoded = crate::decode::clear_sign::decode_transaction(
                    network.as_ref(),
                    chain,
                    safe,
                    cow::ETHFLOW,
                    calldata.clone(),
                    value,
                    local_names,
                )
                .await;
                steps.push(sign_review::SignStep::SafeExec(
                    sign_review::SafeExecReview {
                        safe,
                        nonce,
                        threshold: ctx.threshold,
                        owner_count: ctx.owner_count,
                        safe_tx_hash: hash,
                        onchain_nonce: nonce,
                        eip712: crate::sign::digest::Eip712Digests::of(&tx, &domain),
                        // A CoW Safe leg is a plain CALL; the guard is not
                        // threaded here because this path runs no preflight
                        // whose accuracy a guard would qualify.
                        operation: tx.operation,
                        guard: None,
                        inner: Box::new(sign_review::ReviewLeg {
                            title: "Place on-chain order — EthFlow createOrder".to_string(),
                            to: cow::ETHFLOW,
                            value,
                            net: chain.into(),
                            calldata,
                            decoded: Box::new(decoded),
                            sub_legs: Vec::new(),
                            self_admin: None,
                        }),
                        preflight: None,
                        executor: None,
                    },
                ));
            } else {
                let provider =
                    match provider_for(&network, crate::chain::NetworkId::Builtin(chain)).await {
                        Some(p) => p,
                        None => return Err("no execution RPC configured".to_string()),
                    };
                let allowance =
                    cow::onchain::read_allowance(&provider, draft.sell_token, safe).await?;
                if allowance < full_sell {
                    let calldata = cow::onchain::approve_calldata(U256::MAX);
                    let nonce = current_safe_nonce(network.as_ref(), safe, ctx.chain).await?;
                    let tx = build_safe_tx_with_nonce(
                        SafeTxInput {
                            to: draft.sell_token,
                            value: U256::ZERO,
                            data: calldata.clone(),
                            operation: Operation::Call,
                        },
                        nonce,
                    );
                    let hash = safe_tx_hash(&tx, &domain);
                    verify_safe_tx_before_signing(network.as_ref(), &tx, safe, ctx.chain, hash)
                        .await?;
                    let decoded = crate::decode::clear_sign::decode_transaction(
                        network.as_ref(),
                        chain,
                        safe,
                        draft.sell_token,
                        calldata.clone(),
                        U256::ZERO,
                        local_names,
                    )
                    .await;
                    steps.push(sign_review::SignStep::SafeExec(
                        sign_review::SafeExecReview {
                            safe,
                            nonce,
                            threshold: ctx.threshold,
                            owner_count: ctx.owner_count,
                            safe_tx_hash: hash,
                            onchain_nonce: nonce,
                            eip712: crate::sign::digest::Eip712Digests::of(&tx, &domain),
                            operation: tx.operation,
                            guard: None,
                            inner: Box::new(sign_review::ReviewLeg {
                                title: format!(
                                    "Approve {} for CoW (vault relayer)",
                                    draft.sell_symbol
                                ),
                                to: draft.sell_token,
                                value: U256::ZERO,
                                net: chain.into(),
                                calldata,
                                decoded: Box::new(decoded),
                                sub_legs: Vec::new(),
                                self_admin: None,
                            }),
                            preflight: None,
                            executor: None,
                        },
                    ));
                }
                // The order itself is authorized via EIP-1271 (nonce-free, pure).
                let order = cow::order::build_sell_order(
                    draft.sell_token,
                    draft.buy_token,
                    safe,
                    full_sell,
                    q.buy_amount,
                    q.valid_to,
                    draft.slippage_bps,
                    app_data_hash,
                );
                let order_digest = cow::order::order_digest(&order, &cow::order::cow_domain(chain));
                let message_hash = cow::safe_sig::safe_message_hash(order_digest, safe, chain);
                steps.push(sign_review::SignStep::SafeMessage(
                    sign_review::SafeMessageReview {
                        order: build_order_review(&draft, &quote, safe),
                        safe,
                        threshold: ctx.threshold,
                        owner_count: ctx.owner_count,
                        order_digest,
                        message_hash,
                        eip712: cow::safe_sig::safe_message_digests(order_digest, safe, chain),
                    },
                ));
            }
            Ok(steps)
        },
        move |steps| Message::SignReviewPrepared { seq, steps },
    )
}

/// Resolve a raw provider for any [`NetworkId`](crate::chain::NetworkId): the
/// shared verified-path provider for a built-in chain, or a freshly-built raw
/// provider for a custom network (RPC URL looked up by chain id in settings).
/// `None` when the network has no usable RPC — a built-in with nothing
/// configured, or a custom network that was deleted / whose URL won't parse.
async fn provider_for(
    network: &Arc<dyn BalanceFetcher>,
    id: crate::chain::NetworkId,
) -> Option<alloy::providers::RootProvider<alloy::network::Ethereum>> {
    use crate::chain::NetworkId;
    match id {
        NetworkId::Builtin(chain) => network.provider(chain).await,
        NetworkId::Custom(chain_id) => {
            let cfg = settings::custom_network(chain_id)?;
            network.custom_provider(chain_id, &cfg.rpc_url).await
        }
    }
}

/// `(address, descriptor)` for every linked owner that can sign — Local
/// or hardware, excluding view-only and dangling indices. Drives the
/// detail modal's Confirm/Reject signer selection. Free function so it's
/// testable without a full `WalletScreen`.
fn signable_owners_of(
    safe: &SafeDescriptor,
    accounts: &[AccountDescriptor],
) -> Vec<(Address, AccountDescriptor)> {
    safe.linked_signer_indices
        .iter()
        .filter_map(|&idx| {
            let desc = accounts.get(idx as usize)?;
            if !desc.can_sign() {
                return None;
            }
            Some((account_address(desc)?, desc.clone()))
        })
        .collect()
}

/// Indices into `accounts` of the owners this wallet can actually sign a Safe
/// transaction with: a key kind that can produce a signature (Local / Ledger /
/// Trezor) **and** an address that is still in the Safe's cached owner set.
///
/// `linked_signer_indices` is the user's linkage choice, not an ownership fact
/// — an account stays linked after the owners remove it. Counting such a key
/// toward the threshold made the review promise "this wallet holds N of the M
/// owner keys" on a key the Safe would reject, and sent every device to sign a
/// transaction that could only revert GS026.
fn strict_signable_indices(d: &SafeDescriptor, accounts: &[AccountDescriptor]) -> Vec<u32> {
    let owner_set: std::collections::HashSet<Address> =
        d.owners.iter().map(|o| Address::from(*o)).collect();
    d.linked_signer_indices
        .iter()
        .copied()
        .filter(|&idx| {
            let Some(acct) = accounts.get(idx as usize) else {
                return false;
            };
            matches!(
                acct,
                AccountDescriptor::Local { .. }
                    | AccountDescriptor::Ledger { .. }
                    | AccountDescriptor::Trezor { .. }
            ) && crate::wallet::account_address(acct).is_some_and(|a| owner_set.contains(&a))
        })
        .collect()
}

/// Build the display-only [`sign_review::SigningOwner`] for account `idx`: its
/// label, address, and whether signing prompts its hardware device. Feeds the
/// waiting card's Safe-ceremony breakdown so the user knows the device prompts
/// to expect.
fn signing_owner_of(idx: usize, desc: &AccountDescriptor) -> sign_review::SigningOwner {
    sign_review::SigningOwner {
        label: desc.display_name(idx),
        address: account_address(desc).unwrap_or_default(),
        hardware: matches!(
            desc,
            AccountDescriptor::Ledger { .. } | AccountDescriptor::Trezor { .. }
        ),
    }
}

/// The descriptor whose address matches `addr`, if the wallet holds it.
fn owner_desc_by_address(
    addr: Address,
    accounts: &[AccountDescriptor],
) -> Option<AccountDescriptor> {
    accounts
        .iter()
        .find(|a| account_address(a) == Some(addr))
        .cloned()
}

/// First Local account's private key — the gas-paying executor for
/// execute-from-queue. `None` if the wallet is hardware/view-only only.
fn first_local_key_of(accounts: &[AccountDescriptor]) -> Option<B256> {
    first_local_account_of(accounts).map(|(_, key)| key)
}

/// [`first_local_key_of`] with the account's index, so it can be named.
fn first_local_account_of(accounts: &[AccountDescriptor]) -> Option<(usize, B256)> {
    accounts.iter().enumerate().find_map(|(i, a)| match a {
        AccountDescriptor::Local { key_bytes, .. } => Some((i, key_bytes.to_b256())),
        _ => None,
    })
}

/// How long the automatic verified-retry waits before re-running a sim
/// that succeeded on fallback state: the helios cooldown window plus a
/// margin, so the re-run lands back on the verified path instead of
/// being short-circuited by `in_cooldown` again.
fn sim_retry_delay() -> std::time::Duration {
    crate::net::FALLBACK_COOLDOWN + std::time::Duration::from_secs(1)
}

/// Rebuild the SafeTx at the `(nonce, hash)` pin the user reviewed,
/// re-running every pre-sign check. Shared front-half of the broadcast
/// and propose tasks. Fails if the review pin is missing, the live
/// nonce moved since review (another co-signer executed something), or
/// any local/on-chain hash check diverges — in every case before a
/// signature exists.
async fn rebuild_reviewed_safe_tx(
    network: &dyn BalanceFetcher,
    req: &SafeSendRequest,
) -> Result<(crate::safe::SafeTx, alloy::sol_types::Eip712Domain, B256), String> {
    let pinned = req
        .prepared
        .ok_or("internal: sign requested before the reviewed hash was ready")?;
    rebuild_pinned_safe_tx(
        network,
        PinnedSafeTx {
            trust: &req.trust,
            version: &req.version,
            safe: req.safe_address,
            chain: req.chain,
            input: req.safe_tx_input(),
            nonce: pinned.nonce,
            hash: pinned.safe_tx_hash,
            // The Send flow files at the live nonce on both its paths, so a pin
            // ahead of it is staleness rather than a queue position.
            queue_ahead: false,
        },
    )
    .await
}

/// What a reviewed Safe transaction was pinned to: the Safe it executes on, the
/// deterministic inputs it rebuilds from, and the `(nonce, hash)` the user saw.
struct PinnedSafeTx<'a> {
    trust: &'a crate::wallet::SafeTrust,
    version: &'a str,
    safe: Address,
    chain: Chain,
    input: crate::safe::tx::SafeTxInput,
    /// Nonce the review displayed and built its hash at.
    nonce: u64,
    /// The exact `safeTxHash` shown to the owners.
    hash: B256,
    /// Whether this pin is allowed to sit *ahead* of the Safe's live nonce.
    ///
    /// True only on the propose path, where sitting ahead is the whole point:
    /// a proposal joins a queue behind whatever co-signers already filed. On
    /// the execute path it stays false — `execTransaction` only accepts the
    /// current nonce, so a pin ahead of it could never do anything but revert.
    queue_ahead: bool,
}

/// The reviewed==signed gate for any Safe transaction, in parts rather than
/// bound to one request type — the Send flow and the Transaction Builder's
/// MultiSend batch both go through it before a single owner is asked to sign.
///
/// Four checks, in order, all of which must hold at *signing* time rather than
/// at review time:
///
/// 1. the Safe isn't in a state that blocks signing (`trust`);
/// 2. its contract version is one we can build a `SafeTx` for;
/// 3. the **live** nonce still equals the one the review pinned — the reason
///    this reads the chain rather than trusting the pin, since a co-signer
///    executing another transaction in the meantime would otherwise burn the
///    whole ceremony on a hash that can never execute;
/// 4. the deterministic rebuild at that nonce hashes to exactly what the review
///    displayed.
async fn rebuild_pinned_safe_tx(
    network: &dyn BalanceFetcher,
    pin: PinnedSafeTx<'_>,
) -> Result<(crate::safe::SafeTx, alloy::sol_types::Eip712Domain, B256), String> {
    use crate::safe::tx::{
        build_safe_tx_with_nonce, current_safe_nonce, ensure_signable_version, safe_domain,
        safe_tx_hash, verify_safe_tx_before_signing,
    };
    let PinnedSafeTx {
        trust,
        version,
        safe,
        chain,
        input,
        nonce: pinned_nonce,
        hash: pinned_hash,
        queue_ahead,
    } = pin;
    if let Some(reason) = trust.signing_block_reason() {
        return Err(reason.to_string());
    }
    ensure_signable_version(version)?;
    let live_nonce = current_safe_nonce(network, safe, chain).await?;
    if queue_ahead {
        check_queued_nonce(live_nonce, pinned_nonce)?;
    } else {
        check_pinned_nonce(live_nonce, pinned_nonce)?;
    }
    let tx = build_safe_tx_with_nonce(input, pinned_nonce);
    let domain = safe_domain(safe, chain);
    let local_hash = safe_tx_hash(&tx, &domain);
    if local_hash != pinned_hash {
        // Can only happen if the form and the pin desynced — a bug, but
        // the invariant "we sign only what was displayed" must hold.
        return Err("safe-tx differs from the reviewed hash — refusing to sign".to_string());
    }
    verify_safe_tx_before_signing(network, &tx, safe, chain, local_hash).await?;
    Ok((tx, domain, local_hash))
}

/// Spawn the Safe-TX solo sign-and-broadcast task.
///
/// 1. Build a live signer for each of the first `threshold`
///    `signer_owners` via `build_owner_signer` — `Local` or hardware.
/// 2. Rebuild the SafeTx at the reviewed `(nonce, hash)` pin and re-run
///    the on-chain cross-checks (`rebuild_reviewed_safe_tx`).
/// 3. Sign the SafeTx with each owner via `sign_owner` (EIP-712, with an
///    `eth_sign` fallback for older hardware) and assemble the blobs
///    Safe-style (ascending by address).
/// 4. Broadcast `execTransaction` from the executor: a `Local` account
///    (`local_executor_key`) when the wallet holds one — gas-only, no
///    extra device prompt — otherwise the first signing owner itself, so
///    a hardware-only 1/1 Safe pays its own gas.
///
/// The Safe validates signatures against the owner set, not `msg.sender`,
/// so the executor need not be an owner. Secret material is derived
/// inside the task, never carried across the `Task::perform` boundary.
fn spawn_safe_broadcast_task(
    network: Arc<dyn BalanceFetcher>,
    req: SafeSendRequest,
    signer_owners: Vec<AccountDescriptor>,
    local_executor_key: Option<B256>,
) -> Task<Message> {
    use crate::safe::tx::{assemble_signatures, execute_safe_tx, sign_owner};
    let chain = req.chain;
    Task::perform(
        async move {
            let provider = match network.provider(chain).await {
                Some(p) => p,
                None => {
                    warn!(chain = %chain.label(), "safe-broadcast: no execution RPC configured");
                    return Err::<TxHash, String>("no execution RPCs configured".into());
                }
            };

            // Build one live signer per owner up front. Hardware variants
            // open a USB transport here; building once lets the same
            // instance both sign the SafeTx and — when it doubles as the
            // executor — sign the outer envelope, instead of contending
            // for the device on a second connection.
            let needed = req.threshold as usize;
            let mut owner_signers = Vec::with_capacity(needed);
            for desc in signer_owners.iter().take(needed) {
                match crate::wallet::build_owner_signer(desc).await {
                    Ok(s) => owner_signers.push(s),
                    Err(e) => {
                        warn!(error = %e, "safe-broadcast: build owner signer failed");
                        // `e` is already friendly (build_owner_signer routes hardware
                        // failures through friendly_signer_error_text) — surface as-is.
                        return Err(e);
                    }
                }
            }
            if owner_signers.is_empty() || (owner_signers.len() as u32) < req.threshold {
                return Err("not enough signable owners to meet the Safe threshold".into());
            }

            let (safe_tx, domain, local_hash) =
                rebuild_reviewed_safe_tx(network.as_ref(), &req).await?;

            // Sign with each owner. The signers were built up front (so a dead
            // device surfaces before the on-chain rebuild), but that rebuild's
            // round-trips ran since — re-probe/reconnect each owner's device
            // right before it signs, so an auto-locked Ledger self-heals instead
            // of aborting the ceremony mid-way. `ensure_connected` consumes the
            // signer, so own each element (a borrow loop can't hand it over) and
            // keep the live one back for a possible executor re-use.
            let mut sigs = Vec::with_capacity(owner_signers.len());
            let mut live_owners = Vec::with_capacity(owner_signers.len());
            for (signer, desc) in owner_signers.into_iter().zip(signer_owners.iter()) {
                let signer = crate::wallet::ensure_connected(signer, desc)
                    .await
                    .map_err(|(_, e)| e)?;
                let pair = sign_owner(
                    &signer,
                    &safe_tx,
                    &domain,
                    local_hash,
                    crate::safe::tx::OwnerSigMode::Auto,
                )
                .await?;
                sigs.push(pair);
                live_owners.push(signer);
            }
            let packed = assemble_signatures(sigs)?;

            // Executor: prefer a Local gas payer (no extra device prompt);
            // otherwise re-use the first owner signer (hardware self-pay),
            // re-probed once more — gas estimation inside `execute_safe_tx`
            // runs after that owner last signed, so its device may have dropped.
            let local_executor;
            let executor: &KaoSigner = match local_executor_key {
                Some(key) => {
                    let s = crate::wallet::signer_from_bytes(&key)
                        .map_err(|e| format!("derive executor: {e}"))?;
                    local_executor = KaoSigner::Local(s);
                    &local_executor
                }
                None => {
                    let first = live_owners
                        .into_iter()
                        .next()
                        .ok_or_else(|| "no owner signer available to execute".to_string())?;
                    local_executor = crate::wallet::ensure_connected(first, &signer_owners[0])
                        .await
                        .map_err(|(_, e)| e)?;
                    &local_executor
                }
            };

            execute_safe_tx(
                &provider,
                executor,
                req.safe_address,
                chain,
                safe_tx,
                packed,
            )
            .await
        },
        |result| Message::Signed {
            tag: SignTag::SafeSendExecute,
            signer: None,
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// Propose a Safe-send tx to the Transaction Service: rebuild the SafeTx
/// at the reviewed `(nonce, hash)` pin, re-run the on-chain checks, sign
/// once as `owner_desc` (software or hardware), and POST. Co-signers
/// finish it from their own wallets. Mirrors `spawn_safe_broadcast_task`'s
/// rebuild→verify→sign front-half, but stops at the service instead of
/// broadcasting.
fn spawn_safe_propose_task(
    network: Arc<dyn BalanceFetcher>,
    owner_desc: AccountDescriptor,
    req: SafeSendRequest,
) -> Task<Message> {
    use crate::safe::tx::sign_owner;
    let chain = req.chain;
    Task::perform(
        async move {
            let (tx, domain, local) = rebuild_reviewed_safe_tx(network.as_ref(), &req).await?;
            // One owner, built immediately before it signs — no post-rebuild gap
            // for a device to drop across (unlike the execute loop, which builds
            // every owner up front), so no separate `ensure_connected` re-probe.
            let signer = crate::wallet::build_owner_signer(&owner_desc).await?;
            let owner_sig = sign_owner(
                &signer,
                &tx,
                &domain,
                local,
                crate::safe::tx::OwnerSigMode::Auto,
            )
            .await?;
            crate::safe::service::propose(
                &req.service_base,
                req.safe_address,
                chain,
                &tx,
                local,
                &owner_sig,
                Some("Kao"),
            )
            .await?;
            Ok(())
        },
        |result: Result<(), String>| Message::Signed {
            tag: SignTag::SafeSendPropose,
            signer: None,
            result: result.map(|()| SignOutcome::Unit),
        },
    )
}

/// Propose a Transaction Builder MultiSend batch to the Safe Transaction
/// Service: one owner signs the pinned `safeTxHash`, and the batch is queued
/// for the remaining co-signers to confirm from their own wallets.
///
/// Mirrors [`spawn_safe_propose_task`] — same single-owner shape, so the owner
/// signer is built immediately before it signs and needs no `ensure_connected`
/// re-probe (unlike the execute loop, which builds every owner up front).
fn spawn_txbuilder_propose_task(
    network: Arc<dyn BalanceFetcher>,
    owner_desc: AccountDescriptor,
    sreq: tx_builder::SafeBatchRequest,
) -> Task<Message> {
    Task::perform(
        propose_txbuilder_safe_batch(network, owner_desc, sreq, "Kao", None),
        // The Builder's result handler needs no artifact: the nonce it reports
        // is the one pinned on the open review.
        |result: Result<B256, String>| Message::Signed {
            tag: SignTag::TxBuilderPropose,
            signer: None,
            result: result.map(|_| SignOutcome::Unit),
        },
    )
}

/// The body of [`spawn_txbuilder_propose_task`], named for the same reason as
/// [`execute_txbuilder_safe_batch`]: the gate must run before the owner signs,
/// and that ordering is only testable outside a `Task`.
///
/// Returns the pinned safeTxHash the proposal was filed under (what a
/// WalletConnect dapp is answered with). `origin` is the Transaction Service's
/// free-text origin co-signers see — a constant per flow, never dapp-supplied.
/// `before_send` (WalletConnect's liveness hook) runs before the owner is
/// prompted and again, signature in hand, immediately before the POST; `None`
/// for the Builder.
///
/// Errors as text; [`propose_safe_batch`] is the same body with an owner's
/// refused EIP-712 prompt kept typed and the owner's signing options chosen by
/// the caller.
async fn propose_txbuilder_safe_batch(
    network: Arc<dyn BalanceFetcher>,
    owner_desc: AccountDescriptor,
    sreq: tx_builder::SafeBatchRequest,
    origin: &'static str,
    before_send: Option<crate::sign::broadcast::BeforeSend>,
) -> Result<B256, String> {
    let queue_map = sreq.queue_map;
    propose_safe_batch(
        network,
        owner_desc,
        sreq,
        origin,
        before_send,
        OwnerSignOpts::default(),
    )
    .await
    .map_err(|e| match e {
        SafeExecError::Preflight(p) => p.builder_text(queue_map),
        SafeExecError::Eip712Refused(text)
        | SafeExecError::Unconfirmed(_, text)
        | SafeExecError::Other(text) => text,
    })
}

/// The body of [`propose_txbuilder_safe_batch`]; never fails with
/// `SafeExecError::Preflight` (a proposal runs no preflight) or
/// `SafeExecError::Unconfirmed` (it broadcasts nothing).
async fn propose_safe_batch(
    network: Arc<dyn BalanceFetcher>,
    owner_desc: AccountDescriptor,
    sreq: tx_builder::SafeBatchRequest,
    origin: &'static str,
    before_send: Option<crate::sign::broadcast::BeforeSend>,
    opts: OwnerSignOpts,
) -> Result<B256, SafeExecError> {
    use crate::safe::tx::sign_owner;
    let Some((nonce, pinned_hash)) = sreq.prepared else {
        return Err("batch not prepared".to_string().into());
    };
    let (tx, domain, local_hash) = rebuild_pinned_safe_tx(
        network.as_ref(),
        PinnedSafeTx {
            trust: &sreq.trust,
            version: &sreq.version,
            safe: sreq.safe,
            chain: sreq.chain,
            input: sreq.input.clone(),
            nonce,
            hash: pinned_hash,
            // A proposal joins a queue; sitting ahead of the live nonce is the
            // normal case, not a staleness signal.
            queue_ahead: true,
        },
    )
    .await?;
    // Same gate the execute path runs, and for the same reason: the
    // Transaction Service rejects a confirmation from a non-owner, so without
    // this the user is prompted on their device only to have the proposal
    // bounce. Ahead of `build_owner_signer` so no device is touched.
    check_safe_owner_drift(
        network.as_ref(),
        sreq.chain,
        sreq.safe,
        sreq.threshold,
        std::slice::from_ref(&owner_desc),
    )
    .await?;
    if let Some(check) = &before_send {
        check()?;
    }
    // The parked active account, when it is a Ledger that isn't this owner, is let go while the
    // owner's Ledger signs, and reconnected once it is closed again.
    let parked = opts.parked.as_ref();
    let let_go = let_go_of_parked_ledger(&opts, std::slice::from_ref(&owner_desc), &[&owner_desc]);
    let signed = async {
        let (signer, from_parked) = owner_signer(&opts, &owner_desc).await?;
        let signed = sign_owner(&signer, &tx, &domain, local_hash, opts.mode).await;
        release_owner_signer(parked, signer, from_parked);
        signed.map_err(SafeExecError::from)
    }
    .await;
    if let Some(desc) = &let_go {
        reconnect_parked(&opts, desc).await;
    }
    let owner_sig = signed?;
    // Signed but not filed: a proposal for a request that died meanwhile must
    // not reach co-signers.
    if let Some(check) = &before_send {
        check()?;
    }
    crate::safe::service::propose(
        &sreq.service_base,
        sreq.safe,
        sreq.chain,
        &tx,
        local_hash,
        &owner_sig,
        Some(origin),
    )
    .await?;
    Ok(local_hash)
}

/// Load full detail (reconstructed `SafeTx` + per-owner signatures) for
/// one queued tx, for the detail modal's owner checklist and the
/// execute-from-queue path.
/// How long the post-action *second* detail reload waits for the
/// Transaction Service to index a freshly-mined execution. The first
/// (immediate) reload covers confirm/reject, which land synchronously.
const SERVICE_REINDEX_DELAY: std::time::Duration = std::time::Duration::from_secs(8);

fn spawn_safe_detail_load_task(
    network: Arc<dyn BalanceFetcher>,
    service_base: String,
    safe: Address,
    chain: crate::chain::Chain,
    safe_tx_hash: B256,
    threshold: u32,
    delayed: bool,
) -> Task<Message> {
    Task::perform(
        async move {
            if delayed {
                tokio::time::sleep(SERVICE_REINDEX_DELAY).await;
            }
            crate::safe::service::fetch_detail(
                network.as_ref(),
                &service_base,
                safe,
                chain,
                safe_tx_hash,
                threshold,
            )
            .await
        },
        Message::SafeTxDetailLoaded,
    )
}

/// Inner-call preflight for the detail modal: the loaded SafeTx body
/// simulated as the Safe itself. Only spawned for `operation == 0`.
/// Advisory — failure degrades to `unavailable()`. Tagged with the
/// safeTxHash so a result for a closed/switched modal is dropped.
fn spawn_safe_inner_sim_task(
    network: Arc<dyn BalanceFetcher>,
    safe: Address,
    chain: crate::chain::Chain,
    safe_tx_hash: B256,
    tx: crate::safe::SafeTx,
    delayed: bool,
) -> Task<Message> {
    Task::perform(
        async move {
            if delayed {
                tokio::time::sleep(sim_retry_delay()).await;
            }
            let result =
                match crate::safe::sim::simulate_safe_inner(network, safe, &tx, chain).await {
                    Ok(r) => r,
                    Err(e) => {
                        warn!(error = %e, "safe-detail: inner sim failed, marking unavailable");
                        SimulationResult::unavailable()
                    }
                };
            (safe_tx_hash, result)
        },
        |(safe_tx_hash, result)| Message::SafeTxInnerSimLoaded {
            safe_tx_hash,
            result,
        },
    )
}

/// Everything the execute-time preflight needs about the queued tx:
/// who pays gas, which Safe, the reconstructed SafeTx, and the
/// service-held confirmations to assemble. Bundled so the task takes
/// `(network, spec, delayed)` instead of eight loose arguments.
struct ExecSimSpec {
    executor: Address,
    safe: Address,
    chain: crate::chain::Chain,
    safe_tx_hash: B256,
    tx: crate::safe::SafeTx,
    confirmations: Vec<(Address, Bytes)>,
}

/// Execute-time preflight: assemble the service-held signatures exactly
/// like the Execute action does and simulate the full `execTransaction`
/// calldata from the local executor. Catches GS-code failures (bad
/// sigs, stale nonce) before any gas is spent. Faithful even for
/// delegatecall — revm runs the real Safe code.
///
/// Note the MockFetcher-backed tests can't truly exercise
/// `checkSignatures` (the Safe has no code in the mock, so the call is
/// a silent success) — real coverage needs a future anvil harness.
fn spawn_safe_exec_sim_task(
    network: Arc<dyn BalanceFetcher>,
    spec: ExecSimSpec,
    delayed: bool,
) -> Task<Message> {
    Task::perform(
        async move {
            if delayed {
                tokio::time::sleep(sim_retry_delay()).await;
            }
            let result = match crate::safe::tx::assemble_signatures(spec.confirmations) {
                Ok(sigs) => {
                    match crate::safe::sim::simulate_safe_execution(
                        network,
                        spec.executor,
                        spec.safe,
                        &spec.tx,
                        sigs,
                        spec.chain,
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            warn!(error = %e, "safe-detail: exec sim failed, marking unavailable");
                            SimulationResult::unavailable()
                        }
                    }
                }
                Err(e) => {
                    warn!(error = %e, "safe-detail: signature assembly failed, exec sim unavailable");
                    SimulationResult::unavailable()
                }
            };
            (spec.safe_tx_hash, result)
        },
        |(safe_tx_hash, result)| Message::SafeTxExecSimLoaded {
            safe_tx_hash,
            result,
        },
    )
}

/// Confirm a queued tx: re-verify the safeTxHash on-chain, sign it as
/// `owner_desc` (software or hardware), and POST the confirmation. The
/// hash checks are defense-in-depth — refuse to sign if the detail we
/// loaded disagrees with what the Safe computes.
fn spawn_safe_confirm_task(
    network: Arc<dyn BalanceFetcher>,
    service_base: String,
    owner_desc: AccountDescriptor,
    safe: Address,
    chain: crate::chain::Chain,
    tx: crate::safe::SafeTx,
    safe_tx_hash: B256,
) -> Task<Message> {
    use crate::safe::tx::{
        safe_domain, safe_tx_hash as compute_hash, sign_owner, verify_safe_tx_before_signing,
    };
    Task::perform(
        async move {
            let domain = safe_domain(safe, chain);
            let local = compute_hash(&tx, &domain);
            if local != safe_tx_hash {
                return Err("safe-tx: detail hash drifted; refusing to sign".to_string());
            }
            verify_safe_tx_before_signing(network.as_ref(), &tx, safe, chain, local).await?;
            let signer = crate::wallet::build_owner_signer(&owner_desc).await?;
            let (_, sig) = sign_owner(
                &signer,
                &tx,
                &domain,
                safe_tx_hash,
                crate::safe::tx::OwnerSigMode::Auto,
            )
            .await?;
            crate::safe::service::confirm(&service_base, safe_tx_hash, chain, &sig).await?;
            Ok("Signature added".to_string())
        },
        Message::SafeTxActionDone,
    )
}

/// Execute a queued tx that reached threshold: assemble the signatures
/// the service collected and broadcast `execTransaction`. `executor_key`
/// is a Local account that pays gas (it need not be an owner — the Safe
/// validates signatures against its owner set, not `msg.sender`).
fn spawn_safe_execute_task(
    network: Arc<dyn BalanceFetcher>,
    executor_key: B256,
    safe: Address,
    chain: crate::chain::Chain,
    tx: crate::safe::SafeTx,
    confirmations: Vec<(Address, Bytes)>,
) -> Task<Message> {
    use crate::safe::tx::{assemble_signatures, execute_safe_tx};
    Task::perform(
        async move {
            let provider = network
                .provider(chain)
                .await
                .ok_or_else(|| "no execution RPCs configured".to_string())?;
            let executor = KaoSigner::Local(
                crate::wallet::signer_from_bytes(&executor_key).map_err(|e| e.to_string())?,
            );
            let packed = assemble_signatures(confirmations)?;
            let hash = execute_safe_tx(&provider, &executor, safe, chain, tx, packed).await?;
            Ok(format!("Executed · {hash:#x}"))
        },
        Message::SafeTxActionDone,
    )
}

/// Propose a same-nonce rejection for a queued tx: build the canonical
/// zero-value self-call at `nonce`, verify its hash on-chain, sign as
/// `owner_desc`, and POST it. Co-owners then confirm/execute it to void
/// the original.
fn spawn_safe_reject_task(
    network: Arc<dyn BalanceFetcher>,
    service_base: String,
    owner_desc: AccountDescriptor,
    safe: Address,
    chain: crate::chain::Chain,
    nonce: u64,
) -> Task<Message> {
    use crate::safe::tx::{
        build_rejection_tx, safe_domain, safe_tx_hash as compute_hash, sign_owner,
        verify_safe_tx_before_signing,
    };
    Task::perform(
        async move {
            let domain = safe_domain(safe, chain);
            let tx = build_rejection_tx(safe, nonce);
            let local = compute_hash(&tx, &domain);
            verify_safe_tx_before_signing(network.as_ref(), &tx, safe, chain, local).await?;
            let signer = crate::wallet::build_owner_signer(&owner_desc).await?;
            let owner_sig = sign_owner(
                &signer,
                &tx,
                &domain,
                local,
                crate::safe::tx::OwnerSigMode::Auto,
            )
            .await?;
            crate::safe::service::propose(
                &service_base,
                safe,
                chain,
                &tx,
                local,
                &owner_sig,
                Some("Kao:reject"),
            )
            .await?;
            Ok("Rejection proposed".to_string())
        },
        Message::SafeTxActionDone,
    )
}

fn spawn_broadcast_task(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    desc: AccountDescriptor,
    plan: SendPlan,
    quote: crate::wallet::tx::TxQuote,
) -> Task<Message> {
    let inner = handoff.clone();
    let chain = plan.chain;
    Task::perform(
        async move {
            let provider = match provider_for(&network, chain).await {
                Some(p) => p,
                None => {
                    warn!(
                        chain_id = chain.chain_id(),
                        "broadcast: no execution RPC configured"
                    );
                    return Err::<TxHash, String>("no execution RPCs configured".into());
                }
            };
            // Take the parked signer and make sure its hardware device is still
            // reachable (reconnecting a dropped Ledger/Trezor) before signing.
            let signer = match take_live_signer(&inner, &desc).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(error = %e, "broadcast: signer unavailable / hardware unreachable");
                    return Err(e);
                }
            };
            let result = crate::wallet::tx::sign_and_send(&provider, &signer, plan, quote).await;
            // Put the signer back so the dashboard can reclaim it.
            if let Ok(mut g) = inner.lock() {
                *g = Some(signer);
            }
            result
        },
        move |result| Message::Signed {
            tag: SignTag::Send,
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

// ── CoW swap tasks ────────────────────────────────────────────────────────────

/// Build the `/quote` request for a draft. A native-ETH sell quotes against the
/// EthFlow contract (eip1271, on-chain order); an ERC-20 sell quotes as the user
/// (eip712). The receiver is always the user.
fn cow_quote_request(draft: &SwapDraft, user: Address) -> crate::cow::api::QuoteRequest {
    let (from, signing_scheme, onchain_order) = if draft.is_native {
        (cow::ETHFLOW, "eip1271".to_string(), true)
    } else {
        (user, "eip712".to_string(), false)
    };
    crate::cow::api::QuoteRequest {
        sell_token: draft.sell_token,
        buy_token: draft.buy_token,
        from,
        receiver: Some(user),
        kind: "sell".to_string(),
        sell_amount_before_fee: draft.sell_amount,
        valid_for: 1800,
        // Quote with the same market-order appData we'll sign, so the orderbook
        // classifies the order consistently (mirrors the cow-sdk flow).
        app_data: cow::market_app_data(draft.slippage_bps).0,
        signing_scheme,
        onchain_order,
        partially_fillable: false,
    }
}

// ── Names app tasks ──────────────────────────────────────────────────────────
//
// Reads go through the verified mainnet path (fail-closed); writes take the
// parked signer, broadcast, then wait for the receipt so the UI only advances on
// a mined, non-reverted transaction. All pin to mainnet inside `crate::names`.

/// Discover names that resolve to the active account via reverse lookup.
fn spawn_name_reverse_scan(network: Arc<dyn BalanceFetcher>, owner: Address) -> Task<Message> {
    Task::perform(
        async move { crate::names::manage::reverse_owned_names(&*network, owner).await },
        move |result| Message::NameReverseScanned { owner, result },
    )
}

/// Verify a single manually-entered name's status.
fn spawn_name_status(
    network: Arc<dyn BalanceFetcher>,
    owner: Address,
    registry: Registry,
    label: String,
) -> Task<Message> {
    Task::perform(
        async move { crate::names::manage::name_status(&*network, &registry, &label).await },
        move |result| Message::NameStatusLoaded { owner, result },
    )
}

/// Check `label` across `registries` (availability + price) for the search bar.
fn spawn_name_search(
    network: Arc<dyn BalanceFetcher>,
    owner: Address,
    seq: u64,
    label: String,
    registries: Vec<Registry>,
) -> Task<Message> {
    Task::perform(
        async move {
            Ok::<_, String>(crate::names::manage::search(&*network, &label, registries).await)
        },
        move |result| Message::NameSearched { owner, seq, result },
    )
}

/// Re-price an ENS registration for `years` (read-only) when the user changes
/// the duration stepper, so the panel's quote tracks the term they'll pay for.
fn spawn_name_quote(
    network: Arc<dyn BalanceFetcher>,
    owner: Address,
    namespace: crate::names::registrar::Namespace,
    label: String,
    years: u32,
) -> Task<Message> {
    let duration = crate::names::registrar::ens_duration_secs(years);
    let quoted_label = label.clone();
    Task::perform(
        async move {
            crate::names::manage::register_quote(&*network, namespace, &label, duration).await
        },
        move |result| Message::NameQuoted {
            owner,
            label: quoted_label,
            years,
            result,
        },
    )
}

/// Wait for `hash` to be mined on mainnet (≈ up to 3 min). Shared tail of the
/// name write tasks so the UI only advances on a confirmed, non-reverted tx.
async fn await_mined(network: &Arc<dyn BalanceFetcher>, hash: TxHash) -> Result<(), String> {
    let provider = network
        .provider(crate::chain::Chain::Mainnet)
        .await
        .ok_or_else(|| "no Ethereum mainnet RPC configured".to_string())?;
    crate::cow::onchain::wait_for_receipt(&provider, hash, 60).await
}

/// Registration step 1: broadcast the commit and wait for it to mine.
fn spawn_name_commit(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    desc: AccountDescriptor,
    plan: RegisterPlan,
) -> Task<Message> {
    let inner = handoff.clone();
    let tag_plan = plan.clone();
    Task::perform(
        async move {
            let signer = match take_live_signer(&inner, &desc).await {
                Ok(s) => s,
                Err(e) => return Err::<TxHash, String>(e),
            };
            let result = async {
                let hash = crate::names::manage::submit_commit(&*network, &signer, &plan).await?;
                await_mined(&network, hash).await?;
                Ok::<_, String>(hash)
            }
            .await;
            if let Ok(mut g) = inner.lock() {
                *g = Some(signer);
            }
            result
        },
        move |result| Message::Signed {
            tag: SignTag::NameCommit { plan: tag_plan },
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// Registration step 2: broadcast the reveal/register and wait for it to mine.
fn spawn_name_register(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    desc: AccountDescriptor,
    plan: RegisterPlan,
) -> Task<Message> {
    let inner = handoff.clone();
    Task::perform(
        async move {
            let signer = match take_live_signer(&inner, &desc).await {
                Ok(s) => s,
                Err(e) => return Err::<TxHash, String>(e),
            };
            let result = async {
                let hash = crate::names::manage::submit_register(&*network, &signer, &plan).await?;
                await_mined(&network, hash).await?;
                Ok::<_, String>(hash)
            }
            .await;
            if let Ok(mut g) = inner.lock() {
                *g = Some(signer);
            }
            result
        },
        move |result| Message::Signed {
            tag: SignTag::NameRegister,
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// XNS one-shot registration: broadcast `registerName` and wait for it to mine.
/// Reuses `Message::NameRegistered` (the pane's `on_register` handles both the
/// commit-reveal reveal and this single-step path).
fn spawn_name_register_xns(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    desc: AccountDescriptor,
    namespace: String,
    label: String,
) -> Task<Message> {
    let inner = handoff.clone();
    Task::perform(
        async move {
            let signer = match take_live_signer(&inner, &desc).await {
                Ok(s) => s,
                Err(e) => return Err::<TxHash, String>(e),
            };
            let result = async {
                let hash = crate::names::manage::submit_register_xns(
                    &*network, &signer, &namespace, &label,
                )
                .await?;
                await_mined(&network, hash).await?;
                Ok::<_, String>(hash)
            }
            .await;
            if let Ok(mut g) = inner.lock() {
                *g = Some(signer);
            }
            result
        },
        move |result| Message::Signed {
            tag: SignTag::NameRegister,
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// Renew ("prolong") an owned name.
fn spawn_name_renew(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    desc: AccountDescriptor,
    namespace: Namespace,
    label: String,
    years: u32,
) -> Task<Message> {
    let inner = handoff.clone();
    let name = format!("{label}{}", namespace.tld());
    Task::perform(
        async move {
            let signer = match take_live_signer(&inner, &desc).await {
                Ok(s) => s,
                Err(e) => return Err::<TxHash, String>(e),
            };
            let result = async {
                let duration = crate::names::registrar::ens_duration_secs(years);
                let hash = crate::names::manage::submit_renew(
                    &*network, &signer, namespace, &label, duration,
                )
                .await?;
                await_mined(&network, hash).await?;
                Ok::<_, String>(hash)
            }
            .await;
            if let Ok(mut g) = inner.lock() {
                *g = Some(signer);
            }
            result
        },
        move |result| Message::Signed {
            tag: SignTag::NameRenew { name },
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// Point an owned name at a new recipient address.
fn spawn_name_set_recipient(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    desc: AccountDescriptor,
    namespace: Namespace,
    label: String,
    recipient: Address,
) -> Task<Message> {
    let inner = handoff.clone();
    let name = format!("{label}{}", namespace.tld());
    Task::perform(
        async move {
            let signer = match take_live_signer(&inner, &desc).await {
                Ok(s) => s,
                Err(e) => return Err::<TxHash, String>(e),
            };
            let result = async {
                let hash = crate::names::manage::submit_set_recipient(
                    &*network, &signer, namespace, &label, recipient,
                )
                .await?;
                await_mined(&network, hash).await?;
                Ok::<_, String>(hash)
            }
            .await;
            if let Ok(mut g) = inner.lock() {
                *g = Some(signer);
            }
            result
        },
        move |result| Message::Signed {
            tag: SignTag::NameSetRecipient { name },
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// Fetch a quote (the first network call — only ever from an explicit click).
fn spawn_cow_quote(host: CowHost, draft: SwapDraft, user: Address) -> Task<Message> {
    let chain = draft.chain;
    let seq = draft.quote_seq;
    let req = cow_quote_request(&draft, user);
    Task::perform(
        async move { crate::cow::api::get_quote(chain, &req).await },
        move |result| Message::CowQuote { host, seq, result },
    )
}

/// Discover a chain's pools from the 0xbow API and verify each via Helios. Fast
/// (one HTTP GET + a few verified `eth_call`s per pool) — the per-pool account
/// scan is decoupled into [`spawn_pool_account_sync`] so pools show immediately.
fn spawn_pool_discover(
    network: Arc<dyn BalanceFetcher>,
    base_url: String,
    chain: crate::chain::Chain,
) -> Task<Message> {
    Task::perform(
        async move {
            debug!(%chain, "privacy pools: discovering pools from the 0xbow API");
            let pools = crate::pool::discover::discover_pools(network.as_ref(), &base_url, chain)
                .await
                .map_err(|e| e.to_string())?;
            info!(%chain, count = pools.len(), "privacy pools: discovered + verified pools");
            Ok::<_, String>(pools)
        },
        move |result| Message::PoolsDiscovered { chain, result },
    )
}

/// Sync one pool's state (chunked `getLogs` scan + note recovery + Helios root
/// check) for the active account. Slow (historical scan) — runs in the
/// background after discovery so the pool list isn't blocked on it.
fn spawn_pool_account_sync(
    network: Arc<dyn BalanceFetcher>,
    account: privacy_pools::Account,
    info: crate::pool::PoolInfo,
    cached: Option<crate::pool::sync::CachedNotes>,
) -> Task<Message> {
    let pool = info.pool;
    let chain = info.chain;
    Task::perform(
        async move {
            let provider = network
                .provider(info.chain)
                .await
                .ok_or_else(|| "no RPC configured for this chain".to_string())?;
            let (state, notes) =
                crate::pool::sync::sync_state(&provider, &info, &account, cached.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
            debug!(
                symbol = %info.symbol,
                accounts = state.accounts.len(),
                to_block = state.to_block,
                "privacy pools: synced pool"
            );
            Ok::<_, String>((state, notes))
        },
        move |result| Message::PoolSynced {
            pool,
            chain,
            result: PoolSyncResult(result),
        },
    )
}

/// Fetch which of `labels` are in the pool's approved Association Set (opt-in
/// 0xbow feed), for the per-account approval badges. Uses the shared proxied
/// HTTP client (not the RPC provider), so it takes no `network`.
fn spawn_pool_approval(
    asp_url: String,
    chain_id: u64,
    scope: String,
    pool: Address,
    labels: Vec<privacy_pools::Field>,
) -> Task<Message> {
    Task::perform(
        async move {
            crate::pool::asp::fetch_approved_labels(&asp_url, chain_id, &scope, &labels)
                .await
                .map_err(|e| e.to_string())
        },
        move |result| Message::PoolApproval { pool, result },
    )
}

/// Fetch a relayer fee quote for a withdrawal.
fn spawn_pool_quote(
    network: Arc<dyn BalanceFetcher>,
    req: pool_app::WithdrawRequest,
) -> Task<Message> {
    let _ = &network; // relayer client uses the shared proxied HTTP client, not the provider
    Task::perform(
        async move {
            let relayer = req
                .relayer
                .clone()
                .ok_or_else(|| "self-relay needs no quote".to_string())?;
            crate::pool::relayer::fetch_quote(
                &relayer,
                req.info.chain.chain_id(),
                req.amount,
                req.info.asset,
                req.target,
            )
            .await
            .map_err(|e| e.to_string())
        },
        move |result| Message::PoolQuoted { result },
    )
}

/// Title / subtitle / note for a pool sign-review overlay.
fn pool_review_labels(sign: &sign_review::PoolSign) -> (String, Option<String>, Option<String>) {
    match sign {
        sign_review::PoolSign::Deposit {
            symbol, approve, ..
        } => (
            format!("Deposit into the {symbol} pool"),
            Some("Funds join the pool's anonymity set.".to_string()),
            Some(
                if approve.is_some() {
                    "Two transactions: an ERC-20 approval, then the deposit. You pay gas; the \
                     deposit is public, withdrawals are private."
                } else {
                    "You pay gas from this account. The deposit is public; withdrawals are private."
                }
                .to_string(),
            ),
        ),
        sign_review::PoolSign::Ragequit { symbol, .. } => (
            format!("Ragequit the {symbol} deposit"),
            Some("Original-depositor exit — no relayer, no ASP.".to_string()),
            Some(
                "Ragequit returns your funds directly to this account and reveals that you \
                 deposited — it is NOT private. Use it only to recover funds."
                    .to_string(),
            ),
        ),
    }
}

/// Decode a pool EOA transaction's legs through the same clear-sign pipeline the
/// Send screen uses, so the review shows exactly what will be signed.
fn spawn_pool_prepare(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    from: Address,
    sign: sign_review::PoolSign,
    local_names: std::collections::HashMap<Address, String>,
) -> Task<Message> {
    Task::perform(
        async move {
            match sign {
                sign_review::PoolSign::Deposit {
                    chain,
                    symbol,
                    to,
                    value,
                    calldata,
                    approve,
                } => {
                    let mut legs = Vec::new();
                    if let Some((token, appr)) = approve {
                        let decoded = crate::decode::clear_sign::decode_transaction(
                            network.as_ref(),
                            chain,
                            from,
                            token,
                            appr.clone(),
                            U256::ZERO,
                            local_names.clone(),
                        )
                        .await;
                        legs.push(sign_review::ReviewLeg {
                            title: format!("Approve {symbol}"),
                            to: token,
                            value: U256::ZERO,
                            net: chain.into(),
                            calldata: appr,
                            decoded: Box::new(decoded),
                            sub_legs: Vec::new(),
                            self_admin: None,
                        });
                    }
                    let decoded = crate::decode::clear_sign::decode_transaction(
                        network.as_ref(),
                        chain,
                        from,
                        to,
                        calldata.clone(),
                        value,
                        local_names,
                    )
                    .await;
                    legs.push(sign_review::ReviewLeg {
                        title: format!("Deposit {symbol}"),
                        to,
                        value,
                        net: chain.into(),
                        calldata,
                        decoded: Box::new(decoded),
                        sub_legs: Vec::new(),
                        self_admin: None,
                    });
                    Ok::<_, String>(legs)
                }
                sign_review::PoolSign::Ragequit {
                    chain,
                    symbol,
                    pool,
                    calldata,
                } => {
                    let decoded = crate::decode::clear_sign::decode_transaction(
                        network.as_ref(),
                        chain,
                        from,
                        pool,
                        calldata.clone(),
                        U256::ZERO,
                        local_names,
                    )
                    .await;
                    Ok::<_, String>(vec![sign_review::ReviewLeg {
                        title: format!("Ragequit {symbol}"),
                        to: pool,
                        value: U256::ZERO,
                        net: chain.into(),
                        calldata,
                        decoded: Box::new(decoded),
                        sub_legs: Vec::new(),
                        self_admin: None,
                    }])
                }
            }
        },
        move |legs| Message::SignReviewPrepared {
            seq,
            steps: legs.map(|v| v.into_iter().map(sign_review::SignStep::RawTx).collect()),
        },
    )
}

/// Broadcast a confirmed pool EOA tx: an ERC-20 deposit sends + mines its
/// approval first, then the Entrypoint deposit; native deposits and ragequits
/// are a single tx. The parked signer is handed back for reclaim regardless.
fn spawn_pool_send(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    desc: AccountDescriptor,
    sign: sign_review::PoolSign,
) -> Task<Message> {
    let inner = handoff.clone();
    let kind = match &sign {
        sign_review::PoolSign::Deposit { .. } => pool_app::PoolTxKind::Deposit,
        sign_review::PoolSign::Ragequit { .. } => pool_app::PoolTxKind::Ragequit,
    };
    Task::perform(
        async move {
            let signer = match take_live_signer(&inner, &desc).await {
                Ok(s) => s,
                Err(e) => return Err::<Option<String>, String>(e),
            };
            let result = async {
                let (chain, to, value, calldata, approve) = match sign {
                    sign_review::PoolSign::Deposit {
                        chain,
                        to,
                        value,
                        calldata,
                        approve,
                        ..
                    } => (chain, to, value, calldata, approve),
                    sign_review::PoolSign::Ragequit {
                        chain,
                        pool,
                        calldata,
                        ..
                    } => (chain, pool, U256::ZERO, calldata, None),
                };
                let provider = network
                    .provider(chain)
                    .await
                    .ok_or_else(|| "no RPC configured for this chain".to_string())?;
                if let Some((token, appr)) = approve {
                    let h = crate::cow::onchain::send_contract_call(
                        &provider,
                        &signer,
                        chain,
                        token,
                        U256::ZERO,
                        appr,
                    )
                    .await?;
                    crate::cow::onchain::wait_for_receipt(&provider, h, 60).await?;
                }
                let hash = crate::cow::onchain::send_contract_call(
                    &provider, &signer, chain, to, value, calldata,
                )
                .await?;
                Ok::<Option<String>, String>(Some(hash.to_string()))
            }
            .await;
            if let Ok(mut g) = inner.lock() {
                *g = Some(signer);
            }
            result
        },
        move |result| Message::PoolSubmitted {
            result,
            signer: Some(handoff),
            kind,
        },
    )
}

/// Wait for a broadcast pool deposit to mine, then re-sync `chain`. The deposit
/// is one fire-and-forget leg, so the immediate re-sync `set_submitted` requests
/// scans a chain that doesn't include it yet; this second pass — gated on the
/// receipt — is what makes the new note + anonymity set appear automatically. A
/// revert or a poll timeout still re-syncs (harmless: it just re-reads the
/// unchanged state), so a slow/failed mine never strands the pane on stale data.
fn spawn_pool_wait_and_resync(
    network: Arc<dyn BalanceFetcher>,
    chain: crate::chain::Chain,
    hash: TxHash,
    pool: Option<Address>,
) -> Task<Message> {
    Task::perform(
        async move {
            if let Some(provider) = network.provider(chain).await {
                let _ = crate::cow::onchain::wait_for_receipt(&provider, hash, 60).await;
            }
            (chain, pool)
        },
        |(chain, pool)| Message::PoolResync { chain, pool },
    )
}

/// Re-sync the pool, fetch the ASP set, assemble + prove the withdrawal, and POST
/// it to the relayer (which submits on-chain and pays gas). The user signs
/// nothing on-chain, so no signer is parked.
fn spawn_pool_relayed_withdraw(
    network: Arc<dyn BalanceFetcher>,
    account: privacy_pools::Account,
    req: pool_app::WithdrawRequest,
    quote: crate::pool::relayer::QuoteResponse,
    asp_url: Option<String>,
    cached: Option<crate::pool::sync::CachedNotes>,
) -> Task<Message> {
    Task::perform(
        async move {
            let info = req.info.clone();
            let relayer = req
                .relayer
                .clone()
                .ok_or_else(|| "no relayer selected".to_string())?;
            let asp_url = asp_url.ok_or_else(|| {
                "enable the 0xbow association-set feed in Settings to withdraw privately"
                    .to_string()
            })?;
            let provider = network
                .provider(info.chain)
                .await
                .ok_or_else(|| "no RPC configured for this chain".to_string())?;

            // Recover this account's notes incrementally (cache + tail scan) —
            // not a from-deploy-block rescan.
            let (state, _notes) =
                crate::pool::sync::sync_state(&provider, &info, &account, cached.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
            let pa = state
                .accounts
                .get(req.account)
                .ok_or_else(|| "pool account not found — re-sync and retry".to_string())?;

            // Association set (compliance) + the state-tree leaves, both from the
            // single ASP fetch. The scope selects this pool (X-Pool-Scope header).
            let asp = crate::pool::asp::fetch_mt_leaves(
                &asp_url,
                info.chain.chain_id(),
                &info.scope_decimal(),
            )
            .await
            .map_err(|e| e.to_string())?;
            // State tree from the API, Helios-verified against the on-chain root.
            // If it's stale or unverifiable, fall back to a fresh full leaf scan.
            let (state_leaves, state_tree) = match crate::pool::sync::verified_state_tree(
                network.as_ref(),
                &info,
                &asp.state_leaves,
            )
            .await
            {
                Ok(tree) => (asp.state_leaves.clone(), tree),
                Err(e) => {
                    warn!(error = %e, "privacy pools: API state tree unusable — scanning leaves");
                    let logs = crate::pool::sync::scan(
                        &provider,
                        &info,
                        crate::pool::scan_from_block(info.chain),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    // Verify the *scanned* tree too — the raw-RPC log set isn't
                    // Helios-verified, so anchor it in `currentRoot()` just like
                    // the API path rather than trusting it blindly (fail closed;
                    // a bad/stale tree errors here instead of reverting on-chain).
                    let leaves = logs.state_leaves();
                    let tree =
                        crate::pool::sync::verified_state_tree(network.as_ref(), &info, &leaves)
                            .await
                            .map_err(|e| e.to_string())?;
                    (leaves, tree)
                }
            };
            let dest = crate::pool::flow::destination_from_quote(&info, &quote, req.target)
                .map_err(|e| e.to_string())?;
            let plan = crate::pool::flow::plan_withdrawal(
                &account,
                &info,
                pa,
                &state_leaves,
                &state_tree,
                &asp.asp_leaves,
                req.amount,
                &dest,
            )
            .map_err(|e| e.to_string())?;
            crate::pool::flow::matches_quote(&plan, &quote).map_err(|e| e.to_string())?;

            // Prove off the async runtime (CPU-bound, seconds).
            let inputs = plan.inputs.clone();
            let proof =
                tokio::task::spawn_blocking(move || crate::pool::prover::prove_withdraw(&inputs))
                    .await
                    .map_err(|e| format!("prove task: {e}"))?
                    .map_err(|e| e.to_string())?;

            // Hand the proof to the relayer to submit + pay gas.
            let res = crate::pool::relayer::submit(
                &relayer,
                info.chain.chain_id(),
                &info.scope_decimal(),
                plan.withdrawal.processooor,
                &plan.withdrawal.data,
                crate::pool::flow::snarkjs_proof(&proof),
                crate::pool::flow::public_signals(&proof),
                quote.fee_commitment.clone(),
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok::<Option<String>, String>(res.tx_hash)
        },
        move |result| Message::PoolSubmitted {
            result,
            signer: None,
            kind: pool_app::PoolTxKind::Withdrawal,
        },
    )
}

/// Re-sync, prove the ragequit (commitment) off-thread, and build the
/// `Pool.ragequit` calldata; the result opens the clear-sign review.
fn spawn_pool_ragequit_prove(
    network: Arc<dyn BalanceFetcher>,
    account: privacy_pools::Account,
    info: crate::pool::PoolInfo,
    account_index: usize,
) -> Task<Message> {
    Task::perform(
        async move {
            let provider = network
                .provider(info.chain)
                .await
                .ok_or_else(|| "no RPC configured for this chain".to_string())?;
            let logs =
                crate::pool::sync::scan(&provider, &info, crate::pool::scan_from_block(info.chain))
                    .await
                    .map_err(|e| e.to_string())?;
            let accounts = privacy_pools::recover_accounts(&account, info.scope, &logs, 10)
                .map_err(|e| e.to_string())?;
            let pa = accounts
                .get(account_index)
                .ok_or_else(|| "pool account not found — re-sync and retry".to_string())?;
            let note = pa
                .spendable()
                .ok_or_else(|| "nothing to ragequit in this pool account".to_string())?;
            let inputs = crate::pool::flow::ragequit_plan(note);
            let proof =
                tokio::task::spawn_blocking(move || crate::pool::prover::prove_ragequit(&inputs))
                    .await
                    .map_err(|e| format!("prove task: {e}"))?
                    .map_err(|e| e.to_string())?;
            let calldata =
                crate::pool::flow::ragequit_calldata(&proof).map_err(|e| e.to_string())?;
            Ok::<sign_review::PoolSign, String>(sign_review::PoolSign::Ragequit {
                chain: info.chain,
                symbol: info.symbol.clone(),
                pool: info.pool,
                calldata,
            })
        },
        move |result| Message::PoolRagequitReady { result },
    )
}

/// Place an order: ERC-20 (allowance → approve → sign → POST) or native ETH
/// (EthFlow `createOrder`). Runs the whole sequence in one task; the modal shows
/// a "Placing…" phase meanwhile. The signer rides in via `handoff` and back out
/// in the result message.
#[allow(clippy::too_many_arguments)]
fn spawn_cow_place(
    network: Arc<dyn BalanceFetcher>,
    host: CowHost,
    handoff: SignerHandoff,
    desc: AccountDescriptor,
    draft: SwapDraft,
    quote: crate::cow::api::QuoteResponse,
    user: Address,
    history: Option<CowHistory>,
) -> Task<Message> {
    let inner = handoff.clone();
    let chain = draft.chain;
    Task::perform(
        async move {
            let provider =
                match provider_for(&network, crate::chain::NetworkId::Builtin(chain)).await {
                    Some(p) => p,
                    None => {
                        return Err::<TrackedOrder, String>("no execution RPC configured".into());
                    }
                };
            let signer = match take_live_signer(&inner, &desc).await {
                Ok(s) => s,
                Err(e) => return Err::<TrackedOrder, String>(e),
            };
            let result = cow_place_order(
                &network,
                &provider,
                &signer,
                &draft,
                &quote,
                user,
                history.as_ref(),
            )
            .await;
            if let Ok(mut g) = inner.lock() {
                *g = Some(signer);
            }
            result
        },
        move |result| Message::Signed {
            tag: SignTag::Cow { host },
            signer: Some(handoff),
            result: result.map(|order| SignOutcome::Order(Box::new(order))),
        },
    )
}

/// revm preflight of a CoW on-chain leg (ERC-20 `approve` or EthFlow
/// `createOrder`) against Helios-verified state. Returns `Err` with the decoded
/// revert reason if the tx would revert/halt — so we never spend gas on a doomed
/// transaction (critical for the native path, where the gas is real ETH). A sim
/// that can't run (state unavailable, custom network) is advisory and passes.
/// The swap itself settles off-chain via solvers, so this covers only the
/// on-chain legs — there's nothing else for revm to simulate.
async fn cow_preflight_sim(
    network: &Arc<dyn BalanceFetcher>,
    chain: crate::chain::Chain,
    from: Address,
    to: Address,
    value: U256,
    input: Bytes,
) -> Result<(), String> {
    use crate::wallet::sim::{CallSpec, SimOutcome, simulate_call};
    let spec = CallSpec {
        chain,
        from,
        to,
        value,
        input,
        nonce: 0,
    };
    match simulate_call(network.clone(), &spec).await {
        Ok(r) => match r.outcome {
            SimOutcome::Revert { reason, .. } => Err(format!("preflight: would revert — {reason}")),
            SimOutcome::Halt { reason } => Err(format!("preflight: would fail — {reason}")),
            // Success or Unavailable → don't block.
            _ => Ok(()),
        },
        Err(e) => {
            warn!(error = %e, "cow: preflight simulation unavailable (proceeding)");
            Ok(())
        }
    }
}

/// The order-placement sequence shared by both surfaces. The ERC-20 order's signature is recorded
/// in Settings → Signed messages (`history`); a native order signs a transaction, not a message.
async fn cow_place_order(
    network: &Arc<dyn BalanceFetcher>,
    provider: &alloy::providers::RootProvider<alloy::network::Ethereum>,
    signer: &KaoSigner,
    draft: &SwapDraft,
    quote: &crate::cow::api::QuoteResponse,
    user: Address,
    history: Option<&CowHistory>,
) -> Result<TrackedOrder, String> {
    let chain = draft.chain;
    let q = &quote.quote;
    // Modern CoW orders carry feeAmount = 0; the user parts with the full input
    // (quote sellAmount + feeAmount) and solvers take their fee from the price.
    let full_sell = q.sell_amount.saturating_add(q.fee_amount);
    // Market-order appData: `orderClass = market` is what makes solvers fill the
    // order at the quoted price. Without it the orderbook books a *limit* order,
    // which only fills if the price gap covers the fee — so a near-market swap
    // sits OPEN forever. We sign the hash and provide the matching pre-image.
    let (full_app_data, app_data_hash) = cow::market_app_data(draft.slippage_bps);
    if draft.is_native {
        // Native ETH → EthFlow on-chain createOrder (msg.value = the full sell).
        let data = cow::ethflow::build_ethflow_data(
            draft.buy_token,
            user,
            full_sell,
            q.buy_amount,
            q.valid_to,
            quote.id.unwrap_or_default(),
            draft.slippage_bps,
            app_data_hash,
        );
        // The native path never POSTs an order body, so upload the appData
        // pre-image first — otherwise the orderbook only sees the bare hash and
        // books a limit order. Best-effort: a transient PUT failure shouldn't
        // burn the user's ETH, though the order then risks limit classification.
        if let Err(e) =
            cow::api::upload_app_data(chain, &format!("{app_data_hash:#x}"), &full_app_data).await
        {
            warn!(error = %e, "cow: appData upload failed (native order may book as limit)");
        }
        let calldata = cow::ethflow::create_order_calldata(&data);
        let value = cow::ethflow::msg_value(&data);
        // revm preflight before spending gas: catch a reverting createOrder
        // (wrong params, contract guards) without losing the up-front ETH.
        cow_preflight_sim(network, chain, user, cow::ETHFLOW, value, calldata.clone()).await?;
        let hash = cow::onchain::send_contract_call(
            provider,
            signer,
            chain,
            cow::ETHFLOW,
            value,
            calldata,
        )
        .await?;
        cow::onchain::wait_for_receipt(provider, hash, 40).await?;
        let uid = cow::ethflow::ethflow_uid(&data, chain)?;
        Ok(TrackedOrder {
            uid: cow::order::uid_hex(&uid),
            chain,
            owner: user,
            kind: cow::order::OrderKind::Sell,
            sell_token: draft.sell_token,
            buy_token: draft.buy_token,
            sell_symbol: draft.sell_symbol.clone(),
            buy_symbol: draft.buy_symbol.clone(),
            sell_amount: draft.sell_amount,
            buy_amount: cow::order::apply_slippage(q.buy_amount, draft.slippage_bps),
            sell_decimals: draft.sell_decimals,
            buy_decimals: draft.buy_decimals,
            valid_to: q.valid_to,
            status: OrderStatus::Open,
            executed: None,
            is_ethflow: true,
        })
    } else {
        // ERC-20 → ensure the vault relayer is approved, then sign + POST.
        let allowance = cow::onchain::read_allowance(provider, draft.sell_token, user).await?;
        info!(
            chain_id = chain.chain_id(),
            owner = %user,
            token = %draft.sell_token,
            allowance = %allowance,
            full_sell = %full_sell,
            needs_approve = allowance < full_sell,
            "cow: erc20 allowance check",
        );
        let needs_approve = allowance < full_sell;
        if needs_approve {
            // revm preflight the approve — catches e.g. USDT, which reverts on a
            // non-zero→non-zero approve, before we spend gas on it.
            cow_preflight_sim(
                network,
                chain,
                user,
                draft.sell_token,
                U256::ZERO,
                cow::onchain::approve_calldata(U256::MAX),
            )
            .await?;
            let hash =
                cow::onchain::approve_relayer(provider, signer, chain, draft.sell_token, U256::MAX)
                    .await?;
            cow::onchain::wait_for_receipt(provider, hash, 40).await?;
        }
        let order = cow::order::build_sell_order(
            draft.sell_token,
            draft.buy_token,
            user,
            full_sell,
            q.buy_amount,
            q.valid_to,
            draft.slippage_bps,
            app_data_hash,
        );
        let quote_id = quote.id;
        let posted = order.clone();
        let submit = move |sig: alloy::primitives::Signature| async move {
            // Register the appData doc first, mirroring the cow-sdk (which uploads
            // before posting). The order body also carries the full pre-image, so a
            // transient failure here isn't fatal — log and proceed.
            let app_data_hex = format!("{app_data_hash:#x}");
            if let Err(e) = cow::api::upload_app_data(chain, &app_data_hex, &full_app_data).await {
                warn!(error = %e, "cow: appData upload failed (proceeding; order carries the pre-image)");
            }
            let body = cow::api::OrderCreation {
                sell_token: posted.sellToken,
                buy_token: posted.buyToken,
                receiver: posted.receiver,
                sell_amount: posted.sellAmount,
                buy_amount: posted.buyAmount,
                valid_to: posted.validTo,
                // POST the exact pre-image of the signed appData hash (and the hash
                // itself) so the orderbook reproduces it and reads orderClass=market.
                app_data: full_app_data,
                app_data_hash: app_data_hex,
                fee_amount: posted.feeAmount,
                kind: "sell".to_string(),
                partially_fillable: false,
                sell_token_balance: "erc20".to_string(),
                buy_token_balance: "erc20".to_string(),
                signing_scheme: "eip712".to_string(),
                signature: format!("0x{}", alloy::hex::encode(sig.as_bytes())),
                from: user,
                quote_id,
            };
            // POST with a short retry when we *just* approved: on Base a tx is
            // visible to us via a ~200ms flashblock preconfirmation, but CoW's
            // orderbook only sees the allowance once it indexes the canonical block
            // — a few seconds later. POSTing in that window 400s with "must give
            // allowance to VaultRelayer" even though the approval is on-chain. Retry
            // a few times so the orderbook can catch up. (No race when allowance was
            // already present — `needs_approve` is false and we post once.)
            let mut uid_result = cow::api::post_order(chain, &body).await;
            if needs_approve {
                let mut attempt = 0u32;
                while let Err(e) = &uid_result {
                    if attempt >= 5 || !e.to_lowercase().contains("allowance") {
                        break;
                    }
                    attempt += 1;
                    warn!(
                        attempt,
                        error = %e,
                        "cow: orderbook hasn't indexed the fresh approval yet; retrying POST",
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    uid_result = cow::api::post_order(chain, &body).await;
                }
            }
            uid_result
        };
        let uid =
            cow_sign_submit_order(signer, &order, chain, history, &order_tokens(draft), submit)
                .await?;
        Ok(TrackedOrder {
            uid,
            chain,
            owner: user,
            kind: cow::order::OrderKind::Sell,
            sell_token: draft.sell_token,
            buy_token: draft.buy_token,
            sell_symbol: draft.sell_symbol.clone(),
            buy_symbol: draft.buy_symbol.clone(),
            sell_amount: draft.sell_amount,
            buy_amount: order.buyAmount,
            sell_decimals: draft.sell_decimals,
            buy_decimals: draft.buy_decimals,
            valid_to: q.valid_to,
            status: OrderStatus::Open,
            executed: None,
            is_ethflow: false,
        })
    }
}

/// The tokens `draft` trades, as the history records them.
fn order_tokens(draft: &SwapDraft) -> crate::cow::history::OrderTokens {
    crate::cow::history::OrderTokens {
        sell_symbol: draft.sell_symbol.clone(),
        sell_decimals: draft.sell_decimals,
        buy_symbol: draft.buy_symbol.clone(),
        buy_decimals: draft.buy_decimals,
    }
}

/// The EOA order's signature, from signing to the orderbook's answer: sign `order` (EIP-712) with
/// `signer`, record it in `history`, hand it to `submit` (the appData upload + POST, which returns
/// the UID) and settle the record by the answer. `submit` is a parameter so tests can stand in for
/// the orderbook.
async fn cow_sign_submit_order<F, Fut>(
    signer: &KaoSigner,
    order: &cow::order::Order,
    chain: crate::chain::Chain,
    history: Option<&CowHistory>,
    tokens: &crate::cow::history::OrderTokens,
    submit: F,
) -> Result<String, String>
where
    F: FnOnce(alloy::primitives::Signature) -> Fut,
    Fut: std::future::Future<Output = Result<String, String>>,
{
    let sig = cow::order::sign_order(signer, order, &cow::order::cow_domain(chain)).await?;
    let pending = history.map(|h| h.order_signed(order, chain, tokens, &sig.as_bytes()));
    let result = submit(sig).await;
    if let Some(p) = pending {
        p.settle(&result);
    }
    result
}

/// [`cow_sign_submit_order`] for a Safe: the owners sign the order digest as an EIP-1271
/// `SafeMessage`, the blob is recorded, checked against the live Safe (`isValidSignature`)
/// before it leaves the wallet, then handed to `submit`. A blob the Safe rejects never reaches the
/// orderbook: its record is settled not delivered.
#[allow(clippy::too_many_arguments)]
async fn cow_sign_submit_order_safe<F, Fut>(
    network: &Arc<dyn BalanceFetcher>,
    owners: &[KaoSigner],
    order: &cow::order::Order,
    safe: Address,
    chain: crate::chain::Chain,
    history: Option<&CowHistory>,
    tokens: &crate::cow::history::OrderTokens,
    submit: F,
) -> Result<String, String>
where
    F: FnOnce(Bytes) -> Fut,
    Fut: std::future::Future<Output = Result<String, String>>,
{
    let order_digest = cow::order::order_digest(order, &cow::order::cow_domain(chain));
    let signature = cow::safe_sig::sign_eip1271_digest(
        owners,
        order_digest,
        safe,
        chain,
        crate::safe::tx::OwnerSigMode::Auto,
    )
    .await?;
    let pending = history.map(|h| h.order_signed(order, chain, tokens, &signature));
    let result = async {
        cow::safe_sig::verify_eip1271_on_chain(
            network.as_ref(),
            safe,
            chain,
            order_digest,
            &signature,
        )
        .await?;
        submit(signature).await
    }
    .await;
    if let Some(p) = pending {
        p.settle(&result);
    }
    result
}

/// Everything the Safe-swap place task needs that isn't in the draft/quote:
/// the Safe identity + chain, the version/trust gate inputs, the owner
/// descriptors to sign with (built into live signers inside the task), and a
/// preferred Local gas-payer (else the first owner self-pays the approval).
/// Assembled on the UI thread by [`WalletScreen::build_safe_swap_ctx`].
struct SafeSwapCtx {
    safe: Address,
    chain: crate::chain::Chain,
    version: String,
    trust: crate::wallet::SafeTrust,
    signer_owners: Vec<AccountDescriptor>,
    local_executor_key: Option<B256>,
}

/// What a Safe name-write task needs: the Safe address, the owner descriptors to
/// sign with (built into live signers inside the task), and a preferred Local
/// gas-payer (else the first owner self-pays). Mainnet is implied — the name
/// registries are Mainnet-pinned, and [`WalletScreen::build_safe_name_ctx`]
/// only yields a context for a Mainnet Safe.
#[derive(Clone)]
struct SafeNameCtx {
    safe: Address,
    owners: Vec<AccountDescriptor>,
    executor_key: Option<B256>,
}

/// Build, sign (with the Safe's owners), and broadcast `(to, value, calldata)`
/// as a Safe `execTransaction` on `chain`; returns the execTransaction hash.
/// The generic Safe-call executor behind the name-write tasks — same shape as
/// the swap approval / EthFlow legs (build at the live nonce, cross-check the
/// hash, sign every owner, execute via the gas-paying executor).
#[allow(clippy::too_many_arguments)]
async fn execute_call_as_safe_tx(
    network: &Arc<dyn BalanceFetcher>,
    provider: &alloy::providers::RootProvider<alloy::network::Ethereum>,
    owners: &[KaoSigner],
    executor: &KaoSigner,
    safe: Address,
    chain: crate::chain::Chain,
    to: Address,
    value: U256,
    calldata: Bytes,
) -> Result<TxHash, String> {
    use crate::safe::tx::{
        Operation, SafeTxInput, assemble_signatures, build_safe_tx_with_nonce, current_safe_nonce,
        execute_safe_tx, safe_domain, safe_tx_hash, sign_owner, verify_safe_tx_before_signing,
    };
    let nonce = current_safe_nonce(network.as_ref(), safe, chain).await?;
    let tx = build_safe_tx_with_nonce(
        SafeTxInput {
            to,
            value,
            data: calldata,
            operation: Operation::Call,
        },
        nonce,
    );
    let domain = safe_domain(safe, chain);
    let local_hash = safe_tx_hash(&tx, &domain);
    verify_safe_tx_before_signing(network.as_ref(), &tx, safe, chain, local_hash).await?;
    let mut sigs = Vec::with_capacity(owners.len());
    for owner in owners {
        sigs.push(
            sign_owner(
                owner,
                &tx,
                &domain,
                local_hash,
                crate::safe::tx::OwnerSigMode::Auto,
            )
            .await?,
        );
    }
    let packed = assemble_signatures(sigs)?;
    execute_safe_tx(provider, executor, safe, chain, tx, packed).await
}

/// Build the Safe's owner signers + executor and run a single Mainnet name
/// `execTransaction` carrying `call` = `(to, value, calldata)`, waiting for it
/// to mine. Shared by every `spawn_name_*_safe`.
async fn run_name_write_as_safe(
    network: &Arc<dyn BalanceFetcher>,
    ctx: &SafeNameCtx,
    call: (Address, U256, Bytes),
) -> Result<TxHash, String> {
    let chain = crate::chain::Chain::Mainnet;
    let provider = network
        .provider(chain)
        .await
        .ok_or_else(|| "no Ethereum mainnet RPC configured".to_string())?;
    let mut owners = Vec::with_capacity(ctx.owners.len());
    for desc in &ctx.owners {
        owners.push(crate::wallet::build_owner_signer(desc).await?);
    }
    if owners.is_empty() {
        return Err("no signable owners for this Safe".into());
    }
    let local_exec;
    let executor: &KaoSigner = match ctx.executor_key {
        Some(key) => {
            let s = crate::wallet::signer_from_bytes(&key).map_err(|e| e.to_string())?;
            local_exec = KaoSigner::Local(s);
            &local_exec
        }
        None => &owners[0],
    };
    let (to, value, cd) = call;
    let hash = execute_call_as_safe_tx(
        network, &provider, &owners, executor, ctx.safe, chain, to, value, cd,
    )
    .await?;
    await_mined(network, hash).await?;
    Ok(hash)
}

/// Commit-reveal step 1 from a Safe (the commitment bakes `plan.owner` = the
/// Safe). Mirrors [`spawn_name_commit`] but executes as a Safe tx; the parked
/// active signer rides back via the `handoff` untouched.
fn spawn_name_commit_safe(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    ctx: SafeNameCtx,
    plan: RegisterPlan,
) -> Task<Message> {
    let tag_plan = plan.clone();
    Task::perform(
        async move {
            let call = crate::names::manage::commit_call_for(&*network, &plan).await?;
            let hash = run_name_write_as_safe(&network, &ctx, call).await?;
            Ok::<_, String>(hash)
        },
        move |result| Message::Signed {
            tag: SignTag::NameCommit { plan: tag_plan },
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// Commit-reveal step 2 (reveal/register) from a Safe.
fn spawn_name_register_safe(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    ctx: SafeNameCtx,
    plan: RegisterPlan,
) -> Task<Message> {
    Task::perform(
        async move {
            let call = crate::names::manage::register_call_for(&*network, &plan).await?;
            let hash = run_name_write_as_safe(&network, &ctx, call).await?;
            Ok::<_, String>(hash)
        },
        move |result| Message::Signed {
            tag: SignTag::NameRegister,
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// XNS one-shot registration from a Safe — the Safe becomes the permanent owner
/// (XNS binds to the inner `msg.sender`).
fn spawn_name_register_xns_safe(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    ctx: SafeNameCtx,
    namespace: String,
    label: String,
) -> Task<Message> {
    Task::perform(
        async move {
            let call =
                crate::names::manage::register_xns_call_for(&*network, &namespace, &label).await?;
            let hash = run_name_write_as_safe(&network, &ctx, call).await?;
            Ok::<_, String>(hash)
        },
        move |result| Message::Signed {
            tag: SignTag::NameRegister,
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// Renew an owned name from a Safe.
fn spawn_name_renew_safe(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    ctx: SafeNameCtx,
    namespace: Namespace,
    label: String,
    years: u32,
) -> Task<Message> {
    let name = format!("{label}{}", namespace.tld());
    Task::perform(
        async move {
            let duration = crate::names::registrar::ens_duration_secs(years);
            let call = crate::names::manage::renew_call_for(&*network, namespace, &label, duration)
                .await?;
            let hash = run_name_write_as_safe(&network, &ctx, call).await?;
            Ok::<_, String>(hash)
        },
        move |result| Message::Signed {
            tag: SignTag::NameRenew { name },
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// Repoint an owned name from a Safe (the resolver authorizes the Safe owner).
fn spawn_name_set_recipient_safe(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    ctx: SafeNameCtx,
    namespace: Namespace,
    label: String,
    recipient: Address,
) -> Task<Message> {
    let name = format!("{label}{}", namespace.tld());
    Task::perform(
        async move {
            let call = crate::names::manage::set_recipient_call_for(namespace, &label, recipient);
            let hash = run_name_write_as_safe(&network, &ctx, call).await?;
            Ok::<_, String>(hash)
        },
        move |result| Message::Signed {
            tag: SignTag::NameSetRecipient { name },
            signer: Some(handoff),
            result: result.map(SignOutcome::Tx),
        },
    )
}

/// Place a CoW order *from a Safe* via EIP-1271. Builds live signers for the
/// Safe's owners (software or hardware), then runs [`cow_place_order_safe`].
/// Reuses the `CowPlaced` result message — the `handoff` carries the parked
/// active signer straight back through untouched (the Safe path signs with
/// freshly-built owner signers, not the active one).
#[allow(clippy::too_many_arguments)]
fn spawn_cow_place_safe(
    network: Arc<dyn BalanceFetcher>,
    host: CowHost,
    handoff: SignerHandoff,
    draft: SwapDraft,
    quote: crate::cow::api::QuoteResponse,
    ctx: SafeSwapCtx,
    pin: Option<sign_review::CowSafePin>,
    history: Option<CowHistory>,
) -> Task<Message> {
    Task::perform(
        async move {
            let provider = match provider_for(&network, crate::chain::NetworkId::Builtin(ctx.chain))
                .await
            {
                Some(p) => p,
                None => return Err::<TrackedOrder, String>("no execution RPC configured".into()),
            };
            // Build one signer per owner up front (hardware opens a transport
            // once), reused for both the approval SafeTx and the EIP-1271 order.
            let mut owners = Vec::with_capacity(ctx.signer_owners.len());
            for desc in &ctx.signer_owners {
                match crate::wallet::build_owner_signer(desc).await {
                    Ok(s) => owners.push(s),
                    Err(e) => return Err(e), // already friendly (see build_owner_signer)
                }
            }
            if owners.is_empty() {
                return Err("no signable owners for this Safe".into());
            }
            // Executor: prefer a Local gas-payer; else the first owner self-pays.
            let local_exec;
            let executor: &KaoSigner = match ctx.local_executor_key {
                Some(key) => {
                    let s = crate::wallet::signer_from_bytes(&key)
                        .map_err(|e| format!("derive executor: {e}"))?;
                    local_exec = KaoSigner::Local(s);
                    &local_exec
                }
                None => &owners[0],
            };
            cow_place_order_safe(
                &network,
                &provider,
                &owners,
                executor,
                &draft,
                &quote,
                &ctx,
                pin,
                history.as_ref(),
            )
            .await
        },
        move |result| Message::Signed {
            tag: SignTag::Cow { host },
            signer: Some(handoff),
            result: result.map(|order| SignOutcome::Order(Box::new(order))),
        },
    )
}

/// The Safe variant of [`cow_place_order`] — ERC-20 sells only. Every signature
/// is a Safe owner action: the vault-relayer approval (when the Safe's
/// allowance is short) is an on-chain `execTransaction`, and the order itself
/// carries an EIP-1271 signature the orderbook validates against the Safe's
/// `isValidSignature`. We verify that signature against the live contract
/// before POSTing, so a bad derivation fails closed. Native-ETH (EthFlow) sells
/// aren't supported from a Safe yet — EthFlow's `createOrder` is a separate
/// on-chain Safe-tx mechanism — so they're rejected up front.
#[allow(clippy::too_many_arguments)]
/// Build the Safe transaction that places a native-ETH EthFlow order: a
/// value-bearing `Call` to `ETHFLOW.createOrder`, the ETH (`msg_value` = the
/// sell amount) forwarded from the Safe's balance by `execTransaction`. Pure —
/// no network/signer — so the `(to, value, selector)` wrapping is unit-testable.
fn ethflow_safe_tx(data: &cow::ethflow::EthFlowData, nonce: u64) -> crate::safe::SafeTx {
    use crate::safe::tx::{Operation, SafeTxInput, build_safe_tx_with_nonce};
    build_safe_tx_with_nonce(
        SafeTxInput {
            to: cow::ETHFLOW,
            value: cow::ethflow::msg_value(data),
            data: cow::ethflow::create_order_calldata(data),
            operation: Operation::Call,
        },
        nonce,
    )
}

/// Scan the prepared review steps for the Safe artifacts to pin — the
/// `execTransaction` nonce + hash and the EIP-1271 message hash — so the sign
/// path can refuse to sign anything the review didn't show. `None` for an EOA
/// swap (no Safe steps).
fn cow_pin_from_steps(steps: &[sign_review::SignStep]) -> Option<sign_review::CowSafePin> {
    let mut pin = sign_review::CowSafePin {
        exec_nonce: 0,
        exec_hash: None,
        msg_hash: None,
    };
    let mut saw_safe = false;
    for s in steps {
        match s {
            sign_review::SignStep::SafeExec(x) => {
                pin.exec_nonce = x.nonce;
                pin.exec_hash = Some(x.safe_tx_hash);
                saw_safe = true;
            }
            sign_review::SignStep::SafeMessage(m) => {
                pin.msg_hash = Some(m.message_hash);
                saw_safe = true;
            }
            sign_review::SignStep::RawTx(_)
            | sign_review::SignStep::Delegation(_)
            | sign_review::SignStep::Typed(_)
            | sign_review::SignStep::Send(_)
            | sign_review::SignStep::SafeSend(_)
            | sign_review::SignStep::UserOp(_)
            | sign_review::SignStep::WcOrigin(_)
            | sign_review::SignStep::WcMessage(_)
            | sign_review::SignStep::WcTyped(_)
            | sign_review::SignStep::WcSafeMessage(_)
            | sign_review::SignStep::WcTxFees(_) => {}
        }
    }
    saw_safe.then_some(pin)
}

/// Refuse if the Safe's live nonce moved past the one the review pinned — so we
/// never sign a `SafeTx` at a nonce that would revert on execution (or, worse,
/// sign a hash the user never saw).
fn check_pinned_nonce(live: u64, pinned: u64) -> Result<(), String> {
    if live != pinned {
        return Err(format!(
            "Safe nonce advanced since review ({pinned} → {live}) — go back and review again"
        ));
    }
    Ok(())
}

/// The propose path's nonce rule: a proposal may sit *ahead* of the live nonce
/// — that is what a queue is — but never behind it.
///
/// Requiring equality here made a future-nonce proposal structurally
/// impossible, which is why every batch was filed at the live nonce regardless
/// of what co-signers had already queued there: two proposals for one slot,
/// whichever executes first voiding the other, and nothing on screen saying so.
/// A pin the Safe has already passed is the one case still worth refusing —
/// that proposal can never execute.
fn check_queued_nonce(live: u64, pinned: u64) -> Result<(), String> {
    if live > pinned {
        return Err(format!(
            "This Safe has already executed past nonce {pinned} (it is now at {live}) — the \
             proposal could never execute. Go back and review again."
        ));
    }
    Ok(())
}

/// Refuse unless the rebuilt Safe-tx hash equals the one shown at review.
fn check_pinned_exec_hash(rebuilt: B256, pinned: Option<B256>) -> Result<(), String> {
    match pinned {
        Some(p) if p == rebuilt => Ok(()),
        Some(_) => Err("safe-tx differs from the reviewed hash — refusing to sign".to_string()),
        None => Err("internal: Safe swap missing its reviewed hash".to_string()),
    }
}

/// Refuse unless the rebuilt EIP-1271 message hash equals the reviewed one.
fn check_pinned_msg_hash(rebuilt: B256, pinned: Option<B256>) -> Result<(), String> {
    match pinned {
        Some(p) if p == rebuilt => Ok(()),
        Some(_) => {
            Err("order differs from the reviewed EIP-1271 hash — refusing to sign".to_string())
        }
        None => Err("internal: Safe order missing its reviewed message hash".to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn cow_place_order_safe(
    network: &Arc<dyn BalanceFetcher>,
    provider: &alloy::providers::RootProvider<alloy::network::Ethereum>,
    owners: &[KaoSigner],
    executor: &KaoSigner,
    draft: &SwapDraft,
    quote: &crate::cow::api::QuoteResponse,
    ctx: &SafeSwapCtx,
    pin: Option<sign_review::CowSafePin>,
    history: Option<&CowHistory>,
) -> Result<TrackedOrder, String> {
    use crate::safe::tx::{
        Operation, SafeTxInput, assemble_signatures, build_safe_tx_with_nonce, current_safe_nonce,
        ensure_signable_version, execute_safe_tx, safe_domain as safe_tx_domain, safe_tx_hash,
        sign_owner, verify_safe_tx_before_signing,
    };
    if let Some(reason) = ctx.trust.signing_block_reason() {
        return Err(reason.to_string());
    }
    ensure_signable_version(&ctx.version)?;
    // Every Safe swap is reviewed before it's signed, so the pin must be present.
    let pin = pin.ok_or("internal: Safe swap confirmed before its review pin was ready")?;

    let chain = ctx.chain;
    let safe = ctx.safe;
    let q = &quote.quote;
    let full_sell = q.sell_amount.saturating_add(q.fee_amount);
    let (full_app_data, app_data_hash) = cow::market_app_data(draft.slippage_bps);

    if draft.is_native {
        // Native ETH → the Safe calls `ETHFLOW.createOrder` as a value-bearing
        // `execTransaction`. The EthFlow contract becomes the GPv2 order owner
        // and signs the WETH order via its own EIP-1271, so — unlike the ERC-20
        // path — there's no order signature to build and no relayer approval:
        // the Safe's ETH rides along as the inner-call value. The Safe is the
        // `createOrder` caller, so an expiry refund returns to the Safe, and
        // `receiver = safe` sends the bought tokens to the Safe.
        let data = cow::ethflow::build_ethflow_data(
            draft.buy_token,
            safe,
            full_sell,
            q.buy_amount,
            q.valid_to,
            quote.id.unwrap_or_default(),
            draft.slippage_bps,
            app_data_hash,
        );
        // The native path never POSTs an order body, so the orderbook learns the
        // appData (and thus `orderClass = market`) only from this upload.
        let app_data_hex = format!("{app_data_hash:#x}");
        if let Err(e) = cow::api::upload_app_data(chain, &app_data_hex, &full_app_data).await {
            warn!(error = %e, "cow(safe): appData upload failed (native order may book as limit)");
        }
        // Sign at the reviewed nonce (refuse if it moved) and assert the hash
        // equals what the review displayed — sign exactly what was shown.
        let live_nonce = current_safe_nonce(network.as_ref(), safe, chain).await?;
        check_pinned_nonce(live_nonce, pin.exec_nonce)?;
        let tx = ethflow_safe_tx(&data, pin.exec_nonce);
        // revm-preflight the inner `createOrder` the Safe will make — native gas
        // is real ETH, so catch a revert (wrong params, underfunded) before
        // spending it. Advisory: an unrunnable sim doesn't block.
        cow_preflight_sim(network, chain, safe, tx.to, tx.value, tx.data.clone()).await?;
        let domain = safe_tx_domain(safe, chain);
        let local_hash = safe_tx_hash(&tx, &domain);
        check_pinned_exec_hash(local_hash, pin.exec_hash)?;
        verify_safe_tx_before_signing(network.as_ref(), &tx, safe, chain, local_hash).await?;
        let mut sigs = Vec::with_capacity(owners.len());
        for owner in owners {
            sigs.push(
                sign_owner(
                    owner,
                    &tx,
                    &domain,
                    local_hash,
                    crate::safe::tx::OwnerSigMode::Auto,
                )
                .await?,
            );
        }
        let packed = assemble_signatures(sigs)?;
        let hash = execute_safe_tx(provider, executor, safe, chain, tx, packed).await?;
        cow::onchain::wait_for_receipt(provider, hash, 40).await?;
        let uid = cow::ethflow::ethflow_uid(&data, chain)?;
        return Ok(TrackedOrder {
            uid: cow::order::uid_hex(&uid),
            chain,
            owner: safe,
            kind: cow::order::OrderKind::Sell,
            sell_token: draft.sell_token,
            buy_token: draft.buy_token,
            sell_symbol: draft.sell_symbol.clone(),
            buy_symbol: draft.buy_symbol.clone(),
            sell_amount: draft.sell_amount,
            buy_amount: cow::order::apply_slippage(q.buy_amount, draft.slippage_bps),
            sell_decimals: draft.sell_decimals,
            buy_decimals: draft.buy_decimals,
            valid_to: q.valid_to,
            status: OrderStatus::Open,
            executed: None,
            is_ethflow: true,
        });
    }

    // ── ERC-20 path: approve the vault relayer (if short), then place an
    //    EIP-1271-signed order. ──
    // 1. Approve the vault relayer if the Safe's allowance is short — as a Safe
    //    `execTransaction` signed by the owners, mined before we sign the order.
    let allowance = cow::onchain::read_allowance(provider, draft.sell_token, safe).await?;
    let needs_approve = allowance < full_sell;
    info!(
        chain_id = chain.chain_id(),
        safe = %safe,
        token = %draft.sell_token,
        allowance = %allowance,
        full_sell = %full_sell,
        needs_approve,
        "cow(safe): erc20 allowance check",
    );
    // The reviewed set must still match: an approve was shown iff one is needed now.
    if needs_approve != pin.exec_hash.is_some() {
        return Err("token allowance changed since review — go back and review again".to_string());
    }
    if needs_approve {
        let live_nonce = current_safe_nonce(network.as_ref(), safe, chain).await?;
        check_pinned_nonce(live_nonce, pin.exec_nonce)?;
        let approve_tx = build_safe_tx_with_nonce(
            SafeTxInput {
                to: draft.sell_token,
                value: U256::ZERO,
                data: cow::onchain::approve_calldata(U256::MAX),
                operation: Operation::Call,
            },
            pin.exec_nonce,
        );
        let domain = safe_tx_domain(safe, chain);
        let local_hash = safe_tx_hash(&approve_tx, &domain);
        check_pinned_exec_hash(local_hash, pin.exec_hash)?;
        verify_safe_tx_before_signing(network.as_ref(), &approve_tx, safe, chain, local_hash)
            .await?;
        let mut sigs = Vec::with_capacity(owners.len());
        for owner in owners {
            sigs.push(
                sign_owner(
                    owner,
                    &approve_tx,
                    &domain,
                    local_hash,
                    crate::safe::tx::OwnerSigMode::Auto,
                )
                .await?,
            );
        }
        let packed = assemble_signatures(sigs)?;
        let hash = execute_safe_tx(provider, executor, safe, chain, approve_tx, packed).await?;
        cow::onchain::wait_for_receipt(provider, hash, 40).await?;
    }

    // 2. Build the order (receiver = the Safe), sign EIP-1271, and verify the
    //    blob against the live Safe before it leaves the wallet
    //    (`cow_sign_submit_order_safe`, which records the signature).
    let order = cow::order::build_sell_order(
        draft.sell_token,
        draft.buy_token,
        safe,
        full_sell,
        q.buy_amount,
        q.valid_to,
        draft.slippage_bps,
        app_data_hash,
    );
    let order_domain = cow::order::cow_domain(chain);
    let order_digest = cow::order::order_digest(&order, &order_domain);
    // Assert the EIP-1271 message hash matches what was reviewed before signing.
    check_pinned_msg_hash(
        cow::safe_sig::safe_message_hash(order_digest, safe, chain),
        pin.msg_hash,
    )?;
    // 3. Upload the appData pre-image, then POST the eip1271 order.
    let quote_id = quote.id;
    let posted = order.clone();
    let submit = move |signature: Bytes| async move {
        let app_data_hex = format!("{app_data_hash:#x}");
        if let Err(e) = cow::api::upload_app_data(chain, &app_data_hex, &full_app_data).await {
            warn!(error = %e, "cow(safe): appData upload failed (proceeding; order carries the pre-image)");
        }
        let body = cow::api::OrderCreation {
            sell_token: posted.sellToken,
            buy_token: posted.buyToken,
            receiver: posted.receiver,
            sell_amount: posted.sellAmount,
            buy_amount: posted.buyAmount,
            valid_to: posted.validTo,
            app_data: full_app_data,
            app_data_hash: app_data_hex,
            fee_amount: posted.feeAmount,
            kind: "sell".to_string(),
            partially_fillable: false,
            sell_token_balance: "erc20".to_string(),
            buy_token_balance: "erc20".to_string(),
            signing_scheme: "eip1271".to_string(),
            signature: format!("0x{}", alloy::hex::encode(&signature)),
            from: safe,
            quote_id,
        };
        // Same fresh-approval indexing race as the EOA path: after our approval
        // mines, the orderbook may not see the Safe's allowance for a few seconds.
        let mut uid_result = cow::api::post_order(chain, &body).await;
        if needs_approve {
            let mut attempt = 0u32;
            while let Err(e) = &uid_result {
                if attempt >= 5 || !e.to_lowercase().contains("allowance") {
                    break;
                }
                attempt += 1;
                warn!(attempt, error = %e, "cow(safe): orderbook hasn't indexed the fresh approval yet; retrying POST");
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                uid_result = cow::api::post_order(chain, &body).await;
            }
        }
        uid_result
    };
    let uid = cow_sign_submit_order_safe(
        network,
        owners,
        &order,
        safe,
        chain,
        history,
        &order_tokens(draft),
        submit,
    )
    .await?;
    Ok(TrackedOrder {
        uid,
        chain,
        owner: safe,
        kind: cow::order::OrderKind::Sell,
        sell_token: draft.sell_token,
        buy_token: draft.buy_token,
        sell_symbol: draft.sell_symbol.clone(),
        buy_symbol: draft.buy_symbol.clone(),
        sell_amount: draft.sell_amount,
        buy_amount: order.buyAmount,
        sell_decimals: draft.sell_decimals,
        buy_decimals: draft.buy_decimals,
        valid_to: q.valid_to,
        status: OrderStatus::Open,
        executed: None,
        is_ethflow: false,
    })
}

/// Off-chain cancel an ERC-20 order (signed `DELETE /orders`). EthFlow orders
/// cancel on-chain (deferred) and never reach here — the Apps pane hides their
/// cancel affordance. `order` is the order as tracked, for the signed-message
/// history (`history`).
fn spawn_cow_cancel(
    handoff: SignerHandoff,
    desc: AccountDescriptor,
    host: CowHost,
    chain: crate::chain::Chain,
    uid: String,
    history: Option<CowHistory>,
    order: crate::vault::CowOrderRecord,
) -> Task<Message> {
    let inner = handoff.clone();
    let uid_for_msg = uid.clone();
    Task::perform(
        async move {
            let signer = match take_live_signer(&inner, &desc).await {
                Ok(s) => s,
                Err(e) => return Err::<(), String>(e),
            };
            let res = cow_cancel(
                &signer,
                chain,
                &uid,
                history.as_ref(),
                order,
                move |body| async move { cow::api::delete_orders(chain, &body).await },
            )
            .await;
            if let Ok(mut g) = inner.lock() {
                *g = Some(signer);
            }
            res
        },
        move |result| Message::Signed {
            tag: SignTag::CowCancel {
                host,
                uid: uid_for_msg.clone(),
            },
            signer: Some(handoff),
            result: result.map(|()| SignOutcome::Unit),
        },
    )
}

/// Sign the cancellation of `uid` (EIP-712 `OrderCancellations`) with the EOA `signer`, record it
/// in `history`, hand the `DELETE /orders` body to `submit` and settle the record by its answer.
/// `submit` is a parameter so tests can stand in for the orderbook.
async fn cow_cancel<F, Fut>(
    signer: &KaoSigner,
    chain: crate::chain::Chain,
    uid: &str,
    history: Option<&CowHistory>,
    order: crate::vault::CowOrderRecord,
    submit: F,
) -> Result<(), String>
where
    F: FnOnce(cow::api::CancellationBody) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let bytes = parse_order_uid(uid)?;
    let domain = cow::order::cow_domain(chain);
    let sig = cow::order::sign_cancellations(signer, &[bytes], &domain).await?;
    let pending = history.map(|h| h.cancellation_signed(&bytes, chain, order, &sig.as_bytes()));
    let body = cow::api::CancellationBody {
        order_uids: vec![uid.to_string()],
        signature: format!("0x{}", alloy::hex::encode(sig.as_bytes())),
        signing_scheme: "eip712".to_string(),
    };
    let result = submit(body).await;
    if let Some(p) = pending {
        p.settle(&result);
    }
    result
}

/// EIP-1271 off-chain cancel of a Safe-owned order. No gas / executor — the
/// cancellation is a signed `DELETE /orders`; CoW derives the order's owner
/// (the Safe) from the UID and validates the signature via the Safe's
/// `isValidSignature`. Builds the Safe's owner signers (software or hardware)
/// and reuses the same `CowCancel` result handler (the `handoff` carries the
/// parked active signer straight back, untouched).
#[allow(clippy::too_many_arguments)]
fn spawn_cow_cancel_safe(
    network: Arc<dyn BalanceFetcher>,
    handoff: SignerHandoff,
    host: CowHost,
    chain: crate::chain::Chain,
    uid: String,
    ctx: SafeSwapCtx,
    history: Option<CowHistory>,
    order: crate::vault::CowOrderRecord,
) -> Task<Message> {
    let uid_for_msg = uid.clone();
    Task::perform(
        async move {
            let mut owners = Vec::with_capacity(ctx.signer_owners.len());
            for desc in &ctx.signer_owners {
                match crate::wallet::build_owner_signer(desc).await {
                    Ok(s) => owners.push(s),
                    Err(e) => return Err::<(), String>(e), // already friendly (see build_owner_signer)
                }
            }
            if owners.is_empty() {
                return Err("no signable owners for this Safe".into());
            }
            cow_cancel_safe(
                &network,
                &owners,
                ctx.safe,
                chain,
                &uid,
                history.as_ref(),
                order,
                move |body| async move { cow::api::delete_orders(chain, &body).await },
            )
            .await
        },
        move |result| Message::Signed {
            tag: SignTag::CowCancel {
                host,
                uid: uid_for_msg.clone(),
            },
            signer: Some(handoff),
            result: result.map(|()| SignOutcome::Unit),
        },
    )
}

/// The Safe variant of [`cow_cancel`]: sign the `OrderCancellations` digest as
/// an EIP-1271 Safe message (owner signatures over the Safe-wrapped digest),
/// record it, verify it against the live Safe, then hand `submit` the
/// `DELETE /orders` body with `signingScheme: eip1271`. A blob the Safe rejects
/// is never sent: its record is settled not delivered.
#[allow(clippy::too_many_arguments)]
async fn cow_cancel_safe<F, Fut>(
    network: &Arc<dyn BalanceFetcher>,
    owners: &[KaoSigner],
    safe: Address,
    chain: crate::chain::Chain,
    uid: &str,
    history: Option<&CowHistory>,
    order: crate::vault::CowOrderRecord,
    submit: F,
) -> Result<(), String>
where
    F: FnOnce(cow::api::CancellationBody) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let bytes = parse_order_uid(uid)?;
    let domain = cow::order::cow_domain(chain);
    let digest = cow::order::cancellations_digest(&[bytes], &domain);
    let signature = cow::safe_sig::sign_eip1271_digest(
        owners,
        digest,
        safe,
        chain,
        crate::safe::tx::OwnerSigMode::Auto,
    )
    .await?;
    let pending = history.map(|h| h.cancellation_signed(&bytes, chain, order, &signature));
    let result = async {
        cow::safe_sig::verify_eip1271_on_chain(network.as_ref(), safe, chain, digest, &signature)
            .await?;
        let body = cow::api::CancellationBody {
            order_uids: vec![uid.to_string()],
            signature: format!("0x{}", alloy::hex::encode(&signature)),
            signing_scheme: "eip1271".to_string(),
        };
        submit(body).await
    }
    .await;
    if let Some(p) = pending {
        p.settle(&result);
    }
    result
}

fn parse_order_uid(uid: &str) -> Result<[u8; 56], String> {
    let hex = uid.strip_prefix("0x").unwrap_or(uid);
    let raw = alloy::hex::decode(hex).map_err(|e| format!("bad order uid: {e}"))?;
    raw.try_into()
        .map_err(|_| "order uid must be 56 bytes".to_string())
}

/// Poll one order's status.
fn spawn_cow_status(chain: crate::chain::Chain, uid: String) -> Task<Message> {
    let uid_for_msg = uid.clone();
    Task::perform(
        async move { crate::cow::api::get_order(chain, &uid).await },
        move |result| Message::CowStatus {
            uid: uid_for_msg.clone(),
            result,
        },
    )
}

/// The two legs of a just-filled swap order, captured for the targeted
/// post-swap balance refresh. `slots` are the portfolio rows to replace
/// (native ETH as `None`); `fetch` are the ERC-20 contracts to re-read
/// on-chain (native ETH rides the walk's always-included native read).
struct SwapFillRefresh {
    chain: crate::chain::Chain,
    owner: Address,
    slots: Vec<Option<Address>>,
    fetch: Vec<DiscoveredToken>,
}

/// Fetch the address's CoW order history for `chain` and map it to
/// `TrackedOrder`s for the Apps list. Backs the "Fetch" action — surfaces all
/// of the address's orders (incl. past sessions), not just this session's.
fn spawn_cow_account_orders(chain: crate::chain::Chain, owner: Address) -> Task<Message> {
    Task::perform(
        async move {
            let result = crate::cow::api::get_account_orders(chain, owner, ACCOUNT_ORDERS_LIMIT)
                .await
                .map(|orders| account_orders_to_tracked(chain, owner, orders));
            (owner, chain, result)
        },
        |(owner, chain, result)| Message::CowAccountOrders {
            address: owner,
            chain,
            result,
        },
    )
}

/// Map a page of CoW account orders into `TrackedOrder`s, resolving token
/// symbols/decimals from the chain's curated list (long-tail tokens fall back
/// to a short address + 18 decimals). `owner` is the queried address, used as
/// the tracked owner so the Apps filter shows them even for EthFlow orders
/// (whose on-chain `owner` is the EthFlow contract). EthFlow sells are shown as
/// native ETH to match the in-session rows.
fn account_orders_to_tracked(
    chain: crate::chain::Chain,
    owner: Address,
    orders: Vec<crate::cow::api::AccountOrder>,
) -> Vec<TrackedOrder> {
    use std::collections::HashMap;
    let lookup: HashMap<Address, (String, u8)> = crate::portfolio::curated_tokens(chain)
        .into_iter()
        .map(|(sym, addr, dec)| (addr, (sym, dec)))
        .collect();
    let resolve = |addr: Address| -> (String, u8) {
        lookup
            .get(&addr)
            .cloned()
            .unwrap_or_else(|| (short_address(addr), 18))
    };
    orders
        .into_iter()
        .map(|o| {
            let is_ethflow = o.ethflow_data.is_some();
            let (sell_symbol, sell_decimals) = if is_ethflow {
                ("ETH".to_string(), 18)
            } else {
                resolve(o.sell_token)
            };
            let (buy_symbol, buy_decimals) = resolve(o.buy_token);
            // EthFlow's on-chain validTo is uint256::MAX; the signed one lives
            // in userValidTo. Prefer it so the sort key stays sane.
            let valid_to = o
                .ethflow_data
                .as_ref()
                .and_then(|e| e.user_valid_to)
                .unwrap_or(o.valid_to);
            let executed = o.executed();
            TrackedOrder {
                uid: o.uid,
                chain,
                owner,
                kind: if o.kind == "buy" {
                    cow::order::OrderKind::Buy
                } else {
                    cow::order::OrderKind::Sell
                },
                sell_token: o.sell_token,
                buy_token: o.buy_token,
                sell_symbol,
                buy_symbol,
                sell_amount: o.sell_amount,
                buy_amount: o.buy_amount,
                sell_decimals,
                buy_decimals,
                valid_to,
                status: o.status,
                executed,
                is_ethflow,
            }
        })
        .collect()
}

/// Targeted balance refresh after a swap fills: re-read just the sell + buy
/// assets (the "actives" the order touched) on `chain` instead of walking the
/// whole multi-chain portfolio. `fetch` is the ERC-20 legs to read on-chain;
/// `slots` (carried through to the handler) are the portfolio rows to replace
/// — native ETH included as `None` for an EthFlow sell. CoW only runs on
/// built-in chains, so the provider resolves through `NetworkId::Builtin`.
fn spawn_swap_token_refresh(
    network: Arc<dyn BalanceFetcher>,
    address: Address,
    chain: crate::chain::Chain,
    slots: Vec<Option<Address>>,
    fetch: Vec<DiscoveredToken>,
) -> Task<Message> {
    Task::perform(
        async move {
            let result = match provider_for(&network, crate::chain::NetworkId::Builtin(chain)).await
            {
                Some(p) => crate::portfolio::fetch_token_balances(address, chain, &p, &fetch).await,
                None => Err(format!("no execution RPC configured for {}", chain.label())),
            };
            (address, chain, slots, result)
        },
        |(address, chain, slots, result)| Message::SwapTokensRefetched {
            address,
            network: crate::chain::NetworkId::Builtin(chain),
            slots,
            result,
        },
    )
}

/// ETH-first, then by USD value descending — the stable portfolio row order
/// both the full fetch and the targeted post-swap refresh re-apply after
/// merging fresh rows in.
fn sort_portfolio_rows(rows: &mut [LiveToken]) {
    rows.sort_by(|a, b| {
        // Native ETH bubbles up first per chain.
        let a_native = a.contract.is_none();
        let b_native = b.contract.is_none();
        match b_native.cmp(&a_native) {
            std::cmp::Ordering::Equal => b
                .usd_value
                .partial_cmp(&a.usd_value)
                .unwrap_or(std::cmp::Ordering::Equal),
            other => other,
        }
    });
}

/// Read-outs (and one busy switch) for the App's tests, which drive the
/// dashboard from outside this module and can't reach its private state.
#[cfg(test)]
impl WalletScreen {
    pub(crate) fn test_accounts(&self) -> &[AccountDescriptor] {
        &self.accounts
    }

    pub(crate) fn test_active_index(&self) -> usize {
        self.active_index
    }

    pub(crate) fn test_address(&self) -> Address {
        self.address
    }

    /// Whether the live signer can sign — `false` once a rebuild swapped a
    /// connected hardware signer for its view-only placeholder.
    pub(crate) fn test_signer_can_sign(&self) -> bool {
        self.signer.can_sign()
    }

    pub(crate) fn test_settings_pane(&self) -> &'static str {
        self.settings_pane.name()
    }

    /// Mark a CoW / name write as holding the signer.
    pub(crate) fn test_mark_signing_busy(&mut self) {
        self.order_op_in_flight = true;
    }

    pub(crate) fn test_active_safe(&self) -> Option<usize> {
        self.active_safe
    }

    /// The pool app's error banner, if any.
    pub(crate) fn test_pool_error(&mut self) -> Option<String> {
        self.apps.pool_pane().error().map(str::to_string)
    }

    /// What the WalletConnect pane's home view draws.
    pub(crate) fn test_wc_pane_texts(&mut self) -> Vec<String> {
        let t = KaoTheme::for_kind(crate::ui::kao_theme::ThemeKind::Void);
        test_support::texts(self.apps.wc_pane().view(t))
    }

    /// What the open Settings history pane (Signed messages or Connection history) draws.
    pub(crate) fn test_history_pane_texts(&self) -> Vec<String> {
        let t = KaoTheme::for_kind(crate::ui::kao_theme::ThemeKind::Void);
        match &self.settings_pane {
            SettingsPane::SignedMessages(p) => test_support::texts(p.view(t)),
            SettingsPane::Connections(p) => test_support::texts(p.view(t)),
            other => panic!("not a history pane: {}", other.name()),
        }
    }

    /// Make the Safe at `idx` the active identity, as the account
    /// dropdown's `SelectSafe` does (minus its feed refetches).
    pub(crate) fn test_enter_safe_mode(&mut self, idx: usize) {
        assert!(idx < self.safes.len(), "no Safe at {idx}");
        self.active_safe = Some(idx);
    }
}

#[cfg(test)]
#[allow(unused_must_use)]
mod tests {
    //! Race-condition coverage for the three address-tagged fetch
    //! messages: an in-flight fetch must never apply to the wrong
    //! account when the user switches between accounts (or invalidates
    //! the network/indexer client) before the response lands.
    use super::*;
    use crate::chain::Chain;
    use crate::net::MockFetcher;
    use crate::portfolio::{LiveToken, new_cache};
    use crate::wallet::{KaoSigner, view_only_account};
    use alloy::primitives::{Address, U256};

    fn addr(byte: u8) -> Address {
        Address::from([byte; 20])
    }

    /// A preflight that passed, fresh and fully verified — the shape that
    /// leaves the review's confirm button reading as routine.
    const PASSED_CLEAN: tx_builder::Preflight = tx_builder::Preflight::Passed {
        stale: false,
        verified: true,
    };

    /// A dashboard whose active account holds a real key, so the Builder's
    /// EOA arm gets past the watch-only gate. `screen_for` builds a view-only
    /// wallet, which is now (correctly) refused before any review opens.
    fn screen_with_key() -> WalletScreen {
        let key = crate::wallet::SecretKeyBytes::new([0x7e; 32]);
        let signer = crate::wallet::signer_from_bytes(&key.to_b256()).expect("test key");
        WalletScreen::new(
            KaoSigner::Local(signer),
            vec![crate::wallet::AccountDescriptor::Local {
                name: None,
                key_bytes: key,
            }],
            Vec::new(),
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        )
    }

    fn screen_for(addr: Address, cache: PortfolioCache) -> WalletScreen {
        WalletScreen::new(
            KaoSigner::ViewOnly(addr),
            vec![view_only_account(addr)],
            Vec::new(),
            0,
            Arc::new(MockFetcher::new()),
            cache,
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        )
    }

    fn token(symbol: &str, chain: Chain) -> LiveToken {
        LiveToken {
            symbol: symbol.into(),
            name: symbol.into(),
            balance: "1".into(),
            balance_f64: 1.0,
            balance_raw: U256::from(1u64),
            decimals: 18,
            contract: None,
            usd_price: 1.0,
            usd_value: 1.0,
            chain: chain.into(),
        }
    }

    /// An ERC-20 row with a specific contract + USD value, so the targeted
    /// post-swap refresh tests can tell rows apart by slot and assert the
    /// merge replaced the right one.
    fn erc20(symbol: &str, chain: Chain, contract: Address, usd: f64) -> LiveToken {
        LiveToken {
            symbol: symbol.into(),
            name: symbol.into(),
            balance: "1".into(),
            balance_f64: 1.0,
            balance_raw: U256::from(1u64),
            decimals: 18,
            contract: Some(contract),
            usd_price: usd,
            usd_value: usd,
            chain: chain.into(),
        }
    }

    #[test]
    fn swap_refetch_replaces_targeted_slots_and_leaves_the_rest() {
        let active = addr(0xAA);
        let usdc = addr(0x01);
        let weth = addr(0x02);
        let mut s = screen_for(active, new_cache());
        // ETH (untouched), USDC (about to be fully sold), WETH (bought into).
        s.portfolio = vec![
            token("ETH", Chain::Mainnet),
            erc20("USDC", Chain::Mainnet, usdc, 100.0),
            erc20("WETH", Chain::Mainnet, weth, 5.0),
        ];
        // Sold all USDC for more WETH: the drained sell token isn't in the
        // result (zero balances drop out of the walk); the buy token grows.
        s.update(Message::SwapTokensRefetched {
            address: active,
            network: Chain::Mainnet.into(),
            slots: vec![Some(weth), Some(usdc)],
            result: Ok(vec![erc20("WETH", Chain::Mainnet, weth, 105.0)]),
        });
        assert!(
            s.portfolio.iter().all(|t| t.contract != Some(usdc)),
            "drained sell token must disappear",
        );
        let w = s
            .portfolio
            .iter()
            .find(|t| t.contract == Some(weth))
            .expect("buy token present");
        assert_eq!(w.usd_value, 105.0, "buy token must be refreshed");
        assert!(
            s.portfolio.iter().any(|t| t.contract.is_none()),
            "the untouched native ETH row must survive",
        );
        assert_eq!(s.portfolio.len(), 2);
    }

    #[test]
    fn swap_refetch_ignores_result_rows_outside_the_slots() {
        let active = addr(0xAA);
        let usdc = addr(0x01);
        let weth = addr(0x02);
        let mut s = screen_for(active, new_cache());
        s.portfolio = vec![
            token("ETH", Chain::Mainnet),
            erc20("USDC", Chain::Mainnet, usdc, 100.0),
            erc20("WETH", Chain::Mainnet, weth, 5.0),
        ];
        // An ERC-20 → ERC-20 fill: the walk still reads native ETH, but it's
        // not a swap slot here, so the stray ETH row must be ignored — not
        // merged in as a duplicate.
        s.update(Message::SwapTokensRefetched {
            address: active,
            network: Chain::Mainnet.into(),
            slots: vec![Some(weth), Some(usdc)],
            result: Ok(vec![
                erc20("WETH", Chain::Mainnet, weth, 105.0),
                erc20("USDC", Chain::Mainnet, usdc, 0.5),
                token("ETH", Chain::Mainnet),
            ]),
        });
        assert_eq!(
            s.portfolio.iter().filter(|t| t.contract.is_none()).count(),
            1,
            "the out-of-slot native ETH row must not be duplicated",
        );
    }

    #[test]
    fn swap_refetch_for_other_address_updates_cache_not_live_view() {
        let active = addr(0xAA);
        let other = addr(0xBB);
        let weth = addr(0x02);
        let cache = new_cache();
        let mut s = screen_for(active, cache.clone());
        // Seed `other`'s cache slot and the active live view with a stale row.
        cache.lock().unwrap().insert(
            (other, Chain::Mainnet.into()),
            vec![erc20("WETH", Chain::Mainnet, weth, 5.0)],
        );
        s.portfolio = vec![erc20("WETH", Chain::Mainnet, weth, 5.0)];
        s.update(Message::SwapTokensRefetched {
            address: other,
            network: Chain::Mainnet.into(),
            slots: vec![Some(weth)],
            result: Ok(vec![erc20("WETH", Chain::Mainnet, weth, 50.0)]),
        });
        // Live view belongs to `active` — a fill for `other` must not touch it.
        assert_eq!(
            s.portfolio[0].usd_value, 5.0,
            "another account's fill must not pollute the live view",
        );
        // But `other`'s cache slot is still the right place for that data.
        assert_eq!(
            cache.lock().unwrap()[&(other, Chain::Mainnet.into())][0].usd_value,
            50.0,
            "the fetched address's cache slot must be refreshed",
        );
    }

    fn tracked_order(
        uid: &str,
        owner: Address,
        status: OrderStatus,
        valid_to: u32,
    ) -> TrackedOrder {
        TrackedOrder {
            uid: uid.into(),
            chain: Chain::Base,
            owner,
            kind: cow::order::OrderKind::Sell,
            sell_token: addr(0x01),
            buy_token: addr(0x02),
            sell_symbol: "USDC".into(),
            buy_symbol: "DAI".into(),
            sell_amount: U256::from(1_000_000u64),
            buy_amount: U256::from(990_000u64),
            sell_decimals: 6,
            buy_decimals: 18,
            valid_to,
            status,
            executed: None,
            is_ethflow: false,
        }
    }

    #[test]
    fn fetch_account_orders_upserts_history_and_refreshes_known() {
        let active = addr(0xAA);
        let mut s = screen_for(active, new_cache());
        // One order from this session, still open.
        s.tracked_orders
            .push(tracked_order("0xsession", active, OrderStatus::Open, 100));

        // A fetch returns the same order (now filled) plus a past-session one.
        s.update(Message::CowAccountOrders {
            address: active,
            chain: Chain::Base,
            result: Ok(vec![
                tracked_order("0xsession", active, OrderStatus::Fulfilled, 100),
                tracked_order("0xhistory", active, OrderStatus::Expired, 50),
            ]),
        });
        assert_eq!(
            s.tracked_orders.len(),
            2,
            "history order added; the known one is updated in place, not duplicated",
        );
        let session = s
            .tracked_orders
            .iter()
            .find(|o| o.uid == "0xsession")
            .unwrap();
        assert_eq!(
            session.status,
            OrderStatus::Fulfilled,
            "a known order picks up its fresh status from the fetch",
        );
        assert!(s.tracked_orders.iter().any(|o| o.uid == "0xhistory"));
    }

    #[test]
    fn fetch_account_orders_for_other_address_is_dropped() {
        let active = addr(0xAA);
        let other = addr(0xBB);
        let mut s = screen_for(active, new_cache());
        s.update(Message::CowAccountOrders {
            address: other,
            chain: Chain::Base,
            result: Ok(vec![tracked_order(
                "0xhistory",
                other,
                OrderStatus::Open,
                50,
            )]),
        });
        assert!(
            s.tracked_orders.is_empty(),
            "a fetch for another account must not populate this one",
        );
    }

    #[test]
    fn placing_an_order_keeps_the_swap_card_up_until_it_resolves() {
        use crate::wallet::local_account;
        use alloy::signers::local::PrivateKeySigner;

        // A Local EOA — inherently swap-capable.
        let pk = PrivateKeySigner::random();
        let desc = local_account(&pk);
        let mut s = WalletScreen::new(
            KaoSigner::Local(pk),
            vec![desc],
            Vec::new(),
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        assert!(s.can_swap());
        assert!(s.swap_available());

        // Parking the signer (what RequestPlace/RequestCancel do) makes the
        // live signer unable to sign — but the Swap surface must NOT vanish.
        // `swap_available` is signer-independent precisely so this window needs
        // no special-case reprieve: it never observes the parked placeholder.
        let handoff = s.park_signer_for_order();
        assert!(!s.can_swap(), "parked signer can't sign right now");
        assert!(
            s.swap_available(),
            "the Swap card must stay up while an order is in flight",
        );

        // Resolving the op (here an errored placement) reclaims the signer and
        // clears the in-flight reprieve — back to the normal capability check.
        s.update(Message::Signed {
            tag: SignTag::Cow {
                host: CowHost::Apps,
            },
            signer: Some(handoff),
            result: Err("placement failed (test)".into()),
        });
        assert!(
            !s.order_op_in_flight,
            "in-flight flag must clear on resolve"
        );
        assert!(s.can_swap(), "signer reclaimed after the op resolves");
        assert!(s.swap_available());
    }

    // ── Apps reachability ───────────────────────────────────────────────────
    //
    // The Apps tab is the only doorway to Swap, Names, Privacy Pools and the
    // Transaction Builder, and it used to be hidden behind `can_swap()`. That
    // predicate answers a CoW question, so three identity classes that three of
    // those four apps explicitly support could never open any of them: a Safe
    // below its local signing threshold, a Safe on a chain CoW never deployed
    // to, and every watch-only account. The tab is now unconditional and the
    // key is demanded at the write action instead; these pin the split so the
    // two questions cannot be reconnected by accident.

    #[test]
    fn cancelling_an_order_without_a_key_refuses_instead_of_opening_a_review() {
        // "Fetch" pulls an address's whole CoW history with no key, so opening
        // Apps to a watch-only account puts a live Cancel button on every past
        // order. Cancel was the one CoW write that never checked for a signer:
        // it opened the overlay with Confirm live, and confirming parked the
        // view-only placeholder — which blocks add-account — to buy an alloy
        // `UnsupportedOperation` string in the composer.
        let active = addr(0xAA);
        let mut s = screen_for(active, new_cache());
        s.tracked_orders
            .push(tracked_order("0xpast", active, OrderStatus::Open, 100));

        let _ = s.update(Message::Apps(apps::Message::Cancel("0xpast".into())));

        assert!(
            s.sign_review.is_none(),
            "no review may open over a signature that cannot be produced",
        );
        assert!(
            !s.order_op_in_flight,
            "the refusal must not park the signer",
        );
        assert!(
            !s.is_signing_busy(),
            "a refused cancel must not leave the wallet in a busy state",
        );
    }

    #[test]
    fn a_name_write_without_a_key_reports_instead_of_doing_nothing() {
        // The Names card is gated on chain/identity, not on a key, so a
        // watch-only account reaches the full app. The write refusals used to
        // `return Task::none()` bare: the button did nothing at all — no
        // overlay, no error, nothing to read.
        let mut s = screen_for(addr(0xAA), new_cache());
        assert!(
            s.build_eoa_context().is_err(),
            "precondition: this account holds no key",
        );

        let _ = s.handle_name_outcome(names_app::Outcome::Renew {
            namespace: Namespace::Ens,
            label: "alice".into(),
            years: 1,
        });

        assert!(s.sign_review.is_none(), "still no unsignable review");
        let notice = s.apps.names_pane().manage_notice().cloned();
        let Some((is_error, text)) = notice else {
            panic!("the pane must carry a reason the user can read, not nothing");
        };
        assert!(is_error, "and it must read as a refusal, not a success");
        assert!(!text.is_empty());
    }

    #[test]
    fn a_watch_only_account_can_reach_swap_but_not_sign_one() {
        // `screen_for` builds a ViewOnly signer — the class that was locked out
        // of the whole Apps surface.
        let s = screen_for(addr(0xAA), new_cache());
        assert!(
            s.swap_available(),
            "quoting and composing need no key, so the card stays",
        );
        assert!(
            !s.can_swap(),
            "the write gate still demands a key it doesn't have",
        );
    }

    #[test]
    fn a_safe_below_its_local_threshold_keeps_swap_off_but_stays_a_valid_identity() {
        // 2-of-3 Safe, one owner key linked — the canonical multisig, and the
        // exact shape the propose-to-co-signers path was written for.
        let mut safe = safe_descriptor(0x55, Chain::Mainnet.chain_id());
        safe.threshold = 2;
        safe.linked_signer_indices = vec![0];
        let mut s = screen_with_safes(addr(1), vec![safe]);
        s.active_safe = Some(0);

        assert!(
            !s.swap_available(),
            "one key can't reach a 2-of-3 EIP-1271 signature, so no Swap card",
        );
        assert!(!s.can_swap());
        // The point of the split: Swap being unreachable says nothing about the
        // identity itself, which the Builder still composes and proposes for.
        let (identity, _, is_safe, _, _, _) = s.txbuilder_identity();
        assert!(is_safe);
        assert_eq!(identity, Address::from([0x55; 20]));
    }

    #[test]
    fn a_safe_on_a_chain_without_cow_keeps_swap_off_but_stays_a_valid_identity() {
        // Optimism has no CoW deployment. MultiSend does deploy there, and the
        // Builder's Safe batch path supports it.
        let safe = safe_descriptor(0x66, Chain::Optimism.chain_id());
        let mut s = screen_with_safes(addr(1), vec![safe]);
        s.active_safe = Some(0);

        assert!(
            !s.swap_available(),
            "CoW never deployed to Optimism, so no Swap card",
        );
        let (identity, chain, is_safe, _, _, _) = s.txbuilder_identity();
        assert!(is_safe);
        assert_eq!(chain, Chain::Optimism);
        assert_eq!(identity, Address::from([0x66; 20]));
    }

    #[test]
    fn activating_a_safe_retires_the_eoa_settled_strip_in_the_builder() {
        // Regression: the Builder's identity context was refreshed only inside
        // `Message::Apps`, so activating a Safe left the pane rendering the
        // EOA's chip, refusal banner and settled strip over the Safe. It was
        // invisible while a non-swappable Safe also bounced the user off the
        // Apps tab; now that the tab persists, the switch has to be told.
        let mut s = screen_with_safes(addr(1), vec![safe_descriptor(0x55, 1)]);
        // Seed the pane with the live EOA identity, then settle a batch on it.
        s.refresh_txbuilder_context();
        s.apps.txbuilder_pane().on_executed(B256::repeat_byte(0xAB));
        assert!(
            s.apps.txbuilder_pane().settled_state().is_some(),
            "the EOA's own outcome shows while composing as the EOA",
        );

        // Activate the Safe the way the account dropdown does.
        s.modal = Modal::AccountDropdown(AccountDropdown::new());
        let _ = s.update(Message::AccountDropdown(
            account_dropdown::Message::SelectSafe(0),
        ));
        assert_eq!(s.active_safe, Some(0));

        assert!(
            s.apps.txbuilder_pane().settled_state().is_none(),
            "a hash from the EOA must not be captioned under the Safe",
        );
    }

    #[test]
    fn stepping_out_of_safe_mode_onto_the_same_eoa_refreshes_the_builder() {
        // The mirror case, and the one with no rebuild to fall back on: leaving
        // Safe mode for the *same* EOA index doesn't rebuild the dashboard, so
        // this is the only thing that tells the Builder its identity moved.
        let mut s = screen_with_safes(addr(1), vec![safe_descriptor(0x55, 1)]);
        s.active_safe = Some(0);
        s.refresh_txbuilder_context();
        s.apps.txbuilder_pane().on_executed(B256::repeat_byte(0xCD));
        assert!(s.apps.txbuilder_pane().settled_state().is_some());

        s.modal = Modal::AccountDropdown(AccountDropdown::new());
        let _ = s.update(Message::AccountDropdown(account_dropdown::Message::Select(
            0,
        )));
        assert_eq!(s.active_safe, None);

        assert!(
            s.apps.txbuilder_pane().settled_state().is_none(),
            "the Safe's outcome must not follow the user back to the EOA",
        );
    }

    #[test]
    fn pool_sign_keeps_overlay_open_until_the_signature_resolves() {
        use crate::wallet::handoff_with;

        let active = addr(0xAA);
        let mut s = screen_for(active, new_cache());

        // A prepared pool deposit, sitting in the clear-sign review overlay.
        let sign = sign_review::PoolSign::Deposit {
            chain: Chain::Mainnet,
            symbol: "ETH".into(),
            to: addr(0x10),
            value: U256::from(1u64),
            calldata: alloy::primitives::Bytes::new(),
            approve: None,
        };
        s.sign_review = Some(sign_review::SignReview::pending(
            "Deposit".into(),
            None,
            Vec::new(),
            None,
            1,
            sign_review::SignAction::PrivacyPool { sign },
        ));

        // Confirm enters the "waiting for a signature" state: unlike the CoW /
        // Names paths (which tear the overlay down and drive their own busy
        // phase), the pool overlay stays open and the signer parks.
        let _task = s.confirm_sign_review();
        let review = s
            .sign_review
            .as_ref()
            .expect("pool overlay stays open across the signature");
        assert!(
            review.signing_since.is_some(),
            "confirm flips the overlay into its waiting state",
        );
        assert!(
            s.order_op_in_flight,
            "the signer is parked for the in-flight tx",
        );

        // A signature in flight can't be dismissed (Cancel / Esc / backdrop).
        s.cancel_sign_review();
        assert!(
            s.sign_review.is_some(),
            "a signature in flight can't be cancelled from the overlay",
        );

        // The signing task resolving (here a rejected tx) clears the overlay and
        // the in-flight flag; the pane surfaces the error underneath.
        s.update(Message::PoolSubmitted {
            result: Err("user rejected on device".into()),
            signer: Some(handoff_with(KaoSigner::ViewOnly(active))),
            kind: pool_app::PoolTxKind::Deposit,
        });
        assert!(
            s.sign_review.is_none(),
            "PoolSubmitted clears the waiting overlay",
        );
        assert!(!s.order_op_in_flight, "in-flight flag clears on resolve");
    }

    #[test]
    fn pool_deposit_and_ragequit_are_refused_in_safe_mode() {
        // Regression: Privacy Pools has no Safe path — a pool tx is signed and
        // paid by the active EOA (`send_contract_call` signs from
        // `signer.address()`). In Safe mode the review used to show the Safe as
        // `from` (via `order_owner`) while the EOA silently signed and funded it.
        // Both signing entry points must refuse rather than open the gate.
        let mut s = hardware_safe_screen(); // active_safe = Some(0), on a CoW chain
        assert!(s.active_safe.is_some(), "precondition: in Safe mode");

        let info = crate::pool::PoolInfo {
            chain: Chain::Mainnet,
            entrypoint: addr(0x11),
            asset: addr(0x12),
            pool: addr(0x13),
            scope: privacy_pools::Field::from(1u64),
            symbol: "ETH".into(),
            decimals: 18,
            is_native: true,
            min_deposit: U256::ZERO,
            vetting_fee_bps: U256::ZERO,
            max_relay_fee_bps: U256::ZERO,
            anonymity_set: 0,
            verified: true,
        };

        let _ = s.open_pool_deposit_review(info.clone(), U256::from(1u64));
        assert!(
            s.sign_review.is_none(),
            "a Safe-mode deposit must not open the clear-sign gate",
        );
        assert_eq!(
            s.apps.pool_pane().error(),
            Some(
                "Privacy Pools deposits are signed by your account, not a Safe — \
                 switch to an account to deposit."
            ),
            "the deposit refusal is surfaced on the pool pane",
        );

        // Same guard for the original-depositor exit.
        let _ = s.pool_ragequit(info, 0);
        assert_eq!(
            s.apps.pool_pane().error(),
            Some(
                "Privacy Pools exits are signed by your account, not a Safe — \
                 switch to an account to continue."
            ),
            "the ragequit refusal is surfaced on the pool pane",
        );
    }

    #[test]
    fn concurrent_signer_park_never_strands_the_wallet() {
        use crate::wallet::local_account;
        use alloy::signers::local::PrivateKeySigner;

        let pk = PrivateKeySigner::random();
        let desc = local_account(&pk);
        let mut s = WalletScreen::new(
            KaoSigner::Local(pk),
            vec![desc],
            Vec::new(),
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        assert!(s.can_swap());
        assert!(!s.is_signing_busy());

        // Two overlapping signing ops park the signer (e.g. a CoW order started
        // while a name write is still in flight). The second park only captures
        // the ViewOnly placeholder the first one left behind.
        let h1 = s.park_signer_for_order();
        let h2 = s.park_signer_for_order();
        assert!(s.is_signing_busy());

        // The first op (holding the REAL signer) resolves first — restoring it.
        s.update(Message::Signed {
            tag: SignTag::Cow {
                host: CowHost::Apps,
            },
            signer: Some(h1),
            result: Err("first op (test)".into()),
        });
        assert!(s.can_swap(), "real signer restored by the first reclaim");

        // The second op resolves later holding only the ViewOnly placeholder.
        // The hardened reclaim must NOT overwrite the live signer with it — that
        // is exactly the bug that would strand the wallet as view-only.
        s.update(Message::Signed {
            tag: SignTag::Cow {
                host: CowHost::Apps,
            },
            signer: Some(h2),
            result: Err("second op (test)".into()),
        });
        assert!(
            s.can_swap(),
            "a stale ViewOnly placeholder must never strand the live signer",
        );
    }

    #[test]
    fn portfolio_fetched_for_other_address_does_not_pollute_live_view() {
        let active = addr(0xAA);
        let other = addr(0xBB);
        let cache = new_cache();
        let mut s = screen_for(active, cache.clone());
        assert!(s.portfolio.is_empty());
        s.update(Message::PortfolioFetched {
            address: other,
            network: Chain::Mainnet.into(),
            result: Ok(vec![token("USDC", Chain::Mainnet)]),
        });
        // Active account's live portfolio must stay empty — the
        // response was for a different account.
        assert!(s.portfolio.is_empty());
    }

    #[test]
    fn portfolio_fetched_for_other_address_still_fills_that_address_cache_slot() {
        let active = addr(0xAA);
        let other = addr(0xBB);
        let cache = new_cache();
        let mut s = screen_for(active, cache.clone());
        s.update(Message::PortfolioFetched {
            address: other,
            network: Chain::Mainnet.into(),
            result: Ok(vec![token("USDC", Chain::Mainnet)]),
        });
        // The data is correct for `other`'s slot — we only suppressed
        // the live merge into the active screen. The active address's
        // slot must remain untouched.
        let g = cache.lock().expect("cache");
        assert_eq!(
            g.get(&(other, Chain::Mainnet.into())).map(|v| v.len()),
            Some(1),
            "other's cache slot should be populated",
        );
        assert!(
            g.get(&(active, Chain::Mainnet.into())).is_none(),
            "active's cache slot must not be touched by another address's fetch",
        );
    }

    #[test]
    fn portfolio_fetched_for_active_address_merges_and_caches() {
        let active = addr(0xAA);
        let cache = new_cache();
        let mut s = screen_for(active, cache.clone());
        s.update(Message::PortfolioFetched {
            address: active,
            network: Chain::Mainnet.into(),
            result: Ok(vec![token("USDC", Chain::Mainnet)]),
        });
        assert_eq!(s.portfolio.len(), 1);
        assert_eq!(s.portfolio[0].symbol, "USDC");
        assert!(!s.portfolio_loading);
        let g = cache.lock().expect("cache");
        assert_eq!(
            g.get(&(active, Chain::Mainnet.into())).map(|v| v.len()),
            Some(1)
        );
    }

    #[test]
    fn history_fetched_for_other_address_is_dropped() {
        let active = addr(0xAA);
        let other = addr(0xBB);
        let mut s = screen_for(active, new_cache());
        // Pre-seed history so we can detect any clobber. The Mainnet
        // response empties the pending set, so loading flips to false.
        s.history_pending = vec![Chain::Mainnet];
        s.history_loading = true;
        s.update(Message::HistoryFetched {
            address: active,
            chain: Chain::Mainnet,
            result: Ok(Vec::new()),
        });
        let baseline_loading = s.history_loading;
        // Simulate a fresh fetch in flight for both chains.
        s.history_pending = vec![Chain::Mainnet, Chain::Base];
        s.history_loading = true;
        s.update(Message::HistoryFetched {
            address: other,
            chain: Chain::Mainnet,
            result: Ok(Vec::new()),
        });
        // The dropped response must not shrink the pending set or flip
        // `history_loading` off — otherwise the spinner would disappear
        // before the *real* fetch for `active` lands.
        assert!(
            s.history_loading,
            "history_loading must stay true when a foreign-address response is dropped",
        );
        assert_eq!(
            s.history_pending.len(),
            2,
            "pending set must be untouched by a foreign-address response",
        );
        // Sanity: the initial active-address response did clear loading.
        assert!(!baseline_loading);
    }

    fn safe_descriptor(byte: u8, chain_id: u64) -> SafeDescriptor {
        SafeDescriptor {
            name: None,
            chain_id,
            address: [byte; 20],
            version: "1.4.1".into(),
            trust: crate::wallet::SafeTrust::Canonical,
            threshold: 1,
            owners: Vec::new(),
            modules: Vec::new(),
            guard: None,
            fallback_handler: None,
            module_guard: None,
            linked_signer_indices: vec![0],
            sibling_chains: Vec::new(),
            cached_at: 0,
            tx_service_url: None,
        }
    }

    fn screen_with_safes(addr: Address, safes: Vec<SafeDescriptor>) -> WalletScreen {
        WalletScreen::new(
            KaoSigner::ViewOnly(addr),
            vec![view_only_account(addr)],
            safes,
            0,
            Arc::new(MockFetcher::new()),
            crate::portfolio::new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        )
    }

    #[test]
    fn display_address_returns_safe_addr_when_active_safe_set() {
        let mut screen = screen_with_safes(addr(1), vec![safe_descriptor(0x55, 1)]);
        assert_eq!(screen.display_address(), addr(1));
        screen.active_safe = Some(0);
        assert_eq!(screen.display_address(), Address::from([0x55u8; 20]));
    }

    #[test]
    fn select_safe_outcome_enters_safe_mode_and_resets_history() {
        let mut screen = screen_with_safes(addr(1), vec![safe_descriptor(0x77, 1)]);
        screen.history.push(IndexedTx {
            hash: alloy::primitives::B256::ZERO,
            block_number: 1,
            timestamp: 0,
            from: Address::ZERO,
            to: None,
            value: U256::ZERO,
            gas_used: None,
            gas_price: None,
            status: crate::indexer::TxStatus::Success,
            direction: crate::indexer::TxDirection::SelfTransfer,
            method: None,
            token: None,
            chain: Chain::Mainnet,
        });
        screen.history_loaded = true;
        // The handler bails unless the AccountDropdown modal is
        // open; mirror what happens after the user clicks the
        // address pill.
        screen.modal = Modal::AccountDropdown(AccountDropdown::new());
        let _ = screen.update(Message::AccountDropdown(
            account_dropdown::Message::SelectSafe(0),
        ));
        assert_eq!(screen.active_safe, Some(0));
        assert!(
            screen.history.is_empty(),
            "history should clear on Safe entry"
        );
        assert!(!screen.history_loaded);
    }

    #[test]
    fn can_send_in_safe_mode_true_when_linked_local_exists() {
        // Wallet: active = ViewOnly. Account 1 = Local (linked to Safe).
        // EOA mode would gate Send off (active is view-only), but in
        // Safe mode the linked Local owner serves as both signer and
        // gas-paying executor, so Send must stay clickable.
        let accounts = vec![
            view_only_account(addr(1)),
            crate::wallet::AccountDescriptor::Local {
                name: None,
                key_bytes: crate::wallet::SecretKeyBytes::new([0x7e; 32]),
            },
        ];
        let mut safe = safe_descriptor(0x99, 1);
        safe.linked_signer_indices = vec![1];
        let mut screen = WalletScreen::new(
            KaoSigner::ViewOnly(addr(1)),
            accounts,
            vec![safe],
            0,
            Arc::new(MockFetcher::new()),
            crate::portfolio::new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        // EOA mode: ViewOnly active → can't send.
        assert!(!screen.can_send());
        // Safe mode: linked Local owner unlocks Send.
        screen.active_safe = Some(0);
        assert!(screen.can_send());
    }

    #[test]
    fn can_send_in_safe_mode_false_for_unrecognized_impl() {
        let accounts = vec![
            view_only_account(addr(1)),
            crate::wallet::AccountDescriptor::Local {
                name: None,
                key_bytes: crate::wallet::SecretKeyBytes::new([0x7e; 32]),
            },
        ];
        let mut safe = safe_descriptor(0x99, 1);
        safe.trust = crate::wallet::SafeTrust::UnrecognizedImpl;
        safe.linked_signer_indices = vec![1];
        let mut screen = WalletScreen::new(
            KaoSigner::ViewOnly(addr(1)),
            accounts,
            vec![safe],
            0,
            Arc::new(MockFetcher::new()),
            crate::portfolio::new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );

        screen.active_safe = Some(0);
        assert!(
            !screen.can_send(),
            "unrecognized Safe implementations must not expose Send"
        );
    }

    #[test]
    fn can_send_in_safe_mode_true_for_hardware_owner() {
        // 1/1 Safe whose only linked owner is a Ledger, and the wallet
        // holds no Local key at all. The old gate required a Local owner;
        // now the hardware owner signs on-device and broadcasts its own
        // execTransaction, so Send must be live.
        let accounts = vec![view_only_account(addr(1)), ledger_acct(addr(0xab))];
        let mut safe = safe_descriptor(0x99, 1);
        safe.linked_signer_indices = vec![1];
        let mut screen = WalletScreen::new(
            KaoSigner::ViewOnly(addr(1)),
            accounts,
            vec![safe],
            0,
            Arc::new(MockFetcher::new()),
            crate::portfolio::new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        screen.active_safe = Some(0);
        assert!(
            screen.can_send(),
            "a 1/1 hardware-owned Safe must expose Send"
        );
    }

    #[test]
    fn can_send_in_safe_mode_false_for_view_only_owner() {
        // The only linked owner is view-only — no key material anywhere,
        // so Send must stay blocked even though trust is Canonical.
        let accounts = vec![view_only_account(addr(1)), view_only_account(addr(2))];
        let mut safe = safe_descriptor(0x99, 1);
        safe.linked_signer_indices = vec![1];
        let mut screen = WalletScreen::new(
            KaoSigner::ViewOnly(addr(1)),
            accounts,
            vec![safe],
            0,
            Arc::new(MockFetcher::new()),
            crate::portfolio::new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        screen.active_safe = Some(0);
        assert!(
            !screen.can_send(),
            "a Safe with only a view-only owner cannot send"
        );
    }

    #[test]
    fn send_hidden_for_view_only_and_disconnected_hardware_eoa() {
        // EOA mode: Send shows only when the active signer can sign right now.
        let local_signer =
            KaoSigner::Local(crate::wallet::signer_from_bytes(&B256::repeat_byte(0x11)).unwrap());
        let mut screen = WalletScreen::new(
            local_signer,
            vec![local_with_key(0x11)],
            Vec::new(),
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        assert!(screen.can_send(), "a live Local signer shows Send");

        // Both a view-only account and a hardware account with a disconnected
        // device present as a view-only placeholder signer (no live signer), so
        // Send is hidden in either case.
        screen.signer = KaoSigner::ViewOnly(addr(0xCC));
        assert!(
            !screen.can_send(),
            "view-only / disconnected hardware (no live signer) hides Send"
        );
    }

    /// The canonical hardware-multisig these features target: a 1/1 Safe on
    /// Mainnet (CoW-supported) whose only owner is a Ledger, and the wallet
    /// holds no Local key. Active in Safe mode.
    fn hardware_safe_screen() -> WalletScreen {
        let accounts = vec![view_only_account(addr(1)), ledger_acct(addr(0xab))];
        let mut safe = safe_descriptor(0x99, 1); // chain_id 1 = Mainnet
        safe.linked_signer_indices = vec![1];
        let mut screen = WalletScreen::new(
            KaoSigner::ViewOnly(addr(1)),
            accounts,
            vec![safe],
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        screen.active_safe = Some(0);
        screen
    }

    #[test]
    fn order_owner_tracks_active_identity() {
        let mut screen = hardware_safe_screen();
        let safe_addr = screen.safes[0].address();
        assert_eq!(
            screen.order_owner(),
            safe_addr,
            "Safe mode → CoW orders owned by the Safe"
        );
        screen.active_safe = None;
        assert_eq!(
            screen.order_owner(),
            screen.address,
            "EOA mode → CoW orders owned by the EOA"
        );
    }

    #[test]
    fn can_swap_true_for_hardware_safe() {
        assert!(
            hardware_safe_screen().can_swap(),
            "a hardware-owned Safe on a CoW chain can swap via EIP-1271"
        );
    }

    #[test]
    fn can_swap_false_for_view_only_safe() {
        let accounts = vec![view_only_account(addr(1)), view_only_account(addr(2))];
        let mut safe = safe_descriptor(0x99, 1);
        safe.linked_signer_indices = vec![1];
        let mut screen = WalletScreen::new(
            KaoSigner::ViewOnly(addr(1)),
            accounts,
            vec![safe],
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        screen.active_safe = Some(0);
        assert!(
            !screen.can_swap(),
            "a view-only Safe has no signer for an EIP-1271 order"
        );
    }

    #[test]
    fn can_swap_false_for_unrecognized_safe() {
        let mut screen = hardware_safe_screen();
        screen.safes[0].trust = crate::wallet::SafeTrust::UnrecognizedImpl;
        assert!(
            !screen.can_swap(),
            "an unrecognized Safe implementation blocks signing"
        );
    }

    #[test]
    fn can_swap_false_for_safe_on_unsupported_chain() {
        let mut screen = hardware_safe_screen();
        screen.safes[0].chain_id = 10; // Optimism — CoW serves only Mainnet/Base
        assert!(
            !screen.can_swap(),
            "CoW doesn't serve this Safe's chain, so no swap"
        );
    }

    #[test]
    fn build_safe_swap_ctx_uses_hardware_owner_and_no_local_executor() {
        let screen = hardware_safe_screen();
        let ctx = screen
            .build_safe_swap_ctx()
            .expect("a valid hardware Safe must yield a swap context");
        assert_eq!(ctx.safe, screen.safes[0].address());
        assert_eq!(ctx.chain, Chain::Mainnet);
        assert_eq!(ctx.signer_owners.len(), 1, "one signable (hardware) owner");
        assert!(matches!(
            ctx.signer_owners[0],
            AccountDescriptor::Ledger { .. }
        ));
        assert!(
            ctx.local_executor_key.is_none(),
            "no Local key in wallet → the hardware owner self-pays gas"
        );
    }

    #[test]
    fn ethflow_safe_tx_targets_ethflow_with_eth_value() {
        // The native-ETH Safe swap is a value-bearing Call to ETHFLOW.createOrder
        // — the Safe forwards its own ETH as the inner-call value, no approval,
        // no EIP-1271 order signature (the EthFlow contract signs the order).
        let sell = U256::from(2_000_000_000_000_000_000u64); // 2 ETH
        let data = cow::ethflow::build_ethflow_data(
            addr(0xB0), // buy token
            addr(0x99), // receiver = the Safe
            sell,
            U256::from(5_000_000_000u64),
            1_900_000_000,
            7,
            50,
            cow::market_app_data(50).1,
        );
        let tx = ethflow_safe_tx(&data, 11);
        assert_eq!(tx.to, cow::ETHFLOW, "calls the EthFlow contract");
        assert_eq!(
            tx.value, sell,
            "forwards the full ETH sell as the inner value"
        );
        assert_eq!(
            &tx.data.as_ref()[0..4],
            &[0x32, 0x2b, 0xba, 0x21],
            "createOrder selector"
        );
        assert_eq!(tx.operation, 0, "Call, never DelegateCall");
        assert_eq!(tx.nonce, U256::from(11u64), "pinned nonce");
        assert_eq!(tx.gasPrice, U256::ZERO, "gas-refund fields zeroed");
    }

    #[test]
    fn active_cow_orders_scope_to_active_identity() {
        let mut screen = hardware_safe_screen();
        let safe_addr = screen.safes[0].address();
        let eoa = screen.address;
        screen.tracked_orders = vec![
            tracked_order("0xsafe_new", safe_addr, OrderStatus::Open, 200),
            tracked_order("0xsafe_old", safe_addr, OrderStatus::Open, 100),
            tracked_order("0xeoa", eoa, OrderStatus::Open, 300),
        ];
        // Safe mode: only the Safe's orders, newest-first by valid_to.
        let got: Vec<&str> = screen
            .active_cow_orders()
            .iter()
            .map(|o| o.uid.as_str())
            .collect();
        assert_eq!(
            got,
            vec!["0xsafe_new", "0xsafe_old"],
            "Safe mode shows the Safe's EIP-1271 orders, not the EOA's"
        );
        // EOA mode: only the EOA's order.
        screen.active_safe = None;
        let got: Vec<&str> = screen
            .active_cow_orders()
            .iter()
            .map(|o| o.uid.as_str())
            .collect();
        assert_eq!(got, vec!["0xeoa"]);
    }

    /// Like `hardware_safe_screen` but the Safe is on a non-Mainnet chain —
    /// where the Mainnet-pinned name registries can't reach it.
    fn hardware_safe_screen_on_chain(chain_id: u64) -> WalletScreen {
        let accounts = vec![view_only_account(addr(1)), ledger_acct(addr(0xab))];
        let mut safe = safe_descriptor(0x99, chain_id);
        safe.linked_signer_indices = vec![1];
        let mut screen = WalletScreen::new(
            KaoSigner::ViewOnly(addr(1)),
            accounts,
            vec![safe],
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        screen.active_safe = Some(0);
        screen
    }

    #[test]
    fn build_safe_name_ctx_uses_hardware_owner_and_no_local_executor() {
        let screen = hardware_safe_screen(); // Mainnet
        let ctx = screen
            .build_safe_name_ctx()
            .expect("a Mainnet hardware Safe yields a name context");
        assert_eq!(ctx.safe, screen.safes[0].address());
        assert_eq!(ctx.owners.len(), 1);
        assert!(matches!(ctx.owners[0], AccountDescriptor::Ledger { .. }));
        assert!(ctx.executor_key.is_none(), "hardware owner self-pays gas");
    }

    #[test]
    fn names_available_and_routed_for_mainnet_safe() {
        // A Mainnet hardware Safe offers Names. A write now opens the
        // clear-signing review *first* (no signer parked yet); confirming it is
        // what routes through the Safe and parks the signer for the async
        // execTransaction.
        let mut screen = hardware_safe_screen();
        assert!(
            screen.names_available_for_active(),
            "a Mainnet Safe offers Names"
        );
        assert!(!screen.order_op_in_flight);
        let _ = screen.handle_name_outcome(super::names_app::Outcome::RegisterXns {
            namespace: "xns".to_string(),
            label: "alice".to_string(),
        });
        assert!(
            screen.sign_review.is_some(),
            "a name write opens the clear-signing review gate"
        );
        assert!(
            !screen.order_op_in_flight,
            "the signer is parked only when the review is confirmed"
        );
        let _ = screen.confirm_sign_review();
        assert!(
            screen.order_op_in_flight,
            "confirming routes through the Safe (signer parked)"
        );
        assert!(screen.sign_review.is_none(), "confirm closes the review");
    }

    #[test]
    fn names_refused_for_non_mainnet_safe() {
        // Names are Mainnet-pinned: a Safe on Base can't register, so Names is
        // hidden and a write is refused without parking the signer.
        let mut screen = hardware_safe_screen_on_chain(8453); // Base
        assert!(
            !screen.names_available_for_active(),
            "a non-Mainnet Safe hides Names"
        );
        assert!(screen.build_safe_name_ctx().is_none());
        assert!(!screen.order_op_in_flight);
        let _ = screen.handle_name_outcome(super::names_app::Outcome::RegisterXns {
            namespace: "xns".to_string(),
            label: "alice".to_string(),
        });
        assert!(
            !screen.order_op_in_flight,
            "a name write from a non-Mainnet Safe is refused (not parked)"
        );
    }

    #[test]
    fn names_available_for_eoa() {
        let mut screen = hardware_safe_screen();
        screen.active_safe = None; // EOA mode
        assert!(
            screen.names_available_for_active(),
            "EOA mode always offers Names"
        );
    }

    fn sample_swap_draft() -> SwapDraft {
        SwapDraft {
            chain: Chain::Mainnet,
            is_native: false,
            sell_token: addr(0x11),
            buy_token: addr(0x22),
            sell_amount: U256::from(1_000_000u64),
            slippage_bps: 50,
            sell_symbol: "USDC".into(),
            buy_symbol: "DAI".into(),
            sell_decimals: 6,
            buy_decimals: 18,
            quote_seq: 0,
        }
    }

    fn sample_quote() -> crate::cow::api::QuoteResponse {
        crate::cow::api::QuoteResponse {
            quote: crate::cow::api::QuoteParams {
                sell_token: addr(0x11),
                buy_token: addr(0x22),
                receiver: None,
                sell_amount: U256::from(1_000_000u64),
                buy_amount: U256::from(990_000_000_000_000_000u64),
                valid_to: 1_900_000_000,
                app_data: "{}".into(),
                fee_amount: U256::ZERO,
                kind: "sell".into(),
                partially_fillable: false,
            },
            from: None,
            expiration: None,
            id: Some(1),
            verified: Some(true),
        }
    }

    #[test]
    fn cow_native_safe_exec_hash_pins_the_signed_hash() {
        // The safeTxHash shown in a native Safe-swap review is computed with the
        // exact expression `cow_place_order_safe` signs:
        // safe_tx_hash(ethflow_safe_tx(data, nonce), safe_domain(safe, chain)).
        use crate::safe::tx::{safe_domain, safe_tx_hash};
        let safe = addr(0x5A);
        let chain = Chain::Mainnet;
        let draft = sample_swap_draft();
        let quote = sample_quote();
        let q = &quote.quote;
        let full_sell = q.sell_amount.saturating_add(q.fee_amount);
        let (_, app_data_hash) = cow::market_app_data(draft.slippage_bps);
        let data = cow::ethflow::build_ethflow_data(
            draft.buy_token,
            safe,
            full_sell,
            q.buy_amount,
            q.valid_to,
            quote.id.unwrap_or_default(),
            draft.slippage_bps,
            app_data_hash,
        );
        let hash = safe_tx_hash(&ethflow_safe_tx(&data, 7), &safe_domain(safe, chain));
        assert_ne!(hash, alloy::primitives::B256::ZERO);
        // Nonce-bound: the pin matters — a different nonce yields a different hash.
        assert_ne!(
            hash,
            safe_tx_hash(&ethflow_safe_tx(&data, 8), &safe_domain(safe, chain))
        );
    }

    #[test]
    fn cow_safe_message_hash_is_what_owners_sign() {
        // The EIP-1271 message hash shown in a Safe ERC-20 review equals what
        // `sign_eip1271_digest` signs: safe_message_hash over the order digest of
        // an order whose receiver is the Safe.
        let safe = addr(0x5A);
        let chain = Chain::Mainnet;
        let draft = sample_swap_draft();
        let quote = sample_quote();
        let q = &quote.quote;
        let full_sell = q.sell_amount.saturating_add(q.fee_amount);
        let (_, app_data_hash) = cow::market_app_data(draft.slippage_bps);
        let order = cow::order::build_sell_order(
            draft.sell_token,
            draft.buy_token,
            safe,
            full_sell,
            q.buy_amount,
            q.valid_to,
            draft.slippage_bps,
            app_data_hash,
        );
        let digest = cow::order::order_digest(&order, &cow::order::cow_domain(chain));
        let message_hash = cow::safe_sig::safe_message_hash(digest, safe, chain);
        assert_ne!(message_hash, alloy::primitives::B256::ZERO);
        // Binds to the Safe: a different Safe → a different message hash.
        assert_ne!(
            message_hash,
            cow::safe_sig::safe_message_hash(digest, addr(0x5B), chain)
        );
        // The displayed order's receiver is the Safe (matches the signed order).
        assert_eq!(build_order_review(&draft, &quote, safe).receiver, safe);
    }

    #[test]
    fn build_order_review_eip712_digest_matches_the_signed_order() {
        // ERC-8213: the EIP-712 Digest the EOA swap review shows must equal what
        // the sign path (`cow_place_order`, mod.rs:8015) signs. Rebuild the order
        // the same way and assert the reviewed digest is byte-identical — the
        // reviewed==signed guarantee for the fingerprints section.
        let user = addr(0x11);
        let draft = sample_swap_draft();
        let quote = sample_quote();
        let q = &quote.quote;
        let full_sell = q.sell_amount.saturating_add(q.fee_amount);
        let (_, app_data_hash) = cow::market_app_data(draft.slippage_bps);
        let order = cow::order::build_sell_order(
            draft.sell_token,
            draft.buy_token,
            user,
            full_sell,
            q.buy_amount,
            q.valid_to,
            draft.slippage_bps,
            app_data_hash,
        );
        let expected = cow::order::order_digest(&order, &cow::order::cow_domain(draft.chain));

        let review = build_order_review(&draft, &quote, user);
        assert_eq!(review.eip712.digest, expected);
        assert_ne!(review.eip712.digest, alloy::primitives::B256::ZERO);
        // The triple is internally consistent: rebuilding from the two component
        // hashes reproduces the same digest.
        assert_eq!(
            crate::sign::digest::Eip712Digests::from_parts(
                review.eip712.domain_hash,
                review.eip712.message_hash,
            ),
            review.eip712,
        );
    }

    #[test]
    fn pinned_nonce_check_refuses_advance() {
        assert!(check_pinned_nonce(5, 5).is_ok());
        let e = check_pinned_nonce(6, 5).unwrap_err();
        assert!(e.contains("nonce advanced"), "{e}");
    }

    #[test]
    fn pinned_exec_hash_check_enforces_reviewed_hash() {
        use alloy::primitives::B256;
        let h = B256::repeat_byte(0xAB);
        assert!(check_pinned_exec_hash(h, Some(h)).is_ok());
        assert!(
            check_pinned_exec_hash(h, Some(B256::repeat_byte(0xCD)))
                .unwrap_err()
                .contains("differs from the reviewed hash")
        );
        assert!(
            check_pinned_exec_hash(h, None)
                .unwrap_err()
                .contains("missing its reviewed hash")
        );
    }

    #[test]
    fn pinned_msg_hash_check_enforces_reviewed_hash() {
        use alloy::primitives::B256;
        let h = B256::repeat_byte(0x11);
        assert!(check_pinned_msg_hash(h, Some(h)).is_ok());
        assert!(
            check_pinned_msg_hash(h, Some(B256::repeat_byte(0x22)))
                .unwrap_err()
                .contains("EIP-1271")
        );
        assert!(
            check_pinned_msg_hash(h, None)
                .unwrap_err()
                .contains("missing its reviewed message hash")
        );
    }

    #[test]
    fn cow_pin_from_steps_pins_safe_artifacts() {
        use alloy::primitives::B256;
        let leg = || {
            Box::new(sign_review::ReviewLeg {
                title: "x".into(),
                to: addr(2),
                value: U256::ZERO,
                net: crate::chain::NetworkId::Builtin(Chain::Mainnet),
                calldata: alloy::primitives::Bytes::new(),
                decoded: Box::new(crate::decode::clear_sign::DecodeResult::Empty),
                sub_legs: Vec::new(),
                self_admin: None,
            })
        };
        // EOA-shaped steps → no pin.
        assert!(cow_pin_from_steps(&[]).is_none());
        assert!(cow_pin_from_steps(&[sign_review::SignStep::RawTx(*leg())]).is_none());

        // A SafeExec (approve) + SafeMessage (order) → both hashes + nonce pinned.
        let steps = vec![
            sign_review::SignStep::SafeExec(sign_review::SafeExecReview {
                safe: addr(0x5A),
                nonce: 9,
                threshold: 2,
                owner_count: 3,
                safe_tx_hash: B256::repeat_byte(0xAA),
                eip712: crate::sign::digest::Eip712Digests::from_parts(
                    B256::repeat_byte(0xD0),
                    B256::repeat_byte(0xD1),
                ),
                inner: leg(),
                operation: 0,
                guard: None,
                onchain_nonce: 9,
                preflight: None,
                executor: None,
            }),
            sign_review::SignStep::SafeMessage(sign_review::SafeMessageReview {
                order: sign_review::OrderReview {
                    chain: Chain::Mainnet,
                    sell_amount: "1".into(),
                    sell_symbol: "A".into(),
                    buy_amount: "2".into(),
                    buy_symbol: "B".into(),
                    min_received: "2".into(),
                    receiver: addr(0x5A),
                    valid_to: 1_900_000_000,
                    slippage_bps: 50,
                    settlement: addr(3),
                    native: false,
                    eip712: crate::sign::digest::Eip712Digests::from_parts(B256::ZERO, B256::ZERO),
                },
                safe: addr(0x5A),
                threshold: 2,
                owner_count: 3,
                order_digest: B256::repeat_byte(0xBB),
                message_hash: B256::repeat_byte(0xCC),
                eip712: crate::sign::digest::Eip712Digests::from_parts(
                    B256::repeat_byte(0xD2),
                    B256::repeat_byte(0xD3),
                ),
            }),
        ];
        let pin = cow_pin_from_steps(&steps).expect("safe steps yield a pin");
        assert_eq!(pin.exec_nonce, 9);
        assert_eq!(pin.exec_hash, Some(B256::repeat_byte(0xAA)));
        assert_eq!(pin.msg_hash, Some(B256::repeat_byte(0xCC)));
    }

    #[test]
    fn cow_place_opens_review_then_confirm_parks_signer() {
        use crate::wallet::local_account;
        use alloy::signers::local::PrivateKeySigner;
        // Placing a swap must open the clear-signing review (showing the EIP-712
        // order panel) *before* any signing. The signer parks only on confirm.
        // A swap review now requires a signable context, so use a Local account.
        let pk = PrivateKeySigner::random();
        let me = pk.address();
        let desc = local_account(&pk);
        let mut screen = WalletScreen::new(
            KaoSigner::Local(pk),
            vec![desc],
            Vec::new(),
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        assert!(screen.sign_review.is_none());
        assert!(!screen.order_op_in_flight);

        let _ = screen.open_cow_review(CowHost::Apps, sample_swap_draft(), sample_quote());
        let review = screen.sign_review.as_ref().expect("place opens a review");
        let order = review
            .steps
            .iter()
            .find_map(|s| match s {
                sign_review::SignStep::Typed(o) => Some(o),
                sign_review::SignStep::RawTx(_)
                | sign_review::SignStep::Delegation(_)
                | sign_review::SignStep::SafeExec(_)
                | sign_review::SignStep::SafeMessage(_)
                | sign_review::SignStep::UserOp(_)
                | sign_review::SignStep::Send(_)
                | sign_review::SignStep::SafeSend(_)
                | sign_review::SignStep::WcOrigin(_)
                | sign_review::SignStep::WcMessage(_)
                | sign_review::SignStep::WcTyped(_)
                | sign_review::SignStep::WcSafeMessage(_)
                | sign_review::SignStep::WcTxFees(_) => None,
            })
            .expect("swap review shows the order panel");
        assert_eq!(order.receiver, me, "receiver is the active account");
        assert_eq!(order.sell_symbol, "USDC");
        assert_eq!(order.buy_symbol, "DAI");
        assert!(
            !screen.order_op_in_flight,
            "the signer is not parked until the user confirms"
        );

        // Cancelling drops the review and parks nothing.
        screen.cancel_sign_review();
        assert!(screen.sign_review.is_none());
        assert!(!screen.order_op_in_flight);

        // Re-open and confirm → places the order, parking the signer. The review
        // stays open in its waiting phase (resolved by the `Cow` result) so a
        // connect/sign failure surfaces on the overlay for a retry instead of the
        // window silently closing.
        let _ = screen.open_cow_review(CowHost::Apps, sample_swap_draft(), sample_quote());
        let _ = screen.confirm_sign_review();
        assert!(
            screen.order_op_in_flight,
            "confirming places the order (signer parked)"
        );
        let review = screen
            .sign_review
            .as_ref()
            .expect("confirm keeps the review open across placement");
        assert!(
            review.signing_since.is_some(),
            "the review is in its waiting phase while placement is in flight"
        );
    }

    #[test]
    fn signer_context_is_eoa_for_a_signable_account() {
        use crate::wallet::local_account;
        use alloy::signers::local::PrivateKeySigner;
        let pk = PrivateKeySigner::random();
        let me = pk.address();
        let desc = local_account(&pk);
        let screen = WalletScreen::new(
            KaoSigner::Local(pk),
            vec![desc],
            Vec::new(),
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        let ctx = screen
            .build_eoa_context()
            .expect("a signable EOA has a context");
        assert!(matches!(ctx, SignerContext::Eoa { .. }));
        assert_eq!(ctx.display_from(), me, "from == the active EOA");
        // Outside Safe mode both flows resolve to the same EOA context.
        for need in [SafeNeed::Swap, SafeNeed::Name] {
            assert_eq!(
                screen.build_signer_context(need).unwrap().display_from(),
                me
            );
        }
    }

    #[test]
    fn signer_context_refuses_watch_only() {
        // A watch-only account is unrepresentable as a signer context — a review is
        // never built for a signer that can't sign.
        let screen = screen_for(addr(0xAB), new_cache());
        assert!(screen.build_eoa_context().is_err(), "watch-only can't sign");
        assert!(screen.build_signer_context(SafeNeed::Swap).is_err());
    }

    #[test]
    fn signer_context_is_safe_in_safe_mode() {
        let screen = hardware_safe_screen(); // Mainnet hardware Safe
        let safe = screen.safes[0].address();
        for need in [SafeNeed::Swap, SafeNeed::Name] {
            let ctx = screen
                .build_signer_context(need)
                .expect("a Mainnet hardware Safe signs both swaps and names");
            assert!(matches!(ctx, SignerContext::Safe { .. }));
            assert_eq!(ctx.display_from(), safe, "from == the Safe");
        }
    }

    #[test]
    fn cow_cancel_opens_gasless_review() {
        // Cancelling an order opens a confirm gate (an off-chain EIP-712 message),
        // with no legs to decode and no order panel.
        //
        // The screen holds a real key. This used to be a view-only one, which
        // was incidental to what the test checks — the review's *shape* — but
        // it did assert that the overlay opens for an account that cannot sign,
        // which is now refused up front. See
        // `cancelling_an_order_without_a_key_refuses_instead_of_opening_a_review`.
        let mut screen = screen_with_key();
        let me = screen.address;
        screen.tracked_orders.push(TrackedOrder {
            uid: "0xdeadbeef".repeat(7),
            chain: Chain::Mainnet,
            owner: me,
            kind: crate::cow::order::OrderKind::Sell,
            sell_token: addr(0x11),
            buy_token: addr(0x22),
            sell_symbol: "USDC".into(),
            buy_symbol: "DAI".into(),
            sell_amount: U256::from(1_000_000u64),
            buy_amount: U256::from(990_000_000_000_000_000u64),
            sell_decimals: 6,
            buy_decimals: 18,
            valid_to: 1_900_000_000,
            status: OrderStatus::Open,
            executed: None,
            is_ethflow: false,
        });
        let uid = screen.tracked_orders[0].uid.clone();
        let _ = screen.open_cow_cancel_review(CowHost::Modal, uid);
        let review = screen.sign_review.as_ref().expect("cancel opens a review");
        assert!(
            review.steps.is_empty(),
            "a cancellation has no order panel and nothing to decode"
        );
        assert!(
            !review.legs_loading,
            "a cancellation has nothing to decode — Confirm is enabled immediately"
        );
    }

    #[test]
    fn active_safe_signing_block_catches_demotion_and_swap() {
        let mut screen = screen_with_safes(addr(1), vec![safe_descriptor(0x99, 1)]);
        screen.active_safe = Some(0);
        let safe = screen.safes[0].address();
        let chain = Chain::Mainnet;

        // Canonical + matching descriptor → signing allowed.
        assert!(screen.active_safe_signing_block(safe, chain).is_none());

        // A refresh-on-open demotes the live descriptor while the modal's
        // snapshot is still Canonical → the re-check must block.
        screen.safes[0].trust = crate::wallet::SafeTrust::UnrecognizedImpl;
        assert!(screen.active_safe_signing_block(safe, chain).is_some());

        // Trust restored, but a wholesale SafesUpdated replace reordered the
        // active slot onto a different Safe → block on address mismatch.
        screen.safes[0] = safe_descriptor(0xAB, 1);
        assert!(screen.active_safe_signing_block(safe, chain).is_some());

        // No active descriptor at all (deleted / switched to EOA) → block.
        screen.active_safe = None;
        assert!(screen.active_safe_signing_block(safe, chain).is_some());
    }

    #[test]
    fn allowed_chains_in_eoa_mode_returns_all_chains() {
        let screen = screen_with_safes(addr(1), vec![safe_descriptor(0x55, 1)]);
        assert_eq!(screen.allowed_chains(), Chain::ALL.to_vec());
    }

    #[test]
    fn allowed_chains_in_safe_mode_returns_only_safe_chain() {
        // Mainnet Safe — only Mainnet shows.
        let mut screen = screen_with_safes(
            addr(1),
            vec![safe_descriptor(0x55, Chain::Mainnet.chain_id())],
        );
        screen.active_safe = Some(0);
        assert_eq!(screen.allowed_chains(), vec![Chain::Mainnet]);

        // Base Safe — only Base shows.
        let mut screen =
            screen_with_safes(addr(1), vec![safe_descriptor(0x66, Chain::Base.chain_id())]);
        screen.active_safe = Some(0);
        assert_eq!(screen.allowed_chains(), vec![Chain::Base]);

        // Optimism Safe — only Optimism shows.
        let mut screen = screen_with_safes(
            addr(1),
            vec![safe_descriptor(0x77, Chain::Optimism.chain_id())],
        );
        screen.active_safe = Some(0);
        assert_eq!(screen.allowed_chains(), vec![Chain::Optimism]);
    }

    #[test]
    fn portfolio_fetched_on_disallowed_chain_in_safe_mode_drops() {
        // Mainnet Safe receives a late Base portfolio fetch — must
        // not pollute the live view. The cache still gets written
        // (it's keyed by (addr, chain) and might be useful when the
        // user navigates back to that EOA), but `self.portfolio`
        // stays Safe-chain-only.
        let mut screen = screen_with_safes(
            addr(1),
            vec![safe_descriptor(0x55, Chain::Mainnet.chain_id())],
        );
        screen.active_safe = Some(0);
        let safe_addr = Address::from([0x55u8; 20]);
        // Stray Base fetch addressed to the Safe address.
        let stray = vec![LiveToken {
            chain: Chain::Base.into(),
            contract: None,
            name: "Ether".into(),
            symbol: "ETH".into(),
            decimals: 18,
            balance: "0.1".into(),
            balance_f64: 0.1,
            balance_raw: U256::ZERO,
            usd_price: 1000.0,
            usd_value: 100.0,
        }];
        let _ = screen.update(Message::PortfolioFetched {
            address: safe_addr,
            network: Chain::Base.into(),
            result: Ok(stray),
        });
        assert!(
            screen.portfolio.is_empty(),
            "Base fetch must not surface on a Mainnet Safe",
        );
    }

    #[test]
    fn history_fetched_on_disallowed_chain_in_safe_mode_drops() {
        let mut screen = screen_with_safes(
            addr(1),
            vec![safe_descriptor(0x55, Chain::Mainnet.chain_id())],
        );
        screen.active_safe = Some(0);
        let safe_addr = Address::from([0x55u8; 20]);
        let stray = vec![IndexedTx {
            hash: alloy::primitives::B256::ZERO,
            block_number: 1,
            timestamp: 0,
            from: Address::ZERO,
            to: None,
            value: U256::ZERO,
            gas_used: None,
            gas_price: None,
            status: crate::indexer::TxStatus::Success,
            direction: crate::indexer::TxDirection::SelfTransfer,
            method: None,
            token: None,
            chain: Chain::Optimism,
        }];
        let _ = screen.update(Message::HistoryFetched {
            address: safe_addr,
            chain: Chain::Optimism,
            result: Ok(stray),
        });
        assert!(
            screen.history.is_empty(),
            "Optimism history must not surface on a Mainnet Safe",
        );
    }

    #[test]
    fn switch_account_outcome_exits_safe_mode_and_resets_history() {
        let mut screen = screen_with_safes(addr(1), vec![safe_descriptor(0x77, 1)]);
        screen.active_safe = Some(0);
        screen.history_loaded = true;
        screen.modal = Modal::AccountDropdown(AccountDropdown::new());
        // Outcome::Switch(0) — same account, but exit Safe mode.
        let (_, outcome) = screen.update(Message::AccountDropdown(
            account_dropdown::Message::Select(0),
        ));
        // Outcome only bubbles when idx != active_index, so for the
        // same account we get None back. The state flip is what we
        // assert.
        assert!(outcome.is_none());
        assert!(screen.active_safe.is_none());
        assert!(!screen.history_loaded);
    }

    #[test]
    fn switch_to_another_account_from_safe_mode_drops_the_safe_and_bubbles() {
        let mut screen = WalletScreen::new(
            KaoSigner::ViewOnly(addr(1)),
            vec![view_only_account(addr(1)), view_only_account(addr(2))],
            vec![safe_descriptor(0x77, 1)],
            0,
            Arc::new(MockFetcher::new()),
            crate::portfolio::new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        screen.active_safe = Some(0);
        screen.history_loaded = true;
        screen.safe_pending_loading = true;
        screen.modal = Modal::AccountDropdown(AccountDropdown::new());
        let (_, outcome) = screen.update(Message::AccountDropdown(
            account_dropdown::Message::Select(1),
        ));
        assert!(matches!(outcome, Some(Outcome::Switch(1))));
        assert!(screen.active_safe.is_none());
        assert!(!screen.history_loaded);
        assert!(!screen.safe_pending_loading);
    }

    #[test]
    fn exit_safe_mode_returns_to_the_eoa_and_refetches_its_portfolio() {
        let mut screen = screen_with_safes(addr(1), vec![safe_descriptor(0x77, 1)]);
        screen.active_safe = Some(0);
        screen.history_loaded = true;
        screen.safe_pending_error = Some("stale".into());
        let task = screen.exit_safe_mode();
        assert!(screen.active_safe.is_none());
        assert_eq!(screen.display_address(), addr(1));
        assert!(!screen.history_loaded);
        assert!(screen.safe_pending_error.is_none());
        assert!(
            task.units() > 0,
            "verification + portfolio refetch for the EOA"
        );

        // Outside Safe mode it is just the Builder re-sync.
        screen.history_loaded = true;
        let _ = screen.exit_safe_mode();
        assert!(screen.history_loaded, "EOA feeds are left alone");
    }

    fn safes_updated(screen: &mut WalletScreen, safes: Vec<SafeDescriptor>) {
        let _ = screen.update(Message::SafesUpdated(safes));
    }

    /// `safe_descriptor` owned by `addr(1)` — linking account 0 of
    /// `screen_with_signing_safes`, a key that can sign for it.
    fn signing_safe(byte: u8, chain_id: u64) -> SafeDescriptor {
        let mut s = safe_descriptor(byte, chain_id);
        s.owners = vec![addr(1).into_array()];
        s
    }

    /// `screen_with_safes(addr(1), ..)` whose account 0 is a Ledger, so a
    /// `signing_safe` stays active across `SafesUpdated` (`adopt_safes`
    /// keeps Safe mode only while a linked key can sign). The signer is
    /// the Ledger's view-only placeholder, as before the device connects.
    fn screen_with_signing_safes(safes: Vec<SafeDescriptor>) -> WalletScreen {
        WalletScreen::new(
            KaoSigner::ViewOnly(addr(1)),
            vec![ledger_acct(addr(1))],
            safes,
            0,
            Arc::new(MockFetcher::new()),
            crate::portfolio::new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        )
    }

    #[test]
    fn safes_updated_follows_the_active_safe_when_an_earlier_one_goes() {
        let (a, b, c) = (
            signing_safe(0xa1, 1),
            signing_safe(0xb2, 1),
            signing_safe(0xc3, 8453),
        );
        let mut screen = screen_with_signing_safes(vec![a, b.clone(), c.clone()]);
        screen.active_safe = Some(2);
        screen.history_loaded = true;

        // A was removed: C slides from 2 to 1.
        safes_updated(&mut screen, vec![b, c]);
        assert_eq!(screen.active_safe, Some(1));
        assert_eq!(screen.display_address(), Address::from([0xc3; 20]));
        assert!(screen.history_loaded, "still the same Safe — feeds kept");
    }

    #[test]
    fn safes_updated_tells_same_address_siblings_apart() {
        let mainnet = signing_safe(0x55, 1);
        let base = signing_safe(0x55, 8453);
        let mut screen = screen_with_signing_safes(vec![mainnet, base.clone()]);
        screen.active_safe = Some(1);

        // Mainnet removed: Base is still active, now at 0.
        safes_updated(&mut screen, vec![base.clone()]);
        assert_eq!(screen.active_safe, Some(0));
        assert_eq!(screen.active_safe_descriptor().unwrap().chain_id, 8453);

        // Base removed with Mainnet back at 0: not the same Safe → exit.
        safes_updated(&mut screen, vec![signing_safe(0x55, 1)]);
        assert!(screen.active_safe.is_none());
    }

    #[test]
    fn safes_updated_exits_safe_mode_when_the_active_safe_is_gone() {
        // Signing fixtures: A would keep Safe mode, so only B's absence
        // can end it.
        let (a, b) = (signing_safe(0xa1, 1), signing_safe(0xb2, 1));
        let mut screen = screen_with_signing_safes(vec![a.clone(), b]);
        screen.active_safe = Some(1);
        screen.history_loaded = true;

        safes_updated(&mut screen, vec![a]);
        assert!(screen.active_safe.is_none(), "no index left pointing at A");
        assert_eq!(screen.display_address(), addr(1));
        assert!(!screen.history_loaded, "the Safe's history was dropped");
        assert!(!screen.safe_pending_loading);
    }

    #[test]
    fn safes_updated_exits_safe_mode_when_the_active_safe_turns_watch_only() {
        // The account still owns the Safe and can sign — only the cleared
        // link can end Safe mode.
        let mut screen = screen_with_signing_safes(vec![signing_safe(0xa1, 1)]);
        screen.active_safe = Some(0);
        let mut unlinked = signing_safe(0xa1, 1);
        unlinked.linked_signer_indices.clear();
        safes_updated(&mut screen, vec![unlinked]);
        assert!(screen.active_safe.is_none());
    }

    #[test]
    fn safes_updated_keeps_an_unchanged_active_safe_and_clears_a_dangling_one() {
        let mut screen = screen_with_signing_safes(vec![signing_safe(0xa1, 1)]);
        screen.active_safe = Some(0);
        screen.history_loaded = true;
        safes_updated(&mut screen, vec![signing_safe(0xa1, 1)]);
        assert_eq!(screen.active_safe, Some(0));
        assert!(screen.history_loaded);

        // A stale index from before (shouldn't happen) is never carried on.
        screen.active_safe = Some(5);
        safes_updated(&mut screen, vec![signing_safe(0xa1, 1)]);
        assert!(screen.active_safe.is_none());

        // EOA mode stays EOA mode.
        safes_updated(&mut screen, vec![signing_safe(0xa1, 1)]);
        assert!(screen.active_safe.is_none());
    }

    #[test]
    fn safes_updated_exits_safe_mode_when_no_linked_key_can_sign_any_more() {
        // Still linked, but the link can't sign: the owners removed the
        // key on-chain (a refresh brought the new owner set)…
        let mut screen = screen_with_signing_safes(vec![signing_safe(0xa1, 1)]);
        screen.active_safe = Some(0);
        let mut ex_owner = signing_safe(0xa1, 1);
        ex_owner.owners = vec![addr(9).into_array()];
        safes_updated(&mut screen, vec![ex_owner]);
        assert!(
            screen.active_safe.is_none(),
            "an ex-owner's link can't sign"
        );

        // …or the only linked account is view-only (the old onboarding
        // linked those).
        let mut screen = screen_with_safes(addr(1), vec![signing_safe(0xa1, 1)]);
        screen.active_safe = Some(0);
        safes_updated(&mut screen, vec![signing_safe(0xa1, 1)]);
        assert!(screen.active_safe.is_none(), "a view-only link can't sign");
    }

    // ── Header rename (account / Safe) ──────────────────────────────────

    fn named_safe(byte: u8, chain_id: u64, name: &str) -> SafeDescriptor {
        let mut s = safe_descriptor(byte, chain_id);
        s.set_name(Some(name.into()));
        s
    }

    fn rename_target(screen: &WalletScreen) -> Option<RenameTarget> {
        screen.rename_draft.as_ref().map(|d| d.target)
    }

    #[test]
    fn header_rename_in_safe_mode_seeds_the_safes_raw_name() {
        let mut screen = screen_with_safes(
            addr(1),
            vec![safe_descriptor(0x55, 1), named_safe(0x66, 8453, "Vault")],
        );
        screen.active_safe = Some(0);
        let _ = screen.update(Message::BeginRenameAccount);
        assert_eq!(
            rename_target(&screen),
            Some(RenameTarget::Safe {
                address: [0x55; 20],
                chain_id: 1
            })
        );
        assert_eq!(
            screen.rename_draft.as_ref().unwrap().text,
            "",
            "unnamed: not the rendered \"Safe 1\" nor the threshold badge"
        );

        let _ = screen.update(Message::CancelRename);
        screen.active_safe = Some(1);
        let _ = screen.update(Message::BeginRenameAccount);
        assert_eq!(screen.rename_draft.as_ref().unwrap().text, "Vault");
    }

    #[test]
    fn header_rename_in_safe_mode_renames_every_chain_of_that_address() {
        let mut screen = screen_with_safes(
            addr(1),
            vec![
                named_safe(0x55, 1, "Old"),
                named_safe(0x66, 1, "Grants"),
                named_safe(0x55, 8453, "Old"),
            ],
        );
        screen.active_safe = Some(2);
        assert_eq!(screen.display_name(), "Old — Safe 1 of 1");
        let _ = screen.update(Message::BeginRenameAccount);
        let _ = screen.update(Message::RenameInput("  Treasury ".into()));
        let (_, outcome) = screen.update(Message::CommitRename);
        match outcome {
            Some(Outcome::RenameSafe { address, name }) => {
                assert_eq!(address, [0x55; 20]);
                assert_eq!(name.as_deref(), Some("Treasury"));
            }
            other => panic!("expected RenameSafe, got {other:?}"),
        }
        let names: Vec<_> = screen.safes.iter().map(|s| s.name()).collect();
        assert_eq!(
            names,
            vec![Some("Treasury"), Some("Grants"), Some("Treasury")]
        );
        assert_eq!(
            screen.accounts[0].name(),
            None,
            "the EOA behind it is untouched"
        );
        assert_eq!(screen.identity_name(), "Treasury");
        assert_eq!(
            screen.safe_threshold_badge().as_deref(),
            Some("Safe 1 of 1")
        );
        assert!(screen.rename_draft.is_none());
    }

    #[test]
    fn header_rename_in_account_mode_still_renames_the_account() {
        let mut screen = screen_with_safes(addr(1), vec![safe_descriptor(0x55, 1)]);
        let _ = screen.update(Message::BeginRenameAccount);
        assert_eq!(rename_target(&screen), Some(RenameTarget::Account(0)));
        assert!(screen.safe_threshold_badge().is_none());
        let _ = screen.update(Message::RenameInput("Main".into()));
        let (_, outcome) = screen.update(Message::CommitRename);
        assert!(matches!(outcome, Some(Outcome::RenameActive(Some(ref n))) if n == "Main"));
        assert_eq!(screen.accounts[0].name(), Some("Main"));
        assert_eq!(screen.safes[0].name(), None);
    }

    #[test]
    fn picking_a_safe_abandons_an_open_account_rename() {
        // The old bug: the EOA's rename input stayed open into Safe mode,
        // and its commit renamed the EOA behind the Safe.
        let mut screen = screen_with_safes(addr(1), vec![safe_descriptor(0x55, 1)]);
        let _ = screen.update(Message::BeginRenameAccount);
        let _ = screen.update(Message::OpenAccountDropdown);
        assert!(
            screen.rename_draft.is_none(),
            "opening the dropdown closes it"
        );

        // Reopened under the open dropdown: the pick itself clears it.
        let _ = screen.update(Message::BeginRenameAccount);
        let _ = screen.update(Message::AccountDropdown(
            account_dropdown::Message::SelectSafe(0),
        ));
        assert_eq!(screen.active_safe, Some(0));
        assert!(screen.rename_draft.is_none());
        let (_, outcome) = screen.update(Message::CommitRename);
        assert!(outcome.is_none());
        assert_eq!(screen.accounts[0].name(), None);
    }

    #[test]
    fn switching_back_to_the_eoa_abandons_a_safe_rename() {
        let mut screen = screen_with_safes(addr(1), vec![safe_descriptor(0x55, 1)]);
        screen.active_safe = Some(0);
        let _ = screen.update(Message::BeginRenameAccount);
        screen.modal = Modal::AccountDropdown(AccountDropdown::new());
        let _ = screen.update(Message::AccountDropdown(account_dropdown::Message::Select(
            0,
        )));
        assert!(screen.active_safe.is_none());
        assert!(screen.rename_draft.is_none());
    }

    #[test]
    fn a_safe_rename_closes_when_its_safe_goes_away() {
        let both = vec![signing_safe(0x55, 1), signing_safe(0x66, 1)];
        let mut screen = screen_with_signing_safes(both.clone());
        screen.active_safe = Some(1);
        let _ = screen.update(Message::BeginRenameAccount);

        // A refresh that keeps it leaves the rename open.
        safes_updated(&mut screen, both);
        assert!(screen.rename_draft.is_some());

        // Removed: Safe mode exits and the rename closes with it.
        safes_updated(&mut screen, vec![signing_safe(0x55, 1)]);
        assert!(screen.active_safe.is_none());
        assert!(screen.rename_draft.is_none());
        let (_, outcome) = screen.update(Message::CommitRename);
        assert!(outcome.is_none());
        assert_eq!(screen.accounts[0].name(), None);
    }

    #[test]
    fn a_rename_whose_target_left_the_screen_commits_nothing() {
        // Backstop for an identity change that didn't clear the draft.
        let mut screen = screen_with_safes(addr(1), vec![safe_descriptor(0x55, 1)]);
        screen.active_safe = Some(0);
        let _ = screen.update(Message::BeginRenameAccount);
        let _ = screen.update(Message::RenameInput("Oops".into()));
        screen.active_safe = None;
        let (_, outcome) = screen.update(Message::CommitRename);
        assert!(outcome.is_none());
        assert_eq!(screen.accounts[0].name(), None);
        assert_eq!(screen.safes[0].name(), None);
    }

    #[test]
    fn an_unchanged_header_rename_closes_without_renaming_anything() {
        // Removing a Safe froze its later sibling's default ("Safe 2") while
        // the earlier, active one stayed unnamed. Committing the untouched
        // pencil draft ("") used to send `RenameSafe { name: None }` to every
        // chain of the address, clearing the frozen name.
        let mut screen = screen_with_safes(
            addr(1),
            vec![safe_descriptor(0x55, 1), named_safe(0x55, 8453, "Safe 2")],
        );
        screen.active_safe = Some(0);
        let _ = screen.update(Message::BeginRenameAccount);
        let (_, outcome) = screen.update(Message::CommitRename);
        assert!(outcome.is_none(), "nothing changed: {outcome:?}");
        assert!(screen.rename_draft.is_none(), "the draft still closes");
        assert_eq!(screen.safes[1].name(), Some("Safe 2"), "frozen name kept");

        // Same for a named Safe re-committed with only extra whitespace…
        screen.active_safe = Some(1);
        let _ = screen.update(Message::BeginRenameAccount);
        let _ = screen.update(Message::RenameInput("  Safe 2 ".into()));
        let (_, outcome) = screen.update(Message::CommitRename);
        assert!(outcome.is_none());

        // …and for an account.
        screen.active_safe = None;
        let _ = screen.update(Message::BeginRenameAccount);
        let (_, outcome) = screen.update(Message::CommitRename);
        assert!(outcome.is_none());
        assert!(screen.rename_draft.is_none());

        // A real change still goes through.
        let _ = screen.update(Message::BeginRenameAccount);
        let _ = screen.update(Message::RenameInput("Main".into()));
        let (_, outcome) = screen.update(Message::CommitRename);
        assert!(matches!(outcome, Some(Outcome::RenameActive(Some(ref n))) if n == "Main"));
    }

    // ── Settings → Safes: rename / remove / service URL ────────────────

    fn safes_pane(screen: &mut WalletScreen, msg: safes_settings::Message) -> Option<Outcome> {
        screen.update(Message::SafesSettings(msg)).1
    }

    #[test]
    fn safes_pane_rename_mirrors_every_chain_and_bubbles() {
        let mut screen = screen_with_safes(
            addr(1),
            vec![safe_descriptor(0x55, 1), safe_descriptor(0x55, 8453)],
        );
        let _ = screen.update(Message::OpenSafesSettings);
        let key = ([0x55; 20], 8453);
        safes_pane(
            &mut screen,
            safes_settings::Message::NameChanged(key, "Vault".into()),
        );
        let outcome = safes_pane(&mut screen, safes_settings::Message::SaveName(key));
        assert!(matches!(
            outcome,
            Some(Outcome::RenameSafe { address, name: Some(ref n) })
                if address == [0x55; 20] && n == "Vault"
        ));
        assert!(screen.safes.iter().all(|s| s.name() == Some("Vault")));
    }

    #[test]
    fn safes_pane_service_url_bubbles_by_key() {
        let mut screen = screen_with_safes(
            addr(1),
            vec![safe_descriptor(0x55, 1), safe_descriptor(0x55, 8453)],
        );
        let _ = screen.update(Message::OpenSafesSettings);
        let key = ([0x55; 20], 8453);
        safes_pane(
            &mut screen,
            safes_settings::Message::UrlChanged(key, "https://txs.example.org".into()),
        );
        let outcome = safes_pane(&mut screen, safes_settings::Message::SaveUrl(key));
        assert!(matches!(
            outcome,
            Some(Outcome::SetSafeServiceUrl { address, chain_id: 8453, url: Some(_) })
                if address == [0x55; 20]
        ));
    }

    #[test]
    fn safes_pane_remove_bubbles_only_after_the_confirm() {
        let mut screen = screen_with_safes(addr(1), vec![safe_descriptor(0x55, 1)]);
        let _ = screen.update(Message::OpenSafesSettings);
        let key = ([0x55; 20], 1);
        assert!(safes_pane(&mut screen, safes_settings::Message::RemoveRequested(key)).is_none());
        let outcome = safes_pane(&mut screen, safes_settings::Message::RemoveConfirmed(key));
        assert!(matches!(
            outcome,
            Some(Outcome::RemoveSafe { address, chain_id: 1 }) if address == [0x55; 20]
        ));
        assert_eq!(
            screen.safes.len(),
            1,
            "dropped only when the App's SafesUpdated lands"
        );
    }

    fn try_remove(screen: &mut WalletScreen, key: crate::wallet::SafeKey) -> Option<Outcome> {
        safes_pane(screen, safes_settings::Message::RemoveRequested(key));
        safes_pane(screen, safes_settings::Message::RemoveConfirmed(key))
    }

    #[test]
    fn removing_the_active_safe_is_refused_while_a_signature_is_in_flight() {
        let mut screen = screen_with_safes(
            addr(1),
            vec![safe_descriptor(0x55, 1), safe_descriptor(0x66, 1)],
        );
        screen.active_safe = Some(0);
        let _ = screen.update(Message::OpenSafesSettings);
        let active = ([0x55; 20], 1);
        let other = ([0x66; 20], 1);

        // A CoW / name write has the signer parked.
        screen.order_op_in_flight = true;
        assert!(try_remove(&mut screen, active).is_none());
        // The refusal unstaged it — a stray confirm can't replay it.
        assert!(
            safes_pane(
                &mut screen,
                safes_settings::Message::RemoveConfirmed(active)
            )
            .is_none()
        );
        // Any other Safe can still go.
        assert!(matches!(
            try_remove(&mut screen, other),
            Some(Outcome::RemoveSafe { .. })
        ));

        // An open clear-sign review counts too.
        screen.order_op_in_flight = false;
        screen.sign_review = Some(sign_review::SignReview::pending(
            "Deposit".into(),
            None,
            Vec::new(),
            None,
            1,
            sign_review::SignAction::PrivacyPool {
                sign: sign_review::PoolSign::Deposit {
                    chain: Chain::Mainnet,
                    symbol: "ETH".into(),
                    to: addr(0x10),
                    value: U256::from(1u64),
                    calldata: alloy::primitives::Bytes::new(),
                    approve: None,
                },
            },
        ));
        assert!(try_remove(&mut screen, active).is_none());

        // Nothing in flight: the active Safe can go.
        screen.sign_review = None;
        assert!(matches!(
            try_remove(&mut screen, active),
            Some(Outcome::RemoveSafe { address, chain_id: 1 }) if address == [0x55; 20]
        ));
    }

    // ── Settings → Accounts / in-place account updates ─────────────────

    /// A dashboard over three watch-only accounts at `addr(1..=3)`, signing
    /// as the one at `active`.
    fn screen_with_accounts(active: usize, safes: Vec<SafeDescriptor>) -> WalletScreen {
        WalletScreen::new(
            KaoSigner::ViewOnly(addr(active as u8 + 1)),
            (1..=3).map(|b| view_only_account(addr(b))).collect(),
            safes,
            active,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        )
    }

    fn accounts_pane(
        screen: &mut WalletScreen,
        msg: accounts_settings::Message,
    ) -> Option<Outcome> {
        screen.update(Message::AccountsSettings(msg)).1
    }

    fn try_remove_account(screen: &mut WalletScreen, address: Address) -> Option<Outcome> {
        accounts_pane(screen, accounts_settings::Message::RemoveRequested(address));
        accounts_pane(screen, accounts_settings::Message::RemoveConfirmed(address))
    }

    /// What the App pushes after removing account 1 (`addr(1)`): the other
    /// two shift down, with their default names frozen.
    fn after_removing_the_first(active_index: usize, safes: Vec<SafeDescriptor>) -> Message {
        let frozen = |b: u8, name: &str| {
            let mut a = view_only_account(addr(b));
            a.set_name(Some(name.into()));
            a
        };
        Message::AccountsUpdated {
            accounts: vec![frozen(2, "Account 2"), frozen(3, "Account 3")],
            safes,
            active_index,
        }
    }

    #[test]
    fn manage_accounts_in_the_dropdown_opens_settings_accounts() {
        let mut screen = screen_with_accounts(0, Vec::new());
        let _ = screen.update(Message::OpenAccountDropdown);
        let _ = screen.update(Message::AccountDropdown(account_dropdown::Message::Manage));
        assert!(matches!(screen.modal, Modal::None));
        assert_eq!(screen.nav, Nav::Settings);
        assert_eq!(screen.settings_pane.name(), "Accounts");

        accounts_pane(&mut screen, accounts_settings::Message::Back);
        assert_eq!(screen.settings_pane.name(), "Root");
        // The Settings root row leads there too.
        let _ = screen.update(Message::OpenAccountsSettings);
        assert_eq!(screen.settings_pane.name(), "Accounts");
    }

    #[test]
    fn renaming_in_the_pane_mirrors_into_the_header_and_bubbles_with_the_address() {
        let mut screen = screen_with_accounts(1, Vec::new());
        let _ = screen.update(Message::OpenAccountsSettings);
        accounts_pane(
            &mut screen,
            accounts_settings::Message::NameChanged(addr(2), "Main".into()),
        );
        let outcome = accounts_pane(&mut screen, accounts_settings::Message::SaveName(addr(2)));
        assert!(matches!(
            outcome,
            Some(Outcome::RenameAccount { index: 1, address, name: Some(ref n) })
                if address == addr(2) && n == "Main"
        ));
        assert_eq!(screen.identity_name(), "Main", "the header shows it now");

        // Any account, not just the active one.
        accounts_pane(
            &mut screen,
            accounts_settings::Message::NameChanged(addr(3), "Cold".into()),
        );
        let outcome = accounts_pane(&mut screen, accounts_settings::Message::SaveName(addr(3)));
        assert!(matches!(
            outcome,
            Some(Outcome::RenameAccount { index: 2, .. })
        ));
        assert_eq!(screen.accounts[2].name(), Some("Cold"));
        assert_eq!(screen.identity_name(), "Main");
    }

    #[test]
    fn a_header_rename_reseeds_an_open_accounts_pane() {
        let mut screen = screen_with_accounts(0, Vec::new());
        let _ = screen.update(Message::OpenAccountsSettings);
        let _ = screen.update(Message::BeginRenameAccount);
        let _ = screen.update(Message::RenameInput("Main".into()));
        let _ = screen.update(Message::CommitRename);
        // The pane already knows the stored name: saving it again is a no-op.
        accounts_pane(
            &mut screen,
            accounts_settings::Message::NameChanged(addr(1), "Main".into()),
        );
        let outcome = accounts_pane(&mut screen, accounts_settings::Message::SaveName(addr(1)));
        assert!(outcome.is_none());
    }

    #[test]
    fn removing_an_account_bubbles_after_the_confirm_and_never_while_signing() {
        let mut screen = screen_with_accounts(0, Vec::new());
        let _ = screen.update(Message::OpenAccountsSettings);

        // A CoW / name write has the signer parked.
        screen.order_op_in_flight = true;
        assert!(try_remove_account(&mut screen, addr(3)).is_none());
        // The refusal unstaged it — a stray confirm can't replay it.
        assert!(
            accounts_pane(
                &mut screen,
                accounts_settings::Message::RemoveConfirmed(addr(3))
            )
            .is_none()
        );

        // An open clear-sign review counts too.
        screen.order_op_in_flight = false;
        screen.sign_review = Some(sign_review::SignReview::pending(
            "Deposit".into(),
            None,
            Vec::new(),
            None,
            1,
            sign_review::SignAction::PrivacyPool {
                sign: sign_review::PoolSign::Deposit {
                    chain: Chain::Mainnet,
                    symbol: "ETH".into(),
                    to: addr(0x10),
                    value: U256::from(1u64),
                    calldata: alloy::primitives::Bytes::new(),
                    approve: None,
                },
            },
        ));
        assert!(try_remove_account(&mut screen, addr(3)).is_none());

        screen.sign_review = None;
        assert!(matches!(
            try_remove_account(&mut screen, addr(3)),
            Some(Outcome::RemoveAccount { index: 2, address }) if address == addr(3)
        ));
        assert_eq!(screen.accounts.len(), 3, "dropped only when the App acts");
    }

    #[test]
    fn accounts_updated_replaces_the_mirrors_and_keeps_the_identity_and_pane() {
        // Account 1 (not the active one) went: the active account slides
        // from position 2 to 1. Signer, nav and the open pane all stay.
        let mut screen = screen_with_accounts(2, Vec::new());
        let _ = screen.update(Message::OpenAccountsSettings);
        let _ = screen.update(after_removing_the_first(1, Vec::new()));
        assert_eq!(screen.accounts.len(), 2);
        assert_eq!(screen.active_index, 1);
        assert_eq!(screen.address, addr(3));
        assert_eq!(screen.identity_name(), "Account 3", "same name as before");
        assert_eq!(screen.nav, Nav::Settings);
        assert_eq!(screen.settings_pane.name(), "Accounts");

        // The pane reseeded: account 3 is at position 1 now.
        assert!(matches!(
            try_remove_account(&mut screen, addr(3)),
            Some(Outcome::RemoveAccount { index: 1, .. })
        ));
    }

    #[test]
    fn accounts_updated_leaves_safe_mode_when_the_active_safe_lost_its_last_signer() {
        // Linked to account 0 only; `addr(3)` co-owns it unlinked.
        let mut safe = safe_descriptor(0x55, 1); // linked: [0]
        safe.owners = vec![addr(1).into_array(), addr(3).into_array()];
        let mut screen = screen_with_accounts(1, vec![safe.clone()]);
        screen.active_safe = Some(0);
        screen.history_loaded = true;

        // Account 0 went. The survivors can sign and one owns the Safe, so
        // only the cleared link can end Safe mode.
        let ledger_named = |b: u8, name: &str| {
            let mut a = ledger_acct(addr(b));
            a.set_name(Some(name.into()));
            a
        };
        let mut unlinked = safe;
        unlinked.linked_signer_indices.clear();
        let _ = screen.update(Message::AccountsUpdated {
            accounts: vec![ledger_named(2, "Account 2"), ledger_named(3, "Account 3")],
            safes: vec![unlinked],
            active_index: 0,
        });
        assert!(screen.active_safe.is_none());
        assert_eq!(screen.display_address(), addr(2));
        assert!(!screen.history_loaded, "the Safe's history was dropped");
    }

    #[test]
    fn accounts_updated_keeps_safe_mode_while_another_linked_signer_remains() {
        let mut safe = safe_descriptor(0x55, 1);
        safe.linked_signer_indices = vec![0, 2];
        safe.owners = vec![addr(1).into_array(), addr(3).into_array()];
        let mut screen = screen_with_accounts(2, vec![safe.clone()]);
        screen.active_safe = Some(0);
        screen.history_loaded = true;

        // The remaining linked account must be one that can sign — a
        // Ledger here (a view-only one wouldn't keep Safe mode).
        let mut remapped = safe;
        remapped.linked_signer_indices = vec![1];
        let ledger_named = |b: u8, name: &str| {
            let mut a = ledger_acct(addr(b));
            a.set_name(Some(name.into()));
            a
        };
        let _ = screen.update(Message::AccountsUpdated {
            accounts: vec![ledger_named(2, "Account 2"), ledger_named(3, "Account 3")],
            safes: vec![remapped],
            active_index: 1,
        });
        assert_eq!(screen.active_safe, Some(0));
        assert!(screen.history_loaded, "still the same Safe — feeds kept");
        assert_eq!(
            screen
                .active_safe_descriptor()
                .unwrap()
                .linked_signer_indices,
            vec![1]
        );
    }

    #[test]
    fn an_open_header_rename_follows_the_active_account_to_its_new_position() {
        let mut screen = screen_with_accounts(2, Vec::new());
        let _ = screen.update(Message::BeginRenameAccount);
        let _ = screen.update(Message::RenameInput("Main".into()));
        let _ = screen.update(after_removing_the_first(1, Vec::new()));
        assert_eq!(rename_target(&screen), Some(RenameTarget::Account(1)));
        let (_, outcome) = screen.update(Message::CommitRename);
        assert!(matches!(outcome, Some(Outcome::RenameActive(Some(ref n))) if n == "Main"));
        assert_eq!(screen.accounts[1].name(), Some("Main"));
        assert_eq!(screen.accounts[0].name(), Some("Account 2"), "untouched");
    }

    fn local_with_key(seed: u8) -> AccountDescriptor {
        AccountDescriptor::Local {
            name: None,
            key_bytes: crate::wallet::SecretKeyBytes::new([seed; 32]),
        }
    }

    fn ledger_acct(a: Address) -> AccountDescriptor {
        AccountDescriptor::Ledger {
            name: None,
            path: crate::wallet::LedgerHdPath::LedgerLive(0),
            address: a.into_array(),
        }
    }

    #[test]
    fn signable_owners_excludes_view_only_and_dangling_indices() {
        let accounts = vec![
            local_with_key(0xaa),          // 0: signable
            view_only_account(addr(0xbb)), // 1: excluded
            ledger_acct(addr(0xcc)),       // 2: signable (hardware)
        ];
        let mut safe = safe_descriptor(0x11, 1);
        safe.linked_signer_indices = vec![0, 1, 2, 9]; // 9 is dangling
        let got = signable_owners_of(&safe, &accounts);
        assert_eq!(got.len(), 2, "view-only + dangling dropped");
        assert!(matches!(got[0].1, AccountDescriptor::Local { .. }));
        assert!(matches!(got[1].1, AccountDescriptor::Ledger { .. }));
        // Hardware owner's address is carried through from the descriptor.
        assert_eq!(got[1].0, addr(0xcc));
    }

    #[test]
    fn first_local_key_finds_first_local_only() {
        let accounts = vec![
            view_only_account(addr(0xbb)),
            local_with_key(0x07),
            local_with_key(0x09),
        ];
        assert_eq!(first_local_key_of(&accounts), Some(B256::repeat_byte(0x07)));
        // Hardware/view-only-only wallet → no local executor.
        let hw_only = vec![view_only_account(addr(0xbb)), ledger_acct(addr(0xcc))];
        assert!(first_local_key_of(&hw_only).is_none());
    }

    #[test]
    fn owner_desc_by_address_matches_or_none() {
        let l = local_with_key(0x05);
        let la = account_address(&l).expect("local has address");
        let accounts = vec![view_only_account(addr(0xbb)), l];
        assert!(matches!(
            owner_desc_by_address(la, &accounts),
            Some(AccountDescriptor::Local { .. })
        ));
        assert!(owner_desc_by_address(addr(0xff), &accounts).is_none());
    }

    #[test]
    fn signing_owner_of_labels_hardware_and_software() {
        // Hardware owner: `hardware` set, address carried from the descriptor,
        // and the label falls back to "Account {idx+1}" when unnamed.
        let hw = ledger_acct(addr(0xcc));
        let owner = signing_owner_of(2, &hw);
        assert!(owner.hardware);
        assert_eq!(owner.address, addr(0xcc));
        assert_eq!(owner.label, "Account 3");

        // Software owner: `hardware` clear, derived address, named label wins.
        let sw = AccountDescriptor::Local {
            name: Some("Gas payer".to_string()),
            key_bytes: crate::wallet::SecretKeyBytes::new([0x09; 32]),
        };
        let owner = signing_owner_of(0, &sw);
        assert!(!owner.hardware);
        assert_eq!(owner.address, account_address(&sw).unwrap());
        assert_eq!(owner.label, "Gas payer");
    }

    #[test]
    fn trim_trailing_decimal_zeros_strips_padding() {
        // `format_units` pads to `decimals`; "1 ETH" comes back with 18
        // trailing zeros. The amount-input must show "1", not the wall.
        assert_eq!(trim_trailing_decimal_zeros("1.000000000000000000"), "1");
        assert_eq!(trim_trailing_decimal_zeros("0.500000000000000000"), "0.5");
        assert_eq!(trim_trailing_decimal_zeros("0.000000000000000000"), "0");
        // Non-trailing zeros and integer-only inputs are preserved.
        assert_eq!(
            trim_trailing_decimal_zeros("0.123456789012"),
            "0.123456789012"
        );
        assert_eq!(trim_trailing_decimal_zeros("42"), "42");
    }

    // ── Safe pending queue: task gating + staleness ──────────────────

    fn safe_desc(chain_id: u64, address: Address) -> crate::wallet::SafeDescriptor {
        crate::wallet::SafeDescriptor {
            name: None,
            chain_id,
            address: address.into(),
            version: "1.4.1".into(),
            trust: crate::wallet::SafeTrust::Canonical,
            threshold: 2,
            owners: vec![addr(0x11).into(), addr(0x22).into()],
            modules: Vec::new(),
            guard: None,
            fallback_handler: None,
            module_guard: None,
            linked_signer_indices: Vec::new(),
            sibling_chains: Vec::new(),
            cached_at: 0,
            tx_service_url: None,
        }
    }

    fn safe_screen(chain_id: u64, safe_addr: Address) -> WalletScreen {
        let mut s = WalletScreen::new(
            KaoSigner::ViewOnly(addr(0xAA)),
            vec![view_only_account(addr(0xAA))],
            vec![safe_desc(chain_id, safe_addr)],
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        s.active_safe = Some(0);
        s
    }

    fn pending_tx(nonce: u64) -> crate::safe::service::PendingSafeTx {
        crate::safe::service::PendingSafeTx {
            safe_tx_hash: B256::repeat_byte(0xab),
            to: addr(0xdd),
            value: U256::ZERO,
            data: alloy::primitives::Bytes::new(),
            operation: 0,
            nonce,
            state: crate::safe::service::SafeTxState::AwaitingConfirmations {
                have: 1,
                required: 2,
            },
            submission_ts: 0,
        }
    }

    /// The `seq` of the queue read in flight.
    fn read_in_flight(s: &WalletScreen) -> u64 {
        s.safe_pending_reading.expect("a queue read in flight").1
    }

    #[test]
    fn fetch_safe_pending_task_is_none_in_eoa_mode() {
        let s = screen_for(addr(0xAA), new_cache());
        assert!(s.fetch_safe_pending_task(1).is_none());
    }

    #[test]
    fn fetch_safe_pending_task_launches_for_mainnet_safe() {
        // Mainnet always has the seeded default RPC, so an active
        // Mainnet Safe must produce a real task.
        let s = safe_screen(1, addr(0xCC));
        assert!(s.fetch_safe_pending_task(1).is_some());
    }

    #[test]
    fn fetch_safe_pending_task_is_none_for_unsupported_chain() {
        // chain_id 42161 (Arbitrum) isn't in Chain::ALL — the fetch
        // can't run, so no task may launch (and therefore no loading
        // flag may be set by callers).
        let s = safe_screen(42161, addr(0xCC));
        assert!(s.fetch_safe_pending_task(1).is_none());
    }

    #[test]
    fn refresh_portfolio_does_not_strand_pending_loading_when_fetch_cannot_launch() {
        // Regression: RefreshPortfolio used to set `safe_pending_loading`
        // for *any* active Safe, even when `fetch_safe_pending_task`
        // couldn't launch — no SafePendingFetched ever arrived and the
        // queue spinner hung forever.
        let mut s = safe_screen(42161, addr(0xCC));
        s.update(Message::RefreshPortfolio);
        assert!(!s.safe_pending_loading);
    }

    #[test]
    fn refresh_portfolio_marks_pending_loading_when_fetch_launches() {
        let mut s = safe_screen(1, addr(0xCC));
        s.update(Message::RefreshPortfolio);
        assert!(s.safe_pending_loading);
    }

    #[test]
    fn safe_pending_fetched_for_active_safe_applies_and_clears_loading() {
        let safe = addr(0xCC);
        let mut s = safe_screen(1, safe);
        s.update(Message::RefreshPortfolio);
        assert!(s.safe_pending_loading);
        s.update(Message::SafePendingFetched {
            safe,
            chain: Chain::Mainnet,
            seq: read_in_flight(&s),
            result: Ok(vec![pending_tx(5)]),
        });
        assert_eq!(s.safe_pending.len(), 1);
        assert_eq!(s.safe_pending[0].nonce, 5);
        assert!(s.safe_pending_error.is_none());
        assert!(!s.safe_pending_loading);
    }

    /// The queue asked for again while a read is in flight (a refresh, a
    /// proposal) doesn't race a second read against it — whichever landed
    /// last would win, possibly the older. The first read's answer is
    /// dropped and a fresh read goes out; the queue stays loading until that
    /// one lands.
    #[test]
    fn safe_pending_read_asked_for_again_in_flight_is_read_afresh() {
        let safe = addr(0xCC);
        let mut s = safe_screen(1, safe);
        s.update(Message::RefreshPortfolio);
        assert!(s.safe_pending_loading, "read #1 in flight");
        let first = read_in_flight(&s);
        s.update(Message::RefreshPortfolio);
        assert!(s.safe_pending_reread, "no second read races read #1");
        assert_eq!(read_in_flight(&s), first);
        s.update(Message::SafePendingFetched {
            safe,
            chain: Chain::Mainnet,
            seq: first,
            result: Ok(vec![pending_tx(5)]),
        });
        assert!(s.safe_pending.is_empty(), "read #1's answer is dropped");
        assert!(s.safe_pending_loading, "loading until read #2 lands");
        assert!(!s.safe_pending_reread);
        let second = read_in_flight(&s);
        assert_ne!(second, first);
        s.update(Message::SafePendingFetched {
            safe,
            chain: Chain::Mainnet,
            seq: second,
            result: Ok(vec![pending_tx(6)]),
        });
        assert_eq!(s.safe_pending.len(), 1);
        assert_eq!(s.safe_pending[0].nonce, 6);
        assert!(!s.safe_pending_loading);
        // Leaving the Safe forgets the read in flight: the next one launches.
        s.update(Message::RefreshPortfolio);
        s.clear_safe_feeds();
        assert!(!s.safe_pending_loading && !s.safe_pending_reread);
        assert_eq!(s.safe_pending_reading, None);
    }

    /// A read launched before the user left the Safe and came back is not the
    /// read in flight now: landing first, it is dropped. And the read launched
    /// on coming back, landing after the queue was asked for again (a
    /// proposal), is dropped too — only the read launched after the proposal
    /// releases the queue a nonce is pinned against.
    #[test]
    fn a_queue_read_from_before_leaving_the_safe_is_never_taken_for_a_later_one() {
        let safe = addr(0xCC);
        let mut s = safe_screen(1, safe);
        s.update(Message::RefreshPortfolio);
        let first = read_in_flight(&s);
        s.exit_safe_mode();
        s.activate_safe(0);
        assert!(s.safe_pending_loading, "read #2 in flight");
        let second = read_in_flight(&s);
        // Read #1, from before leaving, lands.
        s.update(Message::SafePendingFetched {
            safe,
            chain: Chain::Mainnet,
            seq: first,
            result: Ok(vec![pending_tx(4)]),
        });
        assert!(s.safe_pending.is_empty(), "read #1 is not read #2");
        assert!(s.safe_pending_loading);
        // A proposal asks again while read #2 is out.
        s.reload_safe_pending(true);
        s.update(Message::SafePendingFetched {
            safe,
            chain: Chain::Mainnet,
            seq: second,
            result: Ok(Vec::new()),
        });
        assert!(
            s.safe_pending_loading,
            "read #2 predates the proposal: the queue stays loading"
        );
        // Read #1 again, however late: still not an answer.
        s.update(Message::SafePendingFetched {
            safe,
            chain: Chain::Mainnet,
            seq: first,
            result: Ok(Vec::new()),
        });
        assert!(s.safe_pending_loading);
        s.update(Message::SafePendingFetched {
            safe,
            chain: Chain::Mainnet,
            seq: read_in_flight(&s),
            result: Ok(vec![pending_tx(5)]),
        });
        assert!(!s.safe_pending_loading);
        assert_eq!(s.safe_pending.len(), 1);
        assert_eq!(s.safe_pending[0].nonce, 5);
    }

    #[test]
    fn safe_pending_fetched_for_other_safe_is_dropped() {
        // A fetch issued before the user switched Safes must not land in
        // the new identity's queue — same staleness rule as
        // PortfolioFetched/HistoryFetched.
        let mut s = safe_screen(1, addr(0xCC));
        s.update(Message::RefreshPortfolio);
        s.update(Message::SafePendingFetched {
            safe: addr(0xEE), // not the active Safe
            chain: Chain::Mainnet,
            seq: read_in_flight(&s),
            result: Ok(vec![pending_tx(5)]),
        });
        assert!(s.safe_pending.is_empty());
    }

    #[test]
    fn safe_pending_fetched_for_wrong_chain_is_dropped() {
        // Same address, different chain — a different Safe. The cached
        // descriptor pins (address, chain_id); a stale fetch tagged with
        // another chain must not apply.
        let safe = addr(0xCC);
        let mut s = safe_screen(1, safe);
        s.update(Message::RefreshPortfolio);
        s.update(Message::SafePendingFetched {
            safe,
            chain: Chain::Base,
            seq: read_in_flight(&s),
            result: Ok(vec![pending_tx(5)]),
        });
        assert!(s.safe_pending.is_empty());
    }

    #[test]
    fn safe_pending_fetched_error_is_surfaced_not_swallowed() {
        let safe = addr(0xCC);
        let mut s = safe_screen(1, safe);
        s.update(Message::RefreshPortfolio);
        s.update(Message::SafePendingFetched {
            safe,
            chain: Chain::Mainnet,
            seq: read_in_flight(&s),
            result: Err("safe-service queue: HTTP 503".into()),
        });
        assert!(!s.safe_pending_loading);
        assert_eq!(
            s.safe_pending_error.as_deref(),
            Some("safe-service queue: HTTP 503"),
        );
        // A later successful refresh clears the error.
        s.update(Message::RefreshPortfolio);
        s.update(Message::SafePendingFetched {
            safe,
            chain: Chain::Mainnet,
            seq: read_in_flight(&s),
            result: Ok(Vec::new()),
        });
        assert!(s.safe_pending_error.is_none());
    }

    // ── rebuild_reviewed_safe_tx (the review-pin enforcement core) ────
    //
    // Every signature in the SafeSend flow goes through this fn. The
    // invariant under test: a signature can only ever cover the exact
    // `(nonce, safeTxHash)` the user verified on the review screen —
    // any drift (missing pin, advanced nonce, hash divergence, wrong
    // version) must abort BEFORE a signer is touched.

    use crate::net::CallMock;
    use crate::wallet::tx::SendToken;
    use alloy::sol_types::{SolCall, SolValue};

    fn reviewed_req(prepared: Option<send::PreparedSafeTx>) -> send::SafeSendRequest {
        send::SafeSendRequest {
            safe_address: addr(0x5A),
            chain: Chain::Mainnet,
            version: "1.4.1".into(),
            trust: crate::wallet::SafeTrust::Canonical,
            service_base: crate::safe::service::DEFAULT_TX_SERVICE_BASE.into(),
            recipient: addr(0xDD),
            amount_units: U256::from(1_000u64),
            token: SendToken::Native,
            threshold: 1,
            signable_indices: vec![0],
            prepared,
        }
    }

    /// The SafeTx `rebuild_reviewed_safe_tx` derives from `reviewed_req`
    /// at `nonce`, plus its local EIP-712 hash.
    fn expected_tx_and_hash(nonce: u64) -> (crate::safe::SafeTx, B256) {
        use crate::safe::tx::{build_safe_tx_with_nonce, safe_domain, safe_tx_hash};
        let req = reviewed_req(None);
        let tx = build_safe_tx_with_nonce(req.safe_tx_input(), nonce);
        let hash = safe_tx_hash(&tx, &safe_domain(req.safe_address, req.chain));
        (tx, hash)
    }

    /// The live owner set + threshold `check_safe_owner_drift` reads before it
    /// lets a Safe batch reach the first device.
    fn plant_safe_owner_set(mock: &CallMock, safe: Address, owners: &[Address], threshold: u32) {
        mock.set_call(
            safe,
            alloy::primitives::Bytes::from(crate::safe::getOwnersCall {}.abi_encode()),
            alloy::primitives::Bytes::from(owners.to_vec().abi_encode()),
            true,
        );
        mock.set_call(
            safe,
            alloy::primitives::Bytes::from(crate::safe::getThresholdCall {}.abi_encode()),
            alloy::primitives::Bytes::from(U256::from(threshold).abi_encode()),
            true,
        );
    }

    fn plant_safe_nonce(mock: &CallMock, safe: Address, nonce: u64) {
        mock.set_call(
            safe,
            alloy::primitives::Bytes::from(crate::safe::nonceCall {}.abi_encode()),
            alloy::primitives::Bytes::from(U256::from(nonce).abi_encode()),
            true,
        );
    }

    /// The EIP-1967 implementation slot, recomputed here rather than reaching
    /// into `decode::proxy`'s private const — if the two ever disagree these
    /// tests stop planting the slot the walker reads.
    fn eip1967_impl_slot() -> B256 {
        let h = alloy::primitives::keccak256(b"eip1967.proxy.implementation");
        let minus_one = U256::from_be_bytes(h.0) - U256::from(1u8);
        B256::from(minus_one.to_be_bytes::<32>())
    }

    fn slot_holding(addr: Address) -> B256 {
        let mut bytes = [0u8; 32];
        bytes[12..].copy_from_slice(addr.as_slice());
        B256::from(bytes)
    }

    #[tokio::test]
    async fn resolve_contract_code_introspects_the_implementation() {
        let mock = CallMock::new();
        let proxy = Address::repeat_byte(0x11);
        let impl_addr = Address::repeat_byte(0x22);
        mock.set_storage(proxy, eip1967_impl_slot(), slot_holding(impl_addr), true);
        // Only the implementation has code — the stub's own is empty, which is
        // exactly the case that used to yield "no ABI for this address".
        let code = Bytes::from(crate::decode::bytecode::tiny_transfer_runtime());
        mock.set_code(impl_addr, code.clone(), true);

        let out = resolve_contract_code(&mock, Chain::Mainnet, proxy)
            .await
            .unwrap();
        assert_eq!(out.implementation, impl_addr);
        assert_eq!(out.code, code);
        assert!(out.all_verified);
    }

    #[tokio::test]
    async fn resolve_contract_code_follows_an_erc1167_clone_to_its_implementation() {
        // A clone has no implementation slot at all, and its own 45-byte
        // runtime exposes no selectors — so every OpenZeppelin `Clones`
        // deployment used to surface as an undifferentiated "no ABI found".
        let mock = CallMock::new();
        let clone = Address::repeat_byte(0x11);
        let target = Address::repeat_byte(0x22);

        let mut runtime = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
        runtime.extend_from_slice(target.as_slice());
        runtime.extend_from_slice(&[
            0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b,
            0xf3,
        ]);
        mock.set_code(clone, Bytes::from(runtime), true);

        let impl_code = Bytes::from(crate::decode::bytecode::tiny_transfer_runtime());
        mock.set_code(target, impl_code.clone(), true);

        let out = resolve_contract_code(&mock, Chain::Mainnet, clone)
            .await
            .unwrap();
        assert_eq!(out.implementation, target);
        assert_eq!(out.code, impl_code, "the selectors come from the target");
        assert!(out.code_verified);

        // And the call still has to land on the clone, not the target — the
        // clone is what holds the storage.
        let loaded = crate::txbuilder::abi::from_bytecode_behind_proxy(
            &out.code,
            clone,
            out.implementation,
            out.code_verified,
        )
        .expect("selectors recovered");
        assert_eq!(loaded.address, clone);
        assert_eq!(loaded.proxy_impl, Some(target));
    }

    #[tokio::test]
    async fn resolve_contract_code_names_a_beacon_proxy_it_cannot_follow() {
        // Resolving a beacon needs an `eth_call` on the beacon contract, which
        // the walker doesn't make. Saying so beats an empty method list.
        let mock = CallMock::new();
        let proxy = Address::repeat_byte(0x11);
        let beacon = Address::repeat_byte(0x33);
        let slot = alloy::primitives::B256::new([
            0xa3, 0xf0, 0xad, 0x74, 0xe5, 0x42, 0x3a, 0xeb, 0xfd, 0x80, 0xd3, 0xef, 0x43, 0x46,
            0x57, 0x83, 0x35, 0xa9, 0xa7, 0x2a, 0xea, 0xee, 0x59, 0xff, 0x6c, 0xb3, 0x58, 0x2b,
            0x35, 0x13, 0x3d, 0x50,
        ]);
        mock.set_storage(proxy, slot, slot_holding(beacon), true);

        let out = resolve_contract_code(&mock, Chain::Mainnet, proxy)
            .await
            .unwrap();
        assert!(out.code.is_empty(), "a beacon stub carries no selectors");
        assert!(out.beacon, "the shape has to be named");
    }

    #[tokio::test]
    async fn resolve_contract_code_reports_an_unverified_code_read() {
        // During a Helios cooldown `get_code` falls through to raw RPC for
        // every call in the window, so an untrusted endpoint authors the whole
        // method list — names, argument types, the write/read split. That flag
        // used to be dropped on the floor and the menu badged as if the light
        // client had proved it.
        let mock = CallMock::new();
        let addr = Address::repeat_byte(0x11);
        let code = Bytes::from(crate::decode::bytecode::tiny_transfer_runtime());
        mock.set_code(addr, code.clone(), false);

        let out = resolve_contract_code(&mock, Chain::Mainnet, addr)
            .await
            .unwrap();
        assert_eq!(out.code, code);
        assert!(!out.code_verified, "the caution has to reach the composer");
        // A different fact from the proxy-pointer flag, with a different
        // remedy — no proxy slot was involved here at all.
        assert!(out.all_verified);

        let loaded =
            crate::txbuilder::abi::from_bytecode(&out.code, addr, out.code_verified).unwrap();
        assert!(!loaded.code_verified, "and reach the badge");
    }

    #[tokio::test]
    async fn resolve_contract_code_leaves_a_plain_contract_alone() {
        let mock = CallMock::new();
        let addr = Address::repeat_byte(0x11);
        let code = Bytes::from(crate::decode::bytecode::tiny_transfer_runtime());
        mock.set_code(addr, code.clone(), true);

        let out = resolve_contract_code(&mock, Chain::Mainnet, addr)
            .await
            .unwrap();
        assert_eq!(out.implementation, addr, "no proxy slot ⇒ no hop");
        assert_eq!(out.code, code);
    }

    #[tokio::test]
    async fn resolve_contract_code_will_not_follow_an_unverified_pointer() {
        let mock = CallMock::new();
        let proxy = Address::repeat_byte(0x11);
        let impl_addr = Address::repeat_byte(0x22);
        // The slot read only came back over raw RPC — an attacker-controlled
        // pointer must not choose which contract we introspect.
        mock.set_storage(proxy, eip1967_impl_slot(), slot_holding(impl_addr), false);
        mock.set_code(
            impl_addr,
            Bytes::from(crate::decode::bytecode::tiny_transfer_runtime()),
            true,
        );

        let out = resolve_contract_code(&mock, Chain::Mainnet, proxy)
            .await
            .unwrap();
        assert_eq!(out.implementation, proxy);
        assert!(
            out.code.is_empty(),
            "must read the proxy's code, not impl's"
        );
        assert!(!out.all_verified, "caution flag must reach the composer");
    }

    #[tokio::test]
    async fn rebuild_refuses_without_a_review_pin() {
        let mock = CallMock::new();
        let err = rebuild_reviewed_safe_tx(&mock, &reviewed_req(None))
            .await
            .unwrap_err();
        assert!(err.contains("reviewed hash"), "{err}");
    }

    #[tokio::test]
    async fn rebuild_refuses_unsignable_version_before_any_chain_read() {
        // Nothing planted on the mock: if the version guard didn't fire
        // first, the nonce read would fail with a different error.
        let mock = CallMock::new();
        let mut req = reviewed_req(Some(send::PreparedSafeTx {
            nonce: 7,
            safe_tx_hash: B256::repeat_byte(0xaa),
        }));
        req.version = "1.1.1".into();
        let err = rebuild_reviewed_safe_tx(&mock, &req).await.unwrap_err();
        assert!(err.contains("outside the signable range"), "{err}");
    }

    #[tokio::test]
    async fn rebuild_refuses_unrecognized_safe_before_any_chain_read() {
        // Nothing planted on the mock: if the trust guard didn't fire
        // first, the nonce read would fail with a different error.
        let mock = CallMock::new();
        let mut req = reviewed_req(Some(send::PreparedSafeTx {
            nonce: 7,
            safe_tx_hash: B256::repeat_byte(0xaa),
        }));
        req.trust = crate::wallet::SafeTrust::UnrecognizedImpl;
        let err = rebuild_reviewed_safe_tx(&mock, &req).await.unwrap_err();
        assert!(err.contains("not recognized as canonical"), "{err}");
    }

    #[tokio::test]
    async fn rebuild_refuses_when_nonce_advanced_since_review() {
        // A co-signer executed something between review and click — the
        // live nonce is past the pin. Clear error, no signature.
        let mock = CallMock::new();
        let req = reviewed_req(Some(send::PreparedSafeTx {
            nonce: 7,
            safe_tx_hash: B256::repeat_byte(0xaa),
        }));
        plant_safe_nonce(&mock, req.safe_address, 8);
        let err = rebuild_reviewed_safe_tx(&mock, &req).await.unwrap_err();
        assert!(err.contains("advanced since review"), "{err}");
        assert!(err.contains("7 → 8"), "{err}");
    }

    #[tokio::test]
    async fn rebuild_refuses_when_pin_hash_diverges_from_rebuilt_tx() {
        // Pin carries the right nonce but a hash that doesn't match the
        // rebuilt tx (form/pin desync — a bug, but the invariant holds).
        let mock = CallMock::new();
        let req = reviewed_req(Some(send::PreparedSafeTx {
            nonce: 7,
            safe_tx_hash: B256::repeat_byte(0xaa), // not the real hash
        }));
        plant_safe_nonce(&mock, req.safe_address, 7);
        let err = rebuild_reviewed_safe_tx(&mock, &req).await.unwrap_err();
        assert!(err.contains("differs from the reviewed hash"), "{err}");
    }

    #[tokio::test]
    async fn rebuild_passes_when_pin_matches_and_contract_agrees() {
        use crate::safe::tx::safe_domain;
        let mock = CallMock::new();
        let (tx, local_hash) = expected_tx_and_hash(7);
        let req = reviewed_req(Some(send::PreparedSafeTx {
            nonce: 7,
            safe_tx_hash: local_hash,
        }));
        let safe = req.safe_address;
        plant_safe_nonce(&mock, safe, 7);
        // Contract agrees on both pre-sign checks.
        mock.set_call(
            safe,
            alloy::primitives::Bytes::from(crate::safe::domainSeparatorCall {}.abi_encode()),
            alloy::primitives::Bytes::from(
                safe_domain(safe, Chain::Mainnet).separator().abi_encode(),
            ),
            true,
        );
        mock.set_call(
            safe,
            alloy::primitives::Bytes::from(
                crate::safe::getTransactionHashCall {
                    to: tx.to,
                    value: tx.value,
                    data: tx.data.clone(),
                    operation: tx.operation,
                    safeTxGas: tx.safeTxGas,
                    baseGas: tx.baseGas,
                    gasPrice: tx.gasPrice,
                    gasToken: tx.gasToken,
                    refundReceiver: tx.refundReceiver,
                    _nonce: tx.nonce,
                }
                .abi_encode(),
            ),
            alloy::primitives::Bytes::from(local_hash.abi_encode()),
            true,
        );
        let (got_tx, _domain, got_hash) = rebuild_reviewed_safe_tx(&mock, &req).await.unwrap();
        assert_eq!(got_hash, local_hash);
        assert_eq!(got_tx.to, tx.to);
        assert_eq!(got_tx.value, tx.value);
        assert_eq!(got_tx.nonce, tx.nonce);
        assert_eq!(got_tx.operation, tx.operation);
    }

    #[tokio::test]
    async fn rebuild_refuses_when_contract_disputes_the_hash() {
        // Pin and local rebuild agree, but the contract's
        // getTransactionHash differs (wrong contract / encoding drift).
        // The on-chain cross-check must still veto.
        let mock = CallMock::new();
        let (tx, local_hash) = expected_tx_and_hash(7);
        let req = reviewed_req(Some(send::PreparedSafeTx {
            nonce: 7,
            safe_tx_hash: local_hash,
        }));
        let safe = req.safe_address;
        plant_safe_nonce(&mock, safe, 7);
        mock.set_call(
            safe,
            alloy::primitives::Bytes::from(crate::safe::domainSeparatorCall {}.abi_encode()),
            alloy::primitives::Bytes::from(
                crate::safe::tx::safe_domain(safe, Chain::Mainnet)
                    .separator()
                    .abi_encode(),
            ),
            true,
        );
        mock.set_call(
            safe,
            alloy::primitives::Bytes::from(
                crate::safe::getTransactionHashCall {
                    to: tx.to,
                    value: tx.value,
                    data: tx.data.clone(),
                    operation: tx.operation,
                    safeTxGas: tx.safeTxGas,
                    baseGas: tx.baseGas,
                    gasPrice: tx.gasPrice,
                    gasToken: tx.gasToken,
                    refundReceiver: tx.refundReceiver,
                    _nonce: tx.nonce,
                }
                .abi_encode(),
            ),
            alloy::primitives::Bytes::from(B256::repeat_byte(0x66).abi_encode()),
            true,
        );
        let err = rebuild_reviewed_safe_tx(&mock, &req).await.unwrap_err();
        assert!(err.contains("safe hash mismatch"), "{err}");
    }

    // ── Transaction Builder sign review ──────────────────────────────
    //
    // The Builder's clear-sign gate end to end: the copy the user reads
    // before signing, the steps the overlay renders, and the pin that
    // makes the reviewed artifact the signed one. Same invariant as the
    // SafeSend block above — nothing may be signed that wasn't shown, and
    // a batch that can't be shown safely must refuse before any signer is
    // touched.

    use crate::txbuilder::{QueuedCall, eip7702, multisend};

    /// A queued call with explicit calldata. `to` / `value` / `data` are
    /// exactly what a single-call review leg must mirror.
    fn queued(id: u64, to: Address, value: u64, data: Vec<u8>) -> QueuedCall {
        QueuedCall {
            id,
            to,
            value: U256::from(value),
            data: Bytes::from(data),
            title: format!("Call #{id}"),
            detail: "detail".into(),
            signature: None,
            decoded_args: Vec::new(),
        }
    }

    /// A successful batch simulation carrying `transfers`, metered at
    /// `gas_used` against a 12 gwei block.
    fn sim_ok(
        transfers: Vec<crate::wallet::sim::TokenTransfer>,
        gas_used: u64,
    ) -> crate::txbuilder::sim::BatchSimResult {
        crate::txbuilder::sim::BatchSimResult {
            outcome: crate::txbuilder::sim::BatchOutcome::Success,
            gas_used,
            transfers,
            verified: true,
            base_fee_per_gas: 12_000_000_000,
            block: 1_000,
            block_gas_limit: 30_000_000,
        }
    }

    fn transfer(
        token: Address,
        from: Address,
        to: Address,
        value: u64,
    ) -> crate::wallet::sim::TokenTransfer {
        crate::wallet::sim::TokenTransfer {
            token,
            from,
            to,
            value: U256::from(value),
            is_nft: false,
        }
    }

    /// A portfolio row so a token contract resolves to a symbol + decimals.
    fn live_token(symbol: &str, contract: Address, decimals: u8) -> crate::portfolio::LiveToken {
        crate::portfolio::LiveToken {
            symbol: symbol.into(),
            name: symbol.into(),
            balance: "0".into(),
            balance_f64: 0.0,
            balance_raw: U256::ZERO,
            decimals,
            contract: Some(contract),
            usd_price: 0.0,
            usd_value: 0.0,
            chain: Chain::Mainnet.into(),
        }
    }

    #[test]
    fn economics_total_the_native_value_the_calls_carry() {
        // Knowable without a simulator, so it must survive one being absent —
        // this is the whole economics surface on a custom network.
        let calls = vec![
            queued(1, addr(0xC1), 400_000_000_000_000_000, vec![0x01]),
            queued(2, addr(0xC2), 100_000_000_000_000_000, vec![0x02]),
        ];
        let e = build_batch_economics(
            &calls,
            None,
            false,
            addr(0xAA),
            Chain::Mainnet.into(),
            &[],
            Vec::new(),
        );
        assert_eq!(e.moves.len(), 1, "one summed native row, not one per call");
        assert_eq!(e.moves[0].direction, sign_review::MoveDirection::Out);
        assert!(
            e.moves[0].amount.contains("0.5") && e.moves[0].amount.ends_with("ETH"),
            "{}",
            e.moves[0].amount,
        );
        assert!(!e.simulated, "no simulation stands behind this");
        assert!(e.fee_eth().is_none(), "no gas figure ⇒ no fee claimed");
    }

    #[test]
    fn economics_net_a_swap_down_to_what_the_account_actually_moved() {
        // The shape a real swap arrives in: the router pulls the sell token,
        // the pool pays out, and there is a hop between two third parties in
        // the middle. Rendered per-log that is four rows to reconcile by hand;
        // netted it is the two lines the user asked for.
        let me = addr(0xAA);
        let usdc = addr(0xDC);
        let weth = addr(0xEE);
        let router = addr(0xBB);
        let pool = addr(0xCC);
        let sim = sim_ok(
            vec![
                transfer(usdc, me, router, 3_000_000_000),
                transfer(usdc, me, router, 2_000_000_000),
                // Neither side is the signer — not this account's balance.
                transfer(usdc, router, pool, 5_000_000_000),
                transfer(weth, pool, me, 1_940_000_000_000_000_000),
            ],
            1_200_000,
        );
        let portfolio = vec![live_token("USDC", usdc, 6), live_token("WETH", weth, 18)];
        let e = build_batch_economics(
            &[queued(1, usdc, 0, vec![0x01])],
            Some(&sim),
            false,
            me,
            Chain::Mainnet.into(),
            &portfolio,
            Vec::new(),
        );
        use sign_review::MoveDirection::*;
        assert_eq!(
            e.moves.iter().map(|m| m.direction).collect::<Vec<_>>(),
            vec![Out, In],
            "one row per token, in the order the batch touched them",
        );
        assert!(
            e.moves[0].amount.starts_with("5000") && e.moves[0].amount.ends_with("USDC"),
            "the two pulls sum, the third-party hop does not count: {}",
            e.moves[0].amount,
        );
        assert!(
            e.moves[1].amount.starts_with("1.94") && e.moves[1].amount.ends_with("WETH"),
            "{}",
            e.moves[1].amount,
        );
        assert!(e.simulated && e.verified && !e.stale);
    }

    #[test]
    fn a_token_that_comes_back_where_it_started_gets_no_row() {
        // A flash-loan-shaped batch: out and back in the same amount. The
        // balance did not change, and a row reading "0 USDC" would state a
        // change that did not happen.
        let me = addr(0xAA);
        let usdc = addr(0xDC);
        let sim = sim_ok(
            vec![
                transfer(usdc, me, addr(0xBB), 1_000_000),
                transfer(usdc, addr(0xBB), me, 1_000_000),
            ],
            300_000,
        );
        let e = build_batch_economics(
            &[queued(1, usdc, 0, vec![0x01])],
            Some(&sim),
            false,
            me,
            Chain::Mainnet.into(),
            &[live_token("USDC", usdc, 6)],
            Vec::new(),
        );
        assert!(e.moves.is_empty(), "{:?}", e.moves);
    }

    #[test]
    fn an_nft_is_listed_per_token_id_rather_than_netted() {
        // Token ids don't sum: #7 out and #9 in is two facts, not a delta.
        let me = addr(0xAA);
        let bayc = addr(0xB1);
        let mut out = transfer(bayc, me, addr(0xBB), 7);
        out.is_nft = true;
        let mut inc = transfer(bayc, addr(0xBB), me, 9);
        inc.is_nft = true;
        let sim = sim_ok(vec![out, inc], 300_000);
        let e = build_batch_economics(
            &[queued(1, bayc, 0, vec![0x01])],
            Some(&sim),
            false,
            me,
            Chain::Mainnet.into(),
            &[live_token("BAYC", bayc, 0)],
            Vec::new(),
        );
        use sign_review::MoveDirection::*;
        assert_eq!(
            e.moves.iter().map(|m| m.direction).collect::<Vec<_>>(),
            vec![Out, In],
        );
        assert_eq!(e.moves[0].amount, "#7 BAYC");
        assert_eq!(e.moves[1].amount, "#9 BAYC");
    }

    #[test]
    fn economics_do_not_guess_decimals_for_an_unknown_token() {
        // A guessed denomination is a wrong number stated with confidence —
        // the fallback shows raw units against the contract instead.
        let me = addr(0xAA);
        let unknown = addr(0xD1);
        let sim = sim_ok(vec![transfer(unknown, me, addr(0xBB), 1_234)], 100_000);
        let e = build_batch_economics(
            &[queued(1, unknown, 0, vec![0x01])],
            Some(&sim),
            false,
            me,
            Chain::Mainnet.into(),
            &[],
            Vec::new(),
        );
        assert_eq!(e.moves.len(), 1);
        assert!(
            e.moves[0].amount.starts_with("1234 units of 0x"),
            "{}",
            e.moves[0].amount,
        );
    }

    #[test]
    fn a_reverting_simulation_quotes_no_fee_and_claims_no_token_movement() {
        // The batch never executes, so its metered gas is not a cost the user
        // would pay — and `simulated` must stay false so an empty token list
        // reads as "unknown", not as "moves nothing".
        let me = addr(0xAA);
        let mut sim = sim_ok(Vec::new(), 900_000);
        sim.outcome = crate::txbuilder::sim::BatchOutcome::Revert {
            step: 0,
            reason: "ERC20: insufficient allowance".into(),
        };
        let e = build_batch_economics(
            &[queued(1, addr(0xC1), 0, vec![0x01])],
            Some(&sim),
            false,
            me,
            Chain::Mainnet.into(),
            &[],
            Vec::new(),
        );
        assert!(!e.simulated, "a revert is not a statement about movement");
        assert_eq!(e.gas_used, 0, "no fee quoted for a batch that reverts");
        assert!(e.fee_eth().is_none());
        assert!(
            e.is_empty(),
            "nothing to say ⇒ the card is skipped entirely"
        );
    }

    #[test]
    fn a_caveat_alone_is_enough_to_keep_the_economics_card() {
        // An EIP-7702 revocation moves no tokens and has no simulated gas, so
        // the caveat is the only thing the card has to say. Skipping it would
        // hide the one place the review explains that the gas budget is a
        // constant rather than an estimate of executed code.
        let e = build_batch_economics(
            &[],
            None,
            false,
            addr(0xAA),
            Chain::Mainnet.into(),
            &[],
            vec!["Gas is a fixed budget.".into()],
        );
        assert!(e.moves.is_empty());
        assert!(e.fee_eth().is_none());
        assert!(!e.is_empty(), "the caveat is something to say");
    }

    #[test]
    fn economics_quote_a_base_fee_estimate_over_the_simulated_gas() {
        let e = build_batch_economics(
            &[queued(1, addr(0xC1), 0, vec![0x01])],
            Some(&sim_ok(Vec::new(), 21_000)),
            false,
            addr(0xAA),
            Chain::Mainnet.into(),
            &[],
            vec!["excludes the priority tip".to_string()],
        );
        // 21 000 gas × 12 gwei = 0.000252 ETH.
        assert_eq!(e.fee_eth().as_deref(), Some("0.000252"));
        assert!(!e.is_empty(), "a fee alone is worth the card");
        assert_eq!(e.fee_caveats.len(), 1);
    }

    #[test]
    fn a_stale_verdict_does_not_get_the_verified_badge() {
        // Verification and freshness are different properties. A Helios-verified
        // read of a balance that has since moved is precisely verified and no
        // longer true, so `stale` has to reach the card rather than being left
        // to the note.
        let mut s = screen_with_key();
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let _ = s.open_txbuilder_review(
            calls,
            tx_builder::QueueMap::default(),
            tx_builder::Preflight::Passed {
                stale: true,
                verified: true,
            },
            Some(sim_ok(Vec::new(), 21_000)),
            Vec::new(),
        );
        let e = s
            .sign_review
            .as_ref()
            .expect("overlay")
            .economics
            .as_ref()
            .expect("economics");
        assert!(e.stale && e.verified, "both are true and both are carried");
    }

    #[test]
    fn the_review_carries_what_the_batch_moves_and_costs() {
        // End-to-end through the coordinator: the overlay the user reads must
        // actually hold the block, not just the builder be capable of one.
        let mut s = screen_with_key();
        let calls = vec![queued(1, addr(0xC1), 250_000_000_000_000_000, vec![0x01])];
        let _ = s.open_txbuilder_review(
            calls,
            tx_builder::QueueMap::default(),
            PASSED_CLEAN,
            Some(sim_ok(Vec::new(), 21_000)),
            vec!["excludes the priority tip".to_string()],
        );
        let review = s.sign_review.as_ref().expect("overlay opened");
        let e = review.economics.as_ref().expect("economics attached");
        assert_eq!(e.fee_eth().as_deref(), Some("0.000252"));
        assert_eq!(e.moves.len(), 1, "the ETH the call carries");
        assert!(e.moves[0].amount.contains("0.25"), "{}", e.moves[0].amount);
    }

    /// `approve(spender, amount)` calldata. `amount == 0` is the
    /// allowance-reset the flash-approval disclosure counts.
    fn approve_data(spender: Address, amount: u64) -> Vec<u8> {
        let mut d = vec![0x09, 0x5e, 0xa7, 0xb3]; // approve(address,uint256)
        d.extend_from_slice(B256::left_padding_from(spender.as_slice()).as_slice());
        d.extend_from_slice(&U256::from(amount).to_be_bytes::<32>());
        d
    }

    fn safe_batch_req(
        calls: &[QueuedCall],
        threshold: u32,
        signable: Vec<u32>,
    ) -> tx_builder::SafeBatchRequest {
        tx_builder::SafeBatchRequest {
            safe: addr(0x5A),
            chain: Chain::Mainnet,
            version: "1.4.1".into(),
            trust: crate::wallet::SafeTrust::Canonical,
            threshold,
            owner_count: 3,
            signable_indices: signable,
            input: multisend::build_multisend_input(calls, "1.4.1").expect("multisend wrapper"),
            queue_map: tx_builder::QueueMap {
                prepends: 0,
                queued: calls.len(),
            },
            call_count: calls.len(),
            prepared: None,
            queued_nonces: Some(Vec::new()),
            service_base: crate::safe::service::DEFAULT_TX_SERVICE_BASE.to_string(),
        }
    }

    fn eoa_batch_req(
        net: crate::chain::NetworkId,
        calls: Vec<QueuedCall>,
    ) -> tx_builder::EoaBatchRequest {
        tx_builder::EoaBatchRequest {
            net,
            from: addr(0xE0),
            queue_map: tx_builder::QueueMap {
                prepends: 0,
                queued: calls.len(),
            },
            calls,
            prepared: None,
        }
    }

    /// The `SafeTx` the prepare step derives from `req` at `nonce`, plus its
    /// local EIP-712 hash — what the overlay must display and pin.
    fn expected_batch_tx(
        req: &tx_builder::SafeBatchRequest,
        nonce: u64,
    ) -> (crate::safe::SafeTx, B256) {
        use crate::safe::tx::{build_safe_tx_with_nonce, safe_domain, safe_tx_hash};
        let tx = build_safe_tx_with_nonce(req.input.clone(), nonce);
        let hash = safe_tx_hash(&tx, &safe_domain(req.safe, req.chain));
        (tx, hash)
    }

    /// Make the pre-sign cross-checks (`domainSeparator`, on-chain
    /// `getTransactionHash`) agree with the locally-built tx.
    fn plant_safe_agreement(mock: &CallMock, safe: Address, tx: &crate::safe::SafeTx, hash: B256) {
        mock.set_call(
            safe,
            Bytes::from(crate::safe::domainSeparatorCall {}.abi_encode()),
            Bytes::from(
                crate::safe::tx::safe_domain(safe, Chain::Mainnet)
                    .separator()
                    .abi_encode(),
            ),
            true,
        );
        mock.set_call(
            safe,
            Bytes::from(
                crate::safe::getTransactionHashCall {
                    to: tx.to,
                    value: tx.value,
                    data: tx.data.clone(),
                    operation: tx.operation,
                    safeTxGas: tx.safeTxGas,
                    baseGas: tx.baseGas,
                    gasPrice: tx.gasPrice,
                    gasToken: tx.gasToken,
                    refundReceiver: tx.refundReceiver,
                    _nonce: tx.nonce,
                }
                .abi_encode(),
            ),
            Bytes::from(hash.abi_encode()),
            true,
        );
    }

    /// [`build_txbuilder_steps`] with an empty local address book — no test
    /// here turns on contact naming — and no pending nonce, so the verified
    /// head stands in (the fallback path a mock chain models).
    async fn prepared_steps(
        mock: &CallMock,
        req: tx_builder::BatchSignRequest,
    ) -> Result<Vec<sign_review::SignStep>, String> {
        build_txbuilder_steps(mock, req, std::collections::HashMap::new(), None).await
    }

    /// [`prepared_steps`] with the pending nonce the broadcast would read.
    async fn prepared_steps_pending(
        mock: &CallMock,
        req: tx_builder::BatchSignRequest,
        pending: u64,
    ) -> Result<Vec<sign_review::SignStep>, String> {
        build_txbuilder_steps(mock, req, std::collections::HashMap::new(), Some(pending)).await
    }

    // ── prepare: what the overlay shows ──────────────────────────────

    /// The one field the Safe threat model turns on. A MultiSend batch is
    /// always `DELEGATECALL`, the device shows `operation: 1`, and the overlay
    /// used to carry no operation at all — so there was nothing on the host to
    /// check that screen against.
    #[tokio::test]
    async fn txbuilder_safe_prepare_carries_the_delegatecall_operation_and_guard() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0xde, 0xad, 0xbe, 0xef])];
        let req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 0);

        let mock = CallMock::new();
        mock.set_code(req.input.to, Bytes::from(vec![0x60u8]), true);
        plant_safe_nonce(&mock, req.safe, 0);
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        // The guard is read LIVE at prepare, not off the cached descriptor —
        // one installed since unlock is exactly the one worth naming.
        mock.set_storage(
            req.safe,
            crate::safe::guard_storage_slot(),
            addr(0x9D).into_word(),
            true,
        );

        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Safe(req.clone()))
            .await
            .expect("prepare succeeds");
        let [sign_review::SignStep::SafeExec(x)] = steps.as_slice() else {
            panic!("expected one SafeExec step, got {steps:?}");
        };
        assert_eq!(x.operation, 1, "a MultiSend batch is a delegatecall");
        assert_eq!(
            x.operation, tx.operation,
            "the reviewed operation is the signed operation"
        );
        assert_eq!(
            x.guard,
            Some(addr(0x9D)),
            "an installed guard has to reach the screen where the batch is approved"
        );
    }

    /// `PackedCall.operation` was decoded and then dropped by its only
    /// consumer. A nested delegatecall inside the blob would have rendered as
    /// an ordinary sub-call.
    #[tokio::test]
    async fn txbuilder_prepare_refuses_a_nested_delegatecall_sub_call() {
        use crate::txbuilder::multisend;
        // Hand-pack a blob whose single sub-call declares operation = 1.
        let mut packed = vec![1u8]; // operation: DELEGATECALL
        packed.extend_from_slice(addr(0xC1).as_slice());
        packed.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
        packed.extend_from_slice(&U256::from(4u64).to_be_bytes::<32>());
        packed.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let blob = multisend::encode_multisend_calldata(&packed);

        let mock = CallMock::new();
        let err = decode_batch_sub_legs(
            &mock,
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            addr(0x5A),
            Some(crate::txbuilder::multisend::MULTISEND_CALL_ONLY_1_4_1),
            &blob,
            &std::collections::HashMap::new(),
        )
        .await
        .expect_err("a nested delegatecall must not be reviewable");
        assert!(err.contains("delegatecall"), "{err}");
    }

    // ── execute: owner-set drift ─────────────────────────────────────

    /// The descriptor is refreshed at unlock; a co-owner can change the Safe
    /// mid-session and neither the pinned nonce nor the pinned hash commits to
    /// the owner set.
    #[tokio::test]
    async fn batch_execute_refuses_a_threshold_that_moved_since_review() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 4);
        req.prepared = Some((4, hash));
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 4);
        // The owners raised it to 2 after the review was built.
        plant_safe_owner_set(&mock, req.safe, &[addr(0x01), addr(0x02)], 2);
        let err = execute_txbuilder_safe_batch(Arc::new(mock), req, Vec::new(), None, None)
            .await
            .unwrap_err();
        assert!(
            err.contains("threshold changed since you reviewed"),
            "the drift must stop this before any device is prompted: {err}"
        );
    }

    #[tokio::test]
    async fn batch_execute_refuses_a_signing_key_that_is_no_longer_an_owner() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 4);
        req.prepared = Some((4, hash));
        let removed = crate::wallet::AccountDescriptor::ViewOnly {
            name: None,
            address: addr(0xDE).into_array(),
        };
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 4);
        // 0xDE is gone from the owner set.
        plant_safe_owner_set(&mock, req.safe, &[addr(0x01)], 1);
        let err = execute_txbuilder_safe_batch(Arc::new(mock), req, vec![removed], None, None)
            .await
            .unwrap_err();
        assert!(
            err.contains("no longer an owner"),
            "a de-owned key must not be sent to a device: {err}"
        );
    }

    #[tokio::test]
    async fn txbuilder_safe_prepare_shows_the_multisend_the_owners_sign() {
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0xde, 0xad, 0xbe, 0xef]),
            queued(2, addr(0xC2), 5, vec![0xfe, 0xed]),
        ];
        let req = safe_batch_req(&calls, 2, vec![0, 1]);
        let (tx, hash) = expected_batch_tx(&req, 7);

        let mock = CallMock::new();
        mock.set_code(req.input.to, Bytes::from(vec![0x60u8]), true); // MultiSend deployed
        plant_safe_nonce(&mock, req.safe, 7);
        plant_safe_agreement(&mock, req.safe, &tx, hash);

        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Safe(req.clone()))
            .await
            .expect("prepare succeeds");
        let [sign_review::SignStep::SafeExec(x)] = steps.as_slice() else {
            panic!("expected one SafeExec step, got {steps:?}");
        };
        assert_eq!(x.safe, req.safe);
        assert_eq!(x.nonce, 7);
        assert_eq!(x.threshold, 2);
        assert_eq!(x.owner_count, 3);
        // The pinned hash is the hash of the tx that will be signed.
        assert_eq!(x.safe_tx_hash, hash);
        // ERC-8213 fingerprints describe that same tx, not a rebuild.
        assert_eq!(
            x.eip712,
            crate::sign::digest::Eip712Digests::of(
                &tx,
                &crate::safe::tx::safe_domain(req.safe, req.chain)
            ),
        );
        // The inner leg is the MultiSend delegatecall, byte-for-byte.
        assert_eq!(x.inner.title, "MultiSend · 2 calls");
        assert_eq!(x.inner.to, req.input.to);
        assert_eq!(x.inner.value, U256::ZERO);
        assert_eq!(x.inner.calldata, req.input.data);
        assert_eq!(
            x.inner.net,
            crate::chain::NetworkId::Builtin(Chain::Mainnet)
        );
    }

    #[tokio::test]
    async fn txbuilder_safe_prepare_singularizes_a_one_call_batch() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 0);
        let mock = CallMock::new();
        mock.set_code(req.input.to, Bytes::from(vec![0x60u8]), true);
        plant_safe_nonce(&mock, req.safe, 0);
        plant_safe_agreement(&mock, req.safe, &tx, hash);

        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Safe(req))
            .await
            .unwrap();
        let [sign_review::SignStep::SafeExec(x)] = steps.as_slice() else {
            panic!("expected SafeExec");
        };
        assert_eq!(x.inner.title, "MultiSend · 1 call");
    }

    #[tokio::test]
    async fn txbuilder_safe_prepare_refuses_when_multisend_is_not_deployed() {
        // A delegatecall to a code-less address silently succeeds and burns the
        // nonce — the review must never be shown for it.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mock = CallMock::new(); // nothing has code
        let err = prepared_steps(
            &mock,
            tx_builder::BatchSignRequest::Safe(safe_batch_req(&calls, 1, vec![0])),
        )
        .await
        .unwrap_err();
        assert!(err.contains("is not deployed"), "{err}");
    }

    #[tokio::test]
    async fn txbuilder_safe_prepare_refuses_unrecognized_safe_before_any_chain_read() {
        // Nothing planted: if the trust guard didn't fire first, the MultiSend
        // code check would fail with a different error.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        req.trust = crate::wallet::SafeTrust::UnrecognizedImpl;
        let err = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Safe(req))
            .await
            .unwrap_err();
        assert!(err.contains("not recognized as canonical"), "{err}");
    }

    #[tokio::test]
    async fn txbuilder_safe_prepare_refuses_unsignable_version() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        req.version = "1.1.1".into();
        let err = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Safe(req))
            .await
            .unwrap_err();
        assert!(err.contains("outside the signable range"), "{err}");
    }

    #[tokio::test]
    async fn txbuilder_eoa_single_call_leg_is_the_queued_call_verbatim() {
        let call = queued(1, addr(0xC1), 42, vec![0xab, 0xcd, 0xef, 0x01]);
        let req = eoa_batch_req(
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            vec![call.clone()],
        );
        let steps = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [sign_review::SignStep::RawTx(leg)] = steps.as_slice() else {
            panic!("expected one RawTx leg, got {steps:?}");
        };
        assert_eq!(leg.title, call.title);
        assert_eq!(leg.to, call.to);
        assert_eq!(leg.value, call.value);
        assert_eq!(leg.calldata, call.data, "reviewed bytes == queued bytes");
    }

    /// `0xef0100 ‖ delegate` — the EIP-7702 designator an account's code
    /// carries while it is delegated.
    fn designator(delegate: Address) -> Bytes {
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(delegate.as_slice());
        Bytes::from(code)
    }

    #[tokio::test]
    async fn txbuilder_single_call_discloses_an_existing_delegation() {
        // The `from` of this transaction runs a contract's code. Nothing here
        // changes that and nothing extra is signed, but the review used to say
        // nothing at all — an account another wallet delegated read exactly
        // like a plain EOA.
        let call = queued(1, addr(0xC1), 42, vec![0xab, 0xcd, 0xef, 0x01]);
        let req = eoa_batch_req(
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            vec![call.clone()],
        );
        let incumbent = addr(0x77);
        let mock = CallMock::new();
        mock.set_code(req.from, designator(incumbent), true);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [
            sign_review::SignStep::Delegation(d),
            sign_review::SignStep::RawTx(leg),
        ] = steps.as_slice()
        else {
            panic!("expected a disclosure card then the call, got {steps:?}");
        };
        assert_eq!(d.delegate, incumbent);
        assert!(d.already_active, "a disclosure, not a decision");
        assert!(d.replacing().is_none(), "nothing is being replaced");
        assert_eq!(leg.calldata, call.data, "reviewed bytes == queued bytes");
    }

    #[tokio::test]
    async fn txbuilder_single_call_disclosure_signs_nothing() {
        // A digest on this card would send the user looking for a device
        // prompt that never comes.
        let call = queued(1, addr(0xC1), 0, vec![0x01]);
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), vec![call]);
        let mock = CallMock::new();
        mock.set_code(req.from, designator(addr(0x77)), true);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [sign_review::SignStep::Delegation(d), _] = steps.as_slice() else {
            panic!("expected a disclosure card, got {steps:?}");
        };
        assert!(d.auth_nonce.is_none());
        assert!(d.auth_digest.is_none());
        assert!(
            sign_review::erc8213_rows(&steps[0]).is_empty(),
            "nothing is signed here, so there is no fingerprint to compare"
        );
    }

    #[tokio::test]
    async fn txbuilder_single_call_names_an_unrecognised_delegate_as_unrecognised() {
        // A delegate this wallet never installs must not read like a feature.
        let label = delegate_label(addr(0x77), Chain::Mainnet);
        assert!(label.contains("UNRECOGNISED"), "{label}");
        let ef = delegate_label(eip7702::EF_SIMPLE_7702_ACCOUNT, Chain::Mainnet);
        assert_eq!(ef, "Ethereum Foundation · Simple7702Account");
        let ambire = delegate_label(eip7702::AMBIRE_7702_DELEGATE, Chain::Base);
        assert_eq!(ambire, "Ambire · not a delegate this wallet installs");
        for (delegate, name) in [
            (eip7702::UNISWAP_CALIBUR_DELEGATE, "Uniswap Calibur"),
            (
                eip7702::ALCHEMY_MODULAR_ACCOUNT_DELEGATE,
                "Alchemy Modular Account",
            ),
            (
                eip7702::METAMASK_STATELESS_DELEGATOR,
                "MetaMask Stateless DeleGator",
            ),
        ] {
            assert_eq!(
                delegate_label(delegate, Chain::Mainnet),
                format!("{name} · not a delegate this wallet installs"),
            );
        }
    }

    #[tokio::test]
    async fn txbuilder_single_call_on_an_undelegated_account_shows_only_the_call() {
        let call = queued(1, addr(0xC1), 0, vec![0x01]);
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), vec![call]);
        let steps = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        assert!(
            matches!(steps.as_slice(), [sign_review::SignStep::RawTx(_)]),
            "an undelegated account gains no card, got {steps:?}"
        );
    }

    #[tokio::test]
    async fn txbuilder_single_call_on_a_custom_network_makes_no_delegation_claim() {
        // The designator can't be verified on a custom network, and an
        // unbadged unverified read is not something the review may assert.
        let call = queued(1, addr(0xC1), 0, vec![0x01]);
        let req = eoa_batch_req(crate::chain::NetworkId::Custom(1337), vec![call]);
        let mock = CallMock::new();
        mock.set_code(req.from, designator(addr(0x77)), true);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        assert!(
            matches!(steps.as_slice(), [sign_review::SignStep::RawTx(_)]),
            "no verified chain, no claim, got {steps:?}"
        );
    }

    /// The function name a leg's decode resolved to, if any.
    fn decoded_fn(leg: &sign_review::ReviewLeg) -> Option<String> {
        use crate::decode::clear_sign::DecodeResult as D;
        match leg.decoded.as_ref() {
            D::Heuristic(c) | D::Fallback { heuristic: c, .. } => c.function_name.clone(),
            D::ClearSigned { model, .. } => Some(model.intent.clone()),
            D::Empty => None,
        }
    }

    #[tokio::test]
    async fn txbuilder_eoa_single_call_is_clear_signed() {
        // The Builder used to hand every leg `DecodeResult::Empty`, so the
        // overlay showed raw calldata where the Send flow would have shown a
        // decoded function. The leg must now carry a real decode.
        let call = queued(1, addr(0xC1), 0, approve_data(addr(0x5D), 5_000));
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), vec![call]);
        let steps = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [sign_review::SignStep::RawTx(leg)] = steps.as_slice() else {
            panic!("expected one RawTx leg");
        };
        assert_eq!(decoded_fn(leg).as_deref(), Some("approve"));
    }

    #[tokio::test]
    async fn txbuilder_safe_batch_clear_signs_every_inner_call() {
        // The outer `multiSend(bytes)` decode says nothing actionable, so the
        // review fans the batch out: one decoded panel per sub-call, recovered
        // from the blob the Safe will delegatecall.
        let token = addr(0xC1);
        let calls = vec![
            queued(1, token, 0, approve_data(addr(0x5D), 5_000)),
            queued(2, token, 0, approve_data(addr(0x5D), 0)), // the revoke
        ];
        let req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 0);
        let mock = CallMock::new();
        mock.set_code(req.input.to, Bytes::from(vec![0x60u8]), true);
        plant_safe_nonce(&mock, req.safe, 0);
        plant_safe_agreement(&mock, req.safe, &tx, hash);

        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Safe(req.clone()))
            .await
            .unwrap();
        let [sign_review::SignStep::SafeExec(x)] = steps.as_slice() else {
            panic!("expected SafeExec");
        };
        assert_eq!(x.inner.sub_legs.len(), 2);
        assert_eq!(x.inner.sub_legs[0].title, "1 of 2");
        assert_eq!(x.inner.sub_legs[1].title, "2 of 2");
        for (sub, want) in x.inner.sub_legs.iter().zip(calls.iter()) {
            assert_eq!(sub.to, want.to);
            assert_eq!(sub.value, want.value);
            assert_eq!(sub.calldata, want.data, "sub-leg bytes == packed bytes");
            assert_eq!(decoded_fn(sub).as_deref(), Some("approve"));
        }
    }

    #[tokio::test]
    async fn txbuilder_7702_batch_clear_signs_every_inner_call() {
        let calls = vec![
            queued(1, addr(0xC1), 0, approve_data(addr(0x5D), 5_000)),
            queued(2, addr(0xC2), 9, vec![]),
        ];
        let req = eoa_batch_req(
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            calls.clone(),
        );
        let mock = CallMock::new();
        mock.set_code(
            eip7702::EF_SIMPLE_7702_ACCOUNT,
            Bytes::from(vec![0x60u8]),
            true,
        );
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [
            sign_review::SignStep::Delegation(_),
            sign_review::SignStep::RawTx(leg),
        ] = steps.as_slice()
        else {
            panic!("expected a delegation card then the batch leg");
        };
        assert_eq!(leg.sub_legs.len(), 2);
        assert_eq!(decoded_fn(&leg.sub_legs[0]).as_deref(), Some("approve"));
        // A plain value transfer has no calldata to decode.
        assert_eq!(leg.sub_legs[1].value, U256::from(9u64));
        assert!(matches!(
            leg.sub_legs[1].decoded.as_ref(),
            crate::decode::clear_sign::DecodeResult::Empty
        ));
    }

    #[tokio::test]
    async fn txbuilder_safe_batch_refuses_a_blob_it_cannot_account_for() {
        // The overlay must never present a batch it can only partly read: if
        // the packed payload doesn't parse, refuse rather than show the outer
        // transaction with no visible sub-calls.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        req.input.data = Bytes::from(vec![0xde, 0xad, 0xbe, 0xef]);
        let (tx, hash) = expected_batch_tx(&req, 0);
        let mock = CallMock::new();
        mock.set_code(req.input.to, Bytes::from(vec![0x60u8]), true);
        plant_safe_nonce(&mock, req.safe, 0);
        plant_safe_agreement(&mock, req.safe, &tx, hash);

        let err = prepared_steps(&mock, tx_builder::BatchSignRequest::Safe(req))
            .await
            .unwrap_err();
        assert!(err.contains("multiSend"), "{err}");
    }

    #[tokio::test]
    async fn txbuilder_single_call_leg_has_no_sub_legs() {
        // Only a batch fans out; an ordinary call keeps the flat card.
        let call = queued(1, addr(0xC1), 0, approve_data(addr(0x5D), 1));
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), vec![call]);
        let steps = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [sign_review::SignStep::RawTx(leg)] = steps.as_slice() else {
            panic!("expected one RawTx leg");
        };
        assert!(leg.sub_legs.is_empty());
    }

    #[tokio::test]
    async fn txbuilder_eoa_call_on_a_custom_network_stays_undecoded() {
        // The ERC-7730 registry and the proxy walk are keyed by a verified
        // built-in chain, so a custom network gets the raw-calldata view —
        // same guard the Send flow applies.
        let call = queued(1, addr(0xC1), 0, approve_data(addr(0x5D), 5_000));
        let req = eoa_batch_req(crate::chain::NetworkId::Custom(1337), vec![call]);
        let steps = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [sign_review::SignStep::RawTx(leg)] = steps.as_slice() else {
            panic!("expected one RawTx leg");
        };
        assert!(matches!(
            leg.decoded.as_ref(),
            crate::decode::clear_sign::DecodeResult::Empty
        ));
    }

    #[tokio::test]
    async fn txbuilder_eoa_batch_leg_is_a_self_call_to_execute_batch() {
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 3, vec![0x02]),
        ];
        let req = eoa_batch_req(
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            calls.clone(),
        );
        let from = req.from;
        let mock = CallMock::new();
        mock.set_code(
            eip7702::EF_SIMPLE_7702_ACCOUNT,
            Bytes::from(vec![0x60u8]),
            true,
        );
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [
            sign_review::SignStep::Delegation(d),
            sign_review::SignStep::RawTx(leg),
        ] = steps.as_slice()
        else {
            panic!("expected a delegation card then the batch leg, got {steps:?}");
        };
        // The authorization is a separate signature whose effect outlives this
        // transaction — the review has to name the delegate, because the leg
        // below it can't (its `to` is the user's own address).
        assert_eq!(d.delegate, eip7702::EF_SIMPLE_7702_ACCOUNT);
        assert_eq!(d.authority, from);
        assert_eq!(d.chain_id, Chain::Mainnet.chain_id());
        assert_ne!(d.chain_id, 0, "a chain id of 0 delegates on every chain");
        assert!(!d.already_active, "a fresh delegation is being authorized");
        assert!(d.replacing().is_none(), "nothing is being displaced");
        assert_eq!(leg.title, "executeBatch · 2 calls");
        assert_eq!(leg.to, from, "the batch self-calls the delegated account");
        assert_eq!(leg.value, U256::ZERO);
        assert_eq!(leg.calldata, eip7702::encode_execute_batch(&calls));
        assert_eq!(leg.calldata[..4], eip7702::EXECUTE_BATCH_SELECTOR);
    }

    #[tokio::test]
    async fn txbuilder_eoa_batch_refuses_when_the_delegate_is_not_deployed() {
        // Delegating to a code-less address bricks the account — refuse before
        // the user is asked to authorize anything.
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), calls);
        let err = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap_err();
        assert!(err.contains("is not deployed"), "{err}");
    }

    #[tokio::test]
    async fn txbuilder_eoa_batch_skips_the_delegate_check_when_already_delegated() {
        // Account already carries `0xef0100 ‖ EF_SIMPLE_7702_ACCOUNT`: no fresh
        // authorization is signed, so the delegate's code is never read (it is
        // deliberately left unplanted — a read would return empty and error).
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), calls);
        let mock = CallMock::new();
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(eip7702::EF_SIMPLE_7702_ACCOUNT.as_slice());
        mock.set_code(req.from, Bytes::from(code), true);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .expect("an already-delegated account batches without the delegate check");
        // Still disclosed: an account already running delegate code should be
        // told so before it executes a batch — but flagged as needing no fresh
        // authorization, so the card doesn't warn about a signature that won't
        // be requested.
        let [
            sign_review::SignStep::Delegation(d),
            sign_review::SignStep::RawTx(_),
        ] = steps.as_slice()
        else {
            panic!("expected a delegation card then the batch leg, got {steps:?}");
        };
        assert!(d.already_active);
        assert_eq!(d.delegate, eip7702::EF_SIMPLE_7702_ACCOUNT);
        assert!(d.replacing().is_none(), "the incumbent IS the EF delegate");
    }

    /// The pin carries the *incumbent*, not a boolean about it. Two accounts
    /// that are both "not delegated to the EF contract" — one running nothing,
    /// one running another wallet's implementation — used to pin identically,
    /// so drifting from either to the other passed the re-check that exists to
    /// catch exactly that.
    #[tokio::test]
    async fn txbuilder_pins_which_delegation_it_saw_not_merely_whether_it_was_ours() {
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let foreign = addr(0x77);

        let undelegated = {
            let req = eoa_batch_req(
                crate::chain::NetworkId::Builtin(Chain::Mainnet),
                calls.clone(),
            );
            let mock = CallMock::new();
            mock.set_code(
                eip7702::EF_SIMPLE_7702_ACCOUNT,
                Bytes::from(vec![0x60u8]),
                true,
            );
            let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
                .await
                .unwrap();
            let [sign_review::SignStep::Delegation(d), _] = steps.as_slice() else {
                panic!("expected a delegation card");
            };
            d.clone()
        };

        let displaced = {
            let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), calls);
            let mock = CallMock::new();
            let mut code = vec![0xef, 0x01, 0x00];
            code.extend_from_slice(foreign.as_slice());
            mock.set_code(req.from, Bytes::from(code), true);
            mock.set_code(
                eip7702::EF_SIMPLE_7702_ACCOUNT,
                Bytes::from(vec![0x60u8]),
                true,
            );
            let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
                .await
                .unwrap();
            let [sign_review::SignStep::Delegation(d), _] = steps.as_slice() else {
                panic!("expected a delegation card");
            };
            d.clone()
        };

        assert_eq!(undelegated.incumbent, None);
        assert_eq!(displaced.incumbent, Some(foreign));
        assert_eq!(
            (undelegated.already_active, displaced.already_active),
            (false, false),
            "the boolean cannot tell these two apart — that was the bug",
        );
        assert_ne!(
            undelegated.incumbent, displaced.incumbent,
            "so the pinned value has to, or drift between them is invisible",
        );
    }

    #[tokio::test]
    async fn txbuilder_eoa_batch_names_the_delegation_it_would_replace() {
        // An account already delegated to another wallet's implementation is
        // not being delegated — it's being re-pointed, and signing here
        // displaces the incumbent. The card has to name it, or a foreign
        // delegation reads exactly like a plain EOA.
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), calls);
        let incumbent = addr(0x77);
        let mock = CallMock::new();
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(incumbent.as_slice());
        mock.set_code(req.from, Bytes::from(code), true);
        mock.set_code(
            eip7702::EF_SIMPLE_7702_ACCOUNT,
            Bytes::from(vec![0x60u8]),
            true,
        );
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [sign_review::SignStep::Delegation(d), _] = steps.as_slice() else {
            panic!("expected a delegation card then the batch leg, got {steps:?}");
        };
        assert!(!d.already_active, "a fresh authorization will be signed");
        assert_eq!(d.replacing(), Some(incumbent));
    }

    /// The one signature in this wallet whose effect outlives its own
    /// transaction was also the only one with no digest to hold against the
    /// device — because the nonce it commits to wasn't resolved until
    /// broadcast. Prepare resolves it, so the fingerprint exists.
    #[tokio::test]
    async fn txbuilder_7702_prepare_pins_the_authorization_nonce_and_digest() {
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), calls);
        let from = req.from;
        let mock = CallMock::new();
        mock.set_code(
            eip7702::EF_SIMPLE_7702_ACCOUNT,
            Bytes::from(vec![0x60u8]),
            true,
        );
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [sign_review::SignStep::Delegation(d), _] = steps.as_slice() else {
            panic!("expected a delegation card then the batch leg, got {steps:?}");
        };
        // Self-sponsored: the outer tx consumes the account nonce (0 from the
        // mock), so the authorization commits to 1.
        assert_eq!(d.auth_nonce, Some(1));
        let expected = crate::txbuilder::eip7702::build_authorization(Chain::Mainnet.chain_id(), 1)
            .signature_hash();
        assert_eq!(d.auth_digest, Some(expected));
        assert_eq!(d.authority, from);
        assert_eq!(
            sign_review::erc8213_rows(&steps[0]),
            vec![("Authorization Digest (EIP-7702)".to_string(), expected)],
        );
    }

    /// An account that already runs the delegate's code signs no
    /// authorization, so there is nothing to pin and nothing to fingerprint —
    /// showing a digest there would invite the user to look for a device
    /// prompt that never comes.
    #[tokio::test]
    async fn txbuilder_7702_prepare_pins_nothing_when_already_delegated() {
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), calls);
        let mock = CallMock::new();
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(eip7702::EF_SIMPLE_7702_ACCOUNT.as_slice());
        mock.set_code(req.from, Bytes::from(code), true);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [sign_review::SignStep::Delegation(d), _] = steps.as_slice() else {
            panic!("expected a delegation card then the batch leg, got {steps:?}");
        };
        assert!(d.already_active);
        assert_eq!(d.auth_nonce, None);
        assert_eq!(d.auth_digest, None);
    }

    #[tokio::test]
    async fn txbuilder_eoa_batch_refuses_on_a_custom_network() {
        // The UI caps custom networks at one call; a stale request must not
        // reach the 7702 path on an unverifiable chain.
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let req = eoa_batch_req(crate::chain::NetworkId::Custom(1337), calls);
        let err = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap_err();
        assert!(err.contains("only available on built-in chains"), "{err}");
    }

    /// A revocation is an authorization to the zero address, not a batch.
    /// The overlay has to show that tuple — and the incumbent it displaces —
    /// before the empty transaction that merely carries it.
    #[tokio::test]
    async fn txbuilder_7702_prepare_revokes_to_the_zero_address() {
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), Vec::new());
        let from = req.from;
        let mock = CallMock::new();
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(eip7702::EF_SIMPLE_7702_ACCOUNT.as_slice());
        mock.set_code(from, Bytes::from(code), true);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [
            sign_review::SignStep::Delegation(d),
            sign_review::SignStep::RawTx(leg),
        ] = steps.as_slice()
        else {
            panic!("expected a delegation card then the empty tx, got {steps:?}");
        };
        assert!(d.is_revocation());
        assert_eq!(d.delegate, Address::ZERO);
        assert_eq!(d.incumbent, Some(eip7702::EF_SIMPLE_7702_ACCOUNT));
        assert!(
            !d.already_active,
            "a revocation always signs an authorization"
        );
        assert_eq!(d.authority, from);
        assert_eq!(d.auth_nonce, Some(1));
        let expected = eip7702::build_revocation(Chain::Mainnet.chain_id(), 1).signature_hash();
        assert_eq!(d.auth_digest, Some(expected));
        assert_eq!(
            sign_review::erc8213_rows(&steps[0]),
            vec![("Authorization Digest (EIP-7702)".to_string(), expected)],
        );
        assert_eq!(leg.title, "Clear account code");
        assert_eq!(leg.to, from);
        assert!(leg.calldata.is_empty());
        assert_eq!(leg.value, U256::ZERO);
    }

    /// The signed tuple is always zero. A foreign incumbent is named so the
    /// user can see what they are clearing, but it is never what they sign.
    #[tokio::test]
    async fn txbuilder_7702_revoke_names_a_foreign_incumbent_but_signs_zero() {
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), Vec::new());
        let incumbent = addr(0x77);
        let mock = CallMock::new();
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(incumbent.as_slice());
        mock.set_code(req.from, Bytes::from(code), true);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap();
        let [sign_review::SignStep::Delegation(d), _] = steps.as_slice() else {
            panic!("expected a delegation card then the empty tx, got {steps:?}");
        };
        assert_eq!(d.delegate, Address::ZERO);
        assert_eq!(d.incumbent, Some(incumbent));
        assert_eq!(
            d.auth_digest,
            Some(eip7702::build_revocation(Chain::Mainnet.chain_id(), 1).signature_hash()),
        );
    }

    #[tokio::test]
    async fn txbuilder_7702_prepare_refuses_to_revoke_an_undelegated_account() {
        let req = eoa_batch_req(crate::chain::NetworkId::Builtin(Chain::Mainnet), Vec::new());
        let err = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap_err();
        assert!(err.contains("no EIP-7702 delegation"), "{err}");
    }

    #[tokio::test]
    async fn txbuilder_7702_prepare_refuses_to_revoke_on_a_custom_network() {
        let req = eoa_batch_req(crate::chain::NetworkId::Custom(1337), Vec::new());
        let err = prepared_steps(&CallMock::new(), tx_builder::BatchSignRequest::Eoa(req))
            .await
            .unwrap_err();
        assert!(err.contains("only available on built-in chains"), "{err}");
    }

    // ── the copy the user reads before signing ───────────────────────

    #[test]
    fn safe_review_copy_names_the_batch_and_the_multisig() {
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let req = tx_builder::BatchSignRequest::Safe(safe_batch_req(&calls, 2, vec![0, 1]));
        let (title, subtitle, note, can_execute) = txbuilder_review_copy(&req, &Default::default());
        assert_eq!(title, "Batch · 2 → 1 atomic transaction");
        assert!(subtitle.as_deref().unwrap().contains("2-of-3 multisig"));
        let note = note.unwrap();
        assert!(note.contains("all-or-nothing"), "{note}");
        assert!(note.contains("safeTxHash"), "{note}");
        assert!(can_execute, "2 signable owners meet a threshold of 2");
    }

    #[test]
    fn safe_review_copy_blocks_execute_below_the_threshold() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let req = tx_builder::BatchSignRequest::Safe(safe_batch_req(&calls, 2, vec![0]));
        let (_, _, _, can_execute) = txbuilder_review_copy(&req, &Default::default());
        assert!(!can_execute, "1 signable owner can't meet a threshold of 2");
    }

    #[test]
    fn safe_review_copy_explains_the_propose_path_below_the_threshold() {
        // Below the threshold the batch isn't a dead end any more — it's signed
        // once and queued for co-signers. The note has to say so, because the
        // primary button silently changes meaning.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let req = tx_builder::BatchSignRequest::Safe(safe_batch_req(&calls, 2, vec![0]));
        let (_, _, note, can_execute) = txbuilder_review_copy(&req, &Default::default());
        assert!(!can_execute);
        let note = note.unwrap();
        assert!(note.contains("co-signers"), "{note}");
        assert!(note.contains("1 of the 2"), "names the shortfall: {note}");
    }

    #[test]
    fn eoa_batch_copy_points_at_the_delegation_without_counting_signatures() {
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let req = tx_builder::BatchSignRequest::Eoa(eoa_batch_req(
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            calls,
        ));
        let (_, _, note, _) = txbuilder_review_copy(&req, &Default::default());
        let note = note.unwrap();
        assert!(note.contains("delegation"), "points at the card: {note}");
        assert!(
            note.contains("persists"),
            "the delegation outlives it: {note}"
        );
        // It must NOT state a signature count. This copy is baked at
        // review-open, before the prepare reads the account's code, so an
        // already-delegated account would be promised "two confirmations" for a
        // single-signature send while the card below it said the opposite.
        assert!(!note.contains("TWO"), "{note}");
        assert!(!note.contains("two confirmations"), "{note}");
        // The old copy claimed the delegate was rendered on the transaction leg.
        // It never was — that leg's `to` is the user's own address.
        assert!(!note.contains("shown on the transaction below"), "{note}");
    }

    #[test]
    fn eoa_revoke_copy_names_the_zero_address_authorization() {
        let req = tx_builder::BatchSignRequest::Eoa(eoa_batch_req(
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            Vec::new(),
        ));
        let (title, _, note, can_execute) = txbuilder_review_copy(&req, &Default::default());
        assert_eq!(title, "Remove account delegation");
        assert!(can_execute);
        let note = note.unwrap();
        assert!(note.contains("zero address"), "{note}");
        assert!(note.contains("plain EOA"), "{note}");
        assert!(
            note.contains("authorization"),
            "the authorization is the load-bearing signature: {note}"
        );
    }

    #[test]
    fn safe_review_copy_refuses_to_promise_a_propose_with_no_owner_key() {
        // Below the threshold *and* holding nothing: proposing still costs one
        // owner signature, so the copy must not offer the queue-for-co-signers
        // path this wallet can't take.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let req = tx_builder::BatchSignRequest::Safe(safe_batch_req(&calls, 2, vec![]));
        let (_, _, note, can_execute) = txbuilder_review_copy(&req, &Default::default());
        assert!(!can_execute);
        let note = note.unwrap();
        assert!(note.contains("neither execute nor propose"), "{note}");
        assert!(!note.contains("queued for the remaining"), "{note}");
    }

    #[test]
    fn txbuilder_review_failure_lands_on_the_pane_not_just_the_log() {
        // A view-only signer can't authorize a 7702 delegation, so a 2-call
        // batch has no request to build. This used to `warn!` and return
        // `Task::none()`: the button registered the click, the overlay never
        // opened, and nothing on screen changed.
        // A watch-only account: the request can't be built, so there is nothing
        // to review. Any refusal exercises the same channel — this one is
        // reached first, and is also the gate `build_eoa_context`'s doc claimed
        // was universal while this arm was the one caller not applying it.
        let mut s = screen_for(addr(0xAA), new_cache());
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let _ = s.open_txbuilder_review(
            calls,
            tx_builder::QueueMap::default(),
            PASSED_CLEAN,
            None,
            Vec::new(),
        );
        assert!(s.sign_review.is_none(), "no overlay opened");
        let err = s
            .apps
            .txbuilder_pane()
            .error_text()
            .expect("the pane says why")
            .to_string();
        assert!(err.contains("watch-only"), "{err}");
    }

    /// A dashboard whose active account is a security-key smart account.
    fn screen_with_security_key() -> WalletScreen {
        let key = crate::aa::zerodev::WebAuthnKey {
            x: alloy::primitives::uint!(
                0x1a95ef719e7507b81bc314e69a400069e66af53c7e5f9088ad044848317926b0_U256
            ),
            y: alloy::primitives::uint!(
                0xd45de53b172da38834ac9c8e0b60e5762559e552142549f237f4baea6c855908_U256
            ),
            credential_id: alloy::primitives::bytes!("000102030405060708090a0b0c0d0e0f"),
        };
        let account =
            crate::wallet::security_key_account(crate::aa::account::Implementation::Kernel, 0, key)
                .expect("security-key account");
        let address = account_address(&account).expect("address");
        WalletScreen::new(
            KaoSigner::ViewOnly(address),
            vec![account],
            Vec::new(),
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        )
    }

    #[test]
    fn txbuilder_runs_a_security_key_batch_as_one_operation() {
        let mut s = screen_with_security_key();
        let (_, _, is_safe, _, can_batch, can_sign) = s.txbuilder_identity();
        assert!(!is_safe && can_batch && can_sign);

        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 5, vec![0x02]),
        ];
        let _ = s.open_txbuilder_review(
            calls,
            tx_builder::QueueMap::default(),
            PASSED_CLEAN,
            None,
            Vec::new(),
        );
        assert!(s.apps.txbuilder_pane().error_text().is_none());
        let review = s.sign_review.as_ref().expect("review opened");
        assert_eq!(review.title, "Batch of 2 calls");
        assert!(review.economics.is_some());
        assert!(review.needs_pin(), "the key's PIN is asked for");
        assert!(matches!(
            review.action,
            sign_review::SignAction::UserOp {
                account_index: 0,
                prepared: None,
                origin: sign_review::UserOpOrigin::TxBuilder,
            }
        ));
        // No delegation, no MultiSend: nothing of the EOA or Safe paths.
        assert!(!matches!(
            review.action,
            sign_review::SignAction::TxBuilder { .. }
        ));
    }

    #[test]
    fn a_security_key_batch_result_lands_on_the_builder() {
        let open = || {
            let mut s = screen_with_security_key();
            let _ = s.open_txbuilder_review(
                vec![queued(1, addr(0xC1), 0, vec![0x01])],
                tx_builder::QueueMap::default(),
                PASSED_CLEAN,
                None,
                Vec::new(),
            );
            s.order_op_in_flight = true;
            s
        };

        // A failure keeps the review, with the reason, and frees signing.
        let mut failed = open();
        let _ = failed.update(Message::Signed {
            tag: SignTag::UserOp,
            signer: None,
            result: Err("wrong security key PIN".into()),
        });
        let review = failed.sign_review.as_ref().expect("review kept");
        assert_eq!(review.error.as_deref(), Some("wrong security key PIN"));
        assert!(review.signing_since.is_none());
        assert!(!failed.order_op_in_flight);

        // Inclusion closes it and tells the builder, which records the hash.
        let mut done = open();
        let hash = B256::repeat_byte(0x77);
        let _ = done.update(Message::Signed {
            tag: SignTag::UserOp,
            signer: None,
            result: Ok(SignOutcome::Tx(hash)),
        });
        assert!(done.sign_review.is_none());
        assert!(!done.order_op_in_flight);
        assert!(done.apps.txbuilder_pane().error_text().is_none());
    }

    #[test]
    fn txbuilder_revoke_review_refuses_a_watch_only_account() {
        let mut s = screen_for(addr(0xAA), new_cache());
        let _ = s.open_txbuilder_revoke_review();
        assert!(s.sign_review.is_none(), "no overlay opened");
        let err = s
            .apps
            .txbuilder_pane()
            .error_text()
            .expect("the pane says why")
            .to_string();
        assert!(err.contains("watch-only"), "{err}");
    }

    #[test]
    fn txbuilder_review_note_leads_with_a_failing_preflight() {
        let mut s = screen_with_key();
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let _ = s.open_txbuilder_review(
            calls,
            tx_builder::QueueMap::default(),
            tx_builder::Preflight::Fails {
                at: "call #1".to_string(),
                reason: "reverted".into(),
            },
            None,
            Vec::new(),
        );
        let review = s.sign_review.as_ref().expect("overlay opened");
        let note = review.note.as_deref().expect("a note");
        assert!(note.starts_with("⚠ Preflight FAILED"), "{note}");
        assert_eq!(
            review.confirm_label.as_deref(),
            Some("Sign anyway ⚠"),
            "an EOA leg softens at open — it has no prepare-time label pass",
        );
    }

    // ── the execute-or-propose fork ──────────────────────────────────

    #[test]
    fn txbuilder_confirm_proposes_when_the_threshold_is_out_of_local_reach() {
        // One owner key against a threshold of 2: Confirm signs once and queues
        // the batch for co-signers rather than dead-ending.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 2, vec![0]);
        req.prepared = Some((3, B256::repeat_byte(0xCD)));
        let mut s = screen_with_txbuilder_review(req, false);
        let _ = s.confirm_sign_review();
        let review = s.sign_review.as_ref().expect("overlay stays open");
        assert!(review.error.is_none(), "{:?}", review.error);
        assert!(
            review.signing_since.is_some(),
            "the propose ceremony started"
        );
        assert!(
            matches!(
                review.signing_progress,
                Some(sign_review::SigningKind::SafePropose { .. })
            ),
            "the waiting card lays out a propose, not an execute: {:?}",
            review.signing_progress,
        );
    }

    #[test]
    fn txbuilder_secondary_proposes_when_the_wallet_could_have_executed() {
        // Threshold met locally, so Confirm executes — but the second action
        // must queue for co-signers instead of quietly doing the same thing.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        req.prepared = Some((3, B256::repeat_byte(0xCD)));
        let mut s = screen_with_txbuilder_review(req, true);
        let _ = s.update(Message::SignReview(sign_review::Message::Secondary));
        let review = s.sign_review.as_ref().expect("overlay stays open");
        assert!(
            matches!(
                review.signing_progress,
                Some(sign_review::SigningKind::SafePropose { .. })
            ),
            "secondary proposes even when execute was available: {:?}",
            review.signing_progress,
        );
    }

    #[test]
    fn txbuilder_confirm_refuses_to_propose_with_no_owner_key_at_all() {
        // `can_execute` is false both below the threshold and at zero owner
        // keys; only the first can propose. The second must not reach the
        // dispatch at all.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 2, vec![]);
        req.prepared = Some((3, B256::repeat_byte(0xCD)));
        let mut s = screen_with_txbuilder_review(req, false);
        let _ = s.confirm_sign_review();
        let review = s.sign_review.as_ref().expect("overlay stays open");
        assert!(review.signing_since.is_none(), "nothing was signed");
        assert!(
            review
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("no signable owner"),
            "{:?}",
            review.error,
        );
    }

    // ── the gate runs before anyone is asked to sign ─────────────────
    //
    // These drive the broadcast/propose bodies themselves, not the gate in
    // isolation: the property is the *ordering*. Each passes an empty or
    // unusable owner set, so a run that reaches the signing stage fails with a
    // recognisably different error than a run the gate stopped. Dropping the
    // gate therefore changes the error, and these tests notice.

    #[tokio::test]
    async fn batch_execute_refuses_a_moved_nonce_before_prompting_any_owner() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 0);
        req.prepared = Some((0, hash));
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 1); // a co-signer executed meanwhile
        let err = execute_txbuilder_safe_batch(Arc::new(mock), req, Vec::new(), None, None)
            .await
            .unwrap_err();
        assert!(
            err.contains("nonce advanced"),
            "the gate must stop this before the owner loop: {err}"
        );
    }

    #[tokio::test]
    async fn batch_execute_continues_past_the_gate_on_a_matching_nonce() {
        // The mirror of the test above: with a matching nonce the gate must let
        // the run through, so it fails at the next step instead (the mock has
        // no provider). Without this, a gate that always refused would satisfy
        // the refusal test.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 4);
        req.prepared = Some((4, hash));
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 4);
        plant_safe_owner_set(&mock, req.safe, &[addr(0x01)], req.threshold);
        let err = execute_txbuilder_safe_batch(Arc::new(mock), req, Vec::new(), None, None)
            .await
            .unwrap_err();
        assert!(
            !err.contains("nonce advanced") && !err.contains("refusing to sign"),
            "a matching pin must not be refused: {err}"
        );
        assert!(
            err.contains("no execution RPCs configured"),
            "the run continued to the step after the gate: {err}"
        );
    }

    #[tokio::test]
    async fn batch_propose_refuses_a_moved_nonce_before_the_owner_signs() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 2, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 0);
        req.prepared = Some((0, hash));
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 9);
        // A view-only descriptor can't produce a signature, so reaching the
        // signing stage would surface an unsupported-operation error instead.
        let err = propose_txbuilder_safe_batch(
            Arc::new(mock),
            AccountDescriptor::ViewOnly {
                name: None,
                address: addr(0x0B).into(),
            },
            req,
            "Kao",
            None,
        )
        .await
        .unwrap_err();
        assert!(err.contains("already executed past nonce 0"), "{err}");
    }

    /// A proposal is supposed to sit ahead of the live nonce — that is what a
    /// queue is. Requiring `live == pinned` on this path made a future-nonce
    /// proposal structurally impossible, which is why every batch was filed at
    /// the live nonce no matter what co-signers had already queued there.
    #[tokio::test]
    async fn batch_propose_allows_a_nonce_ahead_of_the_live_one() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 2, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 4);
        req.prepared = Some((4, hash));
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_owner_set(&mock, req.safe, &[addr(0x0B)], 2);
        plant_safe_nonce(&mock, req.safe, 2); // two queued ahead of us
        let err = propose_txbuilder_safe_batch(
            Arc::new(mock),
            AccountDescriptor::ViewOnly {
                name: None,
                address: addr(0x0B).into(),
            },
            req,
            "Kao",
            None,
        )
        .await
        .unwrap_err();
        // It got all the way to the signature, which is as far as a view-only
        // descriptor can go — the nonce gate let it through.
        assert!(
            !err.contains("nonce") && !err.contains("review again"),
            "a queued-ahead proposal must clear the nonce gate, got: {err}"
        );
    }

    /// The execute path keeps the strict rule: `execTransaction` accepts the
    /// Safe's current nonce and nothing else, so a pin ahead of it is a
    /// guaranteed revert with every owner already prompted.
    #[tokio::test]
    async fn batch_execute_still_refuses_a_nonce_ahead_of_the_live_one() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 4);
        req.prepared = Some((4, hash));
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 2);
        let err = execute_txbuilder_safe_batch(
            Arc::new(mock),
            req,
            vec![AccountDescriptor::ViewOnly {
                name: None,
                address: addr(0x0B).into(),
            }],
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(err.contains("nonce advanced"), "{err}");
    }

    /// The pin itself: with proposals already filed at 5 and 6, the batch is
    /// built at 7 rather than competing for the Safe's current nonce.
    #[tokio::test]
    async fn safe_prepare_pins_past_the_pending_queue() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        req.queued_nonces = Some(vec![5, 6]);
        let (tx, hash) = expected_batch_tx(&req, 7);
        let mock = CallMock::new();
        mock.set_code(req.input.to, Bytes::from(vec![0x60u8]), true);
        plant_safe_nonce(&mock, req.safe, 5);
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Safe(req))
            .await
            .expect("prepare");
        let [sign_review::SignStep::SafeExec(x)] = steps.as_slice() else {
            panic!("expected one SafeExec step, got {steps:?}");
        };
        assert_eq!(x.nonce, 7, "one past the highest queued proposal");
        assert_eq!(x.onchain_nonce, 5);
        assert_eq!(x.queued_ahead(), 2);
    }

    /// Proposals the Safe has already executed past are still listed by the
    /// service; counting them would push every later batch further and further
    /// out for no reason.
    #[tokio::test]
    async fn safe_prepare_ignores_queued_nonces_already_executed_past() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        req.queued_nonces = Some(vec![1, 2, 3]);
        let (tx, hash) = expected_batch_tx(&req, 9);
        let mock = CallMock::new();
        mock.set_code(req.input.to, Bytes::from(vec![0x60u8]), true);
        plant_safe_nonce(&mock, req.safe, 9);
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Safe(req))
            .await
            .expect("prepare");
        let [sign_review::SignStep::SafeExec(x)] = steps.as_slice() else {
            panic!("expected one SafeExec step, got {steps:?}");
        };
        assert_eq!(x.nonce, 9, "the live nonce, not 4");
        assert_eq!(x.queued_ahead(), 0, "so the batch stays executable");
    }

    /// The expensive failure this exists to prevent: three hardware wallets
    /// unlocked and confirmed, and only then does the batch turn out to revert
    /// — with the collected signatures in a local `Vec` that goes out of scope,
    /// so there is nothing to retry from either.
    #[tokio::test]
    async fn a_batch_that_reverts_now_is_refused_before_any_signature() {
        // `CallMock` serves empty code everywhere, and a CALL into a code-less
        // account is a silent success — so plant real reverting bytecode.
        // `PUSH1 0x00 PUSH1 0x00 REVERT`.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mock = CallMock::new();
        mock.set_code(
            addr(0xC1),
            Bytes::from(vec![0x60, 0x00, 0x60, 0x00, 0xfd]),
            true,
        );
        let network: Arc<dyn BalanceFetcher> = Arc::new(mock);
        let err = preflight_before_signing(
            &network,
            Chain::Mainnet,
            addr(0x5A),
            &calls,
            tx_builder::QueueMap::default(),
        )
        .await
        .expect_err("a reverting batch must not reach a device");
        assert!(
            err.contains("reverts against the chain as it stands"),
            "{err}"
        );
        assert!(err.contains("Nothing has been signed"), "{err}");
    }

    /// A revert is named in the numbering on the user's screen, not the
    /// simulator's.
    ///
    /// Flash approval prepends an allowance reset per granted pair, so the
    /// effective list the simulator walks is offset from the queue cards. A
    /// bare `step + 1` therefore pointed at a call the user cannot see, inspect
    /// or remove — and off by exactly the number of synthetic resets, which is
    /// invisible from the message.
    #[tokio::test]
    async fn a_revert_is_named_in_the_queues_own_numbering() {
        // The list handed to the preflight is the *effective* one: two
        // synthetic allowance resets, then the two calls the user queued. The
        // reverting one is queue position 2 — effective step 3.
        let calls = vec![
            queued(1, addr(0xA1), 0, vec![0x01]), // reset (synthetic)
            queued(2, addr(0xA2), 0, vec![0x02]), // reset (synthetic)
            queued(3, addr(0xC1), 0, vec![0x03]), // queued call #1
            queued(4, addr(0xC2), 0, vec![0x04]), // queued call #2 — reverts
        ];
        let mock = CallMock::new();
        mock.set_code(
            addr(0xC2),
            Bytes::from(vec![0x60, 0x00, 0x60, 0x00, 0xfd]),
            true,
        );
        let network: Arc<dyn BalanceFetcher> = Arc::new(mock);
        let err = preflight_before_signing(
            &network,
            Chain::Mainnet,
            addr(0x5A),
            &calls,
            tx_builder::QueueMap {
                prepends: 2,
                queued: 2,
            },
        )
        .await
        .expect_err("the second call reverts");
        assert!(
            err.contains("call #2"),
            "the second *queued* call, not the fourth effective step: {err}",
        );
        assert!(!err.contains("call #4"), "{err}");
    }

    /// The other expensive failure, and the one nothing upstream catches. A
    /// batch that succeeds but cannot be *mined* used to sail through every
    /// device prompt: the composer's `TooMuchGas` warning never blocks (and may
    /// not exist — Review needs no simulation, and any queue edit clears one),
    /// and the only real gas check is the `estimate_gas` inside the broadcast
    /// helpers, which on the 7702 path runs *after* the delegation
    /// authorization is signed.
    #[tokio::test]
    async fn a_batch_that_cannot_be_mined_is_refused_before_any_signature() {
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let mock = CallMock::new();
        // Put the ceiling within reach of two trivial calls rather than
        // metering 30M of real revm execution: it is the same comparison.
        mock.set_block_gas_limit(21_000);
        let network: Arc<dyn BalanceFetcher> = Arc::new(mock);
        let err = preflight_before_signing(
            &network,
            Chain::Mainnet,
            addr(0x5A),
            &calls,
            tx_builder::QueueMap::default(),
        )
        .await
        .expect_err("an unmineable batch must not reach a device");
        assert!(err.contains("no block can include it"), "{err}");
        assert!(err.contains("Nothing has been signed"), "{err}");
        // The remedy has to be the one that works. Re-simulating produces this
        // same verdict forever; splitting the batch is the way out.
        assert!(err.contains("Split it"), "{err}");
    }

    /// `block_gas_limit` rides on a header that can fall back to a raw exec
    /// RPC. If an unverified scalar could veto a signature, any endpoint the
    /// wallet fell back to could refuse every batch it ever signs by reporting
    /// one small `gasLimit`. Everywhere else here an unverified read softens a
    /// verdict rather than hardening one.
    #[tokio::test]
    async fn an_unverified_block_limit_cannot_veto_a_signature() {
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let mock = CallMock::new();
        mock.set_block_gas_limit(21_000);
        mock.set_block_verified(false);
        let network: Arc<dyn BalanceFetcher> = Arc::new(mock);
        assert!(
            preflight_before_signing(
                &network,
                Chain::Mainnet,
                addr(0x5A),
                &calls,
                tx_builder::QueueMap::default()
            )
            .await
            .is_ok(),
            "an unverified ceiling is not a basis for refusing to sign",
        );
    }

    /// The other half of the line: a simulator *gap* is not a prediction, and
    /// blocking on one would let an upstream outage stop a legitimate batch.
    #[tokio::test]
    async fn a_simulator_gap_does_not_block_the_signature() {
        // MockFetcher has no state to simulate against at all.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let network: Arc<dyn BalanceFetcher> = Arc::new(MockFetcher::new());
        assert!(
            preflight_before_signing(
                &network,
                Chain::Mainnet,
                addr(0x5A),
                &calls,
                tx_builder::QueueMap::default()
            )
            .await
            .is_ok(),
            "an outage must not be mistaken for a verdict"
        );
    }

    #[tokio::test]
    async fn an_empty_batch_has_nothing_to_preflight() {
        let network: Arc<dyn BalanceFetcher> = Arc::new(MockFetcher::new());
        assert!(
            preflight_before_signing(
                &network,
                Chain::Mainnet,
                addr(0x5A),
                &[],
                tx_builder::QueueMap::default()
            )
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn batch_execute_refuses_before_the_gate_when_nothing_was_pinned() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let req = safe_batch_req(&calls, 1, vec![0]); // `prepared` still None
        let err =
            execute_txbuilder_safe_batch(Arc::new(CallMock::new()), req, Vec::new(), None, None)
                .await
                .unwrap_err();
        assert!(err.contains("not prepared"), "{err}");
    }

    // ── the reviewed==signed gate a batch passes before any owner signs ──

    #[tokio::test]
    async fn batch_rebuild_returns_the_reviewed_hash_when_the_nonce_still_matches() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 7);
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 7);
        let (_, _, local) = rebuild_pinned_safe_tx(
            &mock,
            PinnedSafeTx {
                trust: &req.trust,
                version: &req.version,
                safe: req.safe,
                chain: req.chain,
                input: req.input.clone(),
                nonce: 7,
                hash,
                queue_ahead: false,
            },
        )
        .await
        .expect("live nonce still matches the pin");
        assert_eq!(local, hash, "owners sign exactly the reviewed hash");
    }

    #[tokio::test]
    async fn batch_rebuild_refuses_when_the_safe_nonce_moved_since_review() {
        // A co-signer executed something else between review and confirm. The
        // pinned hash can no longer execute, so the ceremony must abort *before*
        // owners are prompted — not after every device has signed.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 0);
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 1);
        let err = rebuild_pinned_safe_tx(
            &mock,
            PinnedSafeTx {
                trust: &req.trust,
                version: &req.version,
                safe: req.safe,
                chain: req.chain,
                input: req.input.clone(),
                nonce: 0,
                hash,
                queue_ahead: false,
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("nonce advanced"), "{err}");
    }

    #[tokio::test]
    async fn batch_rebuild_refuses_a_hash_the_review_never_showed() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let req = safe_batch_req(&calls, 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 0);
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 0);
        let err = rebuild_pinned_safe_tx(
            &mock,
            PinnedSafeTx {
                trust: &req.trust,
                version: &req.version,
                safe: req.safe,
                chain: req.chain,
                input: req.input.clone(),
                nonce: 0,
                hash: B256::repeat_byte(0xAB),
                queue_ahead: false,
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("refusing to sign"), "{err}");
    }

    #[test]
    fn eoa_review_copy_distinguishes_single_call_batch_and_custom_network() {
        let one = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let two = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let mainnet = crate::chain::NetworkId::Builtin(Chain::Mainnet);

        let (title, _, note, can_execute) = txbuilder_review_copy(
            &tx_builder::BatchSignRequest::Eoa(eoa_batch_req(mainnet, one.clone())),
            &Default::default(),
        );
        assert_eq!(title, "Call #1", "a lone call keeps its own title");
        assert!(note.unwrap().contains("A single transaction"));
        assert!(can_execute, "an EOA always signs for itself");

        let (title, _, note, _) = txbuilder_review_copy(
            &tx_builder::BatchSignRequest::Eoa(eoa_batch_req(mainnet, two)),
            &Default::default(),
        );
        assert_eq!(title, "Batch · 2 calls");
        assert!(note.unwrap().contains("EIP-7702"));

        let (_, subtitle, note, _) = txbuilder_review_copy(
            &tx_builder::BatchSignRequest::Eoa(eoa_batch_req(
                crate::chain::NetworkId::Custom(1337),
                one,
            )),
            &Default::default(),
        );
        let note = note.unwrap();
        assert!(note.contains("unverified custom network"), "{note}");
        assert!(subtitle.unwrap().contains("on "));
    }

    #[test]
    fn review_copy_discloses_folded_in_flash_approval_revokes() {
        use crate::txbuilder::flash_approval::allowance_verdict;
        let spender = addr(0x5D);
        let calls = vec![
            queued(1, addr(0xC1), 0, approve_data(spender, 5_000)),
            queued(2, addr(0xC1), 0, approve_data(spender, 0)), // the revoke
        ];
        let req = tx_builder::BatchSignRequest::Safe(safe_batch_req(&calls, 1, vec![0]));

        // No allowance touched at all → nothing to disclose.
        let plain = txbuilder_review_copy(&req, &Default::default()).2.unwrap();
        assert!(!plain.contains("flash approval"), "{plain}");

        // Granted then reset in the same batch → the guarantee is earned.
        let one = txbuilder_review_copy(&req, &allowance_verdict(&calls))
            .2
            .unwrap();
        assert!(one.contains("Resets 1 approval to 0"), "{one}");
        assert!(
            one.contains("every allowance this batch grants is reset"),
            "{one}"
        );
    }

    /// The regression: the disclosure used to be driven by a *count* of
    /// zero-approvals, so a batch holding a live MAX approval alongside an
    /// unrelated hand-composed revoke printed the flash-approval guarantee.
    #[test]
    fn review_copy_refuses_the_guarantee_while_an_allowance_stands() {
        use crate::txbuilder::flash_approval::allowance_verdict;
        let attacker = addr(0x5D);
        let calls = vec![
            // The dangerous one, never reset.
            queued(1, addr(0xC1), 0, approve_data(attacker, u64::MAX)),
            // An unrelated revoke on a different token — the old count saw 1.
            queued(2, addr(0xC2), 0, approve_data(addr(0x77), 0)),
        ];
        let req = tx_builder::BatchSignRequest::Safe(safe_batch_req(&calls, 1, vec![0]));
        let note = txbuilder_review_copy(&req, &allowance_verdict(&calls))
            .2
            .unwrap();
        assert!(
            note.contains("1 approval is still standing"),
            "the survivor must be named: {note}"
        );
        assert!(
            !note.contains("every allowance this batch grants is reset"),
            "the guarantee must not be claimed over a standing MAX approval: {note}"
        );
    }

    // ── overlay: pin on prepare, refuse to sign without it ───────────

    /// A screen sitting on an open, still-preparing Builder review.
    fn screen_with_txbuilder_review(
        req: tx_builder::SafeBatchRequest,
        can_execute: bool,
    ) -> WalletScreen {
        screen_with_txbuilder_preflight(req, can_execute, PASSED_CLEAN)
    }

    fn screen_with_txbuilder_preflight(
        req: tx_builder::SafeBatchRequest,
        can_execute: bool,
        preflight: tx_builder::Preflight,
    ) -> WalletScreen {
        let mut s = screen_for(addr(0xAA), new_cache());
        s.sign_review = Some(sign_review::SignReview::pending(
            "Batch".into(),
            None,
            Vec::new(),
            None,
            1,
            sign_review::SignAction::TxBuilder {
                req: tx_builder::BatchSignRequest::Safe(req),
                can_execute,
                preflight,
            },
        ));
        s
    }

    /// `addOwnerWithThreshold(address,uint256)` calldata — the governance call
    /// a hostile bundle hides in the middle of a plausible batch.
    fn add_owner_data(new_owner: Address, threshold: u64) -> Vec<u8> {
        let mut d =
            alloy::primitives::keccak256(b"addOwnerWithThreshold(address,uint256)")[..4].to_vec();
        d.extend_from_slice(B256::left_padding_from(new_owner.as_slice()).as_slice());
        d.extend_from_slice(&U256::from(threshold).to_be_bytes::<32>());
        d
    }

    #[tokio::test]
    async fn a_sub_call_that_reconfigures_the_safe_is_flagged_by_name() {
        // The attack: import "claim + stake", and call three hands the multisig
        // to someone else. It is a well-formed call to a real address, it
        // simulates clean, and it used to render as an ordinary leg under a
        // banner reassuring the reader that MultiSendCallOnly "can only make
        // plain calls" — which is true, and beside the point, because a plain
        // call from the Safe to the Safe is exactly what `authorized` wants.
        let safe = addr(0x5A);
        let attacker = addr(0xBAD_u32 as u8);
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01, 0x02, 0x03, 0x04]),
            queued(2, safe, 0, add_owner_data(attacker, 1)),
        ];
        let blob = crate::txbuilder::multisend::encode_multisend_calldata(
            &crate::txbuilder::multisend::encode_packed(&calls),
        );
        let mock = CallMock::new();
        let legs = decode_batch_sub_legs(
            &mock,
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            safe,
            Some(crate::txbuilder::multisend::MULTISEND_CALL_ONLY_1_4_1),
            &blob,
            &std::collections::HashMap::new(),
        )
        .await
        .expect("the batch decodes");

        assert_eq!(legs.len(), 2);
        assert!(
            legs[0].self_admin.is_none(),
            "an ordinary call is not flagged"
        );
        let w = legs[1]
            .self_admin
            .as_deref()
            .expect("the governance call is flagged");
        assert!(w.contains("reconfigures the Safe"), "{w}");
        assert!(w.contains("adds an owner"), "it names the effect: {w}");
    }

    #[tokio::test]
    async fn a_zero_target_in_a_1_5_0_batch_is_flagged_as_a_call_to_the_safe() {
        // MultiSendCallOnly 1.5.0 sends a sub-call addressed to `0x0` to
        // `address(this)`, the Safe. Hiding `addOwnerWithThreshold` behind a
        // zero target must not get it past the warning a Safe-addressed call gets.
        use crate::txbuilder::multisend;
        let safe = addr(0x5A);
        let attacker = addr(0xBAD_u32 as u8);
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01, 0x02, 0x03, 0x04]),
            queued(2, Address::ZERO, 0, add_owner_data(attacker, 1)),
        ];
        let blob = multisend::encode_multisend_calldata(&multisend::encode_packed(&calls));
        let mock = CallMock::new();
        let legs = decode_batch_sub_legs(
            &mock,
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            safe,
            Some(multisend::MULTISEND_CALL_ONLY_1_5_0),
            &blob,
            &std::collections::HashMap::new(),
        )
        .await
        .expect("the batch decodes");

        assert!(legs[0].self_admin.is_none());
        assert_eq!(legs[1].to, safe, "the leg names where the call really goes");
        let w = legs[1]
            .self_admin
            .as_deref()
            .expect("the governance call is flagged");
        assert!(w.contains("adds an owner"), "it names the effect: {w}");
        assert!(w.contains("zero address"), "and says why it isn't 0x0: {w}");

        // Through 1.4.1 the same bytes call the zero address, and nothing runs as the Safe.
        let legs = decode_batch_sub_legs(
            &mock,
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            safe,
            Some(multisend::MULTISEND_CALL_ONLY_1_4_1),
            &blob,
            &std::collections::HashMap::new(),
        )
        .await
        .expect("the batch decodes");
        assert_eq!(legs[1].to, Address::ZERO);
        assert!(legs[1].self_admin.is_none());
    }

    #[tokio::test]
    async fn an_unrecognised_call_to_the_safe_is_flagged_harder_not_softer() {
        // Not knowing what a call to your own multisig does is a worse position
        // to sign from, not a better one.
        let safe = addr(0x5A);
        let calls = vec![queued(1, safe, 0, vec![0xDE, 0xAD, 0xBE, 0xEF])];
        let blob = crate::txbuilder::multisend::encode_multisend_calldata(
            &crate::txbuilder::multisend::encode_packed(&calls),
        );
        let mock = CallMock::new();
        let legs = decode_batch_sub_legs(
            &mock,
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            safe,
            Some(crate::txbuilder::multisend::MULTISEND_CALL_ONLY_1_4_1),
            &blob,
            &std::collections::HashMap::new(),
        )
        .await
        .expect("decodes");
        let w = legs[0].self_admin.as_deref().expect("flagged");
        assert!(w.contains("does not recognise"), "{w}");
    }

    #[tokio::test]
    async fn an_ordinary_batch_raises_nothing() {
        // The warning has to stay rare to stay readable.
        let safe = addr(0x5A);
        let calls = vec![
            queued(1, addr(0xC1), 0, approve_data(addr(0xC2), 100)),
            queued(2, addr(0xC2), 0, vec![0x01, 0x02, 0x03, 0x04]),
        ];
        let blob = crate::txbuilder::multisend::encode_multisend_calldata(
            &crate::txbuilder::multisend::encode_packed(&calls),
        );
        let mock = CallMock::new();
        let legs = decode_batch_sub_legs(
            &mock,
            crate::chain::NetworkId::Builtin(Chain::Mainnet),
            safe,
            Some(crate::txbuilder::multisend::MULTISEND_CALL_ONLY_1_4_1),
            &blob,
            &std::collections::HashMap::new(),
        )
        .await
        .expect("decodes");
        assert!(legs.iter().all(|l| l.self_admin.is_none()));
    }

    #[test]
    fn an_unread_safe_queue_blocks_proposing_but_not_executing() {
        // `Some(vec![])` is "the queue is empty"; `None` is "I never found
        // out". They used to be the same value, so a Transaction Service that
        // was slow or down produced exactly the pin an empty queue does — and
        // proposing filed a silent competitor for a co-signer's nonce.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        req.prepared = Some((0, B256::ZERO));
        req.queued_nonces = None;
        let mut s = screen_with_txbuilder_preflight(req, true, PASSED_CLEAN);
        s.apps
            .txbuilder_pane()
            .set_templates(crate::txbuilder::templates::Loaded::default());

        // Propose (the secondary action) is refused with a reason.
        let _ = s.dispatch_txbuilder(false);
        let r = s.sign_review.as_ref().expect("overlay stays up");
        assert!(r.signing_since.is_none(), "nothing was dispatched");
        let e = r.error.as_deref().expect("and it says why");
        assert!(e.contains("pending queue"), "{e}");

        // Execute is untouched: it takes the live nonce and fails loudly at
        // the broadcast rather than quietly months later.
        s.sign_review.as_mut().unwrap().error = None;
        let _ = s.dispatch_txbuilder(true);
        assert!(
            s.sign_review
                .as_ref()
                .is_some_and(|r| r.signing_since.is_some()),
            "an unread queue must not block executing",
        );
    }

    #[test]
    fn a_known_empty_safe_queue_still_proposes() {
        // The other half of the distinction: an actually-empty queue is a
        // positive finding and must not be caught by the new gate.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        req.prepared = Some((0, B256::ZERO));
        req.queued_nonces = Some(Vec::new());
        let mut s = screen_with_txbuilder_preflight(req, true, PASSED_CLEAN);
        s.apps
            .txbuilder_pane()
            .set_templates(crate::txbuilder::templates::Loaded::default());
        let _ = s.dispatch_txbuilder(false);
        assert!(
            s.sign_review
                .as_ref()
                .is_some_and(|r| r.signing_since.is_some()),
            "a known-empty queue proposes as it always did",
        );
    }

    #[test]
    fn dispatching_a_builder_eoa_send_marks_the_wallet_signing_busy() {
        // The signer is parked into the broadcast task for the whole sign +
        // broadcast window, so `is_signing_busy` has to read true across it:
        // that is the gate `begin_add_account` uses to refuse tearing the
        // dashboard down, and without it `into_signer()` hands back the
        // `ViewOnly` placeholder and the real signer is stranded in the task's
        // handoff. The Send path is carried by `Modal::Send::mark_busy`; the
        // Builder has no host modal — `sign_review` is a separate overlay
        // field, not a `Modal` variant — so `order_op_in_flight` is the only
        // thing that can carry it, and a hand-rolled `mem::replace` didn't.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s = screen_for(addr(0xAA), new_cache());
        s.sign_review = Some(sign_review::SignReview::pending(
            "Batch".into(),
            None,
            Vec::new(),
            None,
            1,
            sign_review::SignAction::TxBuilder {
                req: tx_builder::BatchSignRequest::Eoa(eoa_batch_req(
                    crate::chain::NetworkId::Builtin(Chain::Mainnet),
                    calls,
                )),
                can_execute: true,
                preflight: PASSED_CLEAN,
            },
        ));
        assert!(!s.is_signing_busy(), "nothing is in flight yet");

        let _ = s.dispatch_txbuilder(true);

        assert!(
            s.order_op_in_flight,
            "parking the signer must raise the in-flight flag",
        );
        assert!(
            s.is_signing_busy(),
            "and the busy gate must see it — leaving the dashboard now would strand the signer",
        );

        // The shared `Message::Signed` tail is what lets go again, however the
        // send resolved — a rejected signature has to clear it too, or the
        // wallet stays wedged as busy for the rest of the session.
        s.update(Message::Signed {
            tag: SignTag::TxBuilderEoa,
            signer: None,
            result: Err("user rejected".into()),
        });
        assert!(
            !s.is_signing_busy(),
            "and it clears when the send resolves, including a rejection",
        );
    }

    #[tokio::test]
    async fn the_7702_authorization_pins_the_nonce_the_broadcast_will_use() {
        // Prepare read the *verified head* while `send_eoa_batch` reads the
        // *pending* nonce, so an account with one transaction in the mempool
        // got a reviewed digest over a nonce the send would never use — and
        // the send's reviewed==signed check, correctly, refused to proceed.
        // Fail-closed, and unusable: the first delegation couldn't be sent at
        // all until the mempool drained.
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let req = || {
            tx_builder::BatchSignRequest::Eoa(eoa_batch_req(
                crate::chain::NetworkId::Builtin(Chain::Mainnet),
                calls.clone(),
            ))
        };
        let mock = CallMock::new();
        mock.set_code(
            eip7702::EF_SIMPLE_7702_ACCOUNT,
            Bytes::from(vec![0x60u8]),
            true,
        );

        let auth_nonce_of = |steps: &[sign_review::SignStep]| {
            steps.iter().find_map(|s| match s {
                sign_review::SignStep::Delegation(d) => Some(d.auth_nonce),
                _ => None,
            })
        };

        // The mock's verified head is 0, so the fallback pins 1 — unchanged.
        let latest_only = prepared_steps(&mock, req()).await.unwrap();
        assert_eq!(
            auth_nonce_of(&latest_only),
            Some(Some(1)),
            "fallback: verified head + 1, as before",
        );

        // With one transaction in the mempool the broadcast consumes 6, so the
        // authorization has to commit to 7 — and the digest must follow it.
        let with_pending = prepared_steps_pending(&mock, req(), 6).await.unwrap();
        assert_eq!(
            auth_nonce_of(&with_pending),
            Some(Some(7)),
            "the pending nonce wins — it is what the broadcast consumes",
        );
        let [sign_review::SignStep::Delegation(d), _] = with_pending.as_slice() else {
            panic!("expected a delegation card then the batch leg");
        };
        assert_eq!(
            d.auth_digest,
            Some(eip7702::build_authorization(Chain::Mainnet.chain_id(), 7).signature_hash()),
            "the reviewed digest is over the nonce that will be signed",
        );
    }

    /// A status-0 receipt, a guard rejection and a GS013 all broadcast exactly
    /// as cleanly as a win. Reporting success off the hash destroyed the batch
    /// for all four, with no record and nothing to retry from.
    #[test]
    fn a_reverted_batch_keeps_the_overlay_and_the_queue() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s =
            screen_with_txbuilder_preflight(safe_batch_req(&calls, 1, vec![0]), true, PASSED_CLEAN);
        s.apps
            .txbuilder_pane()
            .set_templates(crate::txbuilder::templates::Loaded::default());

        let hash = B256::repeat_byte(0x7A);
        s.update(Message::TxBuilderMined {
            hash,
            fate: tx_builder::BatchFate::Reverted,
        });

        let r = s.sign_review.as_ref().expect("the overlay must stay up");
        let e = r.error.as_deref().expect("with the reason on it");
        assert!(e.contains("reverted on chain"), "{e}");
        assert!(e.contains("still in the composer"), "{e}");
        assert!(r.signing_since.is_none(), "and out of its waiting state");
    }

    /// A batch whose receipt never arrives is the double-spend shape: the
    /// transaction is live in the mempool, and the overlay used to hand back a
    /// working Confirm button under the words "not confirmed in time".
    #[test]
    fn an_unconfirmed_batch_can_never_be_confirmed_again() {
        // `prepared` is what makes this review dispatchable — without it the
        // Safe arm bails before touching any state and the test would pass
        // whether or not the latch exists. The control half below pins that.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let ready = || {
            let mut req = safe_batch_req(&calls, 1, vec![0]);
            req.prepared = Some((0, B256::ZERO));
            let mut s = screen_with_txbuilder_preflight(req, true, PASSED_CLEAN);
            s.apps
                .txbuilder_pane()
                .set_templates(crate::txbuilder::templates::Loaded::default());
            s
        };

        // Control: this setup really does dispatch.
        let mut unlatched = ready();
        let _ = unlatched.update(Message::SignReview(sign_review::Message::Confirm));
        assert!(
            unlatched
                .sign_review
                .as_ref()
                .is_some_and(|r| r.signing_since.is_some()),
            "control: an un-latched review dispatches on Confirm",
        );

        // The real case. The latch is set at broadcast, not at receipt — the
        // receipt handler is exactly the thing that may never run.
        let mut s = ready();
        let hash = B256::repeat_byte(0x7A);
        s.sign_review.as_mut().unwrap().broadcast = Some(hash);
        s.update(Message::TxBuilderMined {
            hash,
            fate: tx_builder::BatchFate::Unknown {
                reason: "transaction not confirmed in time".into(),
            },
        });

        let r = s.sign_review.as_ref().expect("the overlay stays up");
        assert_eq!(r.broadcast, Some(hash), "the hash is not dropped");
        assert!(r.signing_since.is_none(), "out of the waiting state");
        let e = r.error.as_deref().expect("with the reason");
        assert!(e.contains("may still be pending"), "{e}");
        assert!(e.contains("twice"), "the risk is named: {e}");

        // And Confirm is dead in the state machine, not merely in the view.
        let _ = s.update(Message::SignReview(sign_review::Message::Confirm));
        assert!(
            s.sign_review
                .as_ref()
                .is_some_and(|r| r.signing_since.is_none()),
            "a latched review must not re-enter its signing phase",
        );
    }

    #[test]
    fn an_unconfirmed_batch_keeps_its_hash_on_the_pane_after_the_overlay_closes() {
        // Dismissing the overlay used to be the end of the hash — and the hash
        // is the only way to find out whether rebuilding the batch would run
        // it twice.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s =
            screen_with_txbuilder_preflight(safe_batch_req(&calls, 1, vec![0]), true, PASSED_CLEAN);
        s.apps
            .txbuilder_pane()
            .set_templates(crate::txbuilder::templates::Loaded::default());
        let hash = B256::repeat_byte(0x7A);
        s.update(Message::TxBuilderMined {
            hash,
            fate: tx_builder::BatchFate::Unknown {
                reason: "no RPC is configured to read the receipt".into(),
            },
        });
        assert_eq!(
            s.apps.txbuilder_pane().settled_state(),
            Some(tx_builder::Settled::Unconfirmed { hash }),
        );
    }

    #[test]
    fn a_reverted_batch_records_a_verdict_not_an_unknown() {
        // A revert is settled: the nonce is spent and this transaction can
        // never execute. That is a different instruction to the user than "it
        // might still land", so it must not be flattened into one.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s =
            screen_with_txbuilder_preflight(safe_batch_req(&calls, 1, vec![0]), true, PASSED_CLEAN);
        s.apps
            .txbuilder_pane()
            .set_templates(crate::txbuilder::templates::Loaded::default());
        let hash = B256::repeat_byte(0x7A);
        s.update(Message::TxBuilderMined {
            hash,
            fate: tx_builder::BatchFate::Reverted,
        });
        assert_eq!(
            s.apps.txbuilder_pane().settled_state(),
            Some(tx_builder::Settled::Reverted { hash }),
        );
        assert!(
            !s.sign_review
                .as_ref()
                .unwrap()
                .error
                .as_deref()
                .unwrap()
                .contains("twice"),
            "a settled revert must not carry the double-execution warning",
        );
    }

    #[test]
    fn a_mined_batch_closes_the_overlay_and_records_the_hash() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s =
            screen_with_txbuilder_preflight(safe_batch_req(&calls, 1, vec![0]), true, PASSED_CLEAN);
        s.update(Message::TxBuilderMined {
            hash: B256::repeat_byte(0x7A),
            fate: tx_builder::BatchFate::Mined,
        });
        assert!(s.sign_review.is_none(), "a mined batch is done");
    }

    fn safe_exec_step(nonce: u64, hash: B256) -> sign_review::SignStep {
        sign_review::SignStep::SafeExec(sign_review::SafeExecReview {
            safe: addr(0x5A),
            nonce,
            threshold: 1,
            owner_count: 3,
            safe_tx_hash: hash,
            onchain_nonce: nonce,
            eip712: crate::sign::digest::Eip712Digests::from_parts(B256::ZERO, B256::ZERO),
            inner: Box::new(sign_review::ReviewLeg {
                title: "MultiSend · 1 call".into(),
                to: addr(0x40),
                value: U256::ZERO,
                net: crate::chain::NetworkId::Builtin(Chain::Mainnet),
                calldata: Bytes::new(),
                decoded: Box::new(crate::decode::clear_sign::DecodeResult::Empty),
                sub_legs: Vec::new(),
                self_admin: None,
            }),
            operation: 1,
            guard: None,
            preflight: None,
            executor: None,
        })
    }

    #[test]
    fn txbuilder_prepared_pins_the_displayed_nonce_and_hash() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s = screen_with_txbuilder_review(safe_batch_req(&calls, 1, vec![0]), true);
        let hash = B256::repeat_byte(0xAB);

        s.update(Message::SignReviewPrepared {
            seq: 1,
            steps: Ok(vec![safe_exec_step(11, hash)]),
        });

        let review = s.sign_review.as_ref().expect("overlay stays open");
        assert!(!review.legs_loading, "the steps are ready to review");
        let sign_review::SignAction::TxBuilder {
            req: tx_builder::BatchSignRequest::Safe(sreq),
            ..
        } = &review.action
        else {
            panic!("expected a Safe TxBuilder action");
        };
        assert_eq!(
            sreq.prepared,
            Some((11, hash)),
            "the owners sign exactly the artifact the overlay displayed",
        );
    }

    /// The Builder's Safe review names the account that would send `execTransaction` and pay
    /// its gas — the wallet's first Local account, the Builder's unchanged choice — before
    /// Confirm, and names none when the batch can only be proposed.
    #[test]
    fn txbuilder_safe_review_names_its_executor() {
        let key = crate::wallet::SecretKeyBytes::new([0x7e; 32]);
        let payer = crate::wallet::signer_from_bytes(&key.to_b256()).expect("test key");
        let payer_addr = payer.address();
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        for can_execute in [true, false] {
            let mut s = WalletScreen::new(
                KaoSigner::Local(payer.clone()),
                vec![
                    crate::wallet::AccountDescriptor::Local {
                        name: Some("Spending".into()),
                        key_bytes: key.clone(),
                    },
                    crate::wallet::view_only_account(addr(0xAA)),
                ],
                Vec::new(),
                0,
                Arc::new(MockFetcher::new()),
                new_cache(),
                Arc::new(RwLock::new(ContactsBook::new())),
                None,
            );
            s.sign_review = Some(sign_review::SignReview::pending(
                "Batch".into(),
                None,
                Vec::new(),
                None,
                1,
                sign_review::SignAction::TxBuilder {
                    req: tx_builder::BatchSignRequest::Safe(safe_batch_req(&calls, 1, vec![1])),
                    can_execute,
                    preflight: PASSED_CLEAN,
                },
            ));
            s.update(Message::SignReviewPrepared {
                seq: 1,
                steps: Ok(vec![safe_exec_step(11, B256::repeat_byte(0xAB))]),
            });
            let review = s.sign_review.as_ref().expect("overlay stays open");
            let named = review.steps.iter().find_map(|st| match st {
                sign_review::SignStep::SafeExec(x) => Some(x.executor.clone()),
                _ => None,
            });
            match named {
                Some(Some(e)) if can_execute => {
                    assert_eq!((e.label.as_str(), e.address), ("Spending", payer_addr));
                }
                Some(None) if !can_execute => {}
                other => panic!("can_execute {can_execute}: {other:?}"),
            }
            // The waiting card names the same account.
            if can_execute {
                match s.plan_safe_batch_dispatch(&safe_batch_req(&calls, 1, vec![1]), true) {
                    Ok(SafeBatchPlan::Execute {
                        kind: sign_review::SigningKind::SafeExecute { gas_payer, .. },
                        ..
                    }) => assert_eq!(gas_payer.map(|p| p.address), Some(payer_addr)),
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    /// The EOA mirror of the pin above. The delegation decision used to be
    /// made twice — once at prepare (Helios-verified) and again in the send
    /// task (raw RPC) — with nothing comparing the answers, so the review's
    /// "no new authorization is signed" and the send's behaviour could differ.
    #[test]
    fn txbuilder_prepared_pins_the_reviewed_delegation_decision() {
        use crate::txbuilder::eip7702;
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 0, vec![0x02]),
        ];
        let mut s = screen_for(addr(0xAA), new_cache());
        s.sign_review = Some(sign_review::SignReview::pending(
            "Batch".into(),
            None,
            Vec::new(),
            None,
            1,
            sign_review::SignAction::TxBuilder {
                req: tx_builder::BatchSignRequest::Eoa(eoa_batch_req(
                    crate::chain::NetworkId::Builtin(Chain::Mainnet),
                    calls,
                )),
                can_execute: true,
                preflight: PASSED_CLEAN,
            },
        ));

        s.update(Message::SignReviewPrepared {
            seq: 1,
            steps: Ok(vec![sign_review::SignStep::Delegation(
                sign_review::DelegationReview {
                    delegate: eip7702::EF_SIMPLE_7702_ACCOUNT,
                    delegate_label: "EF".into(),
                    authority: addr(0xE0),
                    chain_id: 1,
                    net: crate::chain::NetworkId::Builtin(Chain::Mainnet),
                    already_active: true,
                    // `already_active` *means* the incumbent is the delegate;
                    // the two are one fact, so the fixture states it once.
                    incumbent: Some(eip7702::EF_SIMPLE_7702_ACCOUNT),
                    auth_nonce: None,
                    auth_digest: None,
                },
            )]),
        });

        let sign_review::SignAction::TxBuilder {
            req: tx_builder::BatchSignRequest::Eoa(ereq),
            ..
        } = &s.sign_review.as_ref().expect("overlay stays open").action
        else {
            panic!("expected an EOA TxBuilder action");
        };
        assert_eq!(
            ereq.prepared,
            Some(tx_builder::PreparedDelegation {
                delegate: eip7702::EF_SIMPLE_7702_ACCOUNT,
                incumbent: Some(eip7702::EF_SIMPLE_7702_ACCOUNT),
                already_active: true,
                auth_nonce: None,
            }),
            "the send must act on the decision the user was shown, not re-derive it",
        );
    }

    #[test]
    fn txbuilder_prepared_labels_read_as_routine_on_a_clean_preflight() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s = screen_with_txbuilder_review(safe_batch_req(&calls, 1, vec![0]), true);
        s.update(Message::SignReviewPrepared {
            seq: 1,
            steps: Ok(vec![safe_exec_step(11, B256::repeat_byte(0xAB))]),
        });
        let review = s.sign_review.as_ref().unwrap();
        assert_eq!(review.confirm_label.as_deref(), Some("Sign & execute now"));
        assert_eq!(
            review.secondary_label.as_deref(),
            Some("Propose to co-signers")
        );
    }

    #[test]
    fn txbuilder_prepared_labels_soften_on_a_failing_preflight() {
        // The batch reverted in preflight. Both actions still work — the
        // simulation is advisory — but neither may read like a routine
        // confirmation.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s = screen_with_txbuilder_preflight(
            safe_batch_req(&calls, 1, vec![0]),
            true,
            tx_builder::Preflight::Fails {
                at: "call #1".to_string(),
                reason: "reverted".into(),
            },
        );
        s.update(Message::SignReviewPrepared {
            seq: 1,
            steps: Ok(vec![safe_exec_step(11, B256::repeat_byte(0xAB))]),
        });
        let review = s.sign_review.as_ref().unwrap();
        assert_eq!(review.confirm_label.as_deref(), Some("Execute anyway ⚠"));
        assert_eq!(review.secondary_label.as_deref(), Some("Propose anyway ⚠"));
        assert!(!review.confirm_disabled, "advisory, not a block");
    }

    #[test]
    fn txbuilder_prepared_propose_label_softens_on_an_unsimulated_batch() {
        // Below the threshold, so propose is the primary action — and it
        // softens on a missing preflight the same way execute does.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s = screen_with_txbuilder_preflight(
            safe_batch_req(&calls, 2, vec![0]),
            false,
            tx_builder::Preflight::Missing,
        );
        s.update(Message::SignReviewPrepared {
            seq: 1,
            steps: Ok(vec![safe_exec_step(11, B256::repeat_byte(0xAB))]),
        });
        let review = s.sign_review.as_ref().unwrap();
        assert_eq!(review.confirm_label.as_deref(), Some("Propose anyway ⚠"));
    }

    #[test]
    fn txbuilder_prepare_failure_keeps_the_overlay_with_the_error() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s = screen_with_txbuilder_review(safe_batch_req(&calls, 1, vec![0]), true);

        s.update(Message::SignReviewPrepared {
            seq: 1,
            steps: Err("MultiSend contract 0x40…40 is not deployed on Ethereum".into()),
        });

        let review = s
            .sign_review
            .as_ref()
            .expect("the overlay stays up so the user can read the failure");
        assert!(review.error.as_deref().unwrap().contains("not deployed"));
        assert!(review.confirm_disabled, "a failed prepare can't be signed");
        assert!(!review.legs_loading);
    }

    // ── staleness tags survive a dashboard rebuild ───────────────────

    #[test]
    fn a_prepare_from_a_rebuilt_away_dashboard_cannot_land_on_the_new_review() {
        // An account switch rebuilds the dashboard, but a prepare the old
        // screen spawned still routes to the new one. Each screen used to
        // number its reviews from 0, so both screens' first review was seq 1
        // and the old prepare's steps were appended to the unrelated review
        // now open.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut old = screen_with_key();
        let _ = old.open_txbuilder_review(
            calls.clone(),
            tx_builder::QueueMap::default(),
            PASSED_CLEAN,
            None,
            Vec::new(),
        );
        let stale = old.sign_review.as_ref().expect("old overlay").seq;

        let mut new = screen_with_key();
        let _ = new.open_txbuilder_review(
            calls,
            tx_builder::QueueMap::default(),
            PASSED_CLEAN,
            None,
            Vec::new(),
        );
        new.update(Message::SignReviewPrepared {
            seq: stale,
            steps: Ok(vec![safe_exec_step(11, B256::repeat_byte(0xAB))]),
        });

        let review = new.sign_review.as_ref().expect("overlay stays open");
        assert!(
            review.steps.is_empty(),
            "the old screen's steps were appended"
        );
        assert!(review.legs_loading, "still waiting on its own prepare");
    }

    #[test]
    fn a_clipboard_clear_from_a_rebuilt_away_dashboard_spares_the_new_copy() {
        // Same shape for the auto-clear: the old screen's timer matched the new
        // screen's first copy and wiped it early, under a chip still counting.
        let mut old = screen_for(addr(0xAA), new_cache());
        let _ = old.arm_clipboard_clear("0xold".into());
        let stale = old.clipboard_clear.as_ref().expect("armed").generation;

        let mut new = screen_for(addr(0xBB), new_cache());
        let _ = new.arm_clipboard_clear("0xnew".into());
        new.update(Message::ClipboardClearProbe {
            generation: stale,
            actual: Some("0xnew".into()),
        });

        assert!(
            new.clipboard_clear.is_some(),
            "the new copy's clear is still pending",
        );
    }

    #[test]
    fn txbuilder_confirm_refuses_to_sign_an_unpinned_batch() {
        // Prepare never landed → no `(nonce, safeTxHash)` pin → confirming must
        // not start a ceremony over an unreviewed artifact.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut s = screen_with_txbuilder_review(safe_batch_req(&calls, 1, vec![0]), true);
        let _ = s.confirm_sign_review();
        let review = s.sign_review.as_ref().expect("overlay stays open");
        assert!(
            review.signing_since.is_none(),
            "no signature is requested without a reviewed hash",
        );
    }

    #[test]
    fn txbuilder_confirm_refuses_when_no_signable_owner_is_linked() {
        // The pin is in place, but the signable indices dangle (owners were
        // unlinked while the review was open) — surface it on the overlay
        // instead of dispatching a ceremony that can't reach the threshold.
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![9]); // index 9: no such account
        req.prepared = Some((3, B256::repeat_byte(0xCD)));
        let mut s = screen_with_txbuilder_review(req, true);
        let _ = s.confirm_sign_review();
        let review = s.sign_review.as_ref().expect("overlay stays open");
        assert!(review.signing_since.is_none());
        assert!(
            review
                .error
                .as_deref()
                .unwrap()
                .contains("Not enough signable owners"),
        );
    }

    // ── WalletConnect: behaviour-preserving extractions ─────────────────────

    /// A WalletConnect-shaped Safe request: one `Operation::Call` to `to`, not
    /// a MultiSend delegatecall. Everything else as [`safe_batch_req`].
    fn safe_call_req(
        to: Address,
        value: u64,
        data: Vec<u8>,
        threshold: u32,
        signable: Vec<u32>,
    ) -> tx_builder::SafeBatchRequest {
        tx_builder::SafeBatchRequest {
            input: crate::safe::tx::SafeTxInput {
                to,
                value: U256::from(value),
                data: Bytes::from(data),
                operation: crate::safe::tx::Operation::Call,
            },
            queue_map: tx_builder::QueueMap {
                prepends: 0,
                queued: 1,
            },
            call_count: 1,
            ..safe_batch_req(&[queued(1, to, value, vec![0x01])], threshold, signable)
        }
    }

    #[test]
    fn strict_signable_indices_excludes_non_owners() {
        let local_owner = local_with_key(0x31);
        let local_owner_addr = crate::wallet::account_address(&local_owner).unwrap();
        let accounts = vec![
            local_owner,
            // Linked, but the owners removed it.
            local_with_key(0x32),
            ledger_acct(addr(0x33)),
            // An owner, but a watch-only key can't sign.
            view_only_account(addr(0x34)),
        ];
        let mut d = safe_desc(1, addr(0x5A));
        d.owners = vec![
            local_owner_addr.into(),
            addr(0x33).into(),
            addr(0x34).into(),
        ];
        // 9 dangles: no such account.
        d.linked_signer_indices = vec![0, 1, 2, 3, 9];
        assert_eq!(strict_signable_indices(&d, &accounts), vec![0, 2]);
        d.linked_signer_indices = Vec::new();
        assert!(strict_signable_indices(&d, &accounts).is_empty());
    }

    /// The Safe arm of the Builder request now goes through
    /// `active_safe_batch_request` — same fields as before, for any input.
    #[test]
    fn active_safe_batch_request_matches_the_builder_request() {
        let owner = local_with_key(0x35);
        let owner_addr = crate::wallet::account_address(&owner).unwrap();
        let mut safe = safe_desc(1, addr(0x5A));
        safe.owners = vec![owner_addr.into()];
        safe.threshold = 1;
        safe.linked_signer_indices = vec![0, 1];
        let mut s = WalletScreen::new(
            KaoSigner::ViewOnly(owner_addr),
            vec![owner, local_with_key(0x36)],
            vec![safe],
            0,
            Arc::new(MockFetcher::new()),
            new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        );
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        assert!(
            s.active_safe_batch_request(
                safe_call_req(addr(0xC1), 0, vec![0x01], 1, vec![0]).input,
                1,
                tx_builder::QueueMap::default(),
            )
            .is_err(),
            "no Safe is active yet",
        );
        s.active_safe = Some(0);
        s.safe_pending = vec![pending_tx(7)];
        let tx_builder::BatchSignRequest::Safe(b) = s
            .build_txbuilder_request(
                &calls,
                tx_builder::QueueMap {
                    prepends: 0,
                    queued: 1,
                },
            )
            .unwrap()
        else {
            panic!("a Safe request in Safe mode");
        };
        assert_eq!(b.safe, addr(0x5A));
        assert_eq!(b.chain, Chain::Mainnet);
        assert_eq!(b.threshold, 1);
        assert_eq!(b.owner_count, 1);
        assert_eq!(b.signable_indices, vec![0], "account 1 isn't an owner");
        assert_eq!(b.call_count, 1);
        let expected = multisend::build_multisend_input(&calls, "1.4.1").unwrap();
        assert_eq!(b.input.operation, crate::safe::tx::Operation::DelegateCall);
        assert_eq!(
            (b.input.to, b.input.value, &b.input.data),
            (expected.to, expected.value, &expected.data)
        );
        assert_eq!(b.queued_nonces, Some(vec![7]));
        assert!(b.prepared.is_none());

        // A single call (WalletConnect) passes straight through.
        let call = safe_call_req(addr(0xC1), 9, vec![0xab], 1, vec![0]).input;
        let w = s
            .active_safe_batch_request(call.clone(), 1, tx_builder::QueueMap::default())
            .unwrap();
        assert_eq!(
            (w.input.to, w.input.value, &w.input.data, w.input.operation),
            (call.to, call.value, &call.data, call.operation)
        );
        assert_eq!(w.signable_indices, b.signable_indices);
        // An unread queue stays unknown — not "empty".
        s.safe_pending_loading = true;
        let w = s
            .active_safe_batch_request(call, 1, tx_builder::QueueMap::default())
            .unwrap();
        assert_eq!(w.queued_nonces, None);
    }

    #[test]
    fn plan_safe_batch_dispatch_matches_previous_strings() {
        // One view-only account at index 0 — the plan only reads indices.
        let s = screen_for(addr(0xAA), new_cache());
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];

        let mut unread = safe_batch_req(&calls, 2, vec![0]);
        unread.queued_nonces = None;
        assert_eq!(
            s.plan_safe_batch_dispatch(&unread, false).unwrap_err(),
            "Kao couldn't read this Safe's pending queue, so it can't tell which nonce is free. \
             Proposing now risks filing a transaction that competes with one a co-signer \
             already queued. Reopen the Safe's queue to refresh it, then try again."
        );
        // Execute doesn't care whether the queue was read.
        assert!(s.plan_safe_batch_dispatch(&unread, true).is_err());
        assert_eq!(
            s.plan_safe_batch_dispatch(&safe_batch_req(&calls, 2, vec![]), false)
                .unwrap_err(),
            "no signable owner linked to this Safe"
        );
        assert_eq!(
            s.plan_safe_batch_dispatch(&safe_batch_req(&calls, 2, vec![0, 9]), true)
                .unwrap_err(),
            "Not enough signable owners linked to this Safe to meet its threshold — propose \
             to co-signers instead."
        );

        let req = safe_batch_req(&calls, 1, vec![0]);
        match s.plan_safe_batch_dispatch(&req, false) {
            Ok(SafeBatchPlan::Propose {
                owner_desc,
                kind: sign_review::SigningKind::SafePropose { owner },
            }) => {
                assert_eq!(
                    crate::wallet::account_address(&owner_desc),
                    Some(addr(0xAA))
                );
                assert_eq!(owner.address, addr(0xAA));
            }
            other => panic!("expected a propose plan, got {other:?}"),
        }
        match s.plan_safe_batch_dispatch(&req, true) {
            Ok(SafeBatchPlan::Execute {
                signer_owners,
                executor_key: None,
                kind:
                    sign_review::SigningKind::SafeExecute {
                        owners,
                        gas_payer: None,
                    },
            }) => {
                assert_eq!(signer_owners.len(), 1);
                assert_eq!(owners.len(), 1);
            }
            other => panic!("expected an execute plan, got {other:?}"),
        }
        // A Local key in the wallet pays the gas.
        let keyed = screen_with_key();
        match keyed.plan_safe_batch_dispatch(&req, true) {
            Ok(SafeBatchPlan::Execute {
                executor_key: Some(_),
                kind:
                    sign_review::SigningKind::SafeExecute {
                        gas_payer: Some(_), ..
                    },
                ..
            }) => {}
            other => panic!("expected a separate gas payer, got {other:?}"),
        }
    }

    #[test]
    fn safe_exec_labels_table() {
        let row = |confirm: &str, secondary: Option<&str>, disabled: bool| {
            (confirm.to_string(), secondary.map(str::to_string), disabled)
        };
        assert_eq!(
            safe_exec_labels(true, false, false),
            row("Sign & execute now", Some("Propose to co-signers"), false)
        );
        assert_eq!(
            safe_exec_labels(true, false, true),
            row("Execute anyway ⚠", Some("Propose anyway ⚠"), false)
        );
        for soften in [false, true] {
            assert_eq!(
                safe_exec_labels(false, true, soften),
                row("No owner key for this Safe", None, true)
            );
        }
        assert_eq!(
            safe_exec_labels(false, false, false),
            row("Propose to co-signers", None, false)
        );
        assert_eq!(
            safe_exec_labels(false, false, true),
            row("Propose anyway ⚠", None, false)
        );
    }

    #[tokio::test]
    async fn build_txbuilder_steps_single_call_safe_is_operation_zero() {
        let data = approve_data(addr(0xBE), 7);
        let req = safe_call_req(addr(0xC1), 3, data.clone(), 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 5);
        assert_eq!(tx.operation, 0);
        // Nothing has code: a plain CALL delegates to no library, so there is
        // no MultiSend deployment to require.
        let mock = CallMock::new();
        plant_safe_nonce(&mock, req.safe, 5);
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Safe(req))
            .await
            .expect("a single call prepares without a MultiSend deployment");
        let [sign_review::SignStep::SafeExec(x)] = steps.as_slice() else {
            panic!("expected one SafeExec step, got {steps:?}");
        };
        assert_eq!(x.operation, 0, "CALL, never DELEGATECALL");
        assert_eq!(x.nonce, 5);
        assert_eq!(x.safe_tx_hash, hash);
        assert_eq!(
            x.inner.title,
            format!("Call to {}", short_address(addr(0xC1)))
        );
        assert_eq!(x.inner.to, addr(0xC1));
        assert_eq!(x.inner.value, U256::from(3));
        assert_eq!(x.inner.calldata, Bytes::from(data));
        assert!(x.inner.sub_legs.is_empty(), "no MultiSend blob to unpack");
        assert!(x.inner.self_admin.is_none());
        let rows = sign_review::erc8213_rows(&steps[0]);
        assert!(
            rows.iter()
                .any(|(l, _)| l == "Calldata Digest (inner call)"),
            "{rows:?}"
        );

        // A call to the Safe itself is the multisig reconfiguring itself.
        let req = safe_call_req(addr(0x5A), 0, add_owner_data(addr(0xEE), 1), 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 5);
        let mock = CallMock::new();
        plant_safe_nonce(&mock, req.safe, 5);
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        let steps = prepared_steps(&mock, tx_builder::BatchSignRequest::Safe(req))
            .await
            .unwrap();
        let [sign_review::SignStep::SafeExec(x)] = steps.as_slice() else {
            panic!("expected one SafeExec step");
        };
        assert!(x.inner.self_admin.is_some(), "a self-call is flagged");
    }

    #[tokio::test]
    async fn execute_single_call_preflights_the_call() {
        // The calls a single-call request dry-runs are the call itself…
        let req = safe_call_req(addr(0xC1), 2, vec![0x01, 0x02], 1, vec![0]);
        let inner = safe_batch_inner_calls(&req).unwrap();
        assert_eq!(inner.len(), 1);
        assert_eq!(
            (inner[0].to, inner[0].value, inner[0].data.clone()),
            (addr(0xC1), U256::from(2), Bytes::from(vec![0x01, 0x02]))
        );
        // …while a MultiSend batch still unpacks its blob.
        let calls = vec![
            queued(1, addr(0xC1), 0, vec![0x01]),
            queued(2, addr(0xC2), 5, vec![0x02]),
        ];
        let unpacked = safe_batch_inner_calls(&safe_batch_req(&calls, 1, vec![0])).unwrap();
        assert_eq!(
            unpacked
                .iter()
                .map(|c| (c.to, c.value, c.data.clone()))
                .collect::<Vec<_>>(),
            calls
                .iter()
                .map(|c| (c.to, c.value, c.data.clone()))
                .collect::<Vec<_>>()
        );

        // End to end: a call that reverts now stops before any owner is
        // prompted. (A MultiSend decode of this calldata would fail instead.)
        let mut req = safe_call_req(addr(0xC1), 0, vec![0x01], 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 4);
        req.prepared = Some((4, hash));
        let owner = local_with_key(0x41);
        let owner_addr = crate::wallet::account_address(&owner).unwrap();
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 4);
        plant_safe_owner_set(&mock, req.safe, &[owner_addr], 1);
        // `PUSH1 0x00 PUSH1 0x00 REVERT`.
        mock.set_code(
            addr(0xC1),
            Bytes::from(vec![0x60, 0x00, 0x60, 0x00, 0xfd]),
            true,
        );
        let err = execute_txbuilder_safe_batch(Arc::new(mock), req, vec![owner], None, None)
            .await
            .unwrap_err();
        assert!(
            err.contains("reverts against the chain as it stands"),
            "{err}"
        );
    }

    /// A one-shot loopback stand-in for the Safe Transaction Service: accepts
    /// one request, answers `status`, and hands back the raw request text.
    async fn one_shot_service(status: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let served = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).into_owned();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text[..end]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if buf.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            sock.write_all(
                format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        });
        (base, served)
    }

    #[tokio::test]
    async fn propose_txbuilder_returns_pinned_hash() {
        let owner = local_with_key(0x42);
        let owner_addr = crate::wallet::account_address(&owner).unwrap();
        let mut req = safe_call_req(addr(0xC1), 0, vec![0x01], 1, vec![0]);
        let (tx, hash) = expected_batch_tx(&req, 4);
        req.prepared = Some((4, hash));
        let (base, served) = one_shot_service("201 Created").await;
        req.service_base = base;
        let mock = CallMock::new();
        plant_safe_agreement(&mock, req.safe, &tx, hash);
        plant_safe_nonce(&mock, req.safe, 4);
        plant_safe_owner_set(&mock, req.safe, &[owner_addr], 1);
        let got = propose_txbuilder_safe_batch(Arc::new(mock), owner, req, "Kao:test-origin", None)
            .await
            .expect("proposed");
        assert_eq!(got, hash, "filed under the reviewed safeTxHash");
        let request = served.await.unwrap();
        assert!(request.contains(&format!("{hash:#x}")), "{request}");
        assert!(
            request.contains(r#""origin":"Kao:test-origin""#),
            "the caller's constant origin is what co-signers see: {request}"
        );
        assert!(request.contains(r#""operation":0"#), "{request}");
    }

    /// The liveness hook stops a proposal both before the owner is prompted and
    /// — signature in hand — before anything is filed.
    #[tokio::test]
    async fn propose_txbuilder_files_nothing_once_no_longer_wanted() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for allow_first in [false, true] {
            let owner = local_with_key(0x43);
            let owner_addr = crate::wallet::account_address(&owner).unwrap();
            let mut req = safe_call_req(addr(0xC1), 0, vec![0x01], 1, vec![0]);
            let (tx, hash) = expected_batch_tx(&req, 4);
            req.prepared = Some((4, hash));
            // Nothing listens here: reaching the service would be a connection
            // error, not the refusal.
            req.service_base = "http://127.0.0.1:1".into();
            let mock = CallMock::new();
            plant_safe_agreement(&mock, req.safe, &tx, hash);
            plant_safe_nonce(&mock, req.safe, 4);
            plant_safe_owner_set(&mock, req.safe, &[owner_addr], 1);
            let calls = Arc::new(AtomicUsize::new(0));
            let seen = calls.clone();
            let hook: crate::sign::broadcast::BeforeSend = Arc::new(move || {
                if allow_first && seen.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(())
                } else {
                    Err(crate::sign::broadcast::STILL_WANTED_REFUSAL.to_string())
                }
            });
            let err = propose_txbuilder_safe_batch(Arc::new(mock), owner, req, "Kao", Some(hook))
                .await
                .unwrap_err();
            assert_eq!(err, crate::sign::broadcast::STILL_WANTED_REFUSAL);
        }
    }

    #[test]
    fn activate_safe_enters_safe_mode_in_place() {
        let mut s = screen_with_safes(addr(1), vec![safe_descriptor(0x55, 1)]);
        let _ = s.activate_safe(7);
        assert!(s.active_safe.is_none(), "out of range changes nothing");
        s.rename_draft = Some(RenameDraft {
            target: RenameTarget::Account(0),
            text: "x".into(),
        });
        let _ = s.activate_safe(0);
        assert_eq!(s.active_safe, Some(0));
        assert_eq!(s.display_address(), Address::from([0x55; 20]));
        assert!(s.rename_draft.is_none(), "a rename of the EOA is abandoned");
        assert!(!s.history_loaded);
    }

    #[test]
    fn outcome_leaves_dashboard_only_for_rebuilds() {
        assert!(Outcome::Switch(1).leaves_dashboard());
        assert!(Outcome::Add.leaves_dashboard());
        assert!(Outcome::NeedsHardwareReconnect { open_send: false }.leaves_dashboard());
        assert!(!Outcome::Notice("hi".into()).leaves_dashboard());
        assert!(!Outcome::RenameActive(None).leaves_dashboard());
        assert_eq!(Outcome::Notice("secret".into()).name(), "Notice");
    }

    /// Confirm is inert inside a WalletConnect review's arming window — at the
    /// coordinator, not just in the view — and what the backdrop sends for a
    /// WalletConnect review never closes it. No runtime is installed, so a
    /// Confirm that got through would land in dispatch's "WalletConnect is
    /// off" branch and leave an error on the review; the armed control at the
    /// end shows that error does appear once the gate opens.
    #[test]
    fn confirm_sign_review_ignored_before_arming_delay() {
        let mut s = screen_for(addr(0xAA), new_cache());
        let mut review = sign_review::SignReview::pending(
            "Sign message".into(),
            None,
            Vec::new(),
            None,
            1,
            sign_review::SignAction::WalletConnect {
                key: crate::walletconnect::WcKey {
                    topic: crate::walletconnect::Topic::new("ab".repeat(32)),
                    id: 1,
                },
                plan: sign_review::WcSignPlan::Personal {
                    from: addr(0xAA),
                    message: Bytes::from_static(b"hi"),
                    pin: B256::ZERO,
                },
            },
        );
        review.legs_loading = false;
        review.armed_at = Some(Instant::now());
        s.sign_review = Some(review);
        let _ = s.update(Message::SignReview(sign_review::Message::Confirm));
        let review = s.sign_review.as_ref().expect("still open");
        assert!(
            review.signing_since.is_none() && review.error.is_none() && !review.confirm_disabled,
            "Confirm never reached dispatch"
        );
        assert!(!s.order_op_in_flight);
        // A backdrop click sends what the view wires it to; for a WalletConnect
        // review that never closes (and so never refuses) it.
        let backdrop = sign_review::backdrop_message(s.sign_review.as_ref().expect("open"));
        let _ = s.update(Message::SignReview(backdrop));
        assert!(s.sign_review.is_some(), "the backdrop never rejects a dapp");
        // Control: armed, the same Confirm reaches dispatch.
        if let Some(r) = s.sign_review.as_mut() {
            r.armed_at = Instant::now().checked_sub(sign_review::ARMING_DELAY * 2);
        }
        let _ = s.update(Message::SignReview(sign_review::Message::Confirm));
        assert!(
            s.sign_review.as_ref().is_some_and(|r| r.error.is_some()),
            "armed, Confirm reaches dispatch, which finds WalletConnect off"
        );
    }

    /// The Secondary action ("Propose to co-signers") obeys the same arming
    /// window as Confirm. Only WalletConnect ever arms a review; a Builder
    /// review stands in here because its Secondary is live today.
    #[test]
    fn secondary_ignored_before_arming_delay() {
        let calls = vec![queued(1, addr(0xC1), 0, vec![0x01])];
        let mut req = safe_batch_req(&calls, 1, vec![0]);
        req.prepared = Some((3, B256::repeat_byte(0xCD)));
        let mut s = screen_with_txbuilder_review(req, true);
        s.sign_review.as_mut().unwrap().armed_at = Some(Instant::now());
        let _ = s.update(Message::SignReview(sign_review::Message::Secondary));
        assert!(
            s.sign_review.as_ref().unwrap().signing_since.is_none(),
            "nothing dispatched while arming"
        );
        s.sign_review.as_mut().unwrap().armed_at =
            Instant::now().checked_sub(sign_review::ARMING_DELAY * 2);
        let _ = s.update(Message::SignReview(sign_review::Message::Secondary));
        assert!(
            matches!(
                s.sign_review.as_ref().unwrap().signing_progress,
                Some(sign_review::SigningKind::SafePropose { .. })
            ),
            "armed: the propose ceremony starts"
        );
    }

    // ── Settings → Signed messages / Connection history ─────────────────

    fn history_texts(screen: &WalletScreen) -> Vec<String> {
        let t = KaoTheme::for_kind(ThemeKind::Void);
        match &screen.settings_pane {
            SettingsPane::SignedMessages(p) => test_support::texts(p.view(t)),
            SettingsPane::Connections(p) => test_support::texts(p.view(t)),
            other => panic!("not a history pane: {}", other.name()),
        }
    }

    fn signed(host: &str, delivery: crate::vault::Delivery) -> crate::vault::NewSigned {
        crate::vault::NewSigned {
            at: 100,
            origin: crate::vault::SignOrigin::WalletConnect {
                topic: "t".into(),
                request_id: 1,
                session_ordinal: 1,
                dapp: crate::vault::DappRecord {
                    name: "App".into(),
                    host: Some(host.into()),
                    ..Default::default()
                },
            },
            payload: crate::vault::SignedPayload::Message {
                bytes: b"hello".to_vec(),
            },
            signature: Bytes::from(vec![0x11; 65]),
            delivery,
            ..Default::default()
        }
    }

    /// Settings → Signed messages reads the vault (records the unlock loaded included), follows
    /// it while open, copies a delivered signature through the auto-clearing clipboard, and its
    /// confirmed Clear empties the vault.
    #[test]
    fn signed_messages_pane_reads_and_clears_the_vault() {
        let vault = crate::vault::Vault::with_store_path(std::path::PathBuf::from(
            "/nonexistent/kao-dashboard-test.redb",
        ));
        let loaded = crate::vault::SignedRecord {
            id: 4,
            delivery: crate::vault::Delivery::Delivered,
            origin: crate::vault::SignOrigin::WalletConnect {
                topic: "t".into(),
                request_id: 9,
                session_ordinal: 1,
                dapp: crate::vault::DappRecord {
                    name: "Loaded".into(),
                    host: Some("loaded.example".into()),
                    ..Default::default()
                },
            },
            ..Default::default()
        };
        vault.unlock(
            None,
            crate::wallet::KeyStatus::Ok,
            crate::wallet::SealedLoad {
                signed: crate::wallet::SealedRows {
                    rows: vec![(
                        4,
                        zeroize::Zeroizing::new(serde_json::to_vec(&loaded).unwrap()),
                    )],
                    dropped: 0,
                },
                ..Default::default()
            },
        );
        let mut screen = screen_with_accounts(0, Vec::new());
        let _ = screen.set_wc_slot(crate::walletconnect::runtime::WcSlot::with_vault(
            vault.clone(),
        ));
        let _ = screen.update(Message::OpenSignedMessagesSettings);
        assert_eq!(screen.settings_pane.name(), "SignedMessages");
        let texts = history_texts(&screen);
        assert!(texts.iter().any(|s| s == "loaded.example"), "{texts:?}");

        // Recorded while the pane is open: it shows after the next dispatch.
        vault
            .session()
            .message_signed(signed("new.example", crate::vault::Delivery::Delivered));
        let _ = screen.update(Message::Tick);
        let texts = history_texts(&screen);
        let new = texts.iter().position(|s| s == "new.example").unwrap();
        let old = texts.iter().position(|s| s == "loaded.example").unwrap();
        assert!(new < old, "newest first: {texts:?}");

        let id = vault.signed()[0].id;
        let _ = screen.update(Message::SignedMessagesSettings(
            signed_messages_settings::Message::Toggle(id),
        ));
        let (copy, _) = screen.update(Message::SignedMessagesSettings(
            signed_messages_settings::Message::CopySignature(id),
        ));
        assert!(
            copy.units() > 0,
            "copied through the auto-clearing clipboard"
        );

        let _ = screen.update(Message::SignedMessagesSettings(
            signed_messages_settings::Message::AskClear,
        ));
        let _ = screen.update(Message::SignedMessagesSettings(
            signed_messages_settings::Message::ConfirmClear,
        ));
        assert!(vault.signed().is_empty(), "cleared in the vault");
        let texts = history_texts(&screen);
        assert!(
            texts.iter().any(|s| s == "Nothing signed yet."),
            "{texts:?}"
        );

        let _ = screen.update(Message::SignedMessagesSettings(
            signed_messages_settings::Message::Back,
        ));
        assert_eq!(screen.settings_pane.name(), "Root");
    }

    /// Settings → Connection history: from the vault, Clear keeps the open ones.
    #[test]
    fn connection_history_pane_clears_ended_ones_only() {
        let vault = crate::vault::Vault::with_store_path(std::path::PathBuf::from(
            "/nonexistent/kao-dashboard-test.redb",
        ));
        vault.unlock(
            None,
            crate::wallet::KeyStatus::Ok,
            crate::wallet::SealedLoad::default(),
        );
        let session = vault.session();
        let open = |topic: &str, host: &str| {
            session.connection_opened(crate::vault::NewConnection {
                topic: topic.into(),
                dapp: crate::vault::DappRecord {
                    host: Some(host.into()),
                    ..Default::default()
                },
                ..Default::default()
            })
        };
        open("a", "a.example");
        session.connection_ended("a", 50, crate::vault::EndReason::YouDisconnected);
        let mut screen = screen_with_accounts(0, Vec::new());
        let _ = screen.set_wc_slot(crate::walletconnect::runtime::WcSlot::with_vault(
            vault.clone(),
        ));
        // Opened during the session: the unlock's first dashboard (above) ends any record still
        // open without saved state behind it — it ended while Kao was closed.
        open("b", "b.example");
        let _ = screen.update(Message::OpenConnectionHistorySettings);
        assert_eq!(screen.settings_pane.name(), "Connections");
        let texts = history_texts(&screen);
        assert!(texts.iter().any(|s| s == "a.example") && texts.iter().any(|s| s == "b.example"));
        let _ = screen.update(Message::ConnectionHistorySettings(
            connection_history_settings::Message::AskClear,
        ));
        let _ = screen.update(Message::ConnectionHistorySettings(
            connection_history_settings::Message::ConfirmClear,
        ));
        let left = vault.connections();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].topic, "b");
        let texts = history_texts(&screen);
        assert!(!texts.iter().any(|s| s == "a.example"), "{texts:?}");
    }

    // ── CoW signatures in Settings → Signed messages ─────────────────────

    /// An unlocked, keyless vault (records stay in memory).
    fn cow_vault() -> crate::vault::Vault {
        let v = crate::vault::Vault::with_store_path(std::path::PathBuf::from(
            "/nonexistent/kao-cow-history-dashboard-test.redb",
        ));
        v.unlock(
            None,
            crate::wallet::KeyStatus::Ok,
            crate::wallet::SealedLoad::default(),
        );
        v
    }

    fn cow_local(seed: u8) -> KaoSigner {
        KaoSigner::Local(crate::wallet::signer_from_bytes(&B256::repeat_byte(seed)).unwrap())
    }

    const COW_SAFE: Address = Address::repeat_byte(0x5a);

    fn cow_history_for(
        vault: &crate::vault::Vault,
        account: crate::vault::AccountRef,
    ) -> CowHistory {
        CowHistory::new(vault.session(), account)
    }

    fn cow_test_order(receiver: Address) -> cow::order::Order {
        cow::order::build_sell_order(
            addr(0xE1),
            addr(0xE2),
            receiver,
            U256::from(10).pow(U256::from(18)),
            U256::from(2_500_000_000u64),
            1_900_000_000,
            50,
            cow::market_app_data(50).1,
        )
    }

    fn cow_tokens() -> cow::history::OrderTokens {
        cow::history::OrderTokens {
            sell_symbol: "WETH".into(),
            sell_decimals: 18,
            buy_symbol: "USDC".into(),
            buy_decimals: 6,
        }
    }

    /// The review's order panel for `order` — only `eip712` feeds the fingerprints.
    fn cow_order_review(order: &cow::order::Order, chain: Chain) -> sign_review::OrderReview {
        sign_review::OrderReview {
            chain,
            sell_amount: String::new(),
            sell_symbol: String::new(),
            buy_amount: String::new(),
            buy_symbol: String::new(),
            min_received: String::new(),
            receiver: order.receiver,
            valid_to: order.validTo,
            slippage_bps: 50,
            settlement: cow::SETTLEMENT,
            native: false,
            eip712: crate::sign::digest::Eip712Digests::of(order, &cow::order::cow_domain(chain)),
        }
    }

    fn rows_of(rec: &crate::vault::SignedRecord) -> Vec<(String, B256)> {
        rec.digests
            .iter()
            .map(|d| (d.label.clone(), d.hash))
            .collect()
    }

    /// `isValidSignature(data_hash, blob)` on `COW_SAFE` answers the EIP-1271 magic.
    fn cow_plant_valid(mock: &crate::net::CallMock, data_hash: B256, blob: &Bytes) {
        use alloy::sol_types::{SolCall, SolValue};
        mock.set_call(
            COW_SAFE,
            Bytes::from(
                cow::safe_sig::isValidSignatureCall {
                    _dataHash: data_hash,
                    _signature: blob.clone(),
                }
                .abi_encode(),
            ),
            Bytes::from(alloy::primitives::FixedBytes::<4>([0x16, 0x26, 0xba, 0x7e]).abi_encode()),
            true,
        );
    }

    fn cow_safe_account() -> crate::vault::AccountRef {
        crate::vault::AccountRef::Safe {
            address: COW_SAFE,
            chain_id: Chain::Base.chain_id(),
            label: "Treasury".into(),
        }
    }

    /// EOA order: recorded `Sending` the moment it is signed (before the POST), with the review's
    /// fingerprints; settled by the orderbook's answer; the signature recorded is the one posted.
    #[tokio::test]
    async fn an_eoa_order_signature_is_recorded_then_settled_by_the_post() {
        let vault = cow_vault();
        let signer = cow_local(0x31);
        let me = signer.address();
        let h = cow_history_for(
            &vault,
            crate::vault::AccountRef::Eoa {
                address: me,
                label: "Account 1".into(),
            },
        );
        let order = cow_test_order(me);
        let posted = Arc::new(std::sync::Mutex::new(None));
        let (v, seen) = (vault.clone(), posted.clone());
        let uid = cow_sign_submit_order(
            &signer,
            &order,
            Chain::Base,
            Some(&h),
            &cow_tokens(),
            move |sig| async move {
                let rec = &v.signed()[0];
                assert_eq!(
                    rec.delivery,
                    crate::vault::Delivery::Sending,
                    "recorded before the POST"
                );
                *seen.lock().unwrap() = Some(Bytes::copy_from_slice(&sig.as_bytes()));
                Ok("0xuid".to_string())
            },
        )
        .await;
        assert_eq!(uid.as_deref(), Ok("0xuid"));
        let rec = vault.signed().remove(0);
        assert_eq!(rec.delivery, crate::vault::Delivery::Delivered);
        assert_eq!(rec.signature, posted.lock().unwrap().clone());
        assert_eq!(rec.kind, crate::vault::SignedKind::TypedData);
        assert!(
            matches!(&rec.origin, crate::vault::SignOrigin::CowOrder { order: o } if o.sell_symbol == "WETH")
        );
        assert_eq!(
            rows_of(&rec),
            sign_review::erc8213_rows(&sign_review::SignStep::Typed(cow_order_review(
                &order,
                Chain::Base
            ))),
            "the fingerprints the review showed, in its order and under its labels"
        );
        // The signature is the account's over the order digest.
        let digest = cow::order::order_digest(&order, &cow::order::cow_domain(Chain::Base));
        let sig =
            alloy::primitives::Signature::try_from(&rec.signature.as_ref().unwrap()[..]).unwrap();
        assert_eq!(sig.recover_address_from_prehash(&digest).unwrap(), me);

        // Refused by the orderbook: not delivered.
        let refused = cow_sign_submit_order(
            &signer,
            &order,
            Chain::Base,
            Some(&h),
            &cow_tokens(),
            |_| async { Err("400 Bad Request".to_string()) },
        )
        .await;
        assert!(refused.is_err());
        assert_eq!(
            vault.signed()[0].delivery,
            crate::vault::Delivery::NotDelivered
        );
        assert_eq!(vault.signed().len(), 2);
        // No vault handed over: nothing recorded, the POST still runs.
        let without = cow_sign_submit_order(
            &signer,
            &order,
            Chain::Base,
            None,
            &cow_tokens(),
            |_| async { Ok("0xuid".to_string()) },
        )
        .await;
        assert_eq!(without.as_deref(), Ok("0xuid"));
        assert_eq!(vault.signed().len(), 2);
    }

    /// Safe order: the owners' EIP-1271 blob is recorded (a SafeMessage with the review's
    /// fingerprints), checked against the live Safe, then posted and settled; a blob the Safe
    /// rejects never reaches the orderbook and is settled not delivered.
    #[tokio::test]
    async fn a_safe_order_signature_is_recorded_checked_then_settled() {
        let vault = cow_vault();
        let owners = vec![cow_local(0x41)];
        let h = cow_history_for(&vault, cow_safe_account());
        let order = cow_test_order(COW_SAFE);
        let digest = cow::order::order_digest(&order, &cow::order::cow_domain(Chain::Base));
        let blob = cow::safe_sig::sign_eip1271_digest(
            &owners,
            digest,
            COW_SAFE,
            Chain::Base,
            crate::safe::tx::OwnerSigMode::Auto,
        )
        .await
        .unwrap();
        let mock = crate::net::CallMock::new();
        cow_plant_valid(&mock, digest, &blob);
        let net: Arc<dyn BalanceFetcher> = Arc::new(mock);
        let sent = blob.clone();
        let uid = cow_sign_submit_order_safe(
            &net,
            &owners,
            &order,
            COW_SAFE,
            Chain::Base,
            Some(&h),
            &cow_tokens(),
            move |signature| async move {
                assert_eq!(signature, sent, "the blob checked is the blob posted");
                Ok("0xsafe-uid".to_string())
            },
        )
        .await;
        assert_eq!(uid.as_deref(), Ok("0xsafe-uid"));
        let rec = vault.signed().remove(0);
        assert_eq!(rec.delivery, crate::vault::Delivery::Delivered);
        assert_eq!(rec.signature.as_ref(), Some(&blob));
        assert_eq!(rec.kind, crate::vault::SignedKind::SafeMessage);
        assert_eq!(rec.account, cow_safe_account());
        let review = sign_review::SafeMessageReview {
            order: cow_order_review(&order, Chain::Base),
            safe: COW_SAFE,
            threshold: 1,
            owner_count: 1,
            order_digest: digest,
            message_hash: cow::safe_sig::safe_message_hash(digest, COW_SAFE, Chain::Base),
            eip712: cow::safe_sig::safe_message_digests(digest, COW_SAFE, Chain::Base),
        };
        assert_eq!(
            rows_of(&rec),
            sign_review::erc8213_rows(&sign_review::SignStep::SafeMessage(review))
        );

        // The Safe doesn't answer the magic: refused before any POST, not delivered.
        let silent: Arc<dyn BalanceFetcher> = Arc::new(crate::net::CallMock::new());
        let refused = cow_sign_submit_order_safe(
            &silent,
            &owners,
            &order,
            COW_SAFE,
            Chain::Base,
            Some(&h),
            &cow_tokens(),
            |_| async { panic!("a rejected EIP-1271 blob must not be posted") },
        )
        .await;
        assert!(refused.is_err());
        let rec = vault.signed().remove(0);
        assert_eq!(rec.delivery, crate::vault::Delivery::NotDelivered);
    }

    fn cow_tracked(uid: &str) -> crate::vault::CowOrderRecord {
        crate::vault::CowOrderRecord {
            uid: uid.to_string(),
            sell_symbol: "WETH".into(),
            sell_decimals: 18,
            sell_amount: U256::from(10).pow(U256::from(18)),
            buy_symbol: "USDC".into(),
            buy_decimals: 6,
            buy_amount: U256::from(2_400_000_000u64),
            ..Default::default()
        }
    }

    /// EOA cancellation: recorded before the DELETE, with the order it cancels; settled by the
    /// orderbook's answer; the signature recorded is the one sent.
    #[tokio::test]
    async fn an_eoa_cancellation_is_recorded_then_settled_by_the_delete() {
        let vault = cow_vault();
        let signer = cow_local(0x51);
        let h = cow_history_for(
            &vault,
            crate::vault::AccountRef::Eoa {
                address: signer.address(),
                label: "Account 1".into(),
            },
        );
        let uid = format!("0x{}", "cd".repeat(56));
        let sent = Arc::new(std::sync::Mutex::new(String::new()));
        let (v, seen) = (vault.clone(), sent.clone());
        let ok = cow_cancel(
            &signer,
            Chain::Mainnet,
            &uid,
            Some(&h),
            cow_tracked("stale"),
            move |body| async move {
                assert_eq!(v.signed()[0].delivery, crate::vault::Delivery::Sending);
                assert_eq!(body.signing_scheme, "eip712");
                *seen.lock().unwrap() = body.signature;
                Ok(())
            },
        )
        .await;
        assert!(ok.is_ok());
        let rec = vault.signed().remove(0);
        assert_eq!(rec.delivery, crate::vault::Delivery::Delivered);
        assert_eq!(
            rec.signature.as_ref().map(alloy::hex::encode_prefixed),
            Some(sent.lock().unwrap().clone())
        );
        assert_eq!(rec.kind, crate::vault::SignedKind::TypedData);
        assert_eq!(rec.primary_type.as_deref(), Some("OrderCancellations"));
        assert_eq!(
            rec.origin,
            crate::vault::SignOrigin::CowCancel {
                order: cow_tracked(&uid)
            },
            "the order it cancels, under the UID signed"
        );
        let digest = cow::order::cancellations_digest(
            &[parse_order_uid(&uid).unwrap()],
            &cow::order::cow_domain(Chain::Mainnet),
        );
        assert_eq!(rec.digests[0].hash, digest);

        let refused = cow_cancel(
            &signer,
            Chain::Mainnet,
            &uid,
            Some(&h),
            cow_tracked(&uid),
            |_| async { Err("404".to_string()) },
        )
        .await;
        assert!(refused.is_err());
        assert_eq!(
            vault.signed()[0].delivery,
            crate::vault::Delivery::NotDelivered
        );
        // A UID that doesn't parse is refused before anything is signed or recorded.
        assert!(
            cow_cancel(
                &signer,
                Chain::Mainnet,
                "0x12",
                Some(&h),
                cow_tracked(""),
                |_| async { Ok(()) }
            )
            .await
            .is_err()
        );
        assert_eq!(vault.signed().len(), 2);
    }

    /// Safe cancellation: recorded, checked against the live Safe, sent and settled; a blob the
    /// Safe rejects is never sent and is settled not delivered.
    #[tokio::test]
    async fn a_safe_cancellation_is_recorded_checked_then_settled() {
        let vault = cow_vault();
        let owners = vec![cow_local(0x61)];
        let h = cow_history_for(&vault, cow_safe_account());
        let uid = format!("0x{}", "ef".repeat(56));
        let digest = cow::order::cancellations_digest(
            &[parse_order_uid(&uid).unwrap()],
            &cow::order::cow_domain(Chain::Base),
        );
        let blob = cow::safe_sig::sign_eip1271_digest(
            &owners,
            digest,
            COW_SAFE,
            Chain::Base,
            crate::safe::tx::OwnerSigMode::Auto,
        )
        .await
        .unwrap();
        let mock = crate::net::CallMock::new();
        cow_plant_valid(&mock, digest, &blob);
        let net: Arc<dyn BalanceFetcher> = Arc::new(mock);
        let ok = cow_cancel_safe(
            &net,
            &owners,
            COW_SAFE,
            Chain::Base,
            &uid,
            Some(&h),
            cow_tracked(&uid),
            |body| async move {
                assert_eq!(body.signing_scheme, "eip1271");
                Ok(())
            },
        )
        .await;
        assert!(ok.is_ok());
        let rec = vault.signed().remove(0);
        assert_eq!(rec.delivery, crate::vault::Delivery::Delivered);
        assert_eq!(rec.signature.as_ref(), Some(&blob));
        assert_eq!(rec.kind, crate::vault::SignedKind::SafeMessage);
        assert_eq!(
            rows_of(&rec).last().cloned(),
            Some((
                crate::sign::digest::COW_CANCELLATION_DIGEST_LABEL.to_string(),
                digest
            ))
        );
        assert_eq!(
            rec.digests[0].hash,
            cow::safe_sig::safe_message_hash(digest, COW_SAFE, Chain::Base)
        );

        let silent: Arc<dyn BalanceFetcher> = Arc::new(crate::net::CallMock::new());
        let refused = cow_cancel_safe(
            &silent,
            &owners,
            COW_SAFE,
            Chain::Base,
            &uid,
            Some(&h),
            cow_tracked(&uid),
            |_| async { panic!("a rejected EIP-1271 blob must not be sent") },
        )
        .await;
        assert!(refused.is_err());
        assert_eq!(
            vault.signed()[0].delivery,
            crate::vault::Delivery::NotDelivered
        );
    }

    /// The account a CoW record names: the active account, or the active Safe when its owners
    /// sign — as Kao names them; none before the App hands over its vault.
    #[test]
    fn cow_history_names_the_account_or_safe_that_signs() {
        let safe = Address::repeat_byte(0x5b);
        let mut screen = safe_screen(Chain::Base.chain_id(), safe);
        assert!(screen.cow_history(false).is_none(), "no vault yet");
        let vault = cow_vault();
        let _ = screen.set_wc_slot(crate::walletconnect::runtime::WcSlot::with_vault(
            vault.clone(),
        ));
        let h = screen.cow_history(true).expect("a vault");
        let order = cow_test_order(safe);
        h.order_signed(&order, Chain::Base, &cow_tokens(), &[1; 65])
            .settle(&Ok::<(), ()>(()));
        assert_eq!(
            vault.signed()[0].account,
            crate::vault::AccountRef::Safe {
                address: safe,
                chain_id: Chain::Base.chain_id(),
                label: screen.identity_name(),
            }
        );
        let h = screen.cow_history(false).expect("a vault");
        h.cancellation_signed(&[2; 56], Chain::Base, cow_tracked(""), &[2; 65])
            .settle(&Ok::<(), ()>(()));
        assert_eq!(
            vault.signed()[0].account,
            crate::vault::AccountRef::Eoa {
                address: addr(0xAA),
                label: "Account 1".into(),
            },
            "the account behind the Safe, for an order the Safe doesn't own"
        );
    }

    /// Without a WalletConnect slot (tests, or before the App handed one over) the history panes
    /// open, empty.
    #[test]
    fn history_panes_without_a_slot_render_empty() {
        let mut screen = screen_with_accounts(0, Vec::new());
        let _ = screen.update(Message::OpenSignedMessagesSettings);
        assert!(
            history_texts(&screen)
                .iter()
                .any(|s| s == "Nothing signed yet.")
        );
        let _ = screen.update(Message::OpenConnectionHistorySettings);
        assert!(
            history_texts(&screen)
                .iter()
                .any(|s| s == "No connections yet.")
        );
    }

    /// End-to-end coverage for the Send → Save as contact → Contacts flow,
    /// driven through the real widget tree with `iced_test::Simulator`.
    mod iced_send_contact {
        use super::*;
        use iced::widget::Id;
        use iced_test::simulator;
        use std::time::Duration;

        /// The fresh recipient used by these tests.
        const NEW_RECIPIENT: u8 = 0x77;

        /// Apply messages produced by the simulator, mirroring the App's
        /// contact-book write when a save bubbles up.
        fn apply(screen: &mut WalletScreen, messages: Vec<Message>) {
            for message in messages {
                let (_, outcome) = screen.update(message);
                if let Some(Outcome::SaveContacts(contacts)) = outcome {
                    *screen.contacts.write().expect("contacts lock") =
                        ContactsBook::from_vec(contacts);
                }
            }
        }

        /// Open the contacts form from the Send CTA, with the closing Send
        /// animation settled so clicks reach the form underneath it.
        fn open_contact_form_from_send() -> WalletScreen {
            let mut screen = screen_with_key();
            let recipient = addr(NEW_RECIPIENT);

            let _ = screen.update(Message::OpenSend);
            let _ = screen.update(Message::Send(send::Message::SetTo(format!(
                "{recipient:#x}"
            ))));

            // The CTA is wired through the widget, not called directly.
            let clicked = {
                let mut ui = simulator(screen.view());
                ui.click("+ Save as contact")
                    .expect("Save as contact CTA is rendered");
                ui.into_messages().collect::<Vec<_>>()
            };
            assert_eq!(clicked.len(), 1, "CTA should emit one message: {clicked:?}");
            assert!(matches!(
                &clicked[0],
                Message::Send(send::Message::SaveAsContactClicked)
            ));

            // The dashboard turns that message into
            // `Task::done(OpenContactsPaneWith { .. })`. `Simulator` does not
            // run tasks, so dispatch what the task would have.
            let _ = screen.update(Message::OpenContactsPaneWith {
                address: recipient,
                ens: None,
            });

            // Let the closing Send modal finish before clicking the form
            // underneath it, otherwise its overlay can swallow the click.
            std::thread::sleep(Duration::from_millis(250));
            let _ = screen.update(Message::Tick);
            assert!(
                matches!(screen.modal, Modal::None),
                "Send modal should be closed while the contact form is open"
            );

            screen
        }

        /// Fill and save the contact form opened by the Send CTA.
        fn save_contact_from_send() -> WalletScreen {
            let mut screen = open_contact_form_from_send();

            // Click the name input by its stable ID (it is auto-focused in
            // the real app, but the Simulator builds a fresh widget tree),
            // type, then click the Save button.
            let messages = {
                let mut ui = simulator(screen.view());
                ui.click(Id::from("contacts:name"))
                    .expect("contact name input is rendered");
                ui.typewrite("Alice");
                ui.click("Save").expect("contact Save button is rendered");
                ui.into_messages().collect::<Vec<_>>()
            };
            apply(&mut screen, messages);

            screen
        }

        fn assert_send_screen(screen: &WalletScreen) {
            assert_eq!(
                screen.nav,
                Nav::Home,
                "should return to the dashboard/send screen"
            );

            match &screen.modal {
                Modal::Send(pane) => {
                    assert_eq!(pane.test_step(), 0, "should be back on the recipient step");
                    assert_eq!(
                        pane.test_recipient(),
                        Some(addr(NEW_RECIPIENT)),
                        "the recipient address should still be filled"
                    );
                }
                other => panic!("the Send modal should be open; got {}", other.name()),
            }
        }

        #[test]
        fn saving_contact_from_send_adds_the_contact() {
            let screen = save_contact_from_send();
            let book = screen.contacts.read().expect("contacts lock");
            assert_eq!(book.iter().count(), 1);
            assert_eq!(book.iter().next().expect("saved contact").name, "Alice");
        }

        /// After saving the contact Kao returns to the Send screen with the
        /// recipient still filled, not Settings → Contacts.
        #[test]
        fn saving_contact_from_send_returns_to_send_screen() {
            let screen = save_contact_from_send();
            assert_send_screen(&screen);

            // The saved contact is recognized at the recipient step, so the
            // "save as contact" CTA is gone.
            let mut ui = simulator(screen.view());
            assert!(
                ui.find("+ Save as contact").is_err(),
                "the recipient should now resolve to the saved contact"
            );
        }

        /// Backing out of the contact form without saving also restores the
        /// Send screen (and leaves the book untouched).
        #[test]
        fn backing_out_of_contact_form_returns_to_send_screen() {
            let mut screen = open_contact_form_from_send();

            // Back from the edit form returns to the contacts list...
            let messages = {
                let mut ui = simulator(screen.view());
                ui.click("← Back").expect("contact Back button");
                ui.into_messages().collect::<Vec<_>>()
            };
            apply(&mut screen, messages);

            // ...and Back from the list closes the pane.
            let messages = {
                let mut ui = simulator(screen.view());
                ui.click("← Back").expect("contacts list Back button");
                ui.into_messages().collect::<Vec<_>>()
            };
            apply(&mut screen, messages);

            assert_send_screen(&screen);
            assert_eq!(
                screen
                    .contacts
                    .read()
                    .expect("contacts lock")
                    .iter()
                    .count(),
                0,
                "backing out must not save the contact"
            );
        }

        /// Opening Contacts from Settings keeps the ordinary Settings
        /// behaviour: save stays on the contacts list and never reopens Send.
        #[test]
        fn saving_contact_from_settings_does_not_reopen_send() {
            let mut screen = screen_with_key();
            // Reach the pane the way the real UI does: through Settings.
            let _ = screen.update(Message::SelectNav(Nav::Settings));
            let _ = screen.update(Message::OpenContactsSettings);
            assert_eq!(screen.nav, Nav::Settings);

            let messages = {
                let mut ui = simulator(screen.view());
                ui.click("+ Add").expect("contacts Add button");
                ui.into_messages().collect::<Vec<_>>()
            };
            apply(&mut screen, messages);

            let _ = screen.update(Message::Contacts(
                contacts_settings::Message::AddressChanged(format!("{:#x}", addr(0x66))),
            ));

            let messages = {
                let mut ui = simulator(screen.view());
                ui.click(Id::from("contacts:name"))
                    .expect("contact name input is rendered");
                ui.typewrite("Bob");
                ui.click("Save").expect("contact Save button is rendered");
                ui.into_messages().collect::<Vec<_>>()
            };
            apply(&mut screen, messages);

            assert_eq!(screen.nav, Nav::Settings);
            assert!(
                matches!(screen.modal, Modal::None),
                "Settings → Contacts must not open Send"
            );
            assert_eq!(screen.settings_pane.name(), "Contacts");

            let book = screen.contacts.read().expect("contacts lock");
            assert_eq!(book.iter().count(), 1);
            assert_eq!(book.iter().next().expect("saved contact").name, "Bob");
        }
    }

    // ── Coordinator state across nav / modal transitions ───────────────────

    fn escape_key() -> iced::keyboard::Event {
        iced::keyboard::Event::KeyPressed {
            key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
            modified_key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
            physical_key: iced::keyboard::key::Physical::Code(iced::keyboard::key::Code::Escape),
            location: iced::keyboard::Location::Standard,
            modifiers: iced::keyboard::Modifiers::default(),
            text: None,
            repeat: false,
        }
    }

    #[test]
    fn leaving_settings_resets_the_open_category_to_root() {
        let mut s = screen_with_key();
        let _ = s.update(Message::SelectNav(Nav::Settings));
        let _ = s.update(Message::OpenAppearanceSettings);
        assert_eq!(s.settings_pane.name(), "Appearance");

        let _ = s.update(Message::SelectNav(Nav::Home));
        assert_eq!(
            s.settings_pane.name(),
            "Root",
            "leaving Settings must drop the deep pane",
        );

        let _ = s.update(Message::SelectNav(Nav::Settings));
        assert_eq!(
            s.settings_pane.name(),
            "Root",
            "coming back must land on the Settings root, not the abandoned category",
        );
    }

    #[test]
    fn leaving_the_contacts_form_abandons_the_parked_send_draft() {
        let mut s = screen_with_key();
        let recipient = addr(0x77);
        let _ = s.update(Message::OpenSend);
        let _ = s.update(Message::Send(send::Message::SetTo(format!(
            "{recipient:#x}"
        ))));
        let _ = s.update(Message::OpenContactsPaneWith {
            address: recipient,
            ens: None,
        });
        assert_eq!(s.nav, Nav::Settings);
        assert!(s.send_contact_return.is_some(), "Send draft is parked");
        assert!(matches!(s.modal, Modal::None));

        // Another nav tab is a final answer: the parked draft is dropped, so it
        // can't reappear long after the user left the form.
        let _ = s.update(Message::SelectNav(Nav::Home));
        assert!(s.send_contact_return.is_none());
        assert!(matches!(s.modal, Modal::None));

        // Reopening Contacts from Settings is now an ordinary visit; Back must
        // close to the root instead of resurrecting the abandoned Send modal.
        let _ = s.update(Message::SelectNav(Nav::Settings));
        let _ = s.update(Message::OpenContactsSettings);
        assert_eq!(s.settings_pane.name(), "Contacts");
        let (_, outcome) = s.update(Message::Contacts(contacts_settings::Message::Back));
        assert!(outcome.is_none());
        assert_eq!(s.settings_pane.name(), "Root");
        assert_eq!(s.nav, Nav::Settings);
        assert!(
            matches!(s.modal, Modal::None),
            "no stale Send modal may reappear",
        );
    }

    #[test]
    fn escaping_a_send_review_keeps_the_send_draft_open() {
        let mut s = screen_with_key();
        s.portfolio = vec![token("ETH", Chain::Mainnet)];
        s.portfolio[0].balance_raw = U256::from(10u128.pow(18));
        let recipient = addr(0x77);

        let _ = s.update(Message::OpenSend);
        let _ = s.update(Message::Send(send::Message::SetTo(format!(
            "{recipient:#x}"
        ))));
        let _ = s.update(Message::Send(send::Message::SetAmount("0.25".into())));
        let _ = s.update(Message::Send(send::Message::Step(1)));
        let _ = s.update(Message::Send(send::Message::Step(2)));
        assert!(
            s.sign_review
                .as_ref()
                .is_some_and(|r| matches!(r.action, sign_review::SignAction::Send { .. })),
            "Step(2) must open the send review over the draft",
        );

        let _ = s.update(Message::SignReview(sign_review::Message::Key(escape_key())));
        assert!(s.sign_review.is_none(), "Esc cancels the overlay");

        let Modal::Send(p) = &s.modal else {
            panic!("the Send draft underneath the review must stay open");
        };
        assert_eq!(p.test_step(), 1, "the draft stays on the amount step");
        assert_eq!(p.test_recipient(), Some(recipient));
        assert_eq!(p.amount_str(), "0.25");
    }

    #[test]
    fn a_modal_opened_during_a_close_animation_survives_the_stale_tick() {
        let mut s = screen_with_key();
        let _ = s.update(Message::OpenSend);
        assert!(matches!(s.modal, Modal::Send(_)));

        // Start the Send close, then open Receive before it settles. Opening a
        // fresh modal restarts the chrome transition rather than inheriting the
        // old close.
        let _ = s.update(Message::Send(send::Message::Close));
        assert!(
            matches!(s.modal, Modal::Send(_)),
            "a chrome-driven close animates out before the modal slot clears",
        );
        let _ = s.update(Message::OpenReceive);
        assert!(matches!(s.modal, Modal::Receive(_)));

        // The old close's deadline passes; its settling tick must not clear the
        // modal that replaced it.
        std::thread::sleep(Duration::from_millis(300));
        let _ = s.update(Message::Tick);
        assert!(
            matches!(s.modal, Modal::Receive(_)),
            "a stale close-settle tick must not close the replacement modal",
        );
    }
}
