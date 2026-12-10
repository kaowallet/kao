//! Apps pane — surface 2 of the CoW integration. A persistent, non-blocking
//! workspace. It opens on an **app launcher** (a "Swap" card + the live order
//! list); clicking Swap reveals the inline composer. Placed orders keep
//! tracking their status while the user navigates elsewhere.
//!
//! Pane state is the shared [`SwapComposer`] plus which view is showing; the
//! tracked-order list lives on the dashboard coordinator (so it survives leaving
//! this pane) and is threaded into [`AppsPane::view`].
//!
//! The launcher also carries WalletConnect's `wc:` row at the top (the
//! [`WcApp`]'s own component): pasting a dapp's link there and pressing Connect
//! bubbles the pairing up and switches to the WalletConnect pane, so the user
//! watches the connection come up.

use iced::border::Radius;
use iced::keyboard;
use iced::widget::{Space, button, column, container, row, scrollable, text};
use iced::{Alignment, Background, Border, Element, Length, Padding, Subscription};

use alloy::primitives::Address;

use crate::cow::api::QuoteResponse;
use crate::cow::composer::{self, SwapComposer, SwapDraft};
use crate::cow::tracked::{OrderStatus, TrackedOrder};
use crate::portfolio::{LiveToken, format_token_balance};

use super::approvals_app::{self, ApprovalsApp};
use super::bunker_app::{self, BunkerApp};
use super::names_app::{self, NamesApp};
use super::pool_app::{self, PoolApp};
use super::tx_builder::{self, TxBuilderApp};
use super::wc_app::{self, WcApp};
use crate::ui::kao_theme::{KaoTheme, with_alpha};
use crate::ui::kao_widgets::{
    avatar, bold, ghost_button, kao_scrollable_style, mono, mono_bold, screen_subtitle,
    screen_title,
};

// Carries composer messages (with an embedded QuoteResponse); not stored in
// bulk, so the size gap isn't worth boxing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum Message {
    /// Open the Swap app from the launcher.
    OpenSwapApp,
    /// Open the Names app from the launcher.
    OpenNamesApp,
    /// Open the Privacy Pools app from the launcher.
    OpenPrivacyPoolsApp,
    /// Open the Transaction Builder app from the launcher.
    OpenTxBuilderApp,
    /// Open the Approvals app from the launcher.
    OpenApprovalsApp,
    /// Messages for the embedded Approvals app.
    Approvals(approvals_app::Message),
    /// Open the Bunker app from the launcher.
    OpenBunkerApp,
    /// Messages for the embedded Bunker app.
    Bunker(bunker_app::Message),
    /// Messages for the embedded Names app.
    Names(names_app::Message),
    /// Messages for the embedded Privacy Pools app.
    Pool(pool_app::Message),
    /// Messages for the embedded Transaction Builder app.
    TxBuilder(tx_builder::Message),
    /// Return from a sub-app to the launcher.
    BackHome,
    Composer(composer::Message),
    Cancel(String),
    /// Copy an order's CoW Explorer URL to the clipboard.
    CopyExplorerLink(String),
    /// User asked to refresh the tracked orders' status now.
    RefreshOrders,
    /// Raw keyboard event — only subscribed inside the Swap app, where Esc
    /// steps back to the launcher.
    Key(keyboard::Event),
    /// Open the WalletConnect app from the launcher.
    OpenWalletConnectApp,
    /// Messages for the embedded WalletConnect app.
    Wc(wc_app::Message),
}

/// Which Apps view is showing: the launcher, or one of the sub-apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppsView {
    Launcher,
    Swap,
    Names,
    PrivacyPools,
    TxBuilder,
    Approvals,
    Bunker,
    WalletConnect,
}

impl AppsView {
    /// Variant name for the GUI state trace.
    fn name(self) -> &'static str {
        match self {
            AppsView::Launcher => "Launcher",
            AppsView::Swap => "Swap",
            AppsView::Names => "Names",
            AppsView::PrivacyPools => "PrivacyPools",
            AppsView::TxBuilder => "TxBuilder",
            AppsView::Approvals => "Approvals",
            AppsView::Bunker => "Bunker",
            AppsView::WalletConnect => "WalletConnect",
        }
    }
}

// `Request*`-prefixed by design (these are the requests the pane bubbles up);
// one-shot, so the QuoteResponse size gap isn't worth boxing.
#[allow(clippy::large_enum_variant, clippy::enum_variant_names)]
#[derive(Debug, Clone)]
pub enum Outcome {
    RequestQuote(SwapDraft),
    RequestPlace {
        draft: SwapDraft,
        quote: QuoteResponse,
    },
    RequestCancel {
        uid: String,
    },
    /// Copy text to the clipboard (an order's CoW Explorer link). The
    /// coordinator owns the clipboard write + auto-clear, mirroring TxDetails.
    CopyText(String),
    /// Poll the tracked orders' status on demand.
    RefreshOrders,
    /// A request bubbled up from the embedded Names app (verified read or
    /// signed transaction); the coordinator services it and feeds the result
    /// back via [`AppsPane::names_pane`].
    Name(names_app::Outcome),
    /// A request bubbled up from the embedded Privacy Pools app; the coordinator
    /// services it (discover/sync/quote/prove/submit, seed plumbing) and feeds
    /// the result back via [`AppsPane::pool_pane`].
    Pool(pool_app::Outcome),
    /// A request bubbled up from the embedded Transaction Builder app
    /// (resolve a contract, simulate a batch, or open the sign-review for
    /// it); the coordinator services it and feeds results back via
    /// [`AppsPane::txbuilder_pane`].
    TxBuilder(tx_builder::Outcome),
    /// A scan step bubbled up from the embedded Approvals app; the coordinator
    /// services it and feeds the result back via [`AppsPane::approvals_pane`].
    Approvals(approvals_app::Outcome),
    /// A request bubbled up from the embedded Bunker app; the coordinator
    /// services it and feeds the result back via [`AppsPane::bunker_pane`].
    Bunker(bunker_app::Outcome),
    /// A request bubbled up from the embedded WalletConnect app; the
    /// coordinator services it (`handle_wc_outcome`) and mirrors the result
    /// back via [`AppsPane::wc_pane`]. `Close` is handled inside the pane.
    Wc(wc_app::Outcome),
}

impl Outcome {
    /// Variant name for the GUI state trace — never the payload.
    fn name(&self) -> &'static str {
        match self {
            Outcome::Approvals(_) => "Approvals",
            Outcome::Bunker(_) => "Bunker",
            Outcome::RequestQuote(_) => "RequestQuote",
            Outcome::RequestPlace { .. } => "RequestPlace",
            Outcome::RequestCancel { .. } => "RequestCancel",
            Outcome::CopyText(_) => "CopyText",
            Outcome::RefreshOrders => "RefreshOrders",
            Outcome::Name(_) => "Name",
            Outcome::Pool(_) => "Pool",
            Outcome::TxBuilder(_) => "TxBuilder",
            Outcome::Wc(_) => "Wc",
        }
    }
}

#[derive(Debug)]
pub struct AppsPane {
    composer: SwapComposer,
    names: NamesApp,
    pool: PoolApp,
    tx_builder: TxBuilderApp,
    approvals: ApprovalsApp,
    bunker: BunkerApp,
    wc: WcApp,
    view: AppsView,
}

impl AppsPane {
    pub fn new(owner: Address) -> Self {
        // Load the user's saved Transaction-Builder templates once, at build
        // time (a tiny plaintext redb read; tolerant of a missing file).
        let mut tx_builder = TxBuilderApp::new(owner);
        tx_builder.set_templates(crate::txbuilder::templates::load());
        Self {
            composer: SwapComposer::new(),
            names: NamesApp::new(owner),
            pool: PoolApp::new(),
            tx_builder,
            approvals: ApprovalsApp::new(owner),
            bunker: BunkerApp::new(),
            wc: WcApp::new(),
            view: AppsView::Launcher,
        }
    }

    /// Mutable access to the Bunker app so the coordinator can deliver each
    /// answer to it.
    pub fn bunker_pane(&mut self) -> &mut BunkerApp {
        &mut self.bunker
    }

    /// Mutable access to the WalletConnect app so the coordinator can mirror
    /// the runtime's snapshot into it (`wc_mirror`).
    pub fn wc_pane(&mut self) -> &mut WcApp {
        &mut self.wc
    }

    /// Show the WalletConnect app (a pairing started from elsewhere).
    pub fn open_wc(&mut self) {
        self.view = AppsView::WalletConnect;
    }

    /// Whether the WalletConnect app is the one on screen.
    pub fn wc_visible(&self) -> bool {
        self.view == AppsView::WalletConnect
    }

    /// Mutable access to the Approvals app so the coordinator can deliver each
    /// scan step's result.
    pub fn approvals_pane(&mut self) -> &mut ApprovalsApp {
        &mut self.approvals
    }

    /// Refresh the identity the Approvals app reads for. `pinned` is a Safe's
    /// chain; an EOA picks its own.
    pub fn set_approvals_identity(&mut self, owner: Address, pinned: Option<crate::chain::Chain>) {
        self.approvals.set_identity(owner, pinned);
    }

    /// Queue revokes in the Transaction Builder and switch to it, or leave
    /// the refusal on the Approvals screen.
    fn load_revokes(
        &mut self,
        chain: crate::chain::Chain,
        calls: Vec<crate::txbuilder::QueuedCall>,
    ) {
        match self.tx_builder.load_calls(chain, calls) {
            Ok(()) => self.view = AppsView::TxBuilder,
            Err(e) => self.approvals.set_error(e),
        }
    }

    /// Mutable access to the Transaction Builder app so the coordinator can
    /// deliver async results (resolved contract code, batch simulation,
    /// post-execute cleanup).
    pub fn txbuilder_pane(&mut self) -> &mut TxBuilderApp {
        &mut self.tx_builder
    }

    /// Refresh the builder's identity context (the acting address + active
    /// chain + whether a Safe is active + enabled custom networks) before it
    /// processes a message, so batch-cap, known-contract lookup, the network
    /// switcher and the identity chip all see the live identity.
    #[allow(clippy::too_many_arguments)]
    pub fn set_txbuilder_context(
        &mut self,
        identity: alloy::primitives::Address,
        chain: crate::chain::Chain,
        is_safe: bool,
        safe_version: Option<String>,
        eoa_can_batch: bool,
        can_sign: bool,
        custom_networks: Vec<(u64, String)>,
    ) {
        self.tx_builder.set_context(
            identity,
            chain,
            is_safe,
            safe_version,
            eoa_can_batch,
            can_sign,
            custom_networks,
        );
    }

    /// The network the Transaction Builder is composing against — read by the
    /// coordinator to build the EOA request / route resolve + broadcast.
    pub fn txbuilder_selected_net(&self) -> crate::chain::NetworkId {
        self.tx_builder.selected_net()
    }

    /// Mutable access to the Privacy Pools app so the coordinator can deliver
    /// async results (synced state, quotes, proving progress, backup phrase).
    pub fn pool_pane(&mut self) -> &mut PoolApp {
        &mut self.pool
    }

    /// Mutable access to the Names app so the coordinator can deliver async
    /// results (`on_scan` / `on_commit` / …).
    pub fn names_pane(&mut self) -> &mut NamesApp {
        &mut self.names
    }

    pub fn on_quote(&mut self, seq: u64, result: Result<QuoteResponse, String>) {
        self.composer
            .update(composer::Message::QuoteResult { seq, result });
    }

    /// Placement succeeded — clear the composer but stay on the Swap app, where
    /// the new order now appears in the list below (non-blocking). Returning to
    /// the launcher here would yank the user out of the app they're using.
    pub fn placement_done(&mut self) {
        self.composer.reset();
    }

    pub fn placement_failed(&mut self, e: String) {
        self.composer.set_error(e);
    }

    pub fn update(&mut self, msg: Message) -> Option<Outcome> {
        // Pool's Tick is a ~16ms animation frame (proving spinner / loading
        // skeleton), WalletConnect's a 1s countdown repaint — tracing either
        // would drown the stream.
        if !matches!(
            msg,
            Message::Pool(pool_app::Message::Tick) | Message::Wc(wc_app::Message::Tick)
        ) {
            crate::trace_msg!("apps", &msg);
        }
        let view_before = self.view.name();
        let outcome = self.update_inner(msg);
        if view_before != self.view.name() {
            crate::trace::state("apps", "view", view_before, self.view.name());
        }
        if let Some(o) = &outcome {
            crate::trace::outcome("apps", o.name());
        }
        outcome
    }

    fn update_inner(&mut self, msg: Message) -> Option<Outcome> {
        match msg {
            Message::OpenSwapApp => {
                self.view = AppsView::Swap;
                None
            }
            Message::OpenNamesApp => {
                self.view = AppsView::Names;
                // Kick off the reverse-lookup scan the first time it's opened.
                self.names.on_open().map(Outcome::Name)
            }
            Message::OpenPrivacyPoolsApp => {
                self.view = AppsView::PrivacyPools;
                // Load the identity + sync the first time it's opened.
                self.pool.on_open().map(Outcome::Pool)
            }
            Message::OpenTxBuilderApp => {
                self.view = AppsView::TxBuilder;
                None
            }
            Message::OpenApprovalsApp => {
                self.view = AppsView::Approvals;
                // Scan with the default lookback the first time it's opened.
                self.approvals.on_open().map(Outcome::Approvals)
            }
            Message::OpenBunkerApp => {
                self.view = AppsView::Bunker;
                self.bunker.on_open().map(Outcome::Bunker)
            }
            Message::Bunker(child) => match self.bunker.update(child) {
                Some(bunker_app::Outcome::Close) => {
                    self.view = AppsView::Launcher;
                    None
                }
                other => other.map(Outcome::Bunker),
            },
            Message::Approvals(child) => match self.approvals.update(child) {
                Some(approvals_app::Outcome::Close) => {
                    self.view = AppsView::Launcher;
                    None
                }
                Some(approvals_app::Outcome::Revoke { chain, calls }) => {
                    self.load_revokes(chain, calls);
                    None
                }
                other => other.map(Outcome::Approvals),
            },
            Message::Names(child) => {
                // On the Names home, "← Apps" leaves the whole app. The
                // register/manage panels keep using Back to return home first.
                if matches!(&child, names_app::Message::Back) && self.names.is_home() {
                    self.view = AppsView::Launcher;
                    None
                } else {
                    self.names.update(child).map(Outcome::Name)
                }
            }
            Message::TxBuilder(child) => match self.tx_builder.update(child) {
                // The "← Apps" link steps back to the launcher rather than
                // bubbling to the dashboard.
                Some(tx_builder::Outcome::Close) => {
                    self.view = AppsView::Launcher;
                    None
                }
                other => other.map(Outcome::TxBuilder),
            },
            Message::Pool(child) => match self.pool.update(child) {
                // The pane's "← Apps" link steps back to the launcher rather
                // than bubbling to the dashboard.
                Some(pool_app::Outcome::Close) => {
                    self.view = AppsView::Launcher;
                    None
                }
                other => other.map(Outcome::Pool),
            },
            Message::BackHome => {
                self.view = AppsView::Launcher;
                None
            }
            Message::Composer(cm) => match self.composer.update(cm) {
                Some(composer::Outcome::RequestQuote(draft)) => Some(Outcome::RequestQuote(draft)),
                Some(composer::Outcome::RequestPlace { draft, quote }) => {
                    Some(Outcome::RequestPlace { draft, quote })
                }
                None => None,
            },
            Message::OpenWalletConnectApp => {
                self.view = AppsView::WalletConnect;
                None
            }
            Message::Wc(child) => {
                let out = self.wc.update(child);
                self.route_wc(out)
            }
            Message::Cancel(uid) => Some(Outcome::RequestCancel { uid }),
            Message::CopyExplorerLink(url) => Some(Outcome::CopyText(url)),
            Message::RefreshOrders => Some(Outcome::RefreshOrders),
            Message::Key(event) => {
                // Esc inside the Swap app steps back to the launcher (the same
                // as the "← Apps" link), rather than doing nothing.
                if let keyboard::Event::KeyPressed {
                    key: keyboard::Key::Named(keyboard::key::Named::Escape),
                    ..
                } = event
                {
                    match self.view {
                        // The Builder gets first refusal: with its JSON overlay
                        // open, stepping back to the launcher throws the user
                        // out *and* leaves `modal` set, so re-entering lands
                        // back inside the overlay. It closes the modal and eats
                        // the key, or bubbles `Close` when there's none.
                        AppsView::TxBuilder => {
                            return match self.tx_builder.update(tx_builder::Message::Escape) {
                                Some(tx_builder::Outcome::Close) => {
                                    self.view = AppsView::Launcher;
                                    None
                                }
                                other => other.map(Outcome::TxBuilder),
                            };
                        }
                        // WalletConnect too: a staged two-step confirm or the
                        // settings form unwinds first, and only then does it
                        // step back. Esc never answers a dapp.
                        AppsView::WalletConnect => {
                            let out = self.wc.update(wc_app::Message::Escape);
                            return self.route_wc(out);
                        }
                        AppsView::Swap
                        | AppsView::Names
                        | AppsView::PrivacyPools
                        | AppsView::Approvals
                        | AppsView::Bunker => {
                            self.view = AppsView::Launcher;
                        }
                        AppsView::Launcher => {}
                    }
                }
                None
            }
        }
    }

    /// Handle what the WalletConnect pane (or its launcher row) bubbled up. The
    /// "← Apps" link steps back to the launcher in-pane; a Connect switches to
    /// the pane so the pairing's progress is on screen; everything else is the
    /// coordinator's.
    fn route_wc(&mut self, out: Option<wc_app::Outcome>) -> Option<Outcome> {
        match out {
            Some(wc_app::Outcome::Close) => {
                self.view = AppsView::Launcher;
                None
            }
            Some(pair @ wc_app::Outcome::Pair { .. }) => {
                self.view = AppsView::WalletConnect;
                Some(Outcome::Wc(pair))
            }
            other => other.map(Outcome::Wc),
        }
    }

    /// Listen for Esc only while the Swap app is open, so it can step back to
    /// the launcher. The launcher itself has nothing to step back to, so it
    /// subscribes to nothing.
    pub fn subscription(&self) -> Subscription<Message> {
        match self.view {
            AppsView::Swap => keyboard::listen().map(Message::Key),
            // Names also needs its own 1s tick for the commit→reveal countdown.
            AppsView::Names => Subscription::batch([
                keyboard::listen().map(Message::Key),
                self.names.subscription().map(Message::Names),
            ]),
            // Privacy Pools needs Esc-to-back plus its own tick (quote-expiry
            // countdown / proving animation).
            AppsView::PrivacyPools => Subscription::batch([
                keyboard::listen().map(Message::Key),
                self.pool.subscription().map(Message::Pool),
            ]),
            // Esc closes the JSON overlay if one is open, else steps back.
            AppsView::TxBuilder | AppsView::Approvals | AppsView::Bunker => {
                keyboard::listen().map(Message::Key)
            }
            // Esc-only keys (never the typed link / project id) plus a 1s
            // countdown tick while something on the pane is counting down.
            AppsView::WalletConnect => self.wc.subscription().map(Message::Wc),
            AppsView::Launcher => Subscription::none(),
        }
    }

    pub fn view<'a>(
        &'a self,
        t: KaoTheme,
        portfolio: &'a [LiveToken],
        orders: &[&'a TrackedOrder],
        names_available: bool,
        swap_available: bool,
        recipients: super::send::ContactsView,
    ) -> Element<'a, Message> {
        let content = match self.view {
            AppsView::Launcher => self.launcher_view(t, orders, names_available, swap_available),
            // Swap is unavailable for a Safe with no CoW market (the launcher
            // hides the card) — same fallback as Names, for the same reason.
            AppsView::Swap if !swap_available => {
                self.launcher_view(t, orders, names_available, swap_available)
            }
            AppsView::Swap => self.swap_view(t, portfolio, orders),
            // Names is unavailable for a non-Mainnet Safe (the launcher hides the
            // card). Fall back to the launcher if we landed on the Names view
            // before switching to such an identity.
            AppsView::Names if !names_available => {
                self.launcher_view(t, orders, names_available, swap_available)
            }
            AppsView::Names => self.names.view(t).map(Message::Names),
            AppsView::PrivacyPools => self.pool.view(t, portfolio, recipients).map(Message::Pool),
            AppsView::TxBuilder => self.tx_builder.view(t).map(Message::TxBuilder),
            AppsView::Approvals => self.approvals.view(t).map(Message::Approvals),
            AppsView::Bunker => self.bunker.view(t).map(Message::Bunker),
            AppsView::WalletConnect => self.wc.view(t).map(Message::Wc),
        };

        // The Transaction Builder runs its own full-height, two-pane layout and
        // scrolls each pane internally, so it needs a *bounded* height to fill.
        // Wrapping it in the shared vertical scrollable would hand it an
        // unbounded height and collapse the equal-height panes — so it takes the
        // pane at full size and skips the page scroll.
        if matches!(self.view, AppsView::TxBuilder) {
            return container(content)
                .width(Length::Fill)
                .height(Length::Fill)
                .padding(Padding::from([28, 32]))
                .into();
        }

        // Center the bounded (max-width 560) content within the full-width
        // scroll area. Centering has to live on the inner container: the
        // scrollable fills the pane, so its own child is what needs to be
        // both Fill-width and center-aligned — an outer `center_x` on the
        // scrollable itself is a no-op (it already fills).
        let scroller = scrollable(
            container(content)
                .center_x(Length::Fill)
                .padding(Padding::from([28, 32])),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |_, status| kao_scrollable_style(t, status));

        container(scroller)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    /// The app launcher: a card per available app. The order list lives inside
    /// the Swap app; the card shows a count of open orders.
    ///
    /// Both gates here are about *reach*, never about keys. `names_available`
    /// hides Names for a non-Mainnet Safe (names register/resolve against the
    /// active identity — an EOA, or a Mainnet Safe); `swap_available` hides Swap
    /// for a Safe with no CoW market or too few linked owners. A watch-only
    /// account still sees every card it could reach: composing, quoting,
    /// simulating and reading all work without a signer, and each app's write
    /// action refuses on its own terms when the key isn't there.
    fn launcher_view<'a>(
        &'a self,
        t: KaoTheme,
        orders: &[&'a TrackedOrder],
        names_available: bool,
        swap_available: bool,
    ) -> Element<'a, Message> {
        let open_count = orders.iter().filter(|o| !o.status.is_terminal()).count();
        let swap_sub = if open_count > 0 {
            format!("Trade via CoW Protocol · {open_count} open")
        } else {
            "Trade tokens via CoW Protocol".to_string()
        };
        // Names and Swap come and go with the identity; Privacy Pools, the
        // Transaction Builder, Approvals and WalletConnect are always there, so
        // the subtitle never claims less than the cards below it.
        let subtitle = match (swap_available, names_available) {
            (true, true) => {
                "On-chain apps — swaps, names, privacy, approvals, transactions and dapps"
            }
            (true, false) => "On-chain apps — swaps, privacy, approvals, transactions and dapps",
            (false, true) => "On-chain apps — names, privacy, approvals, transactions and dapps",
            (false, false) => "On-chain apps — privacy, approvals, transactions and dapps",
        };

        // The cards carry their own `spacing`, so any card can be the first one
        // without leaving a leading gap — the list used to hang each card off a
        // preceding `Space`, which only worked while Swap was unconditional.
        let mut cards = column![].spacing(10).width(Length::Fill);
        if swap_available {
            cards = cards.push(app_card(
                t,
                "(⇌ω⇌)",
                "Swap",
                &swap_sub,
                Message::OpenSwapApp,
            ));
        }
        if names_available {
            cards = cards.push(app_card(
                t,
                "(✎ω✎)",
                "Names",
                "Search & register .eth / .gwei / .wei / @xns names",
                Message::OpenNamesApp,
            ));
        }
        // Privacy Pools is its own EOA-independent identity with its own chain
        // selector (Ethereum + Optimism), so the card is always available.
        cards = cards.push(app_card(
            t,
            "(≖ᴗ≖)",
            "Privacy Pools",
            "Deposit & withdraw privately with ZK proofs",
            Message::OpenPrivacyPoolsApp,
        ));
        // Transaction Builder works for both a plain EOA (single call) and a
        // Safe (atomic MultiSend batch), so the card is always available.
        cards = cards.push(app_card(
            t,
            "( •̀ω•́ )✧",
            "Transaction Builder",
            "Compose contract calls & batch them atomically",
            Message::OpenTxBuilderApp,
        ));
        // Reads only, and the revokes run through the Builder's own gates, so
        // every identity gets it — a Safe scans the chain it lives on.
        cards = cards.push(app_card(
            t,
            approvals_app::KAO_MASCOT,
            "Approvals",
            "Find the allowances you've granted & revoke them",
            Message::OpenApprovalsApp,
        ));
        // Bunker manages its own Safes (and creates them), whatever is active.
        cards = cards.push(app_card(
            t,
            bunker_app::KAO_MASCOT,
            "Bunker",
            "One-owner Safes whose key is used once, then rotated",
            Message::OpenBunkerApp,
        ));
        // WalletConnect connects whichever identity is active (it can sign),
        // so the card is always available; it carries the live counts.
        cards = cards.push(app_card(
            t,
            wc_app::KAO_MASCOT,
            "WalletConnect",
            &self.wc.launcher_card_subtitle(),
            Message::OpenWalletConnectApp,
        ));

        // The `wc:` row sits above the cards: pasting a dapp's link is the one
        // launcher action that doesn't start by picking an app.
        column![
            screen_title(t, "Apps"),
            Space::new().height(6),
            screen_subtitle(t, subtitle),
            Space::new().height(20),
            self.wc.launcher_row(t).map(Message::Wc),
            Space::new().height(16),
            cards,
        ]
        .width(Length::Fill)
        .max_width(560)
        .into()
    }

    /// The Swap app: a back link, the inline composer, and the live order list
    /// (with an on-demand fetch button). The Apps pane has its own outer
    /// scrollbar, so everything renders inline here.
    fn swap_view<'a>(
        &'a self,
        t: KaoTheme,
        portfolio: &'a [LiveToken],
        orders: &[&'a TrackedOrder],
    ) -> Element<'a, Message> {
        let composer_inner = column![
            self.composer.view_body(t, portfolio).map(Message::Composer),
            Space::new().height(14),
            self.composer.view_actions(t).map(Message::Composer),
        ]
        .width(Length::Fill);
        let composer_card = container(composer_inner)
            .padding(Padding::from([16, 18]))
            .width(Length::Fill)
            .style(move |_| container::Style {
                background: Some(Background::Color(t.card)),
                border: Border {
                    color: t.border,
                    width: 1.0,
                    radius: Radius::from(16),
                },
                text_color: Some(t.text),
                ..container::Style::default()
            });

        // Orders header: label + a fetch button. The button is always present —
        // "Fetch" pulls the address's full CoW order history, so it must be
        // reachable even from a fresh session with no orders listed yet.
        let orders_header = row![
            text("YOUR ORDERS").size(11).color(t.sub).font(mono_bold()),
            Space::new().width(Length::Fill),
            fetch_button(t),
        ]
        .align_y(Alignment::Center)
        .width(Length::Fill);

        let mut content = column![
            ghost_button(t, text("← Apps").size(13).color(t.sub).font(bold()))
                .on_press(Message::BackHome),
            Space::new().height(10),
            screen_title(t, "Swap"),
            Space::new().height(6),
            screen_subtitle(
                t,
                "Trade via CoW Protocol — MEV-protected; ERC-20 orders are gasless"
            ),
            Space::new().height(18),
            composer_card,
            Space::new().height(22),
            orders_header,
            Space::new().height(8),
        ]
        .width(Length::Fill)
        .max_width(560);

        if orders.is_empty() {
            content = content.push(
                text("No orders yet — place a swap above, or tap Fetch to load your history.")
                    .size(12)
                    .color(t.sub),
            );
        } else {
            let mut list = column![].spacing(8).width(Length::Fill);
            for o in orders {
                list = list.push(order_row(t, o));
            }
            content = content.push(list);
        }

        content.into()
    }
}

/// Small on-demand "Fetch" button that re-polls tracked-order status.
fn fetch_button<'a>(t: KaoTheme) -> Element<'a, Message> {
    button(text("↻ Fetch").size(11).color(t.a1).font(bold()))
        .padding(Padding::from([4, 10]))
        .on_press(Message::RefreshOrders)
        .style(move |_, status| button::Style {
            background: Some(Background::Color(match status {
                button::Status::Hovered | button::Status::Pressed => with_alpha(t.a1, 0.16),
                _ => with_alpha(t.a1, 0.10),
            })),
            text_color: t.a1,
            border: Border {
                color: with_alpha(t.a1, 0.3),
                width: 1.0,
                radius: Radius::from(8),
            },
            ..button::Style::default()
        })
        .into()
}

/// Small "↗ Explorer" button on an order row that copies its CoW Explorer
/// link. Shares `fetch_button`'s accent-pill styling for a consistent row.
fn explorer_button<'a>(t: KaoTheme, url: String) -> Element<'a, Message> {
    button(text("↗ Explorer").size(11).color(t.a1).font(bold()))
        .padding(Padding::from([4, 10]))
        .on_press(Message::CopyExplorerLink(url))
        .style(move |_, status| button::Style {
            background: Some(Background::Color(match status {
                button::Status::Hovered | button::Status::Pressed => with_alpha(t.a1, 0.16),
                _ => with_alpha(t.a1, 0.10),
            })),
            text_color: t.a1,
            border: Border {
                color: with_alpha(t.a1, 0.3),
                width: 1.0,
                radius: Radius::from(8),
            },
            ..button::Style::default()
        })
        .into()
}

/// A launcher card for one app: kaomoji chip, title, sub-label, and a chevron.
/// The whole card is the click target.
fn app_card<'a>(
    t: KaoTheme,
    kao: &'a str,
    title: &'a str,
    sub: &str,
    msg: Message,
) -> Element<'a, Message> {
    let info = column![
        text(title.to_string()).size(15).color(t.text).font(bold()),
        text(sub.to_string()).size(12).color(t.sub),
    ]
    .spacing(2);

    let inner = row![
        avatar(t, kao, 40.0, t.ab3),
        Space::new().width(12),
        container(info).width(Length::Fill),
        text("→").size(18).color(t.a3).font(bold()),
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    button(inner)
        .padding(Padding::from([14, 16]))
        .width(Length::Fill)
        .on_press(msg)
        .style(move |_, status| button::Style {
            background: Some(Background::Color(match status {
                button::Status::Hovered | button::Status::Pressed => with_alpha(t.a3, 0.10),
                _ => t.card,
            })),
            text_color: t.text,
            border: Border {
                color: with_alpha(t.a3, 0.25),
                width: 1.5,
                radius: Radius::from(16),
            },
            ..button::Style::default()
        })
        .into()
}

fn order_row<'a>(t: KaoTheme, o: &'a TrackedOrder) -> Element<'a, Message> {
    let (sell_s, _) = format_token_balance(o.sell_amount, o.sell_decimals);
    let (buy_s, _) = format_token_balance(o.buy_amount, o.buy_decimals);

    let title = text(format!(
        "{sell_s} {} → {} {}",
        o.sell_symbol, buy_s, o.buy_symbol
    ))
    .size(13)
    .color(t.text)
    .font(bold());

    let sub_text = match (o.status, o.executed) {
        (OrderStatus::Fulfilled, Some((_, got))) => {
            let (got_s, _) = format_token_balance(got, o.buy_decimals);
            format!("received {got_s} {}", o.buy_symbol)
        }
        _ => format!(
            "min {buy_s} {} · {}",
            o.buy_symbol,
            if o.is_ethflow {
                "ETH order"
            } else {
                "limit-protected"
            }
        ),
    };

    let info = column![
        title,
        Space::new().height(2),
        text(sub_text).size(11).color(t.sub).font(mono()),
    ]
    .spacing(0)
    .width(Length::Fill);

    let mut right = row![status_badge(t, o.status)].align_y(Alignment::Center);

    // CoW Explorer link for the placed order (copies to clipboard). `None`
    // only on chains without a CoW deployment, where no order can exist.
    if let Some(url) = crate::cow::explorer_order_url(o.chain, &o.uid) {
        right = right.push(Space::new().width(8));
        right = right.push(explorer_button(t, url));
    }

    // Off-chain cancel is only wired for ERC-20 orders; EthFlow orders cancel
    // on-chain (deferred) and so show no cancel affordance in v1.
    if !o.status.is_terminal() && !o.is_ethflow {
        right = right.push(Space::new().width(8));
        right = right.push(
            button(text("Cancel").size(11).color(t.down).font(bold()))
                .padding(Padding::from([4, 10]))
                .on_press(Message::Cancel(o.uid.clone()))
                .style(move |_, status| button::Style {
                    background: Some(Background::Color(match status {
                        button::Status::Hovered | button::Status::Pressed => {
                            with_alpha(t.down, 0.10)
                        }
                        _ => t.card_alt,
                    })),
                    text_color: t.down,
                    border: Border {
                        color: with_alpha(t.down, 0.3),
                        width: 1.0,
                        radius: Radius::from(8),
                    },
                    ..button::Style::default()
                }),
        );
    }

    container(
        row![info, right]
            .align_y(Alignment::Center)
            .width(Length::Fill),
    )
    .padding(Padding::from([12, 14]))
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

fn status_badge<'a>(t: KaoTheme, status: OrderStatus) -> Element<'a, Message> {
    let (fg, bg) = match status {
        OrderStatus::Fulfilled => (t.up, with_alpha(t.up, 0.12)),
        OrderStatus::Cancelled | OrderStatus::Expired => (t.down, with_alpha(t.down, 0.12)),
        OrderStatus::Open | OrderStatus::PresignaturePending => (t.sub, with_alpha(t.sub, 0.12)),
    };
    container(text(status.label()).size(10).color(fg).font(mono_bold()))
        .padding(Padding::from([3, 8]))
        .style(move |_| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: with_alpha(fg, 0.25),
                width: 1.0,
                radius: Radius::from(8),
            },
            text_color: Some(fg),
            ..container::Style::default()
        })
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cow::api::QuoteParams;
    use alloy::primitives::{U256, address};

    fn esc_event() -> keyboard::Event {
        keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::Escape),
            modified_key: keyboard::Key::Named(keyboard::key::Named::Escape),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Escape),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::default(),
            text: None,
            repeat: false,
        }
    }

    fn theme() -> KaoTheme {
        KaoTheme::for_kind(crate::ui::kao_theme::ThemeKind::Mint)
    }

    fn has(texts: &[String], needle: &str) -> bool {
        texts.iter().any(|s| s == needle)
    }

    /// The launcher only offers apps the active identity can reach: Swap and
    /// Names disappear independently, everything else stays. If an unreachable
    /// app's view was already open, the pane falls back to the launcher.
    #[test]
    fn launcher_offers_only_reachable_apps_and_falls_back_when_blocked() {
        let pane = AppsPane::new(Address::ZERO);
        let all_cards = [
            "Swap",
            "Names",
            "Privacy Pools",
            "Transaction Builder",
            "Approvals",
            "WalletConnect",
        ];

        let texts = super::super::test_support::texts(pane.view(
            theme(),
            &[],
            &[],
            true,
            true,
            super::super::send::ContactsView::default(),
        ));
        for card in all_cards {
            assert!(has(&texts, card), "missing {card:?}: {texts:?}");
        }
        assert!(
            has(
                &texts,
                "On-chain apps — swaps, names, privacy, approvals, transactions and dapps"
            ),
            "{texts:?}"
        );

        // A Safe that can reach neither app: only the unconditional cards stay.
        let texts = super::super::test_support::texts(pane.view(
            theme(),
            &[],
            &[],
            false,
            false,
            super::super::send::ContactsView::default(),
        ));
        assert!(!has(&texts, "Swap"), "{texts:?}");
        assert!(!has(&texts, "Names"), "{texts:?}");
        for card in [
            "Privacy Pools",
            "Transaction Builder",
            "Approvals",
            "WalletConnect",
        ] {
            assert!(has(&texts, card), "missing {card:?}: {texts:?}");
        }
        assert!(
            has(
                &texts,
                "On-chain apps — privacy, approvals, transactions and dapps"
            ),
            "{texts:?}"
        );

        // Each gate is independent, and the subtitle never mentions a card
        // that isn't below it.
        let names_only = super::super::test_support::texts(pane.view(
            theme(),
            &[],
            &[],
            true,
            false,
            super::super::send::ContactsView::default(),
        ));
        assert!(has(&names_only, "Names"), "{names_only:?}");
        assert!(!has(&names_only, "Swap"), "{names_only:?}");
        assert!(
            has(
                &names_only,
                "On-chain apps — names, privacy, approvals, transactions and dapps"
            ),
            "{names_only:?}"
        );

        let swap_only = super::super::test_support::texts(pane.view(
            theme(),
            &[],
            &[],
            false,
            true,
            super::super::send::ContactsView::default(),
        ));
        assert!(has(&swap_only, "Swap"), "{swap_only:?}");
        assert!(!has(&swap_only, "Names"), "{swap_only:?}");
        assert!(
            has(
                &swap_only,
                "On-chain apps — swaps, privacy, approvals, transactions and dapps"
            ),
            "{swap_only:?}"
        );

        // Landing on Swap before the identity loses it falls back to the
        // launcher rather than showing a half-usable composer.
        let mut pane = AppsPane::new(Address::ZERO);
        pane.update(Message::OpenSwapApp);
        assert_eq!(pane.view, AppsView::Swap);
        let blocked = super::super::test_support::texts(pane.view(
            theme(),
            &[],
            &[],
            true,
            false,
            super::super::send::ContactsView::default(),
        ));
        assert!(has(&blocked, "Apps"), "{blocked:?}");
        assert!(!has(&blocked, "YOUR ORDERS"), "{blocked:?}");

        // With no orders, the Swap app says so and still offers Fetch.
        let empty = super::super::test_support::texts(pane.view(
            theme(),
            &[],
            &[],
            true,
            true,
            super::super::send::ContactsView::default(),
        ));
        assert!(has(&empty, "YOUR ORDERS"), "{empty:?}");
        assert!(
            has(
                &empty,
                "No orders yet — place a swap above, or tap Fetch to load your history."
            ),
            "{empty:?}"
        );

        // The same fallback applies to Names for a non-Mainnet Safe.
        pane.update(Message::BackHome);
        pane.update(Message::OpenNamesApp);
        assert_eq!(pane.view, AppsView::Names);
        let blocked = super::super::test_support::texts(pane.view(
            theme(),
            &[],
            &[],
            false,
            true,
            super::super::send::ContactsView::default(),
        ));
        assert!(has(&blocked, "Apps"), "{blocked:?}");
        assert!(!has(&blocked, "YOUR NAMES"), "{blocked:?}");

        let available = super::super::test_support::texts(pane.view(
            theme(),
            &[],
            &[],
            true,
            true,
            super::super::send::ContactsView::default(),
        ));
        assert!(has(&available, "YOUR NAMES"), "{available:?}");
    }

    /// Every card in the launcher publishes the message that opens *that* app
    /// (not merely a neighbouring card), and the first-open load kicks off.
    #[test]
    fn launcher_cards_open_the_matching_app() {
        let cases = [
            ("Swap", AppsView::Swap),
            ("Names", AppsView::Names),
            ("Privacy Pools", AppsView::PrivacyPools),
            ("Transaction Builder", AppsView::TxBuilder),
            ("Approvals", AppsView::Approvals),
            ("WalletConnect", AppsView::WalletConnect),
        ];

        for (card, expected) in cases {
            let mut pane = AppsPane::new(Address::ZERO);
            let published = super::super::test_support::click_text(
                pane.launcher_view(theme(), &[], true, true),
                card,
            );
            assert_eq!(
                published.len(),
                1,
                "clicking {card:?} should publish exactly one message: {published:?}"
            );
            let out = pane.update(published.into_iter().next().unwrap());
            assert_eq!(
                pane.view, expected,
                "clicking {card:?} opened the wrong app"
            );
            match expected {
                AppsView::Names => assert!(
                    matches!(out, Some(Outcome::Name(names_app::Outcome::ReverseScan))),
                    "opening Names should start the reverse scan: {out:?}"
                ),
                AppsView::PrivacyPools => assert!(
                    matches!(out, Some(Outcome::Pool(pool_app::Outcome::Sync(_)))),
                    "opening Privacy Pools should sync its identity: {out:?}"
                ),
                AppsView::Approvals => assert!(
                    matches!(
                        out,
                        Some(Outcome::Approvals(approvals_app::Outcome::Head { .. }))
                    ),
                    "opening Approvals should read the chain head: {out:?}"
                ),
                _ => assert!(
                    out.is_none(),
                    "opening {card:?} should be handled inside the pane: {out:?}"
                ),
            }
        }
    }

    /// Each sub-app's own back/close path returns to the launcher in-pane, so
    /// the dashboard never sees a Close outcome (Names has only Esc).
    #[test]
    fn sub_app_back_or_close_returns_to_the_launcher() {
        let mut pane = AppsPane::new(Address::ZERO);

        pane.update(Message::OpenTxBuilderApp);
        assert_eq!(pane.view, AppsView::TxBuilder);
        assert!(
            pane.update(Message::TxBuilder(tx_builder::Message::Close))
                .is_none()
        );
        assert_eq!(pane.view, AppsView::Launcher);

        pane.update(Message::OpenPrivacyPoolsApp);
        assert_eq!(pane.view, AppsView::PrivacyPools);
        assert!(
            pane.update(Message::Pool(pool_app::Message::ExitApp))
                .is_none()
        );
        assert_eq!(pane.view, AppsView::Launcher);

        pane.update(Message::OpenApprovalsApp);
        assert_eq!(pane.view, AppsView::Approvals);
        assert!(
            pane.update(Message::Approvals(approvals_app::Message::Back))
                .is_none()
        );
        assert_eq!(pane.view, AppsView::Launcher);

        pane.update(Message::OpenNamesApp);
        assert_eq!(pane.view, AppsView::Names);
        assert!(pane.update(Message::Key(esc_event())).is_none());
        assert_eq!(pane.view, AppsView::Launcher);
    }

    /// The Names home draws the same "← Apps" link as the other sub-apps, so
    /// a pointer-only user can leave it.
    #[test]
    fn names_app_has_a_visible_way_back_to_apps() {
        let mut pane = AppsPane::new(Address::ZERO);
        pane.update(Message::OpenNamesApp);

        let messages = {
            let mut ui = iced_test::simulator(pane.view(
                theme(),
                &[],
                &[],
                true,
                true,
                super::super::send::ContactsView::default(),
            ));
            ui.click("← Apps")
                .expect("the Names home should draw a back link");
            ui.into_messages().collect::<Vec<_>>()
        };
        assert!(
            matches!(
                messages.as_slice(),
                [Message::Names(names_app::Message::Back)]
            ),
            "the link should ask Names to go back: {messages:?}"
        );

        for message in messages {
            let _ = pane.update(message);
        }
        assert_eq!(pane.view, AppsView::Launcher);
    }

    #[test]
    fn esc_steps_back_from_swap_app_to_launcher() {
        let mut pane = AppsPane::new(Address::ZERO);
        assert_eq!(pane.view, AppsView::Launcher);
        pane.update(Message::OpenSwapApp);
        assert_eq!(pane.view, AppsView::Swap);
        // Esc inside the Swap app returns to the launcher — same as "← Apps".
        let out = pane.update(Message::Key(esc_event()));
        assert!(
            out.is_none(),
            "stepping back is internal, no outcome bubbles up"
        );
        assert_eq!(pane.view, AppsView::Launcher);
    }

    /// A 1 WETH → USDC quote in the shape the coordinator hands back.
    fn quote_response() -> QuoteResponse {
        QuoteResponse {
            quote: QuoteParams {
                sell_token: address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
                buy_token: address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
                receiver: None,
                sell_amount: U256::from(1_000_000_000_000_000_000u64), // 1 WETH
                buy_amount: U256::from(2_000_000_000u64),              // 2000 USDC
                valid_to: 1_800_000_000,
                app_data: "0x".into(),
                fee_amount: U256::from(1_000_000_000_000_000u64),
                kind: "sell".into(),
                partially_fillable: true,
            },
            from: None,
            expiration: None,
            id: Some(7),
            verified: Some(true),
        }
    }

    /// The Apps pane embeds the same composer as the Swap modal, so the stale-
    /// quote guard must hold on this path too: a response for the 1.0 draft
    /// cannot unlock Place after the amount was edited to 0.5.
    #[test]
    fn stale_quote_after_editing_the_amount_is_rejected_in_the_apps_pane() {
        let mut pane = AppsPane::new(Address::ZERO);
        pane.update(Message::OpenSwapApp);
        assert_eq!(pane.view, AppsView::Swap);

        let sell = composer::SellPick {
            symbol: "WETH".into(),
            contract: Some(address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2")),
            decimals: 18,
            balance_raw: U256::from(2_000_000_000_000_000_000u64), // 2 WETH
        };
        let buy = composer::BuyPick {
            symbol: "USDC".into(),
            address: address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
            decimals: 6,
        };
        for msg in [
            composer::Message::SelectSell(sell),
            composer::Message::SelectBuy(buy),
            composer::Message::SetAmount("1".into()),
        ] {
            assert!(
                pane.update(Message::Composer(msg)).is_none(),
                "local composer setup never bubbles an outcome"
            );
        }

        let out = pane.update(Message::Composer(composer::Message::GetQuote));
        let Some(Outcome::RequestQuote(draft)) = out else {
            panic!("a valid draft must request a quote: {out:?}");
        };
        assert_eq!(draft.sell_amount, U256::from(1_000_000_000_000_000_000u64));
        let stale_seq = draft.quote_seq;

        // Amount entry stays live while "Getting quote…" is showing.
        assert!(
            pane.update(Message::Composer(composer::Message::SetAmount(
                "0.5".into()
            )))
            .is_none()
        );

        // The response for the old 1.0 draft lands after that edit. It must not
        // become the quote for the 0.5 draft.
        pane.on_quote(stale_seq, Ok(quote_response()));
        let shown = super::super::test_support::texts(pane.swap_view(theme(), &[], &[]));
        assert!(
            shown.iter().any(|s| s == "Get quote") && !shown.iter().any(|s| s == "Place order"),
            "a stale quote must leave the Apps action row at Get quote: {shown:?}"
        );
        assert!(
            pane.update(Message::Composer(composer::Message::Place))
                .is_none(),
            "Place must not pair the stale 1.0 quote with the edited 0.5 draft"
        );

        // Positive control: the edited draft can still be quoted, and only the
        // response matching its own request unlocks Place.
        let clicks =
            super::super::test_support::click_text(pane.swap_view(theme(), &[], &[]), "Get quote");
        assert!(
            matches!(
                clicks.as_slice(),
                [Message::Composer(composer::Message::GetQuote)]
            ),
            "the Apps action row must publish GetQuote: {clicks:?}"
        );
        let out = pane.update(Message::Composer(composer::Message::GetQuote));
        let Some(Outcome::RequestQuote(draft)) = out else {
            panic!("the edited draft must request a fresh quote: {out:?}");
        };
        assert_ne!(
            draft.quote_seq, stale_seq,
            "the retry gets its own sequence"
        );
        pane.on_quote(draft.quote_seq, Ok(quote_response()));
        let shown = super::super::test_support::texts(pane.swap_view(theme(), &[], &[]));
        assert!(
            shown.iter().any(|s| s == "Place order"),
            "the matching quote must unlock Place in the Apps pane: {shown:?}"
        );
    }

    fn revokes(n: u8) -> Vec<crate::txbuilder::QueuedCall> {
        let rows: Vec<crate::approvals::Approval> = (1..=n)
            .map(|i| crate::approvals::Approval {
                kind: crate::approvals::Kind::Erc20,
                asset: Address::repeat_byte(i),
                symbol: "TKN".into(),
                known_asset: false,
                decimals: Some(18),
                spender: Address::repeat_byte(0xEE),
                spender_label: None,
                amount: Some(alloy::primitives::U256::MAX),
                expires: None,
                spender_has_code: Some(true),
                verified: true,
            })
            .collect();
        crate::approvals::revoke_calls(&rows.iter().collect::<Vec<_>>())
    }

    /// Revoking hands the batch to the Builder, on the chain the approvals
    /// were read on, and shows it.
    #[test]
    fn revokes_open_in_the_builder_on_their_chain() {
        let mut pane = AppsPane::new(Address::ZERO);
        pane.set_txbuilder_context(
            Address::ZERO,
            crate::chain::Chain::Mainnet,
            false,
            None,
            true,
            true,
            Vec::new(),
        );
        pane.update(Message::OpenApprovalsApp);
        assert_eq!(pane.view, AppsView::Approvals);
        pane.load_revokes(crate::chain::Chain::Base, revokes(2));
        assert_eq!(pane.view, AppsView::TxBuilder);
        assert_eq!(
            pane.txbuilder_selected_net(),
            crate::chain::NetworkId::Builtin(crate::chain::Chain::Base)
        );
    }

    /// An account that sends one call at a time can't take a two-call batch;
    /// the user stays on the Approvals screen with the reason.
    #[test]
    fn a_refused_revoke_stays_on_approvals() {
        let mut pane = AppsPane::new(Address::ZERO);
        pane.set_txbuilder_context(
            Address::ZERO,
            crate::chain::Chain::Mainnet,
            false,
            None,
            false,
            true,
            Vec::new(),
        );
        pane.update(Message::OpenApprovalsApp);
        pane.load_revokes(crate::chain::Chain::Mainnet, revokes(2));
        assert_eq!(pane.view, AppsView::Approvals);
        pane.load_revokes(crate::chain::Chain::Mainnet, revokes(1));
        assert_eq!(pane.view, AppsView::TxBuilder, "one call at a time is fine");
    }

    const WC_URI: &str = "wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?relay-protocol=irn&symKey=587d5484ce2a2a6ee3ba1962fdd7e8588e06200c46823bd18fbd67def96ad303";

    /// The `wc:` row sits between the launcher's subtitle and its cards, and
    /// the WalletConnect card is among the cards.
    #[test]
    fn launcher_has_wc_row_above_cards() {
        let pane = AppsPane::new(Address::ZERO);
        let theme = KaoTheme::for_kind(crate::ui::kao_theme::ThemeKind::Mint);
        let texts = super::super::test_support::texts(pane.launcher_view(theme, &[], true, true));
        let at = |needle: &str| texts.iter().position(|s| s == needle);
        let subtitle = texts.iter().position(|s| s.starts_with("On-chain apps"));
        let status = at("Connect Kao to a dapp: copy its WalletConnect link and paste it here.");
        let connect = at("Connect");
        let first_card = at("Swap");
        assert!(
            subtitle.is_some() && status.is_some() && connect.is_some() && first_card.is_some(),
            "{texts:?}"
        );
        assert!(subtitle < connect && connect < status, "{texts:?}");
        assert!(
            status < first_card,
            "the wc: row is above the cards: {texts:?}"
        );
        assert!(at("WalletConnect") > first_card, "{texts:?}");
    }

    /// The pane's "← Apps" (and Esc) step back to the launcher in-pane — the
    /// coordinator never sees a Close.
    #[test]
    fn wc_close_returns_to_launcher() {
        let mut pane = AppsPane::new(Address::ZERO);
        pane.update(Message::OpenWalletConnectApp);
        assert_eq!(pane.view, AppsView::WalletConnect);
        assert!(pane.wc_visible());
        assert!(pane.update(Message::Wc(wc_app::Message::Back)).is_none());
        assert_eq!(pane.view, AppsView::Launcher);
        pane.open_wc();
        assert!(pane.update(Message::Wc(wc_app::Message::Escape)).is_none());
        assert_eq!(pane.view, AppsView::Launcher);
    }

    /// Connect from the launcher row bubbles the pairing up and switches to the
    /// pane, so the user watches the connection come up.
    #[test]
    fn pair_switches_to_wc_view() {
        let mut pane = AppsPane::new(Address::ZERO);
        assert_eq!(pane.view, AppsView::Launcher);
        pane.update(Message::Wc(wc_app::Message::UriChanged(WC_URI.into())));
        assert_eq!(pane.view, AppsView::Launcher, "typing alone stays put");
        let out = pane.update(Message::Wc(wc_app::Message::Connect));
        let Some(Outcome::Wc(wc_app::Outcome::Pair { uri })) = out else {
            panic!("Connect bubbles the pairing");
        };
        assert_eq!(uri.expose(), WC_URI);
        assert_eq!(pane.view, AppsView::WalletConnect);
        // Not a link: nothing bubbles, nothing moves.
        pane.update(Message::BackHome);
        pane.update(Message::Wc(wc_app::Message::UriChanged("hello".into())));
        assert!(pane.update(Message::Wc(wc_app::Message::Connect)).is_none());
        assert_eq!(pane.view, AppsView::Launcher);
    }

    /// Esc inside WalletConnect first closes what the pane has open (here the
    /// settings form), and only a second Esc leaves — the TxBuilder pattern.
    #[test]
    fn esc_gives_wc_first_refusal() {
        let mut pane = AppsPane::new(Address::ZERO);
        pane.update(Message::OpenWalletConnectApp);
        pane.update(Message::Wc(wc_app::Message::ToggleSettings));
        assert!(pane.update(Message::Key(esc_event())).is_none());
        assert_eq!(
            pane.view,
            AppsView::WalletConnect,
            "the form closed, the pane stayed"
        );
        assert!(pane.update(Message::Key(esc_event())).is_none());
        assert_eq!(pane.view, AppsView::Launcher);
    }

    #[test]
    fn esc_on_launcher_is_a_noop() {
        let mut pane = AppsPane::new(Address::ZERO);
        pane.update(Message::Key(esc_event()));
        assert_eq!(
            pane.view,
            AppsView::Launcher,
            "launcher has nothing to step back to",
        );
    }
}
