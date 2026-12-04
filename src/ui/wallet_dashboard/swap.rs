//! Swap modal — surface 1 of the CoW integration. Wraps the shared
//! [`SwapComposer`] for token/amount entry + quote, then **blocks** on the
//! placed order until it settles: after the user confirms, the modal stays open
//! showing live status (waiting → filled/expired/cancelled) rather than handing
//! off to a background list (that's the Apps pane's job, surface 2).
//!
//! All network + signing work lives in the coordinator; this pane only emits
//! [`Outcome`]s (quote/place requests) and renders the phase it's been put into.

use iced::border::Radius;
use iced::keyboard;
use iced::widget::text::Wrapping;
use iced::widget::{Space, button, column, container, row, scrollable, text};
use iced::{Alignment, Background, Border, Element, Length, Padding, Subscription, Task};

use crate::cow::api::QuoteResponse;
use crate::cow::composer::{self, SwapComposer, SwapDraft};
use crate::cow::tracked::{OrderStatus, TrackedOrder};
use crate::portfolio::{LiveToken, format_token_balance};
use crate::ui::kao_theme::{KaoTheme, with_alpha};
use crate::ui::kao_widgets::{
    bold, ghost_button, kao_scrollable_style, modal_wrapper, mono, mono_bold, primary_button,
};

const MODAL_WIDTH: f32 = 560.0;

/// Max height of the scrolling form region inside the modal. Header (title) and
/// the action buttons stay pinned outside it, so they're always reachable even
/// when the token lists + quote make the form taller than the window.
const FORM_MAX_HEIGHT: f32 = 460.0;

#[derive(Debug, Clone)]
pub enum Message {
    Composer(composer::Message),
    /// Cancel the order being tracked (off-chain signed cancel; ERC-20 only).
    CancelOrder(String),
    /// Copy the order's CoW Explorer URL to the clipboard.
    CopyExplorerLink(String),
    Close,
    BoxClickIgnored,
    Key(keyboard::Event),
}

// One-shot outcome; the QuoteResponse size gap isn't worth boxing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum Outcome {
    /// User asked to dismiss; coordinator runs the close transition.
    Closed,
    /// Fetch a quote for this draft (the first network call — explicit).
    RequestQuote(SwapDraft),
    /// Place the quoted order (approve+sign+post, or EthFlow createOrder).
    RequestPlace {
        draft: SwapDraft,
        quote: QuoteResponse,
    },
    /// Cancel the tracked order off-chain (the coordinator signs + DELETEs it).
    RequestCancel { uid: String },
    /// Copy text to the clipboard (the order's CoW Explorer link). The
    /// coordinator owns the clipboard write + auto-clear, mirroring TxDetails.
    CopyText(String),
}

impl Outcome {
    /// Variant name for the GUI state trace — never the payload.
    fn name(&self) -> &'static str {
        match self {
            Outcome::Closed => "Closed",
            Outcome::RequestQuote(_) => "RequestQuote",
            Outcome::RequestPlace { .. } => "RequestPlace",
            Outcome::RequestCancel { .. } => "RequestCancel",
            Outcome::CopyText(_) => "CopyText",
        }
    }
}

#[derive(Debug)]
enum Phase {
    /// Picking tokens / amount / quote.
    Compose,
    /// Order placed; blocking on settlement. Holds the order UID; the
    /// coordinator threads the live [`TrackedOrder`] into `view`.
    Tracking(String),
}

impl Phase {
    /// Variant name for the GUI state trace.
    fn name(&self) -> &'static str {
        match self {
            Phase::Compose => "Compose",
            Phase::Tracking(_) => "Tracking",
        }
    }
}

#[derive(Debug)]
pub struct SwapPane {
    composer: SwapComposer,
    phase: Phase,
}

impl SwapPane {
    pub fn new() -> Self {
        Self {
            composer: SwapComposer::new(),
            phase: Phase::Compose,
        }
    }

    /// The UID this modal is blocking on, if any.
    pub fn tracking_uid(&self) -> Option<&str> {
        match &self.phase {
            Phase::Tracking(uid) => Some(uid.as_str()),
            _ => None,
        }
    }

    /// Coordinator feeds a quote (or its error) back into the composer.
    pub fn on_quote(&mut self, seq: u64, result: Result<QuoteResponse, String>) {
        self.composer
            .update(composer::Message::QuoteResult { seq, result });
    }

    /// Placement succeeded — switch to blocking status tracking.
    pub fn begin_tracking(&mut self, uid: String) {
        self.set_phase(Phase::Tracking(uid));
    }

    /// Placement failed — return to the composer with the error shown.
    pub fn placement_failed(&mut self, e: String) {
        self.composer.set_error(e);
        self.set_phase(Phase::Compose);
    }

    /// Phase transitions are driven by the coordinator through the `begin_*`
    /// setters above (never through `update`), so the state trace lives here
    /// rather than in an update wrapper.
    fn set_phase(&mut self, phase: Phase) {
        let before = self.phase.name();
        self.phase = phase;
        if before != self.phase.name() {
            crate::trace::state("swap", "phase", before, self.phase.name());
        }
    }

    pub fn update(&mut self, msg: Message) -> (Task<Message>, Option<Outcome>) {
        crate::trace_msg!("swap", &msg);
        let phase_before = self.phase.name();
        let (task, outcome) = self.update_inner(msg);
        if phase_before != self.phase.name() {
            crate::trace::state("swap", "phase", phase_before, self.phase.name());
        }
        if let Some(o) = &outcome {
            crate::trace::outcome("swap", o.name());
        }
        (task, outcome)
    }

    fn update_inner(&mut self, msg: Message) -> (Task<Message>, Option<Outcome>) {
        match msg {
            Message::Composer(cm) => {
                if !matches!(self.phase, Phase::Compose) {
                    return (Task::none(), None);
                }
                match self.composer.update(cm) {
                    Some(composer::Outcome::RequestQuote(draft)) => {
                        (Task::none(), Some(Outcome::RequestQuote(draft)))
                    }
                    Some(composer::Outcome::RequestPlace { draft, quote }) => {
                        // Stay in Compose: the coordinator opens the clear-signing
                        // review, which stays up (in its waiting phase) across the
                        // sign + submit and resolves the order itself. On success
                        // it drives us to `Tracking`; a cancel/failure leaves the
                        // composer untouched.
                        (Task::none(), Some(Outcome::RequestPlace { draft, quote }))
                    }
                    None => (Task::none(), None),
                }
            }
            Message::CancelOrder(uid) => (Task::none(), Some(Outcome::RequestCancel { uid })),
            Message::CopyExplorerLink(url) => (Task::none(), Some(Outcome::CopyText(url))),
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
        &'a self,
        t: KaoTheme,
        portfolio: &'a [LiveToken],
        tracked: Option<&'a TrackedOrder>,
        progress: f32,
    ) -> Element<'a, Message> {
        let (content, dismissable): (Element<'a, Message>, bool) = match &self.phase {
            Phase::Compose => (self.compose_view(t, portfolio), true),
            Phase::Tracking(_) => tracking_view(t, tracked),
        };

        // While placement or non-terminal settlement is in flight, the backdrop
        // is inert (surface 1 "blocks until settled"); Compose and a terminal
        // result dismiss normally.
        let on_backdrop = if dismissable {
            Message::Close
        } else {
            Message::BoxClickIgnored
        };

        modal_wrapper(
            t,
            MODAL_WIDTH,
            progress,
            on_backdrop,
            Message::BoxClickIgnored,
            content,
        )
    }

    fn compose_view<'a>(&'a self, t: KaoTheme, portfolio: &'a [LiveToken]) -> Element<'a, Message> {
        let header = column![
            row![
                text("(⇌ω⇌)").size(22).color(t.a3),
                Space::new().width(8),
                text("Swap").size(20).color(t.text).font(bold()),
                Space::new().width(Length::Fill),
                ghost_button(t, text("✕").size(15).color(t.sub)).on_press(Message::Close),
            ]
            .align_y(Alignment::Center),
            Space::new().height(6),
            text("Powered by CoW Protocol · MEV-protected · ERC-20 orders are gasless")
                .size(11)
                .color(t.sub)
                .font(mono()),
        ]
        .width(Length::Fill);

        // The form scrolls within a bounded height; the header and the action
        // buttons stay pinned so "Get quote" / "Place order" are always visible.
        let form = self.composer.view_body(t, portfolio).map(Message::Composer);
        let scroll_body = container(
            scrollable(container(form).padding(Padding {
                top: 0.0,
                right: 12.0,
                bottom: 0.0,
                left: 0.0,
            }))
            .height(Length::Shrink)
            .style(move |_, s| kao_scrollable_style(t, s)),
        )
        .max_height(FORM_MAX_HEIGHT);

        let actions = self.composer.view_actions(t).map(Message::Composer);

        column![
            header,
            Space::new().height(14),
            scroll_body,
            Space::new().height(14),
            actions,
        ]
        .width(Length::Fill)
        .into()
    }
}

/// Returns the tracking content and whether the modal is dismissable (true only
/// once the order is in a terminal state).
fn tracking_view<'a>(
    t: KaoTheme,
    tracked: Option<&'a TrackedOrder>,
) -> (Element<'a, Message>, bool) {
    let Some(o) = tracked else {
        // Order vanished from the list (shouldn't happen) — let the user out.
        let body = column![
            text("Order placed")
                .size(16)
                .color(t.text)
                .font(bold())
                .center(),
            Space::new().height(14),
            primary_button(t, "Close", true).on_press(Message::Close),
        ]
        .width(Length::Fill)
        .align_x(Alignment::Center);
        return (body.into(), true);
    };

    let (sell_s, _) = format_token_balance(o.sell_amount, o.sell_decimals);
    let pair = text(format!("{sell_s} {} → {}", o.sell_symbol, o.buy_symbol))
        .size(13)
        .color(t.sub)
        .font(mono());

    let terminal = o.status.is_terminal();
    let (face, headline) = match o.status {
        OrderStatus::Fulfilled => ("(◕‿◕)♡", "Swapped!"),
        OrderStatus::Cancelled => ("(._.)", "Order cancelled"),
        OrderStatus::Expired => ("(；一_一)", "Order expired"),
        OrderStatus::Open | OrderStatus::PresignaturePending => ("(｡･ω･｡)", "Waiting for solvers…"),
    };

    let mut body = column![
        text(face).size(34).color(t.a1).center(),
        Space::new().height(10),
        text(headline).size(17).color(t.text).font(bold()).center(),
        Space::new().height(6),
        pair,
        Space::new().height(12),
        status_badge(t, o.status),
    ]
    .width(Length::Fill)
    .align_x(Alignment::Center);

    if let (OrderStatus::Fulfilled, Some((_, got))) = (o.status, o.executed) {
        let (got_s, _) = format_token_balance(got, o.buy_decimals);
        body = body.push(Space::new().height(8));
        body = body.push(
            text(format!("Received {got_s} {}", o.buy_symbol))
                .size(13)
                .color(t.up)
                .font(bold()),
        );
    }

    // The order's CoW Explorer link — shown as soon as it's placed (waiting
    // or settled) so the user can follow it on the web. `None` only on chains
    // without a CoW deployment, where no order could be tracked here anyway.
    if let Some(url) = crate::cow::explorer_order_url(o.chain, &o.uid) {
        body = body.push(Space::new().height(16));
        body = body.push(explorer_link_button(t, url));
    }

    body = body.push(Space::new().height(18));
    if terminal {
        body = body.push(primary_button(t, "Done", true).on_press(Message::Close));
    } else {
        body = body.push(
            text("CoW solvers are matching your order. This can take a little while.")
                .size(11)
                .color(t.sub)
                .center(),
        );
        // Off-chain cancel is wired for ERC-20 orders only; EthFlow orders
        // cancel on-chain (deferred), so they show no cancel here.
        if !o.is_ethflow {
            body = body.push(Space::new().height(12));
            body = body.push(
                button(text("Cancel order").size(12).color(t.down).font(bold()))
                    .padding(Padding::from([6, 14]))
                    .on_press(Message::CancelOrder(o.uid.clone()))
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
                            radius: Radius::from(9),
                        },
                        ..button::Style::default()
                    }),
            );
        }
        body = body.push(Space::new().height(10));
        body = body.push(
            ghost_button(
                t,
                text("Hide & track in Apps")
                    .size(12)
                    .color(t.sub)
                    .font(bold()),
            )
            .on_press(Message::Close),
        );
    }

    (body.into(), terminal)
}

/// One full-width clickable button for the order's CoW Explorer link: an icon,
/// the action label, and a compact one-line URL preview. Clicking anywhere on
/// it copies the full link (we copy rather than open a browser — launching the
/// user's default browser would leak their IP + order UID outside the proxy
/// tunnel). The copy rides the coordinator's clipboard-clear path via
/// `Outcome::CopyText`.
fn explorer_link_button<'a>(t: KaoTheme, url: String) -> Element<'a, Message> {
    let preview = short_explorer_url(&url);
    let inner = row![
        text("↗").size(20).color(t.a1).font(bold()),
        Space::new().width(12),
        column![
            text("Copy CoW Explorer link")
                .size(13)
                .color(t.text)
                .font(bold()),
            Space::new().height(3),
            text(preview)
                .size(11)
                .color(t.a1)
                .font(mono())
                .wrapping(Wrapping::None),
        ]
        .width(Length::Fill),
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    button(inner)
        .padding(Padding::from([12, 16]))
        .width(Length::Fill)
        .on_press(Message::CopyExplorerLink(url))
        .style(move |_, status| {
            let bg = match status {
                button::Status::Hovered | button::Status::Pressed => with_alpha(t.a1, 0.16),
                _ => with_alpha(t.a1, 0.08),
            };
            button::Style {
                background: Some(Background::Color(bg)),
                text_color: t.text,
                border: Border {
                    color: with_alpha(t.a1, 0.35),
                    width: 1.0,
                    radius: Radius::from(12),
                },
                ..button::Style::default()
            }
        })
        .into()
}

/// Compact one-line preview of an explorer URL for display inside the button:
/// the `https://` scheme dropped and the long order UID elided in the middle.
/// The full URL (with scheme) is what actually gets copied.
fn short_explorer_url(url: &str) -> String {
    let bare = url.strip_prefix("https://").unwrap_or(url);
    let chars: Vec<char> = bare.chars().collect();
    // Keep enough head to show `…/orders/0xNNNNNN` and a short uid tail.
    const HEAD: usize = 34;
    const TAIL: usize = 8;
    if chars.len() <= HEAD + TAIL + 1 {
        return bare.to_string();
    }
    let head: String = chars[..HEAD].iter().collect();
    let tail: String = chars[chars.len() - TAIL..].iter().collect();
    format!("{head}…{tail}")
}

fn status_badge<'a>(t: KaoTheme, status: OrderStatus) -> Element<'a, Message> {
    let (fg, bg) = match status {
        OrderStatus::Fulfilled => (t.up, with_alpha(t.up, 0.12)),
        OrderStatus::Cancelled | OrderStatus::Expired => (t.down, with_alpha(t.down, 0.12)),
        OrderStatus::Open | OrderStatus::PresignaturePending => (t.sub, with_alpha(t.sub, 0.12)),
    };
    container(text(status.label()).size(11).color(fg).font(mono_bold()))
        .padding(Padding::from([3, 9]))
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
    use crate::cow::order::OrderKind;
    use crate::ui::wallet_dashboard::test_support::{click_text, texts};
    use alloy::primitives::{Address, U256, address};

    fn theme() -> KaoTheme {
        KaoTheme::for_kind(crate::ui::kao_theme::ThemeKind::Mint)
    }

    fn sell_pick() -> composer::SellPick {
        composer::SellPick {
            symbol: "WETH".into(),
            contract: Some(address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2")),
            decimals: 18,
            balance_raw: U256::from(2_000_000_000_000_000_000u64), // 2 WETH
        }
    }

    fn buy_pick() -> composer::BuyPick {
        composer::BuyPick {
            symbol: "USDC".into(),
            address: address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
            decimals: 6,
        }
    }

    /// A pane holding a valid 1 WETH → USDC draft.
    fn valid_pane() -> SwapPane {
        let mut pane = SwapPane::new();
        for msg in [
            composer::Message::SelectSell(sell_pick()),
            composer::Message::SelectBuy(buy_pick()),
            composer::Message::SetAmount("1".into()),
        ] {
            let (_, out) = pane.update(Message::Composer(msg));
            assert!(
                out.is_none(),
                "local composer setup never bubbles an outcome"
            );
        }
        pane
    }

    fn quote() -> QuoteResponse {
        QuoteResponse {
            quote: QuoteParams {
                sell_token: sell_pick().contract.unwrap(),
                buy_token: buy_pick().address,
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

    fn tracked(status: OrderStatus, is_ethflow: bool) -> TrackedOrder {
        TrackedOrder {
            uid: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            chain: crate::chain::Chain::Base,
            owner: Address::ZERO,
            kind: OrderKind::Sell,
            sell_token: address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            buy_token: address!("0x4200000000000000000000000000000000000006"),
            sell_symbol: "USDC".into(),
            buy_symbol: "WETH".into(),
            sell_amount: U256::from(1_000_000_000u64), // 1000 USDC
            buy_amount: U256::from(500_000_000_000_000_000u64),
            sell_decimals: 6,
            buy_decimals: 18,
            valid_to: 1_800_000_000,
            status,
            executed: None,
            is_ethflow,
        }
    }

    fn click_get_quote(pane: &SwapPane) -> Vec<Message> {
        click_text(pane.compose_view(theme(), &[]), "Get quote")
    }

    #[test]
    fn get_quote_stays_disabled_until_tokens_and_amount_are_valid() {
        let mut pane = SwapPane::new();
        assert!(
            click_get_quote(&pane).is_empty(),
            "Get quote must be inert with no tokens selected"
        );

        let _ = pane.update(Message::Composer(
            composer::Message::SelectSell(sell_pick()),
        ));
        let _ = pane.update(Message::Composer(composer::Message::SelectBuy(buy_pick())));
        let _ = pane.update(Message::Composer(composer::Message::SetAmount("5".into())));
        assert!(
            click_get_quote(&pane).is_empty(),
            "Get quote must stay disabled for an over-balance amount"
        );

        let _ = pane.update(Message::Composer(composer::Message::SetAmount("1".into())));
        let clicks = click_get_quote(&pane);
        assert!(
            matches!(
                clicks.as_slice(),
                [Message::Composer(composer::Message::GetQuote)]
            ),
            "a valid amount must publish GetQuote: {clicks:?}"
        );
        let (_, out) = pane.update(Message::Composer(composer::Message::GetQuote));
        assert!(
            matches!(
                out,
                Some(Outcome::RequestQuote(ref d))
                    if d.sell_amount == U256::from(1_000_000_000_000_000_000u64)
            ),
            "the clicked action must request a quote for the entered amount"
        );
    }

    #[test]
    fn quote_loading_error_and_place_flow_through_the_action_row() {
        let mut pane = valid_pane();
        let (_, out) = pane.update(Message::Composer(composer::Message::GetQuote));
        assert!(matches!(out, Some(Outcome::RequestQuote(_))));

        let loading = texts(pane.compose_view(theme(), &[]));
        assert!(
            loading.iter().any(|s| s == "Getting quote…"),
            "loading label should replace Get quote: {loading:?}"
        );
        assert!(
            click_text(pane.compose_view(theme(), &[]), "Getting quote…").is_empty(),
            "the loading action must be inert"
        );

        pane.on_quote(1, Err("quote failed: no route".into()));
        let failed = texts(pane.compose_view(theme(), &[]));
        assert!(
            failed.iter().any(|s| s == "quote failed: no route"),
            "the quote error must render inline: {failed:?}"
        );
        assert!(
            failed.iter().any(|s| s == "Get quote"),
            "a failed quote must restore the retry action: {failed:?}"
        );
        assert!(
            !failed.iter().any(|s| s == "Getting quote…"),
            "the loading state must be cleared on error"
        );

        // Retry, then land a quote and place from the pinned action row.
        let (_, out) = pane.update(Message::Composer(composer::Message::GetQuote));
        assert!(matches!(out, Some(Outcome::RequestQuote(_))));
        pane.on_quote(2, Ok(quote()));
        let ready = texts(pane.compose_view(theme(), &[]));
        assert!(
            ready.iter().any(|s| s == "Place order") && ready.iter().any(|s| s == "Edit"),
            "a quote must swap in Edit / Place order: {ready:?}"
        );
        assert!(
            ready.iter().any(|s| s == "Receive (est.)"),
            "the quote summary must render: {ready:?}"
        );

        let clicks = click_text(pane.compose_view(theme(), &[]), "Place order");
        assert!(
            matches!(
                clicks.as_slice(),
                [Message::Composer(composer::Message::Place)]
            ),
            "Place order must publish the composer Place message: {clicks:?}"
        );
        let (_, out) = pane.update(Message::Composer(composer::Message::Place));
        match out {
            Some(Outcome::RequestPlace {
                draft,
                quote: placed,
            }) => {
                assert_eq!(draft.sell_amount, U256::from(1_000_000_000_000_000_000u64));
                assert_eq!(placed.quote.buy_amount, U256::from(2_000_000_000u64));
            }
            other => panic!("expected RequestPlace, got {other:?}"),
        }

        // Edit returns to quote entry and drops the held quote.
        let clicks = click_text(pane.compose_view(theme(), &[]), "Edit");
        assert!(
            matches!(
                clicks.as_slice(),
                [Message::Composer(composer::Message::EditQuote)]
            ),
            "Edit must publish EditQuote: {clicks:?}"
        );
        let (_, out) = pane.update(Message::Composer(composer::Message::EditQuote));
        assert!(out.is_none());
        let edited = texts(pane.compose_view(theme(), &[]));
        assert!(
            edited.iter().any(|s| s == "Get quote") && !edited.iter().any(|s| s == "Place order"),
            "editing must return to Get quote: {edited:?}"
        );
    }

    #[test]
    fn tracking_freezes_composer_and_blocks_backdrop_until_terminal() {
        let mut pane = valid_pane();
        let uid = "0xabc123";
        pane.begin_tracking(uid.into());
        assert_eq!(pane.tracking_uid(), Some(uid));
        assert!(matches!(pane.phase, Phase::Tracking(_)));

        // Both edits are swallowed: the original 1 WETH draft is still the only
        // valid one once the pane returns to Compose below.
        let (_, out) = pane.update(Message::Composer(composer::Message::SetAmount("5".into())));
        assert!(out.is_none());
        let (_, out) = pane.update(Message::Composer(composer::Message::GetQuote));
        assert!(out.is_none(), "no quote may be requested while tracking");

        // Waiting: backdrop dismissal is blocked, but explicit cancel/copy/hide
        // are wired.
        let mut order = tracked(OrderStatus::Open, false);
        let (view, dismissable) = tracking_view(theme(), Some(&order));
        assert!(!dismissable, "an open order must block backdrop dismissal");
        let shown = texts(view);
        for needle in [
            "Waiting for solvers…",
            "Cancel order",
            "Copy CoW Explorer link",
            "Hide & track in Apps",
        ] {
            assert!(
                shown.iter().any(|s| s == needle),
                "waiting view is missing {needle:?}: {shown:?}"
            );
        }

        let (view, _) = tracking_view(theme(), Some(&order));
        let clicks = click_text(view, "Cancel order");
        match clicks.as_slice() {
            [Message::CancelOrder(clicked)] => assert_eq!(clicked, &order.uid),
            other => panic!("Cancel order must emit CancelOrder(uid): {other:?}"),
        }

        let expected_url = crate::cow::explorer_order_url(order.chain, &order.uid).unwrap();
        let (view, _) = tracking_view(theme(), Some(&order));
        let clicks = click_text(view, "Copy CoW Explorer link");
        match clicks.as_slice() {
            [Message::CopyExplorerLink(url)] => assert_eq!(url, &expected_url),
            other => panic!("explorer link must emit CopyExplorerLink: {other:?}"),
        }

        let (view, _) = tracking_view(theme(), Some(&order));
        let clicks = click_text(view, "Hide & track in Apps");
        assert!(
            matches!(clicks.as_slice(), [Message::Close]),
            "Hide & track must close the modal: {clicks:?}"
        );

        // EthFlow orders cancel on-chain, so the off-chain cancel is hidden.
        order.is_ethflow = true;
        let (view, _) = tracking_view(theme(), Some(&order));
        let shown = texts(view);
        assert!(
            !shown.iter().any(|s| s == "Cancel order"),
            "EthFlow must not offer off-chain cancel: {shown:?}"
        );
        order.is_ethflow = false;

        // Terminal: dismissal is allowed, Done closes, and cancel is gone.
        order.status = OrderStatus::Fulfilled;
        order.executed = Some((order.sell_amount, U256::from(1_999_000_000u64)));
        let (view, dismissable) = tracking_view(theme(), Some(&order));
        assert!(dismissable, "a settled order must be dismissable");
        let shown = texts(view);
        assert!(
            shown.iter().any(|s| s == "Swapped!"),
            "fulfilled view should celebrate: {shown:?}"
        );
        assert!(
            shown.iter().any(|s| s == "Done"),
            "fulfilled view must offer Done: {shown:?}"
        );
        assert!(
            !shown.iter().any(|s| s == "Cancel order"),
            "a terminal order must not offer cancel: {shown:?}"
        );
        let (view, _) = tracking_view(theme(), Some(&order));
        let clicks = click_text(view, "Done");
        assert!(
            matches!(clicks.as_slice(), [Message::Close]),
            "Done must close the modal: {clicks:?}"
        );

        // A failed placement drops the pane back to Compose with the error.
        pane.placement_failed("signing rejected".into());
        assert!(matches!(pane.phase, Phase::Compose));
        assert_eq!(pane.tracking_uid(), None);
        let shown = texts(pane.compose_view(theme(), &[]));
        assert!(
            shown.iter().any(|s| s == "signing rejected"),
            "placement error must render in the composer: {shown:?}"
        );
        assert!(
            !shown.iter().any(|s| s == "Getting quote…"),
            "the swallowed GetQuote must not leave a phantom loading state: {shown:?}"
        );
        // The swallowed 5 WETH edit would be over balance; quoting now proves the
        // original 1 WETH draft survived the tracking phase.
        let (_, out) = pane.update(Message::Composer(composer::Message::GetQuote));
        assert!(
            matches!(
                out,
                Some(Outcome::RequestQuote(ref d))
                    if d.sell_amount == U256::from(1_000_000_000_000_000_000u64)
            ),
            "composer edits during tracking must not reach the draft"
        );
    }

    #[test]
    fn stale_quote_after_editing_the_amount_is_rejected() {
        let mut pane = valid_pane();
        let (_, out) = pane.update(Message::Composer(composer::Message::GetQuote));
        assert!(matches!(out, Some(Outcome::RequestQuote(_))));

        // Amount entry stays live while "Getting quote…" is showing.
        let (_, out) = pane.update(Message::Composer(composer::Message::SetAmount(
            "0.5".into(),
        )));
        assert!(out.is_none());

        // The response for the old 1.0 draft lands after that edit. It must not
        // become the quote for the 0.5 draft.
        pane.on_quote(1, Ok(quote()));
        let shown = texts(pane.compose_view(theme(), &[]));
        assert!(
            shown.iter().any(|s| s == "Get quote") && !shown.iter().any(|s| s == "Place order"),
            "a stale quote must leave the action at Get quote: {shown:?}"
        );
        let (_, out) = pane.update(Message::Composer(composer::Message::Place));
        assert!(
            out.is_none(),
            "Place must not pair the stale 1.0 quote with the edited 0.5 draft"
        );
    }

    #[test]
    fn an_older_quote_cannot_overtake_a_newer_request() {
        let mut pane = valid_pane();
        let _ = pane.update(Message::Composer(composer::Message::GetQuote));
        let _ = pane.update(Message::Composer(composer::Message::SetAmount(
            "0.5".into(),
        )));
        let (_, out) = pane.update(Message::Composer(composer::Message::GetQuote));
        assert!(matches!(out, Some(Outcome::RequestQuote(_))));

        // The first request's answer cannot stand in for the second request.
        pane.on_quote(1, Ok(quote()));
        assert!(
            !texts(pane.compose_view(theme(), &[]))
                .iter()
                .any(|s| s == "Place order"),
            "an older quote must not unlock Place for the newer draft"
        );

        pane.on_quote(2, Ok(quote()));
        assert!(
            texts(pane.compose_view(theme(), &[]))
                .iter()
                .any(|s| s == "Place order"),
            "the matching quote should unlock Place"
        );
    }

    #[test]
    fn short_explorer_url_drops_scheme_and_elides_long_uid() {
        let url = "https://explorer.cow.fi/base/orders/0xad599b7aa5710f9de3aa53d6b7f02e829a7f96245be85ea184b02eb1785ae5b56ff87f9ee53c1b22d3b74bb6dc191e11b45734d66a3e4edb";
        let short = short_explorer_url(url);
        assert!(!short.contains("https://"), "scheme should be dropped");
        assert!(short.contains('…'), "long uid should be middle-elided");
        assert!(
            short.starts_with("explorer.cow.fi/base/orders/0x"),
            "host + order path should be preserved: {short}"
        );
        // Tail keeps the last 8 chars of the uid so the row is still identifiable.
        assert!(
            short.ends_with("6a3e4edb"),
            "uid tail should survive: {short}"
        );
        // Comfortably one line — far shorter than the ~150-char raw URL.
        assert!(short.chars().count() < 60, "preview must stay compact");
    }

    #[test]
    fn short_explorer_url_leaves_short_inputs_intact() {
        // Nothing to elide — just the scheme is stripped.
        assert_eq!(
            short_explorer_url("https://explorer.cow.fi/orders/0xabc"),
            "explorer.cow.fi/orders/0xabc"
        );
    }
}
