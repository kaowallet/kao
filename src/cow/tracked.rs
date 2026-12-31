//! In-session record of an order the user has placed, plus the orderbook's
//! status enum. The dashboard owns a `Vec<TrackedOrder>` so a placed order
//! survives closing the swap modal and navigating between panes; a polling
//! subscription refreshes each non-terminal order's [`OrderStatus`].

use alloy::primitives::{Address, U256};
use serde::{Deserialize, Serialize};

use crate::chain::Chain;

use super::order::OrderKind;

/// Orderbook order status. Wire values: `presignaturePending`, `open`,
/// `fulfilled`, `cancelled`, `expired`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderStatus {
    /// Awaiting an on-chain pre-signature (presign orders) — transient.
    PresignaturePending,
    /// Live in the orderbook, not yet (fully) settled.
    Open,
    /// Fully settled.
    Fulfilled,
    /// Cancelled (off-chain signed cancel, or on-chain for EthFlow).
    Cancelled,
    /// `validTo` passed without (full) settlement.
    Expired,
}

impl OrderStatus {
    /// Whether the order has reached a final state and no longer needs
    /// polling. The poll subscription self-disables once every tracked order
    /// is terminal.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            OrderStatus::Fulfilled | OrderStatus::Cancelled | OrderStatus::Expired
        )
    }

    /// Short human label for the status badge.
    pub fn label(self) -> &'static str {
        match self {
            OrderStatus::PresignaturePending => "Pending",
            OrderStatus::Open => "Open",
            OrderStatus::Fulfilled => "Filled",
            OrderStatus::Cancelled => "Cancelled",
            OrderStatus::Expired => "Expired",
        }
    }
}

/// One order the user placed this session, with enough metadata to render a row
/// (symbols + amounts + decimals) without re-fetching. Fields are scalar /
/// serde-able so a future redb-backed persistent store is a clean follow-up.
#[derive(Debug, Clone)]
pub struct TrackedOrder {
    /// 56-byte UID, `0x`-prefixed hex (112 hex chars). Orderbook poll key.
    pub uid: String,
    pub chain: Chain,
    /// The wallet address that placed the order. The Apps list filters to the
    /// active account so switching accounts doesn't show another's orders.
    pub owner: Address,
    /// Order side — always `Sell` in v1; kept for wire/display fidelity.
    #[allow(dead_code)]
    pub kind: OrderKind,
    /// The ERC-20 sold (WETH for a native sell — see `is_ethflow`). Carried so
    /// the post-fill targeted balance refresh knows which contract to refetch.
    pub sell_token: Address,
    /// The ERC-20 bought. Same purpose as `sell_token` for the buy leg.
    pub buy_token: Address,
    pub sell_symbol: String,
    pub buy_symbol: String,
    /// Amount sold (atoms).
    pub sell_amount: U256,
    /// Minimum buy amount signed (atoms) — the user's slippage floor.
    pub buy_amount: U256,
    pub sell_decimals: u8,
    pub buy_decimals: u8,
    /// Unix timestamp the order is valid until — the value signed for ERC-20
    /// orders, or `userValidTo` for EthFlow. Doubles as the newest-first sort
    /// key for the Apps order list (≈ creation time for market orders), so a
    /// fetched history page interleaves correctly with this session's orders.
    pub valid_to: u32,
    pub status: OrderStatus,
    /// `(executedSellAmount, executedBuyAmount)` once (partially) filled.
    pub executed: Option<(U256, U256)>,
    /// Native-ETH order placed via EthFlow — cancellation is on-chain, not a
    /// signed DELETE.
    pub is_ethflow: bool,
}

impl TrackedOrder {
    /// Fold a fresh status poll into this record. Executed amounts only ever
    /// move forward, so a poll that omits them (e.g. a 404 mapped elsewhere)
    /// never clears a known fill.
    pub fn apply_status(&mut self, status: OrderStatus, executed: Option<(U256, U256)>) {
        self.status = status;
        if executed.is_some() {
            self.executed = executed;
        }
    }
}

/// How much of `token` the open orders of `owner` on `chain` still have to sell: what the vault
/// relayer's allowance must keep covering besides a new order.
///
/// `session` is what this session tracked, `orderbook` what CoW lists. Either can be behind, so
/// an order counts when one of them has it open and neither has it finished. One only the
/// orderbook knows, still waiting for its pre-signature, was never placed. EthFlow orders sell
/// the EthFlow contract's WETH, not the owner's.
pub fn open_sells(
    session: &[TrackedOrder],
    orderbook: &[TrackedOrder],
    owner: Address,
    chain: Chain,
    token: Address,
    now: u64,
) -> U256 {
    use std::collections::HashMap;
    // uid → (open, finished, left to sell)
    let mut orders: HashMap<&str, (bool, bool, U256)> = HashMap::new();
    for o in session.iter().chain(orderbook) {
        if o.owner != owner || o.chain != chain || o.sell_token != token || o.is_ethflow {
            continue;
        }
        let sold = o.executed.map_or(U256::ZERO, |(sell, _)| sell);
        let left = o.sell_amount.saturating_sub(sold);
        let e = orders.entry(o.uid.as_str()).or_insert((false, false, left));
        e.0 |= o.status == OrderStatus::Open;
        e.1 |= o.status.is_terminal() || u64::from(o.valid_to) <= now;
        e.2 = e.2.min(left);
    }
    orders
        .into_values()
        .filter(|(open, finished, _)| *open && !finished)
        .fold(U256::ZERO, |sum, (_, _, left)| sum.saturating_add(left))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::address;

    fn order() -> TrackedOrder {
        TrackedOrder {
            uid: "0x00".to_string(),
            chain: Chain::Base,
            owner: address!("0x1111111111111111111111111111111111111111"),
            kind: OrderKind::Sell,
            sell_token: address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            buy_token: address!("0x4200000000000000000000000000000000000006"),
            sell_symbol: "USDC".into(),
            buy_symbol: "WETH".into(),
            sell_amount: U256::from(1_000_000u64),
            buy_amount: U256::from(1u64),
            sell_decimals: 6,
            buy_decimals: 18,
            valid_to: 0,
            status: OrderStatus::Open,
            executed: None,
            is_ethflow: false,
        }
    }

    #[test]
    fn open_sells_counts_each_live_order_of_the_token_once() {
        let base = TrackedOrder {
            valid_to: 1_000,
            ..order()
        };
        let with = |uid: &str, f: &dyn Fn(&mut TrackedOrder)| {
            let mut o = base.clone();
            o.uid = uid.into();
            f(&mut o);
            o
        };
        let sum = |session: &[TrackedOrder], book: &[TrackedOrder]| {
            open_sells(session, book, base.owner, base.chain, base.sell_token, 500)
        };
        let one = base.sell_amount;
        let a = with("a", &|_| {});
        let b = with("b", &|_| {});
        assert_eq!(sum(&[], &[]), U256::ZERO);
        // Known to both sides: once. Known to one: still counted.
        assert_eq!(sum(std::slice::from_ref(&a), &[a.clone(), b]), one + one);
        // Finished on either side: gone.
        let cancelled = with("a", &|o| o.status = OrderStatus::Cancelled);
        assert_eq!(
            sum(std::slice::from_ref(&cancelled), std::slice::from_ref(&a)),
            U256::ZERO
        );
        assert_eq!(sum(std::slice::from_ref(&a), &[cancelled]), U256::ZERO);
        // A pre-signature the orderbook hasn't seen yet counts only if this session placed it.
        let pending = with("a", &|o| o.status = OrderStatus::PresignaturePending);
        assert_eq!(sum(&[], std::slice::from_ref(&pending)), U256::ZERO);
        assert_eq!(sum(&[a], &[pending]), one);
        // Only what is left of a partial fill.
        let partly = with("a", &|o| o.executed = Some((U256::from(1u64), U256::ZERO)));
        assert_eq!(sum(&[partly], &[]), one - U256::from(1u64));
        // Expired, native, or another token, chain or owner: not this allowance.
        let others = [
            with("c", &|o| o.valid_to = 500),
            with("d", &|o| o.is_ethflow = true),
            with("e", &|o| o.sell_token = o.buy_token),
            with("f", &|o| o.chain = Chain::Mainnet),
            with("g", &|o| o.owner = Address::ZERO),
        ];
        assert_eq!(sum(&others, &others), U256::ZERO);
    }

    #[test]
    fn terminal_classification() {
        assert!(!OrderStatus::Open.is_terminal());
        assert!(!OrderStatus::PresignaturePending.is_terminal());
        assert!(OrderStatus::Fulfilled.is_terminal());
        assert!(OrderStatus::Cancelled.is_terminal());
        assert!(OrderStatus::Expired.is_terminal());
    }

    #[test]
    fn apply_status_updates_and_preserves_fill() {
        let mut o = order();
        o.apply_status(
            OrderStatus::Fulfilled,
            Some((U256::from(1_000_000u64), U256::from(5u64))),
        );
        assert_eq!(o.status, OrderStatus::Fulfilled);
        assert_eq!(
            o.executed,
            Some((U256::from(1_000_000u64), U256::from(5u64)))
        );
        // A later poll without executed amounts must not wipe the fill.
        o.apply_status(OrderStatus::Fulfilled, None);
        assert_eq!(
            o.executed,
            Some((U256::from(1_000_000u64), U256::from(5u64)))
        );
    }

    #[test]
    fn status_serde_wire_values() {
        assert_eq!(
            serde_json::to_string(&OrderStatus::PresignaturePending).unwrap(),
            "\"presignaturePending\""
        );
        assert_eq!(
            serde_json::from_str::<OrderStatus>("\"fulfilled\"").unwrap(),
            OrderStatus::Fulfilled
        );
    }
}
