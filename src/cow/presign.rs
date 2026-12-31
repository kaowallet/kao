//! Pre-signed orders: how an account that can't produce a signature places a CoW order.
//!
//! A contract account whose only key signs WebAuthn assertions has no ECDSA signature to give the
//! orderbook. It approves the order on chain instead — `setPreSignature(uid, true)` on the
//! settlement contract — and the order is posted with the `presign` scheme, which carries the
//! owner's address where a signature would be. Cancelling is on chain too: `invalidateOrder(uid)`
//! marks the order filled, so it can never trade.

use alloy::primitives::{Address, B256, Bytes, U256};
use alloy::sol;
use alloy::sol_types::SolCall;

use super::api::OrderCreation;
use super::order::{self, Order};
use crate::chain::Chain;

sol! {
    function setPreSignature(bytes orderUid, bool signed);
    function invalidateOrder(bytes orderUid);
}

/// A sell order and everything derived from it. Built from the same inputs at review, at
/// signing and when posting, so all three name the same order.
#[derive(Debug, Clone)]
pub struct PresignOrder {
    pub order: Order,
    /// `digest ‖ owner ‖ validTo`: what the account pre-signs and the orderbook files it under.
    pub uid: [u8; 56],
    /// The appData pre-image the order's `appData` hash commits to.
    pub full_app_data: String,
    pub app_data_hash: B256,
}

#[allow(clippy::too_many_arguments)]
/// The market sell order `owner` places for `sell_amount` of `sell_token`, receiving itself.
pub fn build(
    chain: Chain,
    owner: Address,
    sell_token: Address,
    buy_token: Address,
    sell_amount: U256,
    quoted_buy_amount: U256,
    valid_to: u32,
    slippage_bps: u16,
) -> PresignOrder {
    let (full_app_data, app_data_hash) = super::market_app_data(slippage_bps);
    let order = order::build_sell_order(
        sell_token,
        buy_token,
        owner,
        sell_amount,
        quoted_buy_amount,
        valid_to,
        slippage_bps,
        app_data_hash,
    );
    let digest = order::order_digest(&order, &order::cow_domain(chain));
    let uid = order::order_uid(digest, owner, valid_to);
    PresignOrder {
        order,
        uid,
        full_app_data,
        app_data_hash,
    }
}

/// `setPreSignature(uid, true)`, sent to [`super::SETTLEMENT`] by the order's owner.
pub fn presign_calldata(uid: &[u8; 56]) -> Bytes {
    setPreSignatureCall {
        orderUid: Bytes::copy_from_slice(uid),
        signed: true,
    }
    .abi_encode()
    .into()
}

/// `invalidateOrder(uid)`, sent to [`super::SETTLEMENT`] by the order's owner.
pub fn invalidate_calldata(uid: &[u8]) -> Bytes {
    invalidateOrderCall {
        orderUid: Bytes::copy_from_slice(uid),
    }
    .abi_encode()
    .into()
}

/// The approvals of the vault relayer (calldata for the sell token) that selling `sell` takes on
/// top of `allowance`, when the owner's other open orders of that token still have `open_sells`
/// to sell. The relayer has one allowance per token, so all of them draw on it: approving only
/// `sell` would leave the others unable to fill.
///
/// None when the allowance already covers everything; otherwise one for exactly the total, never
/// unlimited, behind a reset to zero when some allowance is left (USDT refuses to change a
/// non-zero allowance).
pub fn approvals(allowance: U256, sell: U256, open_sells: U256) -> Vec<Bytes> {
    let total = sell.saturating_add(open_sells);
    if allowance >= total {
        return Vec::new();
    }
    let mut out = Vec::new();
    if !allowance.is_zero() {
        out.push(super::onchain::approve_calldata(U256::ZERO));
    }
    out.push(super::onchain::approve_calldata(total));
    out
}

/// What is left to send of the `reviewed` approvals for an order selling `sell`, now that the
/// allowance is `allowance`: always the tail of what was reviewed, never anything else. Empty
/// when the allowance is already enough (a retry after the approval landed). An error when the
/// allowance moved so that the reviewed approvals no longer do the job.
pub fn outstanding(reviewed: &[Bytes], allowance: U256, sell: U256) -> Result<Vec<Bytes>, String> {
    let target = match reviewed.last() {
        Some(last) => super::onchain::approved_amount(last)
            .ok_or("internal: the reviewed approval is not an approval for CoW")?,
        None => sell,
    };
    if target < sell {
        return Err("internal: the reviewed approval is smaller than the order".to_string());
    }
    let todo = approvals(allowance, target, U256::ZERO);
    if !reviewed.ends_with(&todo) {
        return Err("token allowance changed since review — go back and review again".to_string());
    }
    Ok(todo)
}

/// The orderbook body for `p`. A pre-signed order carries its owner where the signature goes.
pub fn order_body(p: &PresignOrder, owner: Address, quote_id: Option<i64>) -> OrderCreation {
    OrderCreation {
        sell_token: p.order.sellToken,
        buy_token: p.order.buyToken,
        receiver: p.order.receiver,
        sell_amount: p.order.sellAmount,
        buy_amount: p.order.buyAmount,
        valid_to: p.order.validTo,
        app_data: p.full_app_data.clone(),
        app_data_hash: format!("{:#x}", p.app_data_hash),
        fee_amount: p.order.feeAmount,
        kind: "sell".to_string(),
        partially_fillable: false,
        sell_token_balance: "erc20".to_string(),
        buy_token_balance: "erc20".to_string(),
        signing_scheme: "presign".to_string(),
        signature: format!("{owner:#x}"),
        from: owner,
        quote_id,
    }
}

/// Whether the orderbook's refusal says it already has this order: posting it twice is fine.
pub fn already_posted(error: &str) -> bool {
    let e = error.to_lowercase();
    e.contains("already exists") || e.contains("duplicate")
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::address;

    fn sample() -> PresignOrder {
        build(
            Chain::Mainnet,
            address!("0x5fD897f9C689885D3e21b812Dda1BcE23f41Ebf3"),
            address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
            address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
            U256::from(1_000_000u64),
            U256::from(300_000_000_000_000u64),
            1_900_000_000,
            50,
        )
    }

    /// Selectors as `cast sig` gives them for the settlement contract's two functions.
    #[test]
    fn calldata_carries_the_uid_under_the_settlement_selectors() {
        let p = sample();
        let presign = presign_calldata(&p.uid);
        assert_eq!(presign[..4], [0xec, 0x6c, 0xb1, 0x3f]);
        let call = setPreSignatureCall::abi_decode(&presign).unwrap();
        assert_eq!(call.orderUid.as_ref(), p.uid);
        assert!(call.signed);

        let invalidate = invalidate_calldata(&p.uid);
        assert_eq!(invalidate[..4], [0x15, 0x33, 0x7b, 0xc0]);
        let call = invalidateOrderCall::abi_decode(&invalidate).unwrap();
        assert_eq!(call.orderUid.as_ref(), p.uid);
    }

    #[test]
    fn the_uid_names_the_order_its_owner_and_its_expiry() {
        let p = sample();
        let digest = order::order_digest(&p.order, &order::cow_domain(Chain::Mainnet));
        assert_eq!(p.uid[..32], digest[..]);
        assert_eq!(p.uid[32..52], p.order.receiver[..]);
        assert_eq!(p.uid[52..], 1_900_000_000u32.to_be_bytes());
        // Another chain is another order.
        let mut other = sample();
        other.uid = build(
            Chain::Base,
            p.order.receiver,
            p.order.sellToken,
            p.order.buyToken,
            p.order.sellAmount,
            U256::from(300_000_000_000_000u64),
            1_900_000_000,
            50,
        )
        .uid;
        assert_ne!(other.uid, p.uid);
    }

    #[test]
    fn the_body_is_a_presign_order_from_its_owner() {
        let p = sample();
        let owner = p.order.receiver;
        let body = order_body(&p, owner, Some(7));
        assert_eq!(body.signing_scheme, "presign");
        assert_eq!(body.signature, format!("{owner:#x}"));
        assert_eq!(body.signature.len(), 42);
        assert_eq!(body.from, owner);
        assert_eq!(body.receiver, owner);
        assert_eq!(body.buy_amount, p.order.buyAmount);
        assert_eq!(body.app_data_hash, format!("{:#x}", p.app_data_hash));
        assert_eq!(body.quote_id, Some(7));
    }

    #[test]
    fn approvals_cover_the_three_allowance_cases() {
        use crate::cow::onchain::approve_calldata;
        let need = U256::from(100u64);
        let none = U256::ZERO;
        assert!(approvals(need, need, none).is_empty());
        assert_eq!(
            approvals(U256::ZERO, need, none),
            vec![approve_calldata(need)]
        );
        assert_eq!(
            approvals(U256::from(1u64), need, none),
            vec![approve_calldata(U256::ZERO), approve_calldata(need)]
        );
    }

    /// The first order's allowance (100) covers a second one of 60 on its own, but not both.
    #[test]
    fn approvals_leave_room_for_open_orders() {
        use crate::cow::onchain::approve_calldata;
        let (open, sell) = (U256::from(100u64), U256::from(60u64));
        assert_eq!(
            approvals(open, sell, open),
            vec![
                approve_calldata(U256::ZERO),
                approve_calldata(U256::from(160u64))
            ]
        );
        assert!(approvals(U256::from(160u64), sell, open).is_empty());
        // An old unlimited approval still covers everything, and the total can't wrap.
        assert!(approvals(U256::MAX, sell, open).is_empty());
        assert!(approvals(U256::MAX, sell, U256::MAX).is_empty());
    }

    #[test]
    fn only_the_reviewed_approvals_are_ever_outstanding() {
        use crate::cow::onchain::approve_calldata;
        let n = |v: u64| U256::from(v);
        let (reset, approve) = (approve_calldata(n(0)), approve_calldata(n(160)));
        let both = vec![reset.clone(), approve.clone()];
        // Nothing moved; the reset landed; both landed.
        assert_eq!(outstanding(&both, n(5), n(60)).unwrap(), both);
        assert_eq!(
            outstanding(&both, n(0), n(60)).unwrap(),
            vec![approve.clone()]
        );
        assert!(outstanding(&both, n(160), n(60)).unwrap().is_empty());
        // An allowance appeared that the review showed no reset for.
        assert!(outstanding(&[approve], n(5), n(60)).is_err());
        // Nothing was reviewed: fine only while the allowance covers the order.
        assert!(outstanding(&[], n(60), n(60)).unwrap().is_empty());
        assert!(outstanding(&[], n(59), n(60)).is_err());
        // Never an approval that can't carry the order, nor something that isn't one.
        assert!(outstanding(&[approve_calldata(n(59))], n(0), n(60)).is_err());
        assert!(outstanding(&[Bytes::from_static(&[1, 2, 3])], n(0), n(60)).is_err());
    }

    #[test]
    fn a_duplicate_refusal_is_recognised() {
        assert!(already_posted(
            "cow create order: 400: order already exists"
        ));
        assert!(already_posted("cow create order: 400: DuplicatedOrder"));
        assert!(!already_posted(
            "cow create order: 400: InsufficientAllowance"
        ));
    }
}
