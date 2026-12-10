//! Running a bunker operation: prepare → (review) → execute → confirm.
//!
//! - [`prepare`] reads the Safe live, checks it is still the 1-of-1 the
//!   wallet thinks it is, wraps the legs with the rotation, pins the Safe
//!   nonce and hash, and **simulates the exact `execTransaction` from
//!   `K_n`**. A bunker transaction that reverts on-chain is the one outcome
//!   that exposes `K_n` without rotating it away, so nothing is signed
//!   unless the preflight passes.
//! - [`execute`] re-derives `K_n`, re-checks the batch, and has `K_n` send
//!   `execTransaction` itself with the pre-validated signature.
//! - [`confirm`] (after the receipt) checks the Safe's owner is now
//!   `K_n+1` and returns the advanced state for the caller to persist.
//! - [`reconcile`] finds the Safe's actual owner in the key chain when the
//!   stored index is behind (a crash after broadcast, a dropped receipt).

use alloy::network::Ethereum;
use alloy::primitives::{Address, B256, U256};
use alloy::providers::{Provider, RootProvider};
use alloy::rpc::types::{TransactionInput, TransactionRequest};
use alloy::sol_types::SolCall;

use crate::chain::Chain;
use crate::net::BalanceFetcher;
use crate::safe::tx::{
    ExecSendError, ExecSent, SafeTxInput, build_safe_tx_with_nonce, current_safe_nonce,
    encode_exec_transaction, execute_safe_tx_guarded, safe_domain, safe_tx_hash,
    verify_safe_tx_before_signing,
};
use crate::safe::{SafeTx, execTransactionCall};
use crate::wallet::KaoSigner;

use super::BunkerState;
use super::contracts::{MULTISEND, MULTISEND_CALL_ONLY, SIGN_MESSAGE_LIB};
use super::keys::BunkerRoot;
use super::rotate::{Leg, Rotation, prevalidated_signature, unwrap, wrap};

/// Gas the next key is funded for. Generous on purpose: the next operation
/// is unknown (a swap's approve + presign batch runs ~250k). What the
/// operation doesn't burn stays on a retired key — a public key worth only
/// that dust.
pub const TOPUP_GAS: u64 = 500_000;

/// The least a top-up is worth on an OP-stack chain, where the L1 data fee
/// is charged on top of `gas × price` and L2 gas prices are near zero.
const L2_TOPUP_FLOOR_WEI: u128 = 30_000_000_000_000; // 0.00003 ETH

/// Why an operation can't be prepared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareError {
    /// The Safe's owners/threshold aren't the stored bunker key at `1`.
    /// [`reconcile`] may recover (the index is behind); otherwise the Safe
    /// was changed outside Kao.
    OwnerDrift(String),
    /// `K_n` can't pay for the transaction. Sending ETH *to* `key` from any
    /// account fixes it without revealing anything (receiving doesn't sign).
    Underfunded {
        key: Address,
        need: U256,
        have: U256,
    },
    /// Anything else, user-facing text.
    Other(String),
}

impl std::fmt::Display for PrepareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OwnerDrift(s) | Self::Other(s) => f.write_str(s),
            Self::Underfunded { key, need, have } => write!(
                f,
                "the bunker gas key {key} holds {} ETH but this operation needs up to {} ETH — \
                 send ETH to that address (receiving reveals nothing) and try again",
                fmt_eth(*have),
                fmt_eth(*need)
            ),
        }
    }
}

impl From<String> for PrepareError {
    fn from(s: String) -> Self {
        Self::Other(s)
    }
}

fn fmt_eth(wei: U256) -> String {
    alloy::primitives::utils::format_ether(wei)
}

/// A bunker operation ready for review and execution. Everything the user
/// reviews is here, and [`execute`] executes exactly this.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub safe: Address,
    pub chain: Chain,
    pub state: BunkerState,
    pub legs: Vec<Leg>,
    pub rotation: Rotation,
    pub input: SafeTxInput,
    pub tx: SafeTx,
    pub nonce: u64,
    pub safe_tx_hash: B256,
    /// `K_n`'s gas estimate and fee cap at prepare time.
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    /// `K_n`'s balance at prepare time.
    pub gas_key_balance: U256,
}

impl Prepared {
    /// The most `K_n` can spend on gas for this transaction.
    pub fn max_gas_cost(&self) -> U256 {
        U256::from(self.gas_limit) * U256::from(self.max_fee_per_gas)
    }
}

/// How much to send the next key: enough for [`TOPUP_GAS`] at today's fee
/// cap (with a floor on L2s), less what it already holds, and never more
/// than the Safe can spare after the user's own legs.
pub fn compute_topup(
    chain: Chain,
    max_fee_per_gas: u128,
    next_balance: U256,
    safe_balance: U256,
    legs_value: U256,
) -> U256 {
    let mut target = U256::from(TOPUP_GAS) * U256::from(max_fee_per_gas);
    if chain != Chain::Mainnet {
        target = target.max(U256::from(L2_TOPUP_FLOOR_WEI));
    }
    let want = target.saturating_sub(next_balance);
    let spare = safe_balance.saturating_sub(legs_value);
    want.min(spare)
}

fn legs_value(legs: &[Leg]) -> U256 {
    legs.iter()
        .map(|l| match l {
            Leg::Call { value, .. } => *value,
            Leg::SignMessage { .. } => U256::ZERO,
        })
        .fold(U256::ZERO, |a, b| a.saturating_add(b))
}

fn redact(e: impl std::fmt::Display) -> String {
    crate::net::redact_urls(&e.to_string())
}

/// The libraries `input` will delegatecall into must have code: a
/// delegatecall to an empty address "succeeds" without doing anything,
/// which here would burn the nonce without rotating.
async fn ensure_libraries(
    net: &dyn BalanceFetcher,
    chain: Chain,
    legs: &[Leg],
    library: Address,
) -> Result<(), String> {
    let mut need = vec![library];
    if legs.iter().any(|l| matches!(l, Leg::SignMessage { .. })) {
        need.push(SIGN_MESSAGE_LIB);
    }
    debug_assert!(library == MULTISEND || library == MULTISEND_CALL_ONLY);
    for a in need {
        let code = net.get_code(a, chain).await?;
        if code.value.is_empty() {
            return Err(format!(
                "no contract at {a} on {} — refusing",
                chain.label()
            ));
        }
    }
    Ok(())
}

/// Check the Safe is exactly `[expected]` at threshold 1.
async fn check_owner(
    net: &dyn BalanceFetcher,
    chain: Chain,
    safe: Address,
    expected: Address,
) -> Result<(), PrepareError> {
    let (owners, threshold) = crate::safe::read_owner_set(net, chain, safe)
        .await
        .map_err(PrepareError::Other)?;
    if owners != [expected] || threshold != 1 {
        return Err(PrepareError::OwnerDrift(format!(
            "this bunker Safe's owner isn't the expected key {expected} (owners {owners:?}, \
             threshold {threshold})"
        )));
    }
    Ok(())
}

fn exec_request(from: Address, safe: Address, tx: &SafeTx) -> TransactionRequest {
    let data = encode_exec_transaction(tx, prevalidated_signature(from));
    TransactionRequest::default()
        .from(from)
        .to(safe)
        .input(TransactionInput::new(data))
}

/// Prepare `legs` on bunker Safe `safe` at `state`. See the module docs.
pub async fn prepare(
    net: &dyn BalanceFetcher,
    provider: &RootProvider<Ethereum>,
    root: &BunkerRoot,
    safe: Address,
    chain: Chain,
    state: BunkerState,
    legs: Vec<Leg>,
) -> Result<Prepared, PrepareError> {
    let current = root.address(state.slot, state.index)?;
    let next = root.address(state.slot, state.next()?.index)?;
    check_owner(net, chain, safe, current).await?;

    let fees = provider
        .estimate_eip1559_fees()
        .await
        .map_err(|e| format!("estimate_eip1559_fees: {}", redact(e)))?;
    let safe_balance = net.get_balance_raw(safe, chain).await?.value;
    let next_balance = net.get_balance_raw(next, chain).await?.value;
    let lv = legs_value(&legs);
    if lv > safe_balance {
        return Err(PrepareError::Other(format!(
            "the Safe holds {} ETH but this operation sends {} ETH",
            fmt_eth(safe_balance),
            fmt_eth(lv)
        )));
    }
    let topup = compute_topup(chain, fees.max_fee_per_gas, next_balance, safe_balance, lv);
    let rotation = Rotation {
        current,
        next,
        topup,
    };

    let input = wrap(safe, &legs, &rotation)?;
    ensure_libraries(net, chain, &legs, input.to).await?;
    let nonce = current_safe_nonce(net, safe, chain).await?;
    let tx = build_safe_tx_with_nonce(input.clone(), nonce);
    let hash = safe_tx_hash(&tx, &safe_domain(safe, chain));
    verify_safe_tx_before_signing(net, &tx, safe, chain, hash).await?;

    // Preflight: the exact call `K_n` will make. Safe 1.4.1 with
    // `safeTxGas == 0 && gasPrice == 0` reverts the whole `execTransaction`
    // when the inner batch fails (GS013), so a failing leg shows up here.
    let req = exec_request(current, safe, &tx);
    let ret = provider
        .call(req.clone())
        .await
        .map_err(|e| format!("preflight reverted — nothing was signed: {}", redact(e)))?;
    let ok = execTransactionCall::abi_decode_returns(&ret)
        .map_err(|e| format!("preflight: decode: {e}"))?;
    if !ok {
        return Err(PrepareError::Other(
            "preflight: execTransaction returned false — nothing was signed".into(),
        ));
    }
    let gas_limit = provider
        .estimate_gas(req)
        .await
        .map_err(|e| format!("estimate_gas: {}", redact(e)))?;
    let gas_key_balance = net.get_balance_raw(current, chain).await?.value;
    let prepared = Prepared {
        safe,
        chain,
        state,
        legs,
        rotation,
        input,
        tx,
        nonce,
        safe_tx_hash: hash,
        gas_limit,
        max_fee_per_gas: fees.max_fee_per_gas,
        gas_key_balance,
    };
    let need = prepared.max_gas_cost();
    if gas_key_balance < need {
        return Err(PrepareError::Underfunded {
            key: current,
            need,
            have: gas_key_balance,
        });
    }
    Ok(prepared)
}

/// Execute a [`Prepared`] operation: `K_n` sends `execTransaction` with the
/// pre-validated signature. `before_send` as in
/// [`execute_safe_tx_guarded`].
pub async fn execute(
    provider: &RootProvider<Ethereum>,
    root: &BunkerRoot,
    p: &Prepared,
    before_send: Option<&crate::sign::broadcast::BeforeSend>,
) -> Result<ExecSent, ExecSendError> {
    use ExecSendError::NotSent;
    let signer = root.signer(p.state.slot, p.state.index).map_err(NotSent)?;
    if signer.address() != p.rotation.current {
        return Err(NotSent(
            "bunker key doesn't match the reviewed owner".into(),
        ));
    }
    // What is about to be executed is what was reviewed: the pinned SafeTx
    // carries the reviewed input, and that input decodes back to the
    // reviewed legs and rotation.
    let (legs, rotation) = unwrap(p.safe, &p.input).map_err(NotSent)?;
    if legs != p.legs
        || rotation != p.rotation
        || p.tx.to != p.input.to
        || p.tx.data != p.input.data
        || p.tx.operation != p.input.operation as u8
        || p.tx.nonce != U256::from(p.nonce)
    {
        return Err(NotSent("bunker batch changed after review".into()));
    }
    execute_safe_tx_guarded(
        provider,
        &KaoSigner::Local(signer),
        p.safe,
        p.chain,
        p.tx.clone(),
        prevalidated_signature(p.rotation.current),
        before_send,
    )
    .await
}

/// After the receipt: the Safe's owner must now be `K_n+1`. Returns the
/// state to persist.
pub async fn confirm(net: &dyn BalanceFetcher, p: &Prepared) -> Result<BunkerState, String> {
    let (owners, threshold) = crate::safe::read_owner_set(net, p.chain, p.safe).await?;
    if owners != [p.rotation.next] || threshold != 1 {
        return Err(format!(
            "bunker rotation not visible on-chain yet (owners {owners:?}, threshold {threshold})"
        ));
    }
    p.state.next()
}

/// How far ahead of the stored index [`reconcile`] looks.
pub const RECONCILE_WINDOW: u32 = 32;

/// Find the Safe's actual owner in its key chain, from `state.index` on.
/// `Ok(state)` unchanged when nothing moved.
pub async fn reconcile(
    net: &dyn BalanceFetcher,
    root: &BunkerRoot,
    safe: Address,
    chain: Chain,
    state: BunkerState,
) -> Result<BunkerState, String> {
    let (owners, threshold) = crate::safe::read_owner_set(net, chain, safe).await?;
    let [owner] = owners[..] else {
        return Err(format!(
            "bunker Safe has {} owners — it was changed outside Kao",
            owners.len()
        ));
    };
    if threshold != 1 {
        return Err(format!(
            "bunker Safe threshold is {threshold} — it was changed outside Kao"
        ));
    }
    find_index(root, state, owner, RECONCILE_WINDOW)
}

fn find_index(
    root: &BunkerRoot,
    state: BunkerState,
    owner: Address,
    window: u32,
) -> Result<BunkerState, String> {
    for index in state.index..state.index.saturating_add(window) {
        if root.address(state.slot, index)? == owner {
            return Ok(BunkerState { index, ..state });
        }
    }
    Err(format!(
        "the Safe's owner {owner} isn't one of this bunker seed's next {window} keys"
    ))
}

/// A bunker key's public balance — for the "gas key" readout.
pub async fn gas_key_balance(
    net: &dyn BalanceFetcher,
    root: &BunkerRoot,
    chain: Chain,
    state: BunkerState,
) -> Result<(Address, U256), String> {
    let key = root.address(state.slot, state.index)?;
    Ok((key, net.get_balance_raw(key, chain).await?.value))
}

/// Raw calldata of a rotation-only operation ("rotate now"): no legs.
pub fn rotate_only() -> Vec<Leg> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    fn root() -> BunkerRoot {
        BunkerRoot::from_phrase(&SecretString::from(
            "test test test test test test test test test test test junk",
        ))
        .unwrap()
    }

    #[test]
    fn topup_targets_gas_budget_less_existing_balance() {
        let fee = 10_000_000_000u128; // 10 gwei
        let target = U256::from(TOPUP_GAS) * U256::from(fee);
        let rich = U256::MAX;
        assert_eq!(
            compute_topup(Chain::Mainnet, fee, U256::ZERO, rich, U256::ZERO),
            target
        );
        assert_eq!(
            compute_topup(Chain::Mainnet, fee, U256::from(1), rich, U256::ZERO),
            target - U256::from(1)
        );
        assert_eq!(
            compute_topup(Chain::Mainnet, fee, target, rich, U256::ZERO),
            U256::ZERO
        );
    }

    #[test]
    fn topup_never_exceeds_what_the_safe_can_spare() {
        let fee = 10_000_000_000u128;
        assert_eq!(
            compute_topup(
                Chain::Mainnet,
                fee,
                U256::ZERO,
                U256::from(100),
                U256::from(60)
            ),
            U256::from(40)
        );
        assert_eq!(
            compute_topup(
                Chain::Mainnet,
                fee,
                U256::ZERO,
                U256::from(10),
                U256::from(60)
            ),
            U256::ZERO
        );
    }

    #[test]
    fn topup_has_an_l2_floor() {
        let t = compute_topup(Chain::Base, 1, U256::ZERO, U256::MAX, U256::ZERO);
        assert_eq!(t, U256::from(L2_TOPUP_FLOOR_WEI));
        let m = compute_topup(Chain::Mainnet, 1, U256::ZERO, U256::MAX, U256::ZERO);
        assert_eq!(m, U256::from(TOPUP_GAS));
    }

    #[test]
    fn find_index_walks_forward_from_stored_state() {
        let r = root();
        let s = BunkerState { slot: 3, index: 2 };
        let owner = r.address(3, 5).unwrap();
        assert_eq!(
            find_index(&r, s, owner, 8).unwrap(),
            BunkerState { slot: 3, index: 5 }
        );
        assert_eq!(find_index(&r, s, r.address(3, 2).unwrap(), 8).unwrap(), s);
    }

    #[test]
    fn find_index_never_walks_backwards_or_across_slots() {
        let r = root();
        let s = BunkerState { slot: 3, index: 4 };
        assert!(find_index(&r, s, r.address(3, 3).unwrap(), 8).is_err());
        assert!(find_index(&r, s, r.address(4, 4).unwrap(), 8).is_err());
    }
}
