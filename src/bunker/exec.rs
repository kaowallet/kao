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

use alloy::consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy::eips::eip2718::Encodable2718;
use alloy::network::Ethereum;
use alloy::primitives::{Address, B256, Bytes, TxHash, TxKind, U256};
use alloy::providers::{Provider, RootProvider};
use alloy::rpc::types::{TransactionInput, TransactionRequest};
use alloy::sol_types::SolCall;

use crate::chain::Chain;
use crate::net::BalanceFetcher;
use crate::safe::tx::{
    ExecSendError, ExecSent, SafeTxInput, build_safe_tx_with_nonce, current_safe_nonce,
    encode_exec_transaction, safe_domain, safe_tx_hash, verify_safe_tx_before_signing,
};
use crate::safe::{SafeTx, execTransactionCall, getOwnersCall, getThresholdCall};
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

/// What an OP-stack chain may charge the sending key on top of `gas × price`
/// (the L1 data fee of a ~1 kB transaction, with room).
const L2_DATA_FEE_RESERVE_WEI: u128 = 5_000_000_000_000; // 0.000005 ETH

/// A bunker transaction's gas limit is the node's estimate × 13/10. The
/// estimate is the least gas that works against the state it ran on; a
/// transaction that runs out because that state moved before inclusion
/// reverts — the one outcome that exposes the key without retiring it.
const GAS_HEADROOM: (u64, u64) = (13, 10);

/// Fees may rise this much (× 3/2) between review and send; past that the
/// reviewed fee cap leaves too little room for the transaction to be mined
/// promptly, and a signed transaction left pending is an exposed key.
const FEE_DRIFT: (u128, u128) = (3, 2);

fn with_headroom(gas: u64) -> u64 {
    let wide = u128::from(gas) * u128::from(GAS_HEADROOM.0) / u128::from(GAS_HEADROOM.1);
    u64::try_from(wide).unwrap_or(u64::MAX)
}

fn data_fee_reserve(chain: Chain) -> U256 {
    if chain == Chain::Mainnet {
        U256::ZERO
    } else {
        U256::from(L2_DATA_FEE_RESERVE_WEI)
    }
}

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
    /// `K_n`'s gas limit (the estimate plus headroom) and fee cap, pinned at
    /// prepare time: [`execute`] sends with exactly these.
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

    /// What `K_n` must hold to send this: the gas ceiling, plus on an
    /// OP-stack chain a reserve for the L1 data fee charged on top.
    pub fn required_balance(&self) -> U256 {
        self.max_gas_cost() + data_fee_reserve(self.chain)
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

/// The Safe's owners and threshold, read from the RPC and cross-checked
/// against the light client when it can verify the read: a transaction built
/// on a wrong owner reverts, and a reverted bunker transaction exposes its
/// key. They can differ for a few seconds right after a rotation, while the
/// light client catches up.
async fn owner_set(
    net: &dyn BalanceFetcher,
    chain: Chain,
    safe: Address,
) -> Result<(Vec<Address>, u32), String> {
    let raw = crate::safe::read_owner_set(net, chain, safe).await?;
    let owners = net
        .call(safe, Bytes::from(getOwnersCall {}.abi_encode()), chain)
        .await?;
    let threshold = net
        .call(safe, Bytes::from(getThresholdCall {}.abi_encode()), chain)
        .await?;
    if owners.verified && threshold.verified {
        let same = getOwnersCall::abi_decode_returns(&owners.value).is_ok_and(|o| o == raw.0)
            && getThresholdCall::abi_decode_returns(&threshold.value)
                .is_ok_and(|t| t == U256::from(raw.1));
        if !same {
            return Err(
                "the RPC and the light client disagree about this Safe's owner — if an \
                 operation was just sent, wait a moment and try again"
                    .into(),
            );
        }
    }
    Ok(raw)
}

/// Check the Safe is exactly `[expected]` at threshold 1.
async fn check_owner(
    net: &dyn BalanceFetcher,
    chain: Chain,
    safe: Address,
    expected: Address,
) -> Result<(), PrepareError> {
    let (owners, threshold) = owner_set(net, chain, safe)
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
    let gas_limit = with_headroom(
        provider
            .estimate_gas(req)
            .await
            .map_err(|e| format!("estimate_gas: {}", redact(e)))?,
    );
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
    let need = prepared.required_balance();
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
    // Right before the key signs: the batch still passes against the
    // latest state, within the reviewed gas; fees haven't run away from the
    // reviewed cap; and the key can pay. A transaction the node would refuse
    // or leave pending is a signature shown for nothing.
    let from = p.rotation.current;
    let req = exec_request(from, p.safe, &p.tx);
    let calldata = req.input.input().cloned().unwrap_or_default();
    let estimate = provider
        .estimate_gas(req)
        .await
        .map_err(|e| NotSent(format!("estimate_gas: {}", redact(e))))?;
    if estimate > p.gas_limit {
        return Err(NotSent(
            "this operation now needs more gas than was reviewed — review it again".into(),
        ));
    }
    let fees = provider
        .estimate_eip1559_fees()
        .await
        .map_err(|e| NotSent(format!("estimate_eip1559_fees: {}", redact(e))))?;
    if fees.max_fee_per_gas > p.max_fee_per_gas.saturating_mul(FEE_DRIFT.0) / FEE_DRIFT.1 {
        return Err(NotSent(
            "network fees rose since this was reviewed — review it again".into(),
        ));
    }
    let balance = provider
        .get_balance(from)
        .await
        .map_err(|e| NotSent(format!("get_balance: {}", redact(e))))?;
    let need = p.required_balance();
    if balance < need {
        return Err(NotSent(
            PrepareError::Underfunded {
                key: from,
                need,
                have: balance,
            }
            .to_string(),
        ));
    }
    let nonce = provider
        .get_transaction_count(from)
        .pending()
        .await
        .map_err(|e| NotSent(format!("get_transaction_count: {}", redact(e))))?;
    let envelope = TxEip1559 {
        chain_id: p.chain.chain_id(),
        nonce,
        gas_limit: p.gas_limit,
        max_fee_per_gas: p.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas.min(p.max_fee_per_gas),
        to: TxKind::Call(p.safe),
        value: U256::ZERO,
        access_list: Default::default(),
        input: calldata,
    };
    sign_and_send(provider, &KaoSigner::Local(signer), envelope, before_send).await
}

/// Sign `envelope` as `signer` and hand it to the node. From the moment it
/// is on the wire a failure is [`ExecSendError::Unconfirmed`], never "not
/// sent".
async fn sign_and_send(
    provider: &RootProvider<Ethereum>,
    signer: &KaoSigner,
    mut envelope: TxEip1559,
    before_send: Option<&crate::sign::broadcast::BeforeSend>,
) -> Result<ExecSent, ExecSendError> {
    use ExecSendError::NotSent;
    let (from, nonce) = (signer.address(), envelope.nonce);
    let sig = signer
        .sign_tx(&mut envelope)
        .await
        .map_err(|e| NotSent(crate::wallet::friendly_signer_error(&e)))?;
    if let Some(check) = before_send {
        check().map_err(NotSent)?;
    }
    let signed = envelope.into_signed(sig);
    let hash = *signed.hash();
    let raw = TxEnvelope::from(signed).encoded_2718();
    // The receipt is waited for by the caller; the pending handle isn't needed.
    let _pending = provider.send_raw_transaction(&raw).await.map_err(|e| {
        let msg = redact(e);
        tracing::warn!(
            error = %msg,
            hash = %format!("{hash:#x}"),
            "bunker: broadcast failed; the node may still have the transaction",
        );
        ExecSendError::Unconfirmed {
            hash,
            raw: Bytes::from(raw.clone()),
            nonce,
            msg: format!("{}: {msg}", crate::sign::broadcast::BROADCAST_FAILED),
        }
    })?;
    Ok(ExecSent { hash, from, nonce })
}

/// A second check of a prepared operation, on state the light client
/// verified: the exact `execTransaction` from `K_n`, run locally. The RPC's
/// own answer to [`prepare`]'s preflight is only as honest as the RPC; a
/// transaction it wrongly called fine would revert and expose the key.
/// `Ok` when the local run succeeds or can't be made (no verified state —
/// the RPC preflight then stands alone); `Err` when it reverts.
pub async fn verified_preflight(
    network: std::sync::Arc<dyn BalanceFetcher>,
    p: &Prepared,
) -> Result<(), String> {
    use crate::wallet::sim::{CallSpec, SimOutcome, simulate_call};
    let req = exec_request(p.rotation.current, p.safe, &p.tx);
    let spec = CallSpec {
        chain: p.chain,
        from: p.rotation.current,
        to: p.safe,
        value: U256::ZERO,
        input: req.input.input().cloned().unwrap_or_default(),
        nonce: 0,
    };
    match simulate_call(network, &spec).await {
        Ok(sim) => match sim.outcome {
            SimOutcome::Success { .. } => Ok(()),
            SimOutcome::Unavailable => Ok(()),
            _ => Err(
                "preflight on verified state reverted, though the RPC said it would pass — \
                 nothing was signed"
                    .into(),
            ),
        },
        Err(e) => {
            tracing::warn!(error = ?e, "bunker: verified preflight unavailable");
            Ok(())
        }
    }
}

/// What to tell the user when a sent bunker transaction's receipt says it
/// failed, or never came. A revert is the dangerous outcome: the key has
/// signed and is still the owner.
pub fn receipt_failure(e: &str, p: &Prepared) -> String {
    let n = p.state.index;
    if e.contains("reverted") {
        format!(
            "The transaction reverted on-chain. Key #{n} has now signed and is STILL this \
             Safe's owner — rotate it now (Bunker app → Rotate key) before anything else."
        )
    } else {
        format!(
            "{e}. It may still be mined: if it is, the key rotated and the next operation \
             carries on from the new one. If it reverted or never lands, key #{n} has signed \
             and still owns the Safe — look the transaction up, and rotate the key (Bunker \
             app → Rotate key) if the owner didn't change."
        )
    }
}

/// After a rotation: the retired key `K_n` sends what is left of its gas
/// money back to the Safe, so the unused part of each top-up isn't stranded.
/// A second signature from `K_n` costs nothing — it has already signed, and
/// it owns nothing any more. `None` when the rest isn't worth a transaction.
pub async fn sweep_retired(
    provider: &RootProvider<Ethereum>,
    root: &BunkerRoot,
    p: &Prepared,
) -> Result<Option<TxHash>, String> {
    let signer = root.signer(p.state.slot, p.state.index)?;
    let from = signer.address();
    let balance = provider
        .get_balance(from)
        .await
        .map_err(|e| format!("get_balance: {}", redact(e)))?;
    if balance.is_zero() {
        return Ok(None);
    }
    let fees = provider
        .estimate_eip1559_fees()
        .await
        .map_err(|e| format!("estimate_eip1559_fees: {}", redact(e)))?;
    let gas_limit = with_headroom(
        provider
            .estimate_gas(
                TransactionRequest::default()
                    .from(from)
                    .to(p.safe)
                    .value(U256::from(1)),
            )
            .await
            .map_err(|e| format!("estimate_gas: {}", redact(e)))?,
    );
    let cost = U256::from(gas_limit) * U256::from(fees.max_fee_per_gas) + data_fee_reserve(p.chain);
    let send = balance.saturating_sub(cost);
    // Not worth a transaction when it would move less than it costs.
    if send <= cost {
        return Ok(None);
    }
    let nonce = provider
        .get_transaction_count(from)
        .pending()
        .await
        .map_err(|e| format!("get_transaction_count: {}", redact(e)))?;
    let envelope = TxEip1559 {
        chain_id: p.chain.chain_id(),
        nonce,
        gas_limit,
        max_fee_per_gas: fees.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        to: TxKind::Call(p.safe),
        value: send,
        access_list: Default::default(),
        input: Bytes::new(),
    };
    match sign_and_send(provider, &KaoSigner::Local(signer), envelope, None).await {
        Ok(sent) => Ok(Some(sent.hash)),
        Err(e) => Err(e.into_text()),
    }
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
    let (owners, threshold) = owner_set(net, chain, safe).await?;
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
    let branch = root.branch(state.slot)?;
    for index in state.index..state.index.saturating_add(window) {
        if branch.address(index)? == owner {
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

/// What [`prepare`] would hand back for `legs` on `safe` at `state`, built
/// offline — for tests of the flows around a prepared operation.
#[cfg(test)]
pub(crate) fn test_prepared(
    root: &BunkerRoot,
    safe: Address,
    chain: Chain,
    state: BunkerState,
    legs: Vec<Leg>,
) -> Prepared {
    let rotation = Rotation {
        current: root.address(state.slot, state.index).unwrap(),
        next: root.address(state.slot, state.index + 1).unwrap(),
        topup: U256::from(1_000),
    };
    let input = wrap(safe, &legs, &rotation).unwrap();
    let nonce = 4;
    let tx = build_safe_tx_with_nonce(input.clone(), nonce);
    let safe_tx_hash = safe_tx_hash(&tx, &safe_domain(safe, chain));
    Prepared {
        safe,
        chain,
        state,
        legs,
        rotation,
        input,
        tx,
        nonce,
        safe_tx_hash,
        gas_limit: 150_000,
        max_fee_per_gas: 2_000_000_000,
        gas_key_balance: U256::from(10u128.pow(18)),
    }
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

    #[test]
    fn find_index_window_is_exclusive_and_survives_the_end_of_the_range() {
        let r = root();
        let s = BunkerState { slot: 3, index: 2 };
        assert!(find_index(&r, s, r.address(3, 9).unwrap(), 8).is_ok());
        assert!(find_index(&r, s, r.address(3, 10).unwrap(), 8).is_err());
        assert!(find_index(&r, s, r.address(3, 2).unwrap(), 0).is_err());
        // At the top of the hardened range the walk ends in an error, not an
        // overflow or a wrapped-around index.
        let last = BunkerState {
            slot: 3,
            index: crate::bunker::keys::HARDENED - 2,
        };
        assert!(find_index(&r, last, r.address(3, 1).unwrap(), 8).is_err());
        let top = BunkerState {
            slot: 3,
            index: u32::MAX - 1,
        };
        assert!(find_index(&r, top, r.address(3, 1).unwrap(), 8).is_err());
    }

    // ── Fixtures ────────────────────────────────────────────────────────

    use crate::net::CallMock;
    use crate::safe::{getOwnersCall, getThresholdCall};
    use alloy::primitives::{Bytes, address};

    const SAFE: Address = address!("0x5287901D3F64D087165574F04AE3e963c89910C6");
    const BOB: Address = address!("0x2222222222222222222222222222222222222222");
    const SLOT: u32 = 7;

    fn serve_owners(net: &CallMock, owners: &[Address], threshold: u64) {
        net.set_call(
            SAFE,
            Bytes::from(getOwnersCall {}.abi_encode()),
            Bytes::from(getOwnersCall::abi_encode_returns(&owners.to_vec())),
            true,
        );
        net.set_call(
            SAFE,
            Bytes::from(getThresholdCall {}.abi_encode()),
            Bytes::from(getThresholdCall::abi_encode_returns(&U256::from(threshold))),
            true,
        );
    }

    /// A provider nothing answers on: a test that reaches it fails there.
    fn dead_provider() -> RootProvider<Ethereum> {
        crate::net::provider_for_url("http://127.0.0.1:9".parse().unwrap())
    }

    fn send(value: u64) -> Leg {
        Leg::Call {
            to: BOB,
            value: U256::from(value),
            data: Bytes::new(),
        }
    }

    /// What [`prepare`] would hand back for `legs` at `state`, built offline.
    fn prepared(r: &BunkerRoot, state: BunkerState, legs: Vec<Leg>) -> Prepared {
        test_prepared(r, SAFE, Chain::Base, state, legs)
    }

    fn state() -> BunkerState {
        BunkerState {
            slot: SLOT,
            index: 3,
        }
    }

    // ── prepare ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn prepare_refuses_a_safe_the_stored_key_does_not_own() {
        let r = root();
        let (k3, k4) = (r.address(SLOT, 3).unwrap(), r.address(SLOT, 4).unwrap());
        let p = dead_provider();
        // Every way the Safe can differ from "1-of-1, owned by key 3" stops
        // before the provider is asked anything.
        for (owners, threshold) in [
            (vec![k4], 1),
            (vec![BOB], 1),
            (vec![k3, BOB], 1),
            (vec![k3, BOB], 2),
            (vec![k3], 2),
            (vec![], 1),
        ] {
            let net = CallMock::new();
            serve_owners(&net, &owners, threshold);
            let got = prepare(&net, &p, &r, SAFE, Chain::Base, state(), vec![send(1)]).await;
            assert!(
                matches!(got, Err(PrepareError::OwnerDrift(_))),
                "{owners:?}/{threshold}: {got:?}"
            );
        }
    }

    #[tokio::test]
    async fn prepare_refuses_an_unreadable_safe_and_an_exhausted_chain() {
        let r = root();
        let p = dead_provider();
        // Nothing served: the owner read fails, which is not "drift".
        let net = CallMock::new();
        let got = prepare(&net, &p, &r, SAFE, Chain::Base, state(), vec![]).await;
        assert!(matches!(got, Err(PrepareError::Other(_))), "{got:?}");
        // The last key of a branch has no successor to hand over to.
        let last = BunkerState {
            slot: SLOT,
            index: crate::bunker::keys::HARDENED - 1,
        };
        let got = prepare(&net, &p, &r, SAFE, Chain::Base, last, vec![]).await;
        assert!(
            matches!(&got, Err(PrepareError::Other(e)) if e.contains("exhausted")),
            "{got:?}"
        );
    }

    #[tokio::test]
    async fn libraries_without_code_are_refused() {
        let code = Bytes::from_static(&[0x60, 0x00]);
        let net = CallMock::new();
        let plain = [send(1)];
        let message = [Leg::SignMessage {
            digest: B256::repeat_byte(1),
        }];
        // No code anywhere.
        let e = ensure_libraries(&net, Chain::Base, &plain, MULTISEND_CALL_ONLY)
            .await
            .unwrap_err();
        assert!(e.contains(&MULTISEND_CALL_ONLY.to_string()), "{e}");
        net.set_code(MULTISEND_CALL_ONLY, code.clone(), true);
        ensure_libraries(&net, Chain::Base, &plain, MULTISEND_CALL_ONLY)
            .await
            .unwrap();
        // A message leg needs both full MultiSend and SignMessageLib.
        assert!(
            ensure_libraries(&net, Chain::Base, &message, MULTISEND)
                .await
                .is_err()
        );
        net.set_code(MULTISEND, code.clone(), true);
        let e = ensure_libraries(&net, Chain::Base, &message, MULTISEND)
            .await
            .unwrap_err();
        assert!(e.contains(&SIGN_MESSAGE_LIB.to_string()), "{e}");
        net.set_code(SIGN_MESSAGE_LIB, code, true);
        ensure_libraries(&net, Chain::Base, &message, MULTISEND)
            .await
            .unwrap();
    }

    #[test]
    fn legs_value_counts_calls_only_and_saturates() {
        let legs = vec![
            send(5),
            Leg::SignMessage {
                digest: B256::repeat_byte(1),
            },
            send(7),
        ];
        assert_eq!(legs_value(&legs), U256::from(12));
        assert_eq!(legs_value(&[]), U256::ZERO);
        let huge = Leg::Call {
            to: BOB,
            value: U256::MAX,
            data: Bytes::new(),
        };
        assert_eq!(legs_value(&[huge, send(1)]), U256::MAX);
    }

    #[test]
    fn topup_is_zero_when_the_legs_outspend_the_safe() {
        // `prepare` refuses this case itself; the helper must still not wrap.
        assert_eq!(
            compute_topup(Chain::Base, 1, U256::ZERO, U256::from(5), U256::MAX),
            U256::ZERO
        );
        // A next key already holding more than the target gets nothing.
        assert_eq!(
            compute_topup(Chain::Base, 1, U256::MAX, U256::MAX, U256::ZERO),
            U256::ZERO
        );
    }

    #[test]
    fn underfunded_names_the_key_to_fund_and_both_amounts() {
        let key = address!("0xF93Fb82fF672A47bE57Be8751e21c8C7e2C611F4");
        let e = PrepareError::Underfunded {
            key,
            need: U256::from(2_000_000_000_000_000u64),
            have: U256::from(500_000_000_000_000u64),
        }
        .to_string();
        assert!(e.contains(&key.to_string()), "{e}");
        assert!(e.contains("0.002") && e.contains("0.0005"), "{e}");
    }

    #[test]
    fn max_gas_cost_is_limit_times_fee_cap() {
        let p = prepared(&root(), state(), vec![]);
        assert_eq!(p.max_gas_cost(), U256::from(300_000_000_000_000u64));
    }

    // ── execute ─────────────────────────────────────────────────────────

    async fn refused(p: &Prepared) -> String {
        match execute(&dead_provider(), &root(), p, None).await {
            Err(ExecSendError::NotSent(e)) => e,
            other => panic!("expected a refusal before anything is sent, got {other:?}"),
        }
    }

    /// The fixture itself passes every check: it gets as far as the node (and
    /// fails there, with nothing signed).
    #[tokio::test]
    async fn an_untouched_prepared_operation_passes_the_checks() {
        let e = refused(&prepared(&root(), state(), vec![send(1)])).await;
        assert!(e.starts_with("estimate_gas"), "{e}");
    }

    #[tokio::test]
    async fn execute_refuses_a_key_that_is_not_the_reviewed_owner() {
        let r = root();
        // The state moved on (or back) under the reviewed rotation.
        for index in [2, 4] {
            let mut p = prepared(&r, state(), vec![send(1)]);
            p.state.index = index;
            assert!(refused(&p).await.contains("doesn't match"), "index {index}");
        }
        let mut p = prepared(&r, state(), vec![send(1)]);
        p.state.slot += 1;
        assert!(refused(&p).await.contains("doesn't match"));
        let mut p = prepared(&r, state(), vec![send(1)]);
        p.state.index = crate::bunker::keys::HARDENED;
        assert!(refused(&p).await.contains("out of range"));
    }

    #[tokio::test]
    async fn execute_refuses_anything_that_changed_after_review() {
        let r = root();
        let base = || prepared(&r, state(), vec![send(1)]);
        let changed = "changed after review";

        // The reviewed legs no longer describe the batch.
        let mut p = base();
        p.legs = vec![send(2)];
        assert!(refused(&p).await.contains(changed), "legs");
        let mut p = base();
        p.legs.clear();
        assert!(refused(&p).await.contains(changed), "legs dropped");

        // The reviewed rotation no longer describes the batch.
        let mut p = base();
        p.rotation.topup = U256::from(1_001);
        assert!(refused(&p).await.contains(changed), "top-up");
        let mut p = base();
        p.rotation.next = BOB;
        assert!(refused(&p).await.contains(changed), "next owner");

        // The SafeTx no longer carries the reviewed input.
        let other = wrap(SAFE, &[send(9)], &base().rotation).unwrap();
        let mut p = base();
        p.tx.data = other.data.clone();
        assert!(refused(&p).await.contains(changed), "tx data");
        let mut p = base();
        p.tx.to = MULTISEND;
        assert!(refused(&p).await.contains(changed), "tx library");
        let mut p = base();
        p.tx.operation = 0;
        assert!(refused(&p).await.contains(changed), "tx operation");
        let mut p = base();
        p.tx.nonce = U256::from(5);
        assert!(refused(&p).await.contains(changed), "tx nonce");
        let mut p = base();
        p.nonce = 5;
        assert!(refused(&p).await.contains(changed), "pinned nonce");

        // The input itself swapped for another valid batch.
        let mut p = base();
        p.input = other;
        assert!(refused(&p).await.contains(changed), "input");
    }

    #[tokio::test]
    async fn execute_refuses_an_input_that_is_not_a_bunker_batch() {
        let r = root();
        // A batch for another Safe: its `swapOwner` targets that Safe.
        let mut p = prepared(&r, state(), vec![send(1)]);
        p.safe = BOB;
        assert!(refused(&p).await.contains("not a bunker batch"));
        // A plain call in place of the batch.
        let mut p = prepared(&r, state(), vec![send(1)]);
        p.input.operation = crate::safe::tx::Operation::Call;
        assert!(refused(&p).await.contains("not a bunker batch"));
    }

    // ── confirm / reconcile ─────────────────────────────────────────────

    #[tokio::test]
    async fn confirm_advances_only_once_the_next_key_is_the_sole_owner() {
        let r = root();
        let p = prepared(&r, state(), vec![]);
        let (k3, k4) = (p.rotation.current, p.rotation.next);

        let net = CallMock::new();
        serve_owners(&net, &[k4], 1);
        assert_eq!(
            confirm(&net, &p).await.unwrap(),
            BunkerState {
                slot: SLOT,
                index: 4
            }
        );
        for (owners, threshold) in [
            (vec![k3], 1),
            (vec![k4, k3], 1),
            (vec![k4], 2),
            (vec![BOB], 1),
            (vec![], 1),
        ] {
            let net = CallMock::new();
            serve_owners(&net, &owners, threshold);
            assert!(confirm(&net, &p).await.is_err(), "{owners:?}/{threshold}");
        }
        // An unreadable Safe is not a confirmation.
        assert!(confirm(&CallMock::new(), &p).await.is_err());
    }

    #[tokio::test]
    async fn reconcile_finds_the_owner_ahead_and_refuses_everything_else() {
        let r = root();
        let s = state();
        let key = |i| r.address(SLOT, i).unwrap();

        let net = CallMock::new();
        serve_owners(&net, &[key(3)], 1);
        assert_eq!(reconcile(&net, &r, SAFE, Chain::Base, s).await.unwrap(), s);
        serve_owners(&net, &[key(6)], 1);
        assert_eq!(
            reconcile(&net, &r, SAFE, Chain::Base, s).await.unwrap(),
            BunkerState {
                slot: SLOT,
                index: 6
            }
        );
        // The last key inside the window, and the first one past it.
        serve_owners(&net, &[key(3 + RECONCILE_WINDOW - 1)], 1);
        assert!(reconcile(&net, &r, SAFE, Chain::Base, s).await.is_ok());
        serve_owners(&net, &[key(3 + RECONCILE_WINDOW)], 1);
        assert!(reconcile(&net, &r, SAFE, Chain::Base, s).await.is_err());

        // Never backwards, never another branch, never a foreign key.
        for owner in [key(2), r.address(SLOT + 1, 3).unwrap(), BOB] {
            serve_owners(&net, &[owner], 1);
            assert!(
                reconcile(&net, &r, SAFE, Chain::Base, s).await.is_err(),
                "{owner}"
            );
        }
        // No longer a 1-of-1 — even with our key among the owners.
        serve_owners(&net, &[key(3), BOB], 1);
        let e = reconcile(&net, &r, SAFE, Chain::Base, s).await.unwrap_err();
        assert!(e.contains("2 owners"), "{e}");
        serve_owners(&net, &[key(3)], 2);
        let e = reconcile(&net, &r, SAFE, Chain::Base, s).await.unwrap_err();
        assert!(e.contains("threshold is 2"), "{e}");
        serve_owners(&net, &[], 1);
        assert!(reconcile(&net, &r, SAFE, Chain::Base, s).await.is_err());
    }

    #[tokio::test]
    async fn gas_key_balance_reads_the_current_key() {
        let r = root();
        let (key, balance) = gas_key_balance(&CallMock::new(), &r, Chain::Base, state())
            .await
            .unwrap();
        assert_eq!(key, r.address(SLOT, 3).unwrap());
        assert_eq!(balance, U256::ZERO);
    }

    // ── Headroom, funding, failure text ─────────────────────────────────

    #[test]
    fn gas_limit_has_headroom_over_the_estimate() {
        assert_eq!(with_headroom(100_000), 130_000);
        assert_eq!(with_headroom(0), 0);
        assert_eq!(with_headroom(7), 9);
        assert_eq!(with_headroom(u64::MAX), u64::MAX, "saturates");
    }

    #[test]
    fn required_balance_adds_a_data_fee_reserve_on_l2_only() {
        let r = root();
        let base = prepared(&r, state(), vec![]);
        assert_eq!(
            base.required_balance(),
            base.max_gas_cost() + U256::from(L2_DATA_FEE_RESERVE_WEI)
        );
        let mut mainnet = base.clone();
        mainnet.chain = Chain::Mainnet;
        assert_eq!(mainnet.required_balance(), mainnet.max_gas_cost());
        // The L2 top-up floor covers a typical operation plus the reserve.
        const { assert!(L2_TOPUP_FLOOR_WEI > L2_DATA_FEE_RESERVE_WEI) };
    }

    /// A revert is called what it is: the key signed and still owns the Safe.
    #[test]
    fn a_reverted_receipt_tells_the_user_to_rotate_now() {
        let p = prepared(&root(), state(), vec![]);
        let reverted = receipt_failure("transaction reverted", &p);
        assert!(reverted.contains("Key #3"), "{reverted}");
        assert!(reverted.contains("STILL"), "{reverted}");
        assert!(reverted.contains("Rotate key"), "{reverted}");
        let late = receipt_failure("transaction not confirmed in time", &p);
        assert!(late.contains("not confirmed in time"), "{late}");
        assert!(
            late.contains("key #3") && late.contains("Rotate key"),
            "{late}"
        );
        assert!(!late.contains("STILL"), "{late}");
    }

    /// The light client's verified read outranks the RPC's: when they
    /// disagree about the owner, nothing is prepared and nothing reconciled.
    #[tokio::test]
    async fn an_owner_the_light_client_contradicts_is_refused() {
        /// `call_raw` answers as the RPC, `call` as the light client.
        #[derive(Debug)]
        struct Split {
            rpc: CallMock,
            verified: CallMock,
        }
        #[async_trait::async_trait]
        impl BalanceFetcher for Split {
            async fn balance(&self, a: Address, c: Chain) -> Result<String, String> {
                self.rpc.balance(a, c).await
            }
            async fn invalidate(&self) {}
            fn last_status(&self, c: Chain) -> crate::net::VerificationStatus {
                self.rpc.last_status(c)
            }
            async fn provider(&self, _: Chain) -> Option<RootProvider<Ethereum>> {
                None
            }
            async fn get_code(
                &self,
                a: Address,
                c: Chain,
            ) -> Result<crate::net::VerifiedRead<Bytes>, String> {
                self.rpc.get_code(a, c).await
            }
            async fn get_storage_at(
                &self,
                a: Address,
                s: U256,
                c: Chain,
            ) -> Result<crate::net::VerifiedRead<B256>, String> {
                self.rpc.get_storage_at(a, s, c).await
            }
            async fn call(
                &self,
                to: Address,
                d: Bytes,
                c: Chain,
            ) -> Result<crate::net::VerifiedRead<Bytes>, String> {
                self.verified.call(to, d, c).await
            }
            async fn get_balance_raw(
                &self,
                a: Address,
                c: Chain,
            ) -> Result<crate::net::VerifiedRead<U256>, String> {
                self.rpc.get_balance_raw(a, c).await
            }
            async fn get_transaction_count(
                &self,
                a: Address,
                c: Chain,
            ) -> Result<crate::net::VerifiedRead<u64>, String> {
                self.rpc.get_transaction_count(a, c).await
            }
            async fn latest_block(
                &self,
                c: Chain,
            ) -> Result<crate::net::VerifiedRead<crate::net::LatestBlock>, String> {
                self.rpc.latest_block(c).await
            }
            async fn get_code_raw(
                &self,
                a: Address,
                c: Chain,
            ) -> Result<crate::net::VerifiedRead<Bytes>, String> {
                self.rpc.get_code(a, c).await
            }
            async fn get_storage_at_raw(
                &self,
                a: Address,
                s: U256,
                c: Chain,
            ) -> Result<crate::net::VerifiedRead<B256>, String> {
                self.rpc.get_storage_at(a, s, c).await
            }
            async fn call_raw(
                &self,
                to: Address,
                d: Bytes,
                c: Chain,
            ) -> Result<crate::net::VerifiedRead<Bytes>, String> {
                self.rpc.call(to, d, c).await
            }
        }

        let r = root();
        let (k3, k4) = (r.address(SLOT, 3).unwrap(), r.address(SLOT, 4).unwrap());
        let net = Split {
            rpc: CallMock::new(),
            verified: CallMock::new(),
        };
        // The RPC says key 3 owns the Safe; verified state says key 4 does.
        serve_owners(&net.rpc, &[k3], 1);
        serve_owners(&net.verified, &[k4], 1);
        let e = reconcile(&net, &r, SAFE, Chain::Base, state())
            .await
            .unwrap_err();
        assert!(e.contains("disagree"), "{e}");
        let got = prepare(
            &net,
            &dead_provider(),
            &r,
            SAFE,
            Chain::Base,
            state(),
            vec![],
        )
        .await;
        assert!(
            matches!(&got, Err(PrepareError::Other(e)) if e.contains("disagree")),
            "{got:?}"
        );
        // Same owner, another threshold: still a disagreement.
        serve_owners(&net.verified, &[k3], 2);
        assert!(
            reconcile(&net, &r, SAFE, Chain::Base, state())
                .await
                .is_err()
        );
        // Agreement passes.
        serve_owners(&net.verified, &[k3], 1);
        assert_eq!(
            reconcile(&net, &r, SAFE, Chain::Base, state())
                .await
                .unwrap(),
            state()
        );
    }

    #[test]
    fn rotate_only_has_no_legs() {
        assert!(rotate_only().is_empty());
    }
}
