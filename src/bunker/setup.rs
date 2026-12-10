//! Bringing a bunker Safe into existence.
//!
//! Key 0 of the Safe's branch is its **setup key**: the user funds that
//! address (from any account — receiving reveals nothing), and Kao then has
//! it send two transactions:
//!
//! 1. `createProxyWithNonce` — deploys the Safe with key 1 as its only owner;
//! 2. the rest of its ETH to key 1, so the first operation has gas.
//!
//! The setup key is never an owner, so revealing it costs nothing. And the
//! Safe never touches the user's other accounts on-chain — the only link is
//! whatever transfer funded the setup key.
//!
//! Re-runnable: a Safe already at the predicted address (an earlier attempt,
//! or anyone else's deploy of the same deterministic Safe) is checked and
//! kept, and the forward is skipped when there is nothing worth sending.

use alloy::consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy::eips::eip2718::Encodable2718;
use alloy::network::Ethereum;
use alloy::primitives::{Address, Bytes, TxHash, TxKind, U256};
use alloy::providers::{Provider, RootProvider};
use alloy::rpc::types::{TransactionInput, TransactionRequest};
use alloy::signers::local::PrivateKeySigner;

use crate::chain::Chain;
use crate::net::BalanceFetcher;
use crate::wallet::KaoSigner;

use super::contracts::REQUIRED_CODE;
use super::deploy;
use super::exec::TOPUP_GAS;
use super::keys::BunkerRoot;

/// The setup key's index in a branch.
pub const SETUP_INDEX: u32 = 0;

/// Gas budgeted for the deployment. A Safe 1.4.1 proxy with a one-owner
/// `setup` uses ~260k; the estimate is what is actually sent.
pub const DEPLOY_GAS: u64 = 320_000;

/// A plain transfer to an address without code.
pub const FORWARD_GAS: u64 = 21_000;

/// Held back on an OP-stack chain for the forward's L1 data fee, which is
/// charged on top of `gas × price`.
const L2_FEE_RESERVE_WEI: u128 = 20_000_000_000_000; // 0.00002 ETH

/// Every address of a bunker Safe's setup, derived from the seed alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupPlan {
    pub chain: Chain,
    pub slot: u32,
    /// Key 0 — funded by the user, sends the deployment and the forward.
    pub setup_key: Address,
    /// Key 1 — the Safe's first owner.
    pub owner: Address,
    /// Where the Safe will be.
    pub safe: Address,
}

pub fn plan(root: &BunkerRoot, chain: Chain, slot: u32) -> Result<SetupPlan, String> {
    let setup_key = root.address(slot, SETUP_INDEX)?;
    let owner = root.address(slot, super::BunkerState::FIRST_OWNER_INDEX)?;
    Ok(SetupPlan {
        chain,
        slot,
        setup_key,
        owner,
        safe: deploy::predict_address(owner, slot),
    })
}

fn l2_reserve(chain: Chain) -> U256 {
    if chain == Chain::Mainnet {
        U256::ZERO
    } else {
        U256::from(L2_FEE_RESERVE_WEI)
    }
}

/// What the setup key should hold for the whole setup at today's fees: the
/// deployment, the forward, and a first-operation budget for key 1.
pub fn funding_needed(chain: Chain, max_fee_per_gas: u128) -> U256 {
    let gas = U256::from(DEPLOY_GAS + FORWARD_GAS + TOPUP_GAS);
    gas * U256::from(max_fee_per_gas) + l2_reserve(chain) + l2_reserve(chain)
}

/// `funding_needed` with a live fee read.
pub async fn funding_needed_now(
    provider: &RootProvider<Ethereum>,
    chain: Chain,
) -> Result<U256, String> {
    let fees = provider.estimate_eip1559_fees().await.map_err(|e| {
        format!(
            "estimate_eip1559_fees: {}",
            crate::net::redact_urls(&e.to_string())
        )
    })?;
    Ok(funding_needed(chain, fees.max_fee_per_gas))
}

/// What [`run`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupDone {
    /// `None` when the Safe was already deployed.
    pub deploy_tx: Option<TxHash>,
    /// `None` when there was nothing worth forwarding.
    pub forward_tx: Option<TxHash>,
}

fn redact(e: impl std::fmt::Display) -> String {
    crate::net::redact_urls(&e.to_string())
}

/// Sign `to/value/data` as `signer` and send it; `gas_limit` `None` means
/// estimate.
#[allow(clippy::too_many_arguments)]
async fn send_from_key(
    provider: &RootProvider<Ethereum>,
    signer: &PrivateKeySigner,
    chain: Chain,
    to: Address,
    value: U256,
    data: Bytes,
    gas_limit: Option<u64>,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> Result<TxHash, String> {
    let from = signer.address();
    let gas_limit = match gas_limit {
        Some(g) => g,
        None => provider
            .estimate_gas(
                TransactionRequest::default()
                    .from(from)
                    .to(to)
                    .value(value)
                    .input(TransactionInput::new(data.clone())),
            )
            .await
            .map_err(|e| format!("estimate_gas: {}", redact(e)))?,
    };
    let nonce = provider
        .get_transaction_count(from)
        .pending()
        .await
        .map_err(|e| format!("get_transaction_count: {}", redact(e)))?;
    let mut tx = TxEip1559 {
        chain_id: chain.chain_id(),
        nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to: TxKind::Call(to),
        value,
        access_list: Default::default(),
        input: data,
    };
    let sig = KaoSigner::Local(signer.clone())
        .sign_tx(&mut tx)
        .await
        .map_err(|e| crate::wallet::friendly_signer_error(&e))?;
    let signed = tx.into_signed(sig);
    let hash = *signed.hash();
    let raw = TxEnvelope::from(signed).encoded_2718();
    // The receipt is waited for by the caller (`wait_for_receipt`), so the
    // pending handle isn't needed.
    let _pending = provider.send_raw_transaction(&raw).await.map_err(|e| {
        format!(
            "{}: {}",
            crate::sign::broadcast::BROADCAST_FAILED,
            redact(e)
        )
    })?;
    Ok(hash)
}

/// Deploy (unless already there), check the Safe, forward the rest of the
/// setup key's ETH to the first owner. Waits for each receipt.
pub async fn run(
    net: &dyn BalanceFetcher,
    provider: &RootProvider<Ethereum>,
    root: &BunkerRoot,
    plan: &SetupPlan,
    max_polls: u32,
) -> Result<SetupDone, String> {
    let chain = plan.chain;
    let check = self::plan(root, chain, plan.slot)?;
    if check != *plan {
        return Err("bunker setup doesn't match this seed".into());
    }
    for a in REQUIRED_CODE {
        if net.get_code(a, chain).await?.value.is_empty() {
            return Err(format!(
                "Safe 1.4.1 isn't deployed on {} ({a} has no code)",
                chain.label()
            ));
        }
    }
    let setup = root.signer(plan.slot, SETUP_INDEX)?;
    let fees = provider
        .estimate_eip1559_fees()
        .await
        .map_err(|e| format!("estimate_eip1559_fees: {}", redact(e)))?;

    let mut done = SetupDone {
        deploy_tx: None,
        forward_tx: None,
    };
    if net.get_code(plan.safe, chain).await?.value.is_empty() {
        let (factory, data) = deploy::deploy_call(plan.owner, plan.slot);
        // The factory itself must agree on where the Safe lands.
        let ret = provider
            .call(
                TransactionRequest::default()
                    .from(plan.setup_key)
                    .to(factory)
                    .input(TransactionInput::new(data.clone())),
            )
            .await
            .map_err(|e| format!("deploy preflight: {}", redact(e)))?;
        let at = deploy::decode_deployed_address(&ret)?;
        if at != plan.safe {
            return Err(format!(
                "the factory would deploy at {at}, not the predicted {}",
                plan.safe
            ));
        }
        let hash = send_from_key(
            provider,
            &setup,
            chain,
            factory,
            U256::ZERO,
            data,
            None,
            fees.max_fee_per_gas,
            fees.max_priority_fee_per_gas,
        )
        .await?;
        crate::cow::onchain::wait_for_receipt(provider, hash, max_polls).await?;
        done.deploy_tx = Some(hash);
    }

    let (owners, threshold) = crate::safe::read_owner_set(net, chain, plan.safe).await?;
    if owners != [plan.owner] || threshold != 1 {
        return Err(format!(
            "the Safe at {} isn't a fresh bunker Safe (owners {owners:?}, threshold {threshold})",
            plan.safe
        ));
    }

    // Forward what is left — less the forward's own worst-case cost.
    let fees = provider
        .estimate_eip1559_fees()
        .await
        .map_err(|e| format!("estimate_eip1559_fees: {}", redact(e)))?;
    let balance = net.get_balance_raw(plan.setup_key, chain).await?.value;
    let cost = U256::from(FORWARD_GAS) * U256::from(fees.max_fee_per_gas) + l2_reserve(chain);
    let send = balance.saturating_sub(cost);
    // Not worth a transaction when the forward would move less than it costs.
    if send > cost {
        let hash = send_from_key(
            provider,
            &setup,
            chain,
            plan.owner,
            send,
            Bytes::new(),
            Some(FORWARD_GAS),
            fees.max_fee_per_gas,
            fees.max_priority_fee_per_gas,
        )
        .await?;
        crate::cow::onchain::wait_for_receipt(provider, hash, max_polls).await?;
        done.forward_tx = Some(hash);
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::address;
    use secrecy::SecretString;

    #[test]
    fn plan_uses_key_zero_to_set_up_and_key_one_as_owner() {
        let root = BunkerRoot::from_phrase(&SecretString::from(
            "test test test test test test test test test test test junk",
        ))
        .unwrap();
        let p = plan(&root, Chain::Base, 7).unwrap();
        assert_eq!(p.setup_key, root.address(7, 0).unwrap());
        assert_eq!(
            p.owner,
            address!("0xF93Fb82fF672A47bE57Be8751e21c8C7e2C611F4")
        );
        assert_eq!(
            p.safe,
            address!("0x5287901D3F64D087165574F04AE3e963c89910C6")
        );
    }

    #[test]
    fn funding_covers_deploy_forward_and_first_operation() {
        let fee = 1_000_000_000u128;
        let need = funding_needed(Chain::Mainnet, fee);
        assert_eq!(
            need,
            U256::from(DEPLOY_GAS + FORWARD_GAS + TOPUP_GAS) * U256::from(fee)
        );
        assert!(funding_needed(Chain::Base, fee) > need);
    }
}
