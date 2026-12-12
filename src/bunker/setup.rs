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
//!
//! It is also the way back to a bunker Safe the wallet lost track of
//! (removed, or a wallet restored from the bunker phrase): a Safe at the
//! predicted address that has already rotated is recognised by walking its
//! branch's key chain to the current owner ([`locate`]), and adopted at that
//! position. A Safe there owned by anything else is refused.
//!
//! One branch, one chain: the same deployment can be replayed on any chain
//! at the same address with key 1 as its owner — and key 1 has signed once
//! this Safe has made its first operation. The store pins every branch to
//! the chain it was reserved for, and nothing should ever be sent to a
//! bunker Safe's address on another chain.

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

/// How far along a branch [`locate`] looks for the current owner of a Safe
/// that has already rotated — one key per operation the Safe ever made.
pub const ADOPT_WINDOW: u32 = 4096;

/// Where the bunker Safe of `plan` is in its key chain: `None` when it isn't
/// deployed, key 1 when it is fresh, further along when it has rotated.
/// Refuses a Safe that isn't a 1-of-1 owned by a key of this branch.
pub async fn locate(
    net: &dyn BalanceFetcher,
    root: &BunkerRoot,
    plan: &SetupPlan,
) -> Result<Option<super::BunkerState>, String> {
    locate_within(net, root, plan, ADOPT_WINDOW).await
}

async fn locate_within(
    net: &dyn BalanceFetcher,
    root: &BunkerRoot,
    plan: &SetupPlan,
    window: u32,
) -> Result<Option<super::BunkerState>, String> {
    if net.get_code(plan.safe, plan.chain).await?.value.is_empty() {
        return Ok(None);
    }
    let (owners, threshold) = crate::safe::read_owner_set(net, plan.chain, plan.safe).await?;
    let refuse = || {
        format!(
            "the Safe at {} isn't this branch's bunker Safe (owners {owners:?}, threshold \
             {threshold})",
            plan.safe
        )
    };
    let [owner] = owners[..] else {
        return Err(refuse());
    };
    if threshold != 1 {
        return Err(refuse());
    }
    let first = super::BunkerState::new(plan.slot);
    let branch = root.branch(plan.slot)?;
    for index in first.index..first.index.saturating_add(window) {
        if branch.address(index)? == owner {
            return Ok(Some(super::BunkerState { index, ..first }));
        }
    }
    Err(refuse())
}

/// What [`run`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupDone {
    /// The Safe's key-chain position: key 1 for a fresh Safe, further along
    /// for one that had already rotated and was adopted.
    pub state: super::BunkerState,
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
/// setup key's ETH to its current owner key (key 1 for a fresh Safe). Waits
/// for each receipt.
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
        state: super::BunkerState::new(plan.slot),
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

    // Fresh (owned by key 1), or already rotated along this branch.
    done.state = locate(net, root, plan)
        .await?
        .ok_or_else(|| format!("no Safe at {} after the deployment", plan.safe))?;
    let owner = root.address(plan.slot, done.state.index)?;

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
            owner,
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

    use crate::net::CallMock;

    fn root() -> BunkerRoot {
        BunkerRoot::from_phrase(&SecretString::from(
            "test test test test test test test test test test test junk",
        ))
        .unwrap()
    }

    /// A provider nothing answers on: a test that reaches it fails there.
    fn dead_provider() -> RootProvider<Ethereum> {
        crate::net::provider_for_url("http://127.0.0.1:9".parse().unwrap())
    }

    #[test]
    fn an_l2_setup_holds_back_two_data_fee_reserves() {
        let fee = 1_000_000u128;
        let gas = U256::from(DEPLOY_GAS + FORWARD_GAS + TOPUP_GAS) * U256::from(fee);
        for chain in [Chain::Base, Chain::Optimism] {
            assert_eq!(
                funding_needed(chain, fee),
                gas + U256::from(2 * L2_FEE_RESERVE_WEI),
                "{chain:?}"
            );
        }
        // No fee at all still asks for the reserves on an L2, nothing on L1.
        assert_eq!(funding_needed(Chain::Mainnet, 0), U256::ZERO);
        assert_eq!(
            funding_needed(Chain::Base, 0),
            U256::from(2 * L2_FEE_RESERVE_WEI)
        );
    }

    /// The setup's own budget covers the first operation's key funding.
    #[test]
    fn deploy_budget_is_part_of_the_funding() {
        const { assert!(DEPLOY_GAS > 260_000, "a 1.4.1 proxy + setup uses ~260k") };
        assert_eq!(FORWARD_GAS, 21_000);
        let fee = 3u128;
        assert!(
            funding_needed(Chain::Mainnet, fee)
                >= U256::from(TOPUP_GAS) * U256::from(fee)
                    + U256::from(DEPLOY_GAS) * U256::from(fee)
        );
    }

    #[test]
    fn plans_differ_per_branch_and_share_nothing() {
        let r = root();
        let a = plan(&r, Chain::Base, 1).unwrap();
        let b = plan(&r, Chain::Base, 2).unwrap();
        let all = [a.setup_key, a.owner, a.safe, b.setup_key, b.owner, b.safe];
        let unique: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(unique.len(), all.len());
        // Deterministic: the same seed and branch give the same plan.
        assert_eq!(plan(&r, Chain::Base, 1).unwrap(), a);
        // The setup key is never the owner.
        assert_ne!(a.setup_key, a.owner);
        assert_eq!(a.safe, deploy::predict_address(a.owner, 1));
        assert!(plan(&r, Chain::Base, crate::bunker::keys::HARDENED).is_err());
    }

    #[tokio::test]
    async fn run_refuses_a_plan_that_is_not_this_seeds() {
        let r = root();
        let good = plan(&r, Chain::Base, 7).unwrap();
        let bob = address!("0x2222222222222222222222222222222222222222");
        let net = CallMock::new();
        let p = dead_provider();
        for bad in [
            SetupPlan { owner: bob, ..good },
            SetupPlan { safe: bob, ..good },
            SetupPlan {
                setup_key: bob,
                ..good
            },
        ] {
            let e = run(&net, &p, &r, &bad, 1).await.unwrap_err();
            assert!(e.contains("doesn't match this seed"), "{e}");
        }
        // Another branch's plan under this branch's number.
        let other = SetupPlan { slot: 8, ..good };
        assert!(run(&net, &p, &r, &other, 1).await.is_err());
    }

    /// Without every Safe 1.4.1 contract on the chain, nothing is signed:
    /// the run stops before the provider is asked for fees.
    #[tokio::test]
    async fn run_refuses_a_chain_without_the_safe_contracts() {
        let r = root();
        let good = plan(&r, Chain::Base, 7).unwrap();
        let p = dead_provider();
        let code = Bytes::from_static(&[0x60, 0x00]);
        let net = CallMock::new();
        let e = run(&net, &p, &r, &good, 1).await.unwrap_err();
        assert!(e.contains("isn't deployed"), "{e}");
        // All but the last one present: still refused, naming the missing one.
        let (last, rest) = REQUIRED_CODE.split_last().unwrap();
        for a in rest {
            net.set_code(*a, code.clone(), true);
        }
        let e = run(&net, &p, &r, &good, 1).await.unwrap_err();
        assert!(e.contains(&last.to_string()), "{e}");
    }

    fn serve_owners(net: &CallMock, safe: Address, owners: &[Address], threshold: u64) {
        use crate::safe::{getOwnersCall, getThresholdCall};
        use alloy::sol_types::SolCall;
        net.set_call(
            safe,
            Bytes::from(getOwnersCall {}.abi_encode()),
            Bytes::from(getOwnersCall::abi_encode_returns(&owners.to_vec())),
            true,
        );
        net.set_call(
            safe,
            Bytes::from(getThresholdCall {}.abi_encode()),
            Bytes::from(getThresholdCall::abi_encode_returns(&U256::from(threshold))),
            true,
        );
    }

    /// A Safe at a branch's address is adopted wherever it is along that
    /// branch's key chain — and never when anything else owns it.
    #[tokio::test]
    async fn locate_finds_a_fresh_or_rotated_safe_of_the_branch_only() {
        let r = root();
        let p = plan(&r, Chain::Base, 7).unwrap();
        let net = CallMock::new();
        // Not deployed.
        assert_eq!(locate_within(&net, &r, &p, 48).await.unwrap(), None);

        net.set_code(p.safe, Bytes::from_static(&[0x60, 0x00]), true);
        let at = |index| crate::bunker::BunkerState { slot: 7, index };
        serve_owners(&net, p.safe, &[p.owner], 1);
        assert_eq!(locate_within(&net, &r, &p, 48).await.unwrap(), Some(at(1)));
        serve_owners(&net, p.safe, &[r.address(7, 40).unwrap()], 1);
        assert_eq!(locate_within(&net, &r, &p, 48).await.unwrap(), Some(at(40)));
        // Past the window it is not found, rather than searched for ever.
        assert!(locate_within(&net, &r, &p, 8).await.is_err());

        let bob = address!("0x2222222222222222222222222222222222222222");
        for (why, owners, threshold) in [
            ("a foreign owner", vec![bob], 1),
            ("the setup key", vec![p.setup_key], 1),
            ("another branch's key", vec![r.address(8, 1).unwrap()], 1),
            ("two owners", vec![p.owner, bob], 1),
            ("threshold 2", vec![p.owner], 2),
            ("no owners", vec![], 1),
        ] {
            serve_owners(&net, p.safe, &owners, threshold);
            assert!(locate_within(&net, &r, &p, 48).await.is_err(), "{why}");
        }
    }
}
