//! End-to-end check of the bunker engine against a real chain — an anvil
//! fork of Base, where the Safe 1.4.1 contracts already live:
//!
//! ```sh
//! anvil --fork-url https://base-rpc.publicnode.com --port 8545 &
//! KAO_BUNKER_ANVIL=http://127.0.0.1:8545 cargo test --bin kao bunker::e2e -- --ignored
//! ```
//!
//! Ignored by default: it needs the network and a local anvil.

use alloy::network::Ethereum;
use alloy::primitives::{Address, B256, Bytes, U256, address};
use alloy::providers::{Provider, RootProvider};
use alloy::rpc::types::{TransactionInput, TransactionRequest};
use alloy::sol;
use alloy::sol_types::SolCall;
use async_trait::async_trait;
use secrecy::SecretString;

use crate::chain::Chain;
use crate::net::{BalanceFetcher, LatestBlock, VerificationStatus, VerifiedRead};

use super::BunkerState;
use super::deploy;
use super::exec::{self, PrepareError};
use super::keys::BunkerRoot;
use super::rotate::Leg;

sol! {
    function isValidSignature(bytes32 _dataHash, bytes _signature) external view returns (bytes4);
}

/// Every read straight from the anvil node.
#[derive(Debug)]
struct Anvil(RootProvider<Ethereum>);

fn v<T>(value: T) -> VerifiedRead<T> {
    VerifiedRead {
        value,
        verified: false,
    }
}

fn e(err: impl std::fmt::Display) -> String {
    err.to_string()
}

#[async_trait]
impl BalanceFetcher for Anvil {
    async fn balance(&self, a: Address, _: Chain) -> Result<String, String> {
        Ok(self.0.get_balance(a).await.map_err(e)?.to_string())
    }
    async fn invalidate(&self) {}
    fn last_status(&self, _: Chain) -> VerificationStatus {
        VerificationStatus::Connecting
    }
    async fn provider(&self, _: Chain) -> Option<RootProvider<Ethereum>> {
        Some(self.0.clone())
    }
    async fn get_code(&self, a: Address, _: Chain) -> Result<VerifiedRead<Bytes>, String> {
        Ok(v(self.0.get_code_at(a).await.map_err(e)?))
    }
    async fn get_storage_at(
        &self,
        a: Address,
        slot: U256,
        _: Chain,
    ) -> Result<VerifiedRead<B256>, String> {
        Ok(v(B256::from(
            self.0.get_storage_at(a, slot).await.map_err(e)?,
        )))
    }
    async fn call(&self, to: Address, d: Bytes, c: Chain) -> Result<VerifiedRead<Bytes>, String> {
        self.call_raw(to, d, c).await
    }
    async fn get_balance_raw(&self, a: Address, _: Chain) -> Result<VerifiedRead<U256>, String> {
        Ok(v(self.0.get_balance(a).await.map_err(e)?))
    }
    async fn get_transaction_count(
        &self,
        a: Address,
        _: Chain,
    ) -> Result<VerifiedRead<u64>, String> {
        Ok(v(self.0.get_transaction_count(a).await.map_err(e)?))
    }
    async fn latest_block(&self, _: Chain) -> Result<VerifiedRead<LatestBlock>, String> {
        Err("not needed".into())
    }
    async fn get_code_raw(&self, a: Address, c: Chain) -> Result<VerifiedRead<Bytes>, String> {
        self.get_code(a, c).await
    }
    async fn get_storage_at_raw(
        &self,
        a: Address,
        slot: U256,
        c: Chain,
    ) -> Result<VerifiedRead<B256>, String> {
        self.get_storage_at(a, slot, c).await
    }
    async fn call_raw(
        &self,
        to: Address,
        d: Bytes,
        _: Chain,
    ) -> Result<VerifiedRead<Bytes>, String> {
        let req = TransactionRequest::default()
            .to(to)
            .input(TransactionInput::new(d));
        Ok(v(self.0.call(req).await.map_err(e)?))
    }
}

/// anvil's first dev account (unlocked).
const DEV: Address = address!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
const BOB: Address = address!("0x000000000000000000000000000000000000b0b0");

async fn set_balance(p: &RootProvider<Ethereum>, a: Address, wei: U256) {
    let _: serde_json::Value = p
        .raw_request("anvil_setBalance".into(), (a, wei))
        .await
        .unwrap();
}

async fn mine(p: &RootProvider<Ethereum>, hash: alloy::primitives::TxHash) {
    for _ in 0..50 {
        if let Ok(Some(r)) = p.get_transaction_receipt(hash).await {
            assert!(r.status(), "transaction {hash} reverted");
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("no receipt for {hash}");
}

#[tokio::test]
#[ignore = "needs KAO_BUNKER_ANVIL (an anvil fork of Base)"]
async fn bunker_lifecycle_on_anvil_fork() {
    let url = std::env::var("KAO_BUNKER_ANVIL").expect("KAO_BUNKER_ANVIL");
    let p = crate::net::provider_for_url(url.parse().unwrap());
    let net = Anvil(p.clone());
    let chain = Chain::Base;
    let root = BunkerRoot::from_phrase(&SecretString::from(
        "test test test test test test test test test test test junk",
    ))
    .unwrap();
    let slot = 4242;
    let state = BunkerState::new(slot);
    let k1 = root.address(slot, 1).unwrap();

    // ── Setup: fund key 0, which deploys and forwards the rest to key 1. ──
    let one_eth = U256::from(10u128.pow(18));
    let plan = super::setup::plan(&root, chain, slot).unwrap();
    assert_eq!(plan.owner, k1);
    let safe = plan.safe;
    set_balance(&p, plan.setup_key, one_eth / U256::from(20)).await;
    let done = super::setup::run(&net, &p, &root, &plan, 50).await.unwrap();
    assert!(done.deploy_tx.is_some() && done.forward_tx.is_some());
    let (owners, threshold) = crate::safe::read_owner_set(&net, chain, safe)
        .await
        .unwrap();
    assert_eq!((owners, threshold), (vec![k1], 1));
    let k1_funds = p.get_balance(k1).await.unwrap();
    assert!(k1_funds > one_eth / U256::from(25), "forwarded {k1_funds}");
    // Re-running finds the Safe there and has nothing left to forward.
    let again = super::setup::run(&net, &p, &root, &plan, 50).await.unwrap();
    assert_eq!(again.deploy_tx, None);
    assert_eq!(again.forward_tx, None);
    // The factory agrees with the prediction (already deployed: it reverts).
    let (factory, data) = deploy::deploy_call(k1, slot);
    let req = TransactionRequest::default()
        .from(DEV)
        .to(factory)
        .input(TransactionInput::new(data));
    assert!(p.call(req).await.is_err(), "second deploy of the same Safe");

    set_balance(&p, safe, one_eth).await;

    // ── An unfunded K1 is refused before anything is signed. ──
    set_balance(&p, k1, U256::ZERO).await;
    let r = exec::prepare(&net, &p, &root, safe, chain, state, exec::rotate_only()).await;
    assert!(
        matches!(r, Err(PrepareError::Underfunded { key, .. }) if key == k1),
        "{r:?}"
    );
    set_balance(&p, k1, k1_funds).await;

    // ── Op 1: send 0.1 ETH + sign a message on-chain, rotating K1 → K2. ──
    let digest = B256::repeat_byte(0x42);
    let legs = vec![
        Leg::Call {
            to: BOB,
            value: one_eth / U256::from(10),
            data: Bytes::new(),
        },
        Leg::SignMessage { digest },
    ];
    let prepared = exec::prepare(&net, &p, &root, safe, chain, state, legs)
        .await
        .unwrap();
    assert_eq!(prepared.rotation.current, k1);
    let k2 = root.address(slot, 2).unwrap();
    assert_eq!(prepared.rotation.next, k2);
    assert!(!prepared.rotation.topup.is_zero());
    let sent = exec::execute(&p, &root, &prepared, None).await.unwrap();
    assert_eq!(sent.from, k1);
    mine(&p, sent.hash).await;
    let state = exec::confirm(&net, &prepared).await.unwrap();
    assert_eq!(state.index, 2);
    assert_eq!(p.get_balance(BOB).await.unwrap(), one_eth / U256::from(10));
    assert_eq!(p.get_balance(k2).await.unwrap(), prepared.rotation.topup);

    // The message stays valid after its approver was rotated away.
    let ret = net
        .call_raw(
            safe,
            Bytes::from(
                isValidSignatureCall {
                    _dataHash: digest,
                    _signature: Bytes::new(),
                }
                .abi_encode(),
            ),
            chain,
        )
        .await
        .unwrap()
        .value;
    assert_eq!(&ret[..4], &[0x16, 0x26, 0xba, 0x7e], "EIP-1271 magic value");

    // ── The stale state is refused: K1 no longer owns the Safe. ──
    let stale = exec::prepare(&net, &p, &root, safe, chain, BunkerState::new(slot), vec![]).await;
    assert!(
        matches!(stale, Err(PrepareError::OwnerDrift(_))),
        "{stale:?}"
    );

    // ── Op 2: rotate only, paid for by K2's top-up. ──
    let prepared = exec::prepare(&net, &p, &root, safe, chain, state, exec::rotate_only())
        .await
        .unwrap();
    let sent = exec::execute(&p, &root, &prepared, None).await.unwrap();
    assert_eq!(sent.from, k2);
    mine(&p, sent.hash).await;
    let state = exec::confirm(&net, &prepared).await.unwrap();
    assert_eq!(state.index, 3);

    // ── A wallet that lost track (stored index 1) finds index 3. ──
    let found = exec::reconcile(&net, &root, safe, chain, BunkerState::new(slot))
        .await
        .unwrap();
    assert_eq!(found, state);

    // ── A self-call leg never gets as far as the chain. ──
    let evil = vec![Leg::Call {
        to: safe,
        value: U256::ZERO,
        data: super::rotate::swap_owner_calldata(root.address(slot, 3).unwrap(), BOB),
    }];
    assert!(
        exec::prepare(&net, &p, &root, safe, chain, state, evil)
            .await
            .is_err()
    );
}
