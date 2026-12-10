//! One operation, end to end: from the calls an account should make to the receipt.
//!
//! Three stages, each a function here, with the review and the user's confirmation between the
//! first and the second:
//! 1. [`prepare`] reads the chain and asks the bundler for gas limits, producing the exact
//!    operation and the hash that will be signed. Nothing after this point changes either.
//! 2. [`sign`] has the security key sign that hash (PIN and touch) and attaches the signature.
//! 3. [`submit`] hands the operation to the bundler, and [`wait_for_receipt`] polls until it is
//!    in a block.
//!
//! The review is built from the [`Prepared`] operation's own `call_data`, decoded again, so what
//! is shown is what the hash commits to.

use std::time::Duration;

use alloy::network::Ethereum;
use alloy::primitives::{Address, B256, Bytes, U256};
use alloy::providers::Provider;
use alloy::rpc::types::TransactionRequest;
use secrecy::SecretString;

use super::account::Account;
use super::bundler::{Bundler, UserOpReceipt};
use super::erc7579::{Call, encode_execute};
use super::owner::Owner;
use super::pq::PqSecret;
use super::userop::UserOp;
use super::{AaError, EntryPoint, ctap, entrypoint, zerodev};
use crate::net::redact_urls;
use crate::sanitize::escape_and_clamp;

/// The priority fee is raised by a quarter over the node's suggestion: bundlers refuse an
/// operation whose fees are below what they need to include it profitably, and a refusal costs
/// the user a second PIN and touch.
const PRIORITY_FEE_BUMP_PERCENT: u128 = 125;

const MAX_REMOTE_TEXT: usize = 200;

/// Verification gas for the account paying its prefund to the `EntryPoint` (a value call, and
/// a deposit written from zero), which an estimate made with zero fees never ran.
const PREFUND_PAYMENT_GAS: u128 = 40_000;

/// An operation ready to be reviewed and signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    /// Complete except for its signature, which still holds the estimation placeholder.
    pub op: UserOp,
    /// `op`'s hash: what the security key signs, and the handle for its receipt.
    pub hash: B256,
    pub chain_id: u64,
    pub entry_point: EntryPoint,
    /// This operation also deploys the account (its first).
    pub deploys: bool,
    /// The most the operation can cost in fees, in wei.
    pub max_cost: U256,
    /// Native value the calls send out of the account.
    pub value: U256,
    /// The account's native balance.
    pub balance: U256,
    /// What the account already has on deposit at the `EntryPoint`, which pays fees first.
    pub deposit: U256,
}

impl Prepared {
    /// What the account's balance must cover: the value it sends, plus whatever part of the
    /// maximum fee its `EntryPoint` deposit doesn't.
    pub fn required(&self) -> U256 {
        self.value
            .saturating_add(self.max_cost.saturating_sub(self.deposit))
    }

    /// How much the balance falls short of [`Self::required`], if it does. Such an operation
    /// would be rejected by the bundler (`AA21`), after the PIN and the touch.
    pub fn shortfall(&self) -> Option<U256> {
        let required = self.required();
        (required > self.balance).then(|| required - self.balance)
    }
}

/// Whether Kao can run a security-key account on `chain_id`: the validator's P-256 precompile
/// path was verified there. Other chains would need the fallback verifier, which is unchecked.
pub fn supports_chain(chain_id: u64) -> bool {
    zerodev::has_p256_precompile(chain_id)
}

/// Build the operation that makes `calls` from `account`.
pub async fn prepare<P: Provider<Ethereum>>(
    provider: &P,
    bundler: &Bundler,
    account: &dyn Account,
    calls: &[Call],
) -> Result<Prepared, AaError> {
    let chain_id = bundler.chain_id();
    let entry_point = account.entry_point();
    if !supports_chain(chain_id) {
        return Err(AaError::Unsupported(format!(
            "security-key accounts are not available on chain {chain_id} yet"
        )));
    }
    if bundler.entry_point() != entry_point {
        return Err(AaError::Mismatch(
            "the bundler is set up for a different EntryPoint than the account's".into(),
        ));
    }
    let call_data = encode_execute(calls)?;
    bundler.check().await?;

    // The addresses are the same on every chain only if someone deployed there. An account at
    // an address with no factory behind it could be funded and never opened.
    let sender = account.address();
    let factory = account.factory();
    for (what, address) in [
        ("EntryPoint", entry_point.address()),
        ("account factory", factory.address),
        ("validator", account.owner().validator()),
    ] {
        if code(provider, address).await?.is_empty() {
            return Err(AaError::Unsupported(format!(
                "the {what} contract is not deployed on chain {chain_id}"
            )));
        }
    }
    let deploys = code(provider, sender).await?.is_empty();

    let nonce = entrypoint::decode_nonce(
        &eth_call(
            provider,
            entry_point.address(),
            entrypoint::get_nonce_call(sender, account.nonce_key()),
        )
        .await?,
    )?;
    let deposit = entrypoint::decode_deposit(
        &eth_call(
            provider,
            entry_point.address(),
            entrypoint::deposit_call(sender),
        )
        .await?,
    )?;
    let balance = provider.get_balance(sender).await.map_err(node_error)?;
    let fees = provider.estimate_eip1559_fees().await.map_err(node_error)?;
    let priority = fees
        .max_priority_fee_per_gas
        .saturating_mul(PRIORITY_FEE_BUMP_PERCENT)
        / 100;
    // Keep the base-fee headroom the node suggested, on top of the raised tip.
    let max_fee = fees
        .max_fee_per_gas
        .saturating_add(priority - fees.max_priority_fee_per_gas.min(priority));
    // Never below the bundler's own floor, which can sit above the node's suggestion: a refusal
    // for low fees would come after the review (and, at submission, after the PIN and touch).
    let (max_fee, priority) = match bundler.fee_floor().await {
        Some((floor_fee, floor_tip)) => {
            let raised = priority.max(floor_tip);
            // Whatever the tip rose by, the ceiling rises by too, so the base-fee headroom stays.
            let ceiling = max_fee.saturating_add(raised - priority);
            (ceiling.max(floor_fee), raised)
        }
        None => (max_fee, priority),
    };

    let mut op = UserOp {
        sender,
        nonce,
        factory: deploys.then_some(factory),
        call_data,
        call_gas_limit: 0,
        verification_gas_limit: 0,
        pre_verification_gas: U256::ZERO,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: priority,
        paymaster: None,
        signature: account.owner().dummy_signature(chain_id),
    };
    // Estimated at the real fees, simulation makes the account prepay the most the operation
    // could cost, and one that can't is refused with `AA21` before the review could show by how
    // much it falls short. ERC-7769 estimation with zero fees needs no prefund: fall back to it,
    // and let the review name the shortfall (or, if the bundler simulated with limits larger
    // than it returns, let the operation go ahead).
    let (estimate, prefund_skipped) = match bundler.estimate_gas(&op).await {
        Err(AaError::Rejected { message, .. }) if message.contains("AA21") => {
            let free = UserOp {
                max_fee_per_gas: 0,
                max_priority_fee_per_gas: 0,
                ..op.clone()
            };
            (bundler.estimate_gas(&free).await?, true)
        }
        other => (other?, false),
    };
    estimate.apply(&mut op)?;
    op.verification_gas_limit = op
        .verification_gas_limit
        .saturating_add(account.owner().verification_gas_margin())
        .saturating_add(if prefund_skipped {
            PREFUND_PAYMENT_GAS
        } else {
            0
        });

    let hash = op.hash(entry_point, chain_id)?;
    let value = calls
        .iter()
        .fold(U256::ZERO, |sum, call| sum.saturating_add(call.value));
    Ok(Prepared {
        max_cost: op.max_cost(),
        op,
        hash,
        chain_id,
        entry_point,
        deploys,
        value,
        balance,
        deposit,
    })
}

/// What unlocks the account's key for one signature.
pub enum Credential<'a> {
    /// The security key's PIN; the key itself must be plugged in.
    Pin(&'a SecretString),
    /// The post-quantum signing key, from the vault.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "signing from a post-quantum account isn't wired up yet"
        )
    )]
    PostQuantum(&'a PqSecret),
}

/// The owner's signature over `hash`, in its validator's format.
///
/// For a security key this blocks on USB and on the user's touch. Exactly one security key must
/// be plugged in, so there is never a question of which one is blinking.
pub fn owner_signature(
    owner: &Owner,
    hash: B256,
    chain_id: u64,
    credential: &Credential<'_>,
) -> Result<Bytes, AaError> {
    match (owner, credential) {
        (Owner::SecurityKey(key), Credential::Pin(pin)) => {
            let assertion = ctap::sign(&only_device()?, key, hash, pin)?;
            zerodev::signature(&assertion, hash, chain_id)
        }
        (Owner::PostQuantum(owner), Credential::PostQuantum(secret)) => {
            if secret.public_key() != *owner.key() {
                return Err(AaError::Mismatch(
                    "the post-quantum key in the vault is not this account's".into(),
                ));
            }
            secret.sign(hash)
        }
        _ => Err(AaError::Signer(format!(
            "a {} account can't be signed with that",
            owner.kind()
        ))),
    }
}

/// Have the account's key sign `prepared`, returning the operation ready to submit.
///
/// For a security key this blocks on USB and on the user's touch: call it from a blocking
/// task.
pub fn sign(
    prepared: &Prepared,
    account: &dyn Account,
    credential: &Credential<'_>,
) -> Result<UserOp, AaError> {
    if prepared.op.sender != account.address() {
        return Err(AaError::Mismatch(
            "the operation was prepared for a different account".into(),
        ));
    }
    // The hash is recomputed from the operation rather than trusted from the review: the two
    // travel together, but only the operation is what the chain will see.
    let hash = prepared.op.hash(prepared.entry_point, prepared.chain_id)?;
    if hash != prepared.hash {
        return Err(AaError::Mismatch(
            "the operation no longer matches the hash that was reviewed".into(),
        ));
    }
    let mut op = prepared.op.clone();
    op.signature = owner_signature(account.owner(), hash, prepared.chain_id, credential)?;
    Ok(op)
}

/// The one security key plugged in. Exactly one, so there is never a question of which one is
/// blinking.
pub(super) fn only_device() -> Result<ctap::Device, AaError> {
    let mut devices = ctap::devices();
    match devices.len() {
        0 => Err(AaError::Signer("plug in your security key".into())),
        1 => Ok(devices.remove(0)),
        _ => Err(AaError::Signer(
            "more than one security key is plugged in; leave only this account's key".into(),
        )),
    }
}

/// Send a signed operation to the bundler. Returns its hash.
pub async fn submit(bundler: &Bundler, op: &UserOp) -> Result<B256, AaError> {
    bundler.send(op).await
}

/// Poll for the receipt of a submitted operation, every `interval`, for at most `timeout`.
///
/// A timeout is not a failure of the operation: it may still be included. The error says so,
/// and nothing may be re-signed on the strength of it.
pub async fn wait_for_receipt(
    bundler: &Bundler,
    hash: B256,
    interval: Duration,
    timeout: Duration,
) -> Result<UserOpReceipt, AaError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        // A failed poll is not the operation failing; keep asking until the deadline.
        if let Ok(Some(receipt)) = bundler.receipt(hash).await {
            return Ok(receipt);
        }
        if tokio::time::Instant::now() + interval > deadline {
            return Err(AaError::Transport(
                "the operation was sent but is not in a block yet; it may still be included".into(),
            ));
        }
        tokio::time::sleep(interval).await;
    }
}

pub(super) async fn code<P: Provider<Ethereum>>(
    provider: &P,
    address: Address,
) -> Result<Bytes, AaError> {
    provider.get_code_at(address).await.map_err(node_error)
}

pub(super) async fn eth_call<P: Provider<Ethereum>>(
    provider: &P,
    to: Address,
    data: Bytes,
) -> Result<Bytes, AaError> {
    provider
        .call(TransactionRequest::default().to(to).input(data.into()))
        .await
        .map_err(node_error)
}

pub(super) fn node_error(e: impl std::fmt::Display) -> AaError {
    AaError::Transport(escape_and_clamp(
        &redact_urls(&e.to_string()),
        MAX_REMOTE_TEXT,
    ))
}

#[cfg(test)]
mod tests {
    use alloy::primitives::address;
    use alloy::providers::ProviderBuilder;
    use alloy::sol_types::SolValue;
    use serde_json::{Value, json};

    use super::super::account::Implementation;
    use super::super::bundler::tests::serve;
    use super::super::erc7579::decode_execute;
    use super::super::zerodev::tests::fork_key;
    use super::*;

    const V07: &str = "0x0000000071727de22e5e9d8baf0edac6f37da032";
    const GETNONCE: &str = "0x35567e1a";
    const BALANCEOF: &str = "0x70a08231";

    fn account() -> Box<dyn Account> {
        Implementation::Kernel
            .account(fork_key(), U256::ZERO)
            .unwrap()
    }

    fn transfer(value: u64) -> Call {
        Call {
            to: address!("0x00000000000000000000000000000000000Ca0fE"),
            value: U256::from(value),
            data: Bytes::new(),
        }
    }

    fn word(v: U256) -> Value {
        json!(format!(
            "0x{}",
            alloy::primitives::hex::encode(v.abi_encode())
        ))
    }

    /// One loopback server playing both the node and the bundler. `deployed` decides whether
    /// the account has code; `balance` is its balance in wei.
    async fn world(
        deployed: bool,
        balance: u64,
    ) -> (url::Url, super::super::bundler::tests::Calls) {
        world_with(deployed, balance, false, None).await
    }

    /// `prefund_checked`: the bundler refuses an estimate at nonzero fees with `AA21`, as one
    /// does for an account that can't prepay them. `floor`: the `(maxFeePerGas,
    /// maxPriorityFeePerGas)` it answers `pimlico_getUserOperationGasPrice` with; without one it
    /// knows neither fee method.
    async fn world_with(
        deployed: bool,
        balance: u64,
        prefund_checked: bool,
        floor: Option<(u64, u64)>,
    ) -> (url::Url, super::super::bundler::tests::Calls) {
        let sender = format!("{:#x}", account().address());
        serve(move |method, params| match method {
            "eth_chainId" => Ok(json!("0x1")),
            "eth_supportedEntryPoints" => Ok(json!([V07])),
            "eth_getCode" => {
                let asked = params[0].as_str().unwrap().to_lowercase();
                Ok(json!(if asked == sender && !deployed {
                    "0x"
                } else {
                    "0x6001"
                }))
            }
            "eth_call" => {
                let data = params[0]["input"]
                    .as_str()
                    .or(params[0]["data"].as_str())
                    .unwrap();
                if data.starts_with(GETNONCE) {
                    // key << 64 | 5, as the EntryPoint returns it.
                    let key: U256 = U256::from(account().nonce_key());
                    Ok(word((key << 64) | U256::from(5u8)))
                } else if data.starts_with(BALANCEOF) {
                    Ok(word(U256::from(1_000u64)))
                } else {
                    unreachable!("{data}")
                }
            }
            "eth_getBalance" => Ok(json!(format!("{balance:#x}"))),
            "eth_feeHistory" => Ok(json!({
                "oldestBlock": "0x1",
                "baseFeePerGas": ["0x3b9aca00", "0x3b9aca00"],
                "gasUsedRatio": [0.5],
                "reward": [["0x77359400"]],
            })),
            "pimlico_getUserOperationGasPrice" if floor.is_some() => {
                let (fee, tip) = floor.unwrap();
                let tier = json!({
                    "maxFeePerGas": format!("{fee:#x}"),
                    "maxPriorityFeePerGas": format!("{tip:#x}"),
                });
                Ok(json!({"slow": tier, "standard": tier, "fast": tier}))
            }
            "pimlico_getUserOperationGasPrice" | "rundler_maxPriorityFeePerGas" => Err(json!({
                "code": -32601,
                "message": "Method not found",
            })),
            "eth_estimateUserOperationGas"
                if prefund_checked && params[0]["maxFeePerGas"] != json!("0x0") =>
            {
                Err(json!({
                    "code": -32500,
                    "message": "UserOperation reverted during simulation with reason: AA21 didn't pay prefund",
                }))
            }
            "eth_estimateUserOperationGas" => Ok(json!({
                "preVerificationGas": "0xc350",
                "verificationGasLimit": "0x30d40",
                "callGasLimit": "0x186a0",
            })),
            other => unreachable!("{other}"),
        })
        .await
    }

    async fn prepared(deployed: bool, balance: u64, calls: &[Call]) -> Result<Prepared, AaError> {
        let (url, _) = world(deployed, balance).await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url.clone());
        let bundler = Bundler::new(url, EntryPoint::V07, 1);
        prepare(&provider, &bundler, account().as_ref(), calls).await
    }

    #[tokio::test]
    async fn a_first_operation_deploys_and_later_ones_do_not() {
        let first = prepared(false, u64::MAX, &[transfer(7)]).await.unwrap();
        assert!(first.deploys);
        assert_eq!(first.op.factory, Some(account().factory()));

        let later = prepared(true, u64::MAX, &[transfer(7)]).await.unwrap();
        assert!(!later.deploys);
        assert_eq!(later.op.factory, None);
    }

    #[tokio::test]
    async fn the_prepared_operation_is_what_was_asked_and_what_is_hashed() {
        let calls = [transfer(7), transfer(11)];
        let p = prepared(true, u64::MAX, &calls).await.unwrap();

        assert_eq!(p.op.sender, account().address());
        assert_eq!(decode_execute(&p.op.call_data).unwrap(), calls);
        assert_eq!(p.value, U256::from(18u8));
        // The nonce is the EntryPoint's, in the validator's lane.
        assert_eq!(p.op.nonce & U256::from(u64::MAX), U256::from(5u8));
        assert_eq!(p.op.nonce >> 64, U256::from(account().nonce_key()));
        // Limits are the bundler's, with the verification margin on top.
        assert_eq!(p.op.pre_verification_gas, U256::from(50_000u64));
        assert_eq!(p.op.call_gas_limit, 100_000);
        assert_eq!(
            p.op.verification_gas_limit,
            200_000 + account().owner().verification_gas_margin()
        );
        // The tip is raised, and the cap keeps the node's headroom above it.
        assert!(p.op.max_priority_fee_per_gas > 0);
        assert!(p.op.max_fee_per_gas > p.op.max_priority_fee_per_gas);
        // The hash is the operation's own, and the cost its own worst case.
        assert_eq!(p.hash, p.op.hash(EntryPoint::V07, 1).unwrap());
        assert_eq!(p.max_cost, p.op.max_cost());
        assert_eq!(p.deposit, U256::from(1_000u64));
        assert_eq!(p.op.signature, zerodev::dummy_signature(1));
    }

    #[tokio::test]
    async fn a_balance_that_cannot_cover_value_and_fees_is_reported() {
        let rich = prepared(true, u64::MAX, &[transfer(7)]).await.unwrap();
        assert_eq!(rich.shortfall(), None);

        let poor = prepared(true, 1_000, &[transfer(7)]).await.unwrap();
        // value + (max cost − deposit) − balance
        let required = U256::from(7u8) + poor.max_cost - U256::from(1_000u64);
        assert_eq!(poor.required(), required);
        assert_eq!(poor.shortfall(), Some(required - U256::from(1_000u64)));
    }

    #[tokio::test]
    async fn an_estimate_refused_for_the_prefund_is_retried_free_and_the_shortfall_shown() {
        let (url, calls) = world_with(true, 1_000, true, None).await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url.clone());
        let bundler = Bundler::new(url, EntryPoint::V07, 1);
        let p = prepare(&provider, &bundler, account().as_ref(), &[transfer(7)])
            .await
            .unwrap();

        // The operation keeps its real fees; only the retried estimate ran without them.
        assert!(p.op.max_fee_per_gas > 0);
        assert!(p.op.max_priority_fee_per_gas > 0);
        let estimates: Vec<_> = calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == "eth_estimateUserOperationGas")
            .map(|c| c.1[0]["maxFeePerGas"].clone())
            .collect();
        assert_eq!(estimates.len(), 2);
        assert_ne!(estimates[0], json!("0x0"));
        assert_eq!(estimates[1], json!("0x0"));
        // Room for the prefund payment the free estimate skipped.
        assert_eq!(
            p.op.verification_gas_limit,
            200_000 + account().owner().verification_gas_margin() + PREFUND_PAYMENT_GAS
        );
        assert!(p.shortfall().is_some());
    }

    async fn fees_with_floor(floor: Option<(u64, u64)>) -> (u128, u128) {
        let (url, _) = world_with(true, u64::MAX, false, floor).await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url.clone());
        let bundler = Bundler::new(url, EntryPoint::V07, 1);
        let p = prepare(&provider, &bundler, account().as_ref(), &[transfer(7)])
            .await
            .unwrap();
        (p.op.max_fee_per_gas, p.op.max_priority_fee_per_gas)
    }

    #[tokio::test]
    async fn fees_never_fall_below_the_bundler_floor() {
        let (node_fee, node_tip) = fees_with_floor(None).await;

        // A floor under the node's suggestion changes nothing.
        assert_eq!(fees_with_floor(Some((1, 1))).await, (node_fee, node_tip));

        // A tip floor above it raises the tip, and the ceiling by as much.
        let tip = node_tip as u64 * 2;
        let (fee, raised) = fees_with_floor(Some((1, tip))).await;
        assert_eq!(raised, tip as u128);
        assert_eq!(fee, node_fee + (raised - node_tip));

        // A ceiling floor above it raises the ceiling alone.
        let ceiling = node_fee as u64 * 3;
        assert_eq!(
            fees_with_floor(Some((ceiling, 1))).await,
            (ceiling as u128, node_tip)
        );
    }

    #[tokio::test]
    async fn another_estimate_rejection_is_not_retried() {
        let (url, calls) = serve(|method, _| match method {
            "eth_chainId" => Ok(json!("0x1")),
            "eth_supportedEntryPoints" => Ok(json!([V07])),
            "eth_getCode" => Ok(json!("0x6001")),
            "eth_call" => Ok(word(U256::ZERO)),
            "eth_getBalance" => Ok(json!("0x0")),
            "eth_feeHistory" => Ok(json!({
                "oldestBlock": "0x1",
                "baseFeePerGas": ["0x3b9aca00", "0x3b9aca00"],
                "gasUsedRatio": [0.5],
                "reward": [["0x77359400"]],
            })),
            "pimlico_getUserOperationGasPrice" | "rundler_maxPriorityFeePerGas" => Err(json!({
                "code": -32601,
                "message": "Method not found",
            })),
            "eth_estimateUserOperationGas" => Err(json!({
                "code": -32500,
                "message": "UserOperation reverted during simulation with reason: AA23 reverted",
            })),
            other => unreachable!("{other}"),
        })
        .await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url.clone());
        let bundler = Bundler::new(url, EntryPoint::V07, 1);
        let err = prepare(&provider, &bundler, account().as_ref(), &[transfer(7)]).await;
        assert!(matches!(err, Err(AaError::Rejected { code: -32500, .. })));
        let estimates = calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == "eth_estimateUserOperationGas")
            .count();
        assert_eq!(estimates, 1);
    }

    #[tokio::test]
    async fn unsupported_chains_and_empty_operations_are_refused_before_any_request() {
        let (url, calls) = world(true, 1).await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url.clone());

        let polygon = Bundler::new(url.clone(), EntryPoint::V07, 137);
        assert!(matches!(
            prepare(&provider, &polygon, account().as_ref(), &[transfer(1)]).await,
            Err(AaError::Unsupported(_))
        ));
        let mainnet = Bundler::new(url.clone(), EntryPoint::V07, 1);
        assert!(matches!(
            prepare(&provider, &mainnet, account().as_ref(), &[]).await,
            Err(AaError::Unsupported(_))
        ));
        let v08 = Bundler::new(url, EntryPoint::V08, 1);
        assert!(matches!(
            prepare(&provider, &v08, account().as_ref(), &[transfer(1)]).await,
            Err(AaError::Mismatch(_))
        ));
        assert!(calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn signing_refuses_an_operation_that_was_altered_after_review() {
        let pin: SecretString = "0000".to_string().into();
        let pin = Credential::Pin(&pin);
        let good = prepared(true, u64::MAX, &[transfer(7)]).await.unwrap();

        let mut redirected = good.clone();
        redirected.op.call_data = encode_execute(&[transfer(8)]).unwrap();
        assert!(matches!(
            sign(&redirected, account().as_ref(), &pin),
            Err(AaError::Mismatch(_))
        ));

        let other = Implementation::Nexus
            .account(fork_key(), U256::ZERO)
            .unwrap();
        assert!(matches!(
            sign(&good, other.as_ref(), &pin),
            Err(AaError::Mismatch(_))
        ));
    }

    #[tokio::test]
    async fn waiting_returns_the_receipt_or_says_it_may_still_land() {
        let hash = B256::repeat_byte(0x42);
        let (url, _) = serve(move |method, _| match method {
            "eth_getUserOperationReceipt" => Ok(Value::Null),
            other => unreachable!("{other}"),
        })
        .await;
        let bundler = Bundler::new(url, EntryPoint::V07, 1);
        let pending = wait_for_receipt(
            &bundler,
            hash,
            Duration::from_millis(5),
            Duration::from_millis(30),
        )
        .await;
        assert!(matches!(pending, Err(AaError::Transport(m)) if m.contains("may still")));
    }
}
