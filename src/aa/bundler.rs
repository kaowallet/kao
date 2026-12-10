//! The bundler's JSON-RPC API (ERC-7769): estimate, submit, and track a [`UserOp`].
//!
//! A bundler is to an ERC-4337 account what an RPC node's mempool is to an EOA, with one
//! difference that matters for privacy: it is a single operator that sees each operation before
//! it is public, together with the IP it came from. The client is therefore built by
//! [`crate::net::provider_for_url`] like every other RPC client, so it goes through the
//! configured proxy (loopback excepted) and offers hybrid post-quantum TLS.
//!
//! A bundler is trusted for liveness only. It can't alter an operation, because the account's
//! signature covers it, and what it reports back is checked here against what was asked.

use std::borrow::Cow;

use alloy::network::Ethereum;
use alloy::primitives::{Address, B256, U64, U256};
use alloy::providers::{Provider, RootProvider};
use alloy::transports::{RpcError, TransportErrorKind};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::{AaError, EntryPoint, UserOp};
use crate::net::{provider_for_url, redact_urls};
use crate::sanitize::escape_and_clamp;

/// Longest bundler-supplied text kept in an error or a receipt.
const MAX_REMOTE_TEXT: usize = 300;

/// Gas limits from `eth_estimateUserOperationGas`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GasEstimate {
    pub pre_verification_gas: U256,
    pub verification_gas_limit: U256,
    pub call_gas_limit: U256,
    /// Only present when the operation names a paymaster.
    #[serde(default)]
    pub paymaster_verification_gas_limit: Option<U256>,
    #[serde(default)]
    pub paymaster_post_op_gas_limit: Option<U256>,
}

impl GasEstimate {
    /// Write the estimated limits into `op`. Fees are not part of an estimate and are left
    /// alone, as are the paymaster limits when `op` has no paymaster.
    ///
    /// Fails, leaving `op` untouched, on a limit too large for the packed operation's 16-byte
    /// slots: no real operation needs one, so such an estimate is a faulty bundler's.
    pub fn apply(&self, op: &mut UserOp) -> Result<(), AaError> {
        let limit = |name: &str, v: U256| {
            u128::try_from(v)
                .map_err(|_| AaError::Mismatch(format!("bundler estimated an impossible {name}")))
        };
        let verification = limit("verification gas limit", self.verification_gas_limit)?;
        let call = limit("call gas limit", self.call_gas_limit)?;
        let paymaster = match (&op.paymaster, self.paymaster_verification_gas_limit) {
            (Some(_), Some(v)) => Some((
                limit("paymaster verification gas limit", v)?,
                limit(
                    "paymaster post-op gas limit",
                    self.paymaster_post_op_gas_limit.unwrap_or_default(),
                )?,
            )),
            _ => None,
        };

        op.pre_verification_gas = self.pre_verification_gas;
        op.verification_gas_limit = verification;
        op.call_gas_limit = call;
        if let (Some(p), Some((verification, post_op))) = (op.paymaster.as_mut(), paymaster) {
            p.verification_gas_limit = verification;
            p.post_op_gas_limit = post_op;
        }
        Ok(())
    }
}

/// The outcome of an included operation, from `eth_getUserOperationReceipt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserOpReceipt {
    /// Whether the account's call succeeded. `false` means the operation *was* included and
    /// paid for, its nonce is spent, and only the inner call reverted. The bundle transaction
    /// itself succeeds either way, so its status says nothing about this.
    pub success: bool,
    /// The bundler's description of the revert, escaped for display. Not all bundlers give one.
    pub reason: Option<String>,
    /// What the operation was charged, in wei.
    pub actual_gas_cost: U256,
    pub actual_gas_used: U256,
    /// The bundler's transaction that carried the operation (with others) into a block.
    pub transaction_hash: B256,
    pub block_number: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawReceipt {
    user_op_hash: B256,
    success: bool,
    #[serde(default)]
    reason: Option<Value>,
    actual_gas_cost: U256,
    actual_gas_used: U256,
    receipt: RawInclusion,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawInclusion {
    transaction_hash: B256,
    #[serde(default)]
    block_number: Option<U64>,
}

/// A bundler endpoint, bound to the one `EntryPoint` and chain the account uses.
#[derive(Debug, Clone)]
pub struct Bundler {
    provider: RootProvider<Ethereum>,
    entry_point: EntryPoint,
    chain_id: u64,
}

impl Bundler {
    pub fn new(url: url::Url, entry_point: EntryPoint, chain_id: u64) -> Self {
        Self {
            provider: provider_for_url(url),
            entry_point,
            chain_id,
        }
    }

    pub fn entry_point(&self) -> EntryPoint {
        self.entry_point
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Confirm the endpoint serves this chain and this `EntryPoint`. Run once per endpoint
    /// before relying on it: a bundler for another chain would otherwise only show up as an
    /// opaque rejection, or as an operation that never lands.
    pub async fn check(&self) -> Result<(), AaError> {
        let chain: U64 = self.request("eth_chainId", NO_PARAMS).await?;
        if chain != U64::from(self.chain_id) {
            return Err(AaError::Mismatch(format!(
                "bundler serves chain {chain}, not chain {}",
                self.chain_id
            )));
        }
        let supported: Vec<Address> = self.request("eth_supportedEntryPoints", NO_PARAMS).await?;
        if !supported.contains(&self.entry_point.address()) {
            return Err(AaError::Mismatch(format!(
                "bundler does not support {}",
                self.entry_point.label()
            )));
        }
        Ok(())
    }

    /// The bundler's own fee floor, as `(max_fee_per_gas, max_priority_fee_per_gas)`, if it
    /// publishes one. Bundlers refuse an operation whose fees are below what they need to
    /// include it, and their floor can sit above what the node suggests (Pimlico's minimum tip on
    /// Base is above the node's). Pimlico and Alto answer `pimlico_getUserOperationGasPrice`
    /// (the `fast` tier, which the SDKs use); Alchemy's Rundler answers
    /// `rundler_maxPriorityFeePerGas` with a bare minimum tip, which moves with the chain, so it is
    /// raised by a quarter as Alchemy advises. `None` from a bundler that answers neither: the
    /// node's suggestion stands.
    pub async fn fee_floor(&self) -> Option<(u128, u128)> {
        #[derive(Debug, Clone, Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Tier {
            max_fee_per_gas: U256,
            max_priority_fee_per_gas: U256,
        }
        #[derive(Debug, Clone, Deserialize)]
        struct Tiers {
            fast: Tier,
        }
        if let Ok(tiers) = self
            .request::<_, Tiers>("pimlico_getUserOperationGasPrice", NO_PARAMS)
            .await
        {
            let fee = u128::try_from(tiers.fast.max_fee_per_gas).ok()?;
            let tip = u128::try_from(tiers.fast.max_priority_fee_per_gas).ok()?;
            return Some((fee.max(tip), tip));
        }
        let tip: U256 = self
            .request("rundler_maxPriorityFeePerGas", NO_PARAMS)
            .await
            .ok()?;
        let tip = u128::try_from(tip).ok()?.saturating_mul(125) / 100;
        Some((tip, tip))
    }

    /// Ask the bundler to simulate `op` and size its gas limits.
    ///
    /// `op.signature` must be the owner's
    /// [`dummy_signature`](super::owner::Owner::dummy_signature): validation is simulated with
    /// it, and its length sets the calldata cost (post-quantum signatures run to kilobytes, so an
    /// empty placeholder would badly underestimate).
    pub async fn estimate_gas(&self, op: &UserOp) -> Result<GasEstimate, AaError> {
        self.request(
            "eth_estimateUserOperationGas",
            (op.to_rpc(), self.entry_point.address()),
        )
        .await
    }

    /// Submit a signed operation. Returns its hash, the handle for [`Self::receipt`].
    ///
    /// The hash is computed locally and the bundler's must equal it. A different hash means the
    /// bundler understood a different operation, chain, or `EntryPoint` than the one signed, in
    /// which case the signature is invalid there and the operation would never be included.
    pub async fn send(&self, op: &UserOp) -> Result<B256, AaError> {
        let expected = op.hash(self.entry_point, self.chain_id)?;
        let returned: B256 = self
            .request(
                "eth_sendUserOperation",
                (op.to_rpc(), self.entry_point.address()),
            )
            .await?;
        if returned != expected {
            return Err(AaError::Mismatch(
                "bundler returned the hash of a different operation".into(),
            ));
        }
        Ok(expected)
    }

    /// The receipt of an operation, or `None` while it is pending (or unknown to this bundler).
    pub async fn receipt(&self, user_op_hash: B256) -> Result<Option<UserOpReceipt>, AaError> {
        let raw: Option<RawReceipt> = self
            .request("eth_getUserOperationReceipt", (user_op_hash,))
            .await?;
        let Some(raw) = raw else { return Ok(None) };
        if raw.user_op_hash != user_op_hash {
            return Err(AaError::Mismatch(
                "bundler returned the receipt of a different operation".into(),
            ));
        }
        let reason = raw.reason.and_then(|r| match r {
            Value::Null => None,
            Value::String(s) if s.is_empty() || s == "0x" => None,
            Value::String(s) => Some(escape_and_clamp(&s, MAX_REMOTE_TEXT)),
            other => Some(escape_and_clamp(&other.to_string(), MAX_REMOTE_TEXT)),
        });
        Ok(Some(UserOpReceipt {
            success: raw.success,
            reason,
            actual_gas_cost: raw.actual_gas_cost,
            actual_gas_used: raw.actual_gas_used,
            transaction_hash: raw.receipt.transaction_hash,
            block_number: raw.receipt.block_number.map(|n| n.to::<u64>()),
        }))
    }

    async fn request<P, R>(&self, method: &'static str, params: P) -> Result<R, AaError>
    where
        P: alloy::rpc::json_rpc::RpcSend,
        R: DeserializeOwned + alloy::rpc::json_rpc::RpcRecv,
    {
        self.provider
            .raw_request(Cow::Borrowed(method), params)
            .await
            .map_err(map_rpc_error)
    }
}

/// Params for a method that takes none: `[]`. Not `()`: `raw_request` serializes `&params`, and
/// a reference is not zero-sized, so alloy sends `"params": null`, which strict bundlers
/// (Pimlico) reject as "expected array, received null".
const NO_PARAMS: [(); 0] = [];

/// A JSON-RPC error keeps its code and message (that is where `AA21 didn't pay prefund` and the
/// like arrive); anything else is a transport failure. Both carry remote text, so both are
/// escaped and clamped, and a transport error may quote the endpoint URL, so that is redacted.
fn map_rpc_error(e: RpcError<TransportErrorKind>) -> AaError {
    match e.as_error_resp() {
        Some(payload) => AaError::Rejected {
            code: payload.code,
            message: escape_and_clamp(&payload.message, MAX_REMOTE_TEXT),
        },
        None => AaError::Transport(escape_and_clamp(
            &redact_urls(&e.to_string()),
            MAX_REMOTE_TEXT,
        )),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::{Arc, Mutex};

    use alloy::primitives::{b256, bytes};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::super::userop::tests::{full, minimal};
    use super::*;

    pub(in crate::aa) type Calls = Arc<Mutex<Vec<(String, Value)>>>;

    /// A loopback JSON-RPC server answering each request with `answer(method, params)`:
    /// `Ok` becomes a result, `Err` a JSON-RPC error object. Returns its URL and the calls seen.
    pub(in crate::aa) async fn serve(
        answer: impl Fn(&str, &Value) -> Result<Value, Value> + Send + Sync + 'static,
    ) -> (url::Url, Calls) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let calls = Calls::default();
        let seen = calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = Vec::new();
                let body = loop {
                    let mut chunk = [0u8; 4096];
                    let n = sock.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .map(|v| v.trim().parse().unwrap())
                        .unwrap_or(0);
                    if buf.len() >= head_end + 4 + len {
                        break Some(buf[head_end + 4..head_end + 4 + len].to_vec());
                    }
                };
                let Some(body) = body else { continue };
                let req: Value = serde_json::from_slice(&body).unwrap();
                let method = req["method"].as_str().unwrap().to_string();
                let params = req["params"].clone();
                let reply = match answer(&method, &params) {
                    Ok(result) => json!({"jsonrpc": "2.0", "id": req["id"], "result": result}),
                    Err(error) => json!({"jsonrpc": "2.0", "id": req["id"], "error": error}),
                };
                seen.lock().unwrap().push((method, params));
                let reply = reply.to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                sock.write_all(response.as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
            }
        });
        (url, calls)
    }

    const V07: &str = "0x0000000071727de22e5e9d8baf0edac6f37da032";

    #[tokio::test]
    async fn the_fee_floor_is_pimlicos_fast_tier_or_rundlers_raised_tip_or_none() {
        let not_found = || Err(json!({"code": -32601, "message": "Method not found"}));
        let (pimlico, calls) = serve(|method, _| match method {
            "pimlico_getUserOperationGasPrice" => Ok(json!({
                "slow": {"maxFeePerGas": "0x1", "maxPriorityFeePerGas": "0x1"},
                "standard": {"maxFeePerGas": "0x2", "maxPriorityFeePerGas": "0x2"},
                "fast": {"maxFeePerGas": "0x3e8", "maxPriorityFeePerGas": "0x64"},
            })),
            _ => unreachable!(),
        })
        .await;
        let floor = Bundler::new(pimlico, EntryPoint::V07, 1).fee_floor().await;
        assert_eq!(floor, Some((1_000, 100)));
        assert_eq!(calls.lock().unwrap()[0].1, json!([]));

        let (rundler, _) = serve(move |method, _| match method {
            "rundler_maxPriorityFeePerGas" => Ok(json!("0x64")),
            _ => not_found(),
        })
        .await;
        let floor = Bundler::new(rundler, EntryPoint::V07, 1).fee_floor().await;
        assert_eq!(floor, Some((125, 125)));

        let (neither, _) = serve(move |_, _| not_found()).await;
        assert_eq!(
            Bundler::new(neither, EntryPoint::V07, 1).fee_floor().await,
            None
        );
    }

    #[tokio::test]
    async fn check_accepts_a_matching_bundler_and_names_a_mismatch() {
        let (url, calls) = serve(|method, _| match method {
            "eth_chainId" => Ok(json!("0x1")),
            "eth_supportedEntryPoints" => Ok(json!([V07])),
            _ => unreachable!(),
        })
        .await;

        Bundler::new(url.clone(), EntryPoint::V07, 1)
            .check()
            .await
            .unwrap();
        let methods: Vec<_> = calls.lock().unwrap().iter().map(|c| c.0.clone()).collect();
        assert_eq!(methods, ["eth_chainId", "eth_supportedEntryPoints"]);
        // Strict bundlers reject `"params": null` (and a missing `params`): send `[]`.
        for (method, params) in calls.lock().unwrap().iter() {
            assert_eq!(params, &json!([]), "{method}");
        }

        let wrong_chain = Bundler::new(url.clone(), EntryPoint::V07, 8453)
            .check()
            .await;
        assert_eq!(
            wrong_chain,
            Err(AaError::Mismatch(
                "bundler serves chain 1, not chain 8453".into()
            ))
        );
        let wrong_entry_point = Bundler::new(url, EntryPoint::V08, 1).check().await;
        assert_eq!(
            wrong_entry_point,
            Err(AaError::Mismatch(
                "bundler does not support EntryPoint v0.8".into()
            ))
        );
    }

    #[tokio::test]
    async fn estimate_sends_the_operation_and_entry_point_and_applies() {
        let (url, calls) = serve(|_, _| {
            Ok(json!({
                "preVerificationGas": "0xb000",
                "verificationGasLimit": "0x30000",
                "callGasLimit": "0x20000",
                "paymasterVerificationGasLimit": "0x5000",
                "paymasterPostOpGasLimit": "0x6000",
            }))
        })
        .await;
        let bundler = Bundler::new(url, EntryPoint::V07, 1);

        let mut op = full();
        let estimate = bundler.estimate_gas(&op).await.unwrap();
        {
            let calls = calls.lock().unwrap();
            assert_eq!(calls[0].0, "eth_estimateUserOperationGas");
            assert_eq!(calls[0].1[0], op.to_rpc());
            assert_eq!(calls[0].1[1].as_str().unwrap().to_lowercase(), V07);
        }

        let fees = (op.max_fee_per_gas, op.max_priority_fee_per_gas);
        estimate.apply(&mut op).unwrap();
        assert_eq!(op.pre_verification_gas, U256::from(0xb000u64));
        assert_eq!(op.verification_gas_limit, 0x30000);
        assert_eq!(op.call_gas_limit, 0x20000);
        let paymaster = op.paymaster.as_ref().unwrap();
        assert_eq!(paymaster.verification_gas_limit, 0x5000);
        assert_eq!(paymaster.post_op_gas_limit, 0x6000);
        assert_eq!((op.max_fee_per_gas, op.max_priority_fee_per_gas), fees);

        // Without a paymaster the paymaster limits have nowhere to go.
        let mut bare = minimal();
        estimate.apply(&mut bare).unwrap();
        assert!(bare.paymaster.is_none());
        assert_eq!(bare.call_gas_limit, 0x20000);
    }

    #[test]
    fn estimate_without_paymaster_fields_parses_and_oversized_limits_are_refused() {
        let estimate: GasEstimate = serde_json::from_value(json!({
            "preVerificationGas": "0x1",
            "verificationGasLimit": "0x2",
            "callGasLimit": "0x3",
        }))
        .unwrap();
        assert_eq!(estimate.paymaster_verification_gas_limit, None);
        // A sponsored operation keeps its own paymaster limits when the estimate has none.
        let mut op = full();
        estimate.apply(&mut op).unwrap();
        assert_eq!(
            op.paymaster.as_ref().unwrap().verification_gas_limit,
            0x11111
        );

        let absurd = GasEstimate {
            call_gas_limit: U256::from(u128::MAX) + U256::from(1u8),
            ..estimate
        };
        let mut op = minimal();
        assert!(matches!(absurd.apply(&mut op), Err(AaError::Mismatch(_))));
        assert_eq!(op, minimal(), "a refused estimate changes nothing");
    }

    #[tokio::test]
    async fn send_returns_the_local_hash_only_if_the_bundler_agrees() {
        let op = minimal();
        let hash = op.hash(EntryPoint::V07, 1).unwrap();
        let (url, calls) = serve(move |_, _| Ok(json!(hash))).await;

        let sent = Bundler::new(url.clone(), EntryPoint::V07, 1)
            .send(&op)
            .await;
        assert_eq!(sent, Ok(hash));
        {
            let calls = calls.lock().unwrap();
            assert_eq!(calls[0].0, "eth_sendUserOperation");
            assert_eq!(calls[0].1[0], op.to_rpc());
        }

        // The same reply is the wrong hash for another chain's signing domain.
        let other_chain = Bundler::new(url, EntryPoint::V07, 10).send(&op).await;
        assert!(matches!(other_chain, Err(AaError::Mismatch(_))));
    }

    #[tokio::test]
    async fn send_refuses_an_unhashable_operation_before_any_request() {
        let (url, calls) = serve(|_, _| unreachable!()).await;
        let mut op = minimal();
        op.factory = Some(super::super::userop::Factory {
            address: "0x7702000000000000000000000000000000000000"
                .parse()
                .unwrap(),
            data: bytes!(""),
        });
        let sent = Bundler::new(url, EntryPoint::V08, 1).send(&op).await;
        assert!(matches!(sent, Err(AaError::Unsupported(_))));
        assert!(calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_rejection_keeps_its_code_and_an_escaped_message() {
        let (url, _) = serve(|_, _| {
            Err(json!({
                "code": -32500,
                "message": "AA21 didn't pay prefund\n2026 INFO kao: forged \u{202e}line",
            }))
        })
        .await;
        let err = Bundler::new(url, EntryPoint::V07, 1)
            .send(&minimal())
            .await
            .unwrap_err();
        let AaError::Rejected { code, message } = &err else {
            panic!("expected a rejection, got {err:?}");
        };
        assert_eq!(*code, -32500);
        assert!(message.starts_with("AA21 didn't pay prefund"));
        assert!(!message.contains('\n') && !message.contains('\u{202e}'));
        assert!(err.to_string().starts_with("bundler error -32500: AA21"));
    }

    #[tokio::test]
    async fn an_unreachable_bundler_is_a_transport_error_without_the_url() {
        // Bind then drop, so the port is closed.
        let port = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let url = format!("http://127.0.0.1:{port}/v2/1/rpc?apikey=SECRETKEY")
            .parse()
            .unwrap();
        let err = Bundler::new(url, EntryPoint::V07, 1)
            .check()
            .await
            .unwrap_err();
        assert!(matches!(err, AaError::Transport(_)), "{err:?}");
        assert!(!err.to_string().contains("SECRETKEY"), "{err}");
    }

    #[tokio::test]
    async fn receipt_is_none_while_pending_then_reports_the_outcome() {
        let hash = b256!("0x97429b0b9f3406ed2f3433e85765cc850f2e61b7ae8a896ab2c74b4f7aead0b0");
        let tx = b256!("0x00000000000000000000000000000000000000000000000000000000000000aa");
        let polls = Arc::new(Mutex::new(0u32));
        let (url, calls) = serve(move |_, _| {
            let mut polls = polls.lock().unwrap();
            *polls += 1;
            Ok(if *polls == 1 {
                Value::Null
            } else {
                // Extra and vendor fields, as real bundlers send, are ignored.
                json!({
                    "userOpHash": hash,
                    "entryPoint": V07,
                    "sender": "0x1111111111111111111111111111111111111111",
                    "nonce": "0x0",
                    "paymaster": "0x",
                    "actualGasCost": "0x2386f26fc10000",
                    "actualGasUsed": "0x30d40",
                    "success": false,
                    "reason": "execution\nreverted",
                    "logs": [],
                    "receipt": {"transactionHash": tx, "blockNumber": "0x10", "status": "0x1"},
                })
            })
        })
        .await;
        let bundler = Bundler::new(url, EntryPoint::V07, 1);

        assert_eq!(bundler.receipt(hash).await, Ok(None));
        let receipt = bundler.receipt(hash).await.unwrap().unwrap();
        assert_eq!(calls.lock().unwrap()[0].1, json!([hash]));
        assert!(!receipt.success, "included, but the inner call reverted");
        let reason = receipt.reason.unwrap();
        assert!(reason.starts_with("execution") && !reason.contains('\n'));
        assert_eq!(
            receipt.actual_gas_cost,
            U256::from(10_000_000_000_000_000u64)
        );
        assert_eq!(receipt.actual_gas_used, U256::from(200_000u64));
        assert_eq!(receipt.transaction_hash, tx);
        assert_eq!(receipt.block_number, Some(16));
    }

    #[tokio::test]
    async fn receipt_for_another_operation_is_refused() {
        let asked = b256!("0x97429b0b9f3406ed2f3433e85765cc850f2e61b7ae8a896ab2c74b4f7aead0b0");
        let (url, _) = serve(|_, _| {
            Ok(json!({
                "userOpHash": "0x26c2ffb06fef7ab3f0548d6612ebe03676cb1b7fda7430fb1cf8139000ba1ac6",
                "actualGasCost": "0x1",
                "actualGasUsed": "0x1",
                "success": true,
                "receipt": {
                    "transactionHash":
                        "0x00000000000000000000000000000000000000000000000000000000000000aa",
                },
            }))
        })
        .await;
        let got = Bundler::new(url, EntryPoint::V07, 1).receipt(asked).await;
        assert!(matches!(got, Err(AaError::Mismatch(_))));
    }
}
