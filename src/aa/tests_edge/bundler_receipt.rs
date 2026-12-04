//! Edge cases for `Bundler::receipt`: pending replies, hostile and malformed
//! `eth_getUserOperationReceipt` results, reason sanitization, and numeric boundaries.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use alloy::primitives::{B256, U256, b256};
use serde_json::{Value, json};

use crate::aa::bundler::Bundler;
use crate::aa::tests_edge::support::{Calls, serve};
use crate::aa::{AaError, EntryPoint};

const HASH: B256 = b256!("0x97429b0b9f3406ed2f3433e85765cc850f2e61b7ae8a896ab2c74b4f7aead0b0");
const TX_HASH: B256 = b256!("0x00000000000000000000000000000000000000000000000000000000000000aa");

fn base_receipt() -> Value {
    json!({
        "userOpHash": HASH,
        "success": true,
        "actualGasCost": "0x0",
        "actualGasUsed": "0x0",
        "receipt": {"transactionHash": TX_HASH},
    })
}

/// Serve one receipt result per request, in order. An extra request is a test bug and comes
/// back as a JSON-RPC error instead of hanging on an empty queue.
async fn serve_receipts(replies: impl IntoIterator<Item = Value>) -> (Bundler, Calls) {
    let replies = Arc::new(Mutex::new(replies.into_iter().collect::<VecDeque<_>>()));
    let (url, calls) = serve(move |_, _| match replies.lock().unwrap().pop_front() {
        Some(result) => Ok(result),
        None => Err(json!({"code": -32000, "message": "unexpected receipt request"})),
    })
    .await;
    (Bundler::new(url, EntryPoint::V07, 1), calls)
}

#[tokio::test]
async fn pending_receipt_is_none_and_the_request_asks_for_the_hash() {
    let (url, calls) = serve(|_, _| Ok(Value::Null)).await;
    let receipt = Bundler::new(url, EntryPoint::V07, 1).receipt(HASH).await;

    assert_eq!(receipt, Ok(None));
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "eth_getUserOperationReceipt");
    assert_eq!(calls[0].1, json!([HASH]));
}

#[tokio::test]
async fn absent_and_blank_reasons_are_none() {
    let mut null = base_receipt();
    null["reason"] = Value::Null;
    let mut empty = base_receipt();
    empty["reason"] = json!("");
    let mut zero_hex = base_receipt();
    zero_hex["reason"] = json!("0x");

    let (bundler, calls) = serve_receipts([base_receipt(), null, empty, zero_hex]).await;
    for case in ["absent", "null", "empty", "0x"] {
        let receipt = bundler.receipt(HASH).await.unwrap().unwrap();
        assert!(receipt.success, "{case}: the fixture says success");
        assert_eq!(receipt.reason, None, "{case}");
    }
    assert_eq!(calls.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn success_reports_the_inner_call_not_the_bundle() {
    let mut inner_reverted = base_receipt();
    inner_reverted["success"] = json!(false);

    let (bundler, _) = serve_receipts([base_receipt(), inner_reverted]).await;
    let included = bundler.receipt(HASH).await.unwrap().unwrap();
    assert!(included.success);
    let included_but_reverted = bundler.receipt(HASH).await.unwrap().unwrap();
    assert!(
        !included_but_reverted.success,
        "the bundle transaction succeeds even when the inner call reverts"
    );
}

#[tokio::test]
async fn non_string_reasons_keep_their_json_text() {
    let cases = [
        (json!(42), "42"),
        (json!({"code": -32000}), "{\"code\":-32000}"),
        (json!([1, "x"]), "[1,\"x\"]"),
    ];
    let replies = cases.iter().map(|(reason, _)| {
        let mut receipt = base_receipt();
        receipt["reason"] = reason.clone();
        receipt
    });

    let (bundler, _) = serve_receipts(replies).await;
    for (reason, want) in &cases {
        let receipt = bundler.receipt(HASH).await.unwrap().unwrap();
        assert_eq!(receipt.reason.as_deref(), Some(*want), "{reason}");
    }
}

#[tokio::test]
async fn reason_escapes_controls_and_bidi_instead_of_keeping_them() {
    let raw = "line1\nline2\ttab\rcr\u{202E}rtl\u{200B}zw";
    let mut reply = base_receipt();
    reply["reason"] = json!(raw);

    let (bundler, _) = serve_receipts([reply]).await;
    let reason = bundler
        .receipt(HASH)
        .await
        .unwrap()
        .unwrap()
        .reason
        .unwrap();
    assert_eq!(
        reason,
        "line1\\u{000A}line2\\u{0009}tab\\u{000D}cr\\u{202E}rtl\\u{200B}zw"
    );
    for bad in ['\n', '\t', '\r', '\u{202E}', '\u{200B}'] {
        assert!(!reason.contains(bad), "{bad:?} survived: {reason:?}");
    }
}

#[tokio::test]
async fn overlong_reason_is_clamped_to_300_chars_and_an_ellipsis() {
    let long = format!("prefix-{}", "x".repeat(993));
    assert_eq!(long.chars().count(), 1000, "fixture length");

    let mut long_reply = base_receipt();
    long_reply["reason"] = json!(long);
    let mut exact_reply = base_receipt();
    exact_reply["reason"] = json!("y".repeat(300));

    let (bundler, _) = serve_receipts([long_reply, exact_reply]).await;
    let clamped = bundler
        .receipt(HASH)
        .await
        .unwrap()
        .unwrap()
        .reason
        .unwrap();
    assert_eq!(clamped, format!("prefix-{}…", "x".repeat(293)));
    assert_eq!(clamped.chars().count(), 301);
    assert!(clamped.ends_with('…'));

    let exact = bundler
        .receipt(HASH)
        .await
        .unwrap()
        .unwrap()
        .reason
        .unwrap();
    assert_eq!(
        exact,
        "y".repeat(300),
        "a reason at the cap is not shortened"
    );
}

#[tokio::test]
async fn block_number_is_absent_null_or_decodes_up_to_u64_max() {
    let with_block = |value: Value| {
        let mut receipt = base_receipt();
        receipt["receipt"]["blockNumber"] = value;
        receipt
    };
    let (bundler, _) = serve_receipts([
        base_receipt(),
        with_block(Value::Null),
        with_block(json!("0x0")),
        with_block(json!("0x10")),
        with_block(json!("0xffffffffffffffff")),
    ])
    .await;

    let mut seen = Vec::new();
    for _ in 0..5 {
        seen.push(bundler.receipt(HASH).await.unwrap().unwrap().block_number);
    }
    assert_eq!(seen, [None, None, Some(0), Some(16), Some(u64::MAX)]);
}

#[tokio::test]
async fn block_number_above_u64_max_is_an_error_not_a_panic() {
    let mut reply = base_receipt();
    reply["receipt"]["blockNumber"] = json!("0x10000000000000000");

    let (bundler, _) = serve_receipts([reply]).await;
    let Err(err) = bundler.receipt(HASH).await else {
        panic!("a block number above u64::MAX must not parse");
    };
    assert!(matches!(err, AaError::Transport(_)), "{err:?}");
}

#[tokio::test]
async fn gas_values_decode_zero_one_and_u256_max_exactly() {
    let with_gas = |cost: &str, used: &str| {
        let mut receipt = base_receipt();
        receipt["actualGasCost"] = json!(cost);
        receipt["actualGasUsed"] = json!(used);
        receipt
    };
    let max = format!("0x{}", "f".repeat(64));
    let (bundler, _) = serve_receipts([
        with_gas("0x0", "0x0"),
        with_gas("0x1", "0x1"),
        with_gas(&max, &max),
    ])
    .await;

    let expected = [
        (U256::ZERO, U256::ZERO),
        (U256::from(1u8), U256::from(1u8)),
        (U256::MAX, U256::MAX),
    ];
    for (cost, used) in expected {
        let receipt = bundler.receipt(HASH).await.unwrap().unwrap();
        assert_eq!(receipt.actual_gas_cost, cost);
        assert_eq!(receipt.actual_gas_used, used);
    }
}

#[tokio::test]
async fn vendor_fields_are_ignored_but_the_nested_transaction_hash_is_exact() {
    let decoy = "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let mut reply = base_receipt();
    reply["entryPoint"] = json!(12345);
    reply["sender"] = json!({"not": "an address"});
    reply["nonce"] = json!([1, 2, 3]);
    reply["paymaster"] = json!(false);
    reply["logs"] = json!("not logs");
    // A top-level transactionHash is not in the schema; only the nested receipt's counts.
    reply["transactionHash"] = json!(decoy);
    reply["receipt"] = json!({
        "transactionHash": TX_HASH,
        "blockNumber": "0x2a",
        "status": 999,
        "logsBloom": {"x": 1},
    });

    let (bundler, _) = serve_receipts([reply]).await;
    let receipt = bundler.receipt(HASH).await.unwrap().unwrap();
    assert_eq!(
        receipt.transaction_hash, TX_HASH,
        "the nested receipt's hash, not the decoy"
    );
    assert_eq!(receipt.block_number, Some(42));
    assert!(receipt.success);
    assert_eq!(receipt.reason, None);
}

#[tokio::test]
async fn receipts_missing_required_fields_are_errors_not_panics() {
    let fields = [
        "userOpHash",
        "success",
        "actualGasCost",
        "actualGasUsed",
        "receipt",
    ];
    let mut cases = Vec::new();
    for field in fields {
        let mut reply = base_receipt();
        assert!(
            reply.as_object_mut().unwrap().remove(field).is_some(),
            "{field} missing from the fixture"
        );
        cases.push((field, reply));
    }
    let mut no_transaction_hash = base_receipt();
    assert!(
        no_transaction_hash["receipt"]
            .as_object_mut()
            .unwrap()
            .remove("transactionHash")
            .is_some()
    );
    cases.push(("receipt.transactionHash", no_transaction_hash));

    let (bundler, _) = serve_receipts(cases.iter().map(|(_, reply)| reply.clone())).await;
    for (field, _) in &cases {
        match bundler.receipt(HASH).await {
            Err(AaError::Transport(message)) => {
                assert!(message.contains("missing field"), "{field}: {message}");
            }
            other => panic!("{field}: expected a malformed reply to be refused, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn user_op_hash_compares_by_bytes_across_case_and_refuses_another_hash() {
    let lower = HASH.to_string();
    let mut upper = false;
    let mixed: String = lower
        .chars()
        .map(|c| {
            if c.is_ascii_hexdigit() && !c.is_ascii_digit() {
                upper = !upper;
                if upper { c.to_ascii_uppercase() } else { c }
            } else {
                c
            }
        })
        .collect();
    assert_ne!(mixed, lower, "the fixture must be mixed case");
    assert_eq!(mixed.to_ascii_lowercase(), lower);

    let mut same_hash = base_receipt();
    same_hash["userOpHash"] = json!(mixed);
    let mut other_hash = base_receipt();
    other_hash["userOpHash"] =
        json!("0x97429b0b9f3406ed2f3433e85765cc850f2e61b7ae8a896ab2c74b4f7aead0b1");

    let (bundler, calls) = serve_receipts([same_hash, other_hash]).await;
    let receipt = bundler.receipt(HASH).await.unwrap().unwrap();
    assert_eq!(receipt.transaction_hash, TX_HASH);

    let Err(err) = bundler.receipt(HASH).await else {
        panic!("a receipt for a different operation must be refused");
    };
    assert!(matches!(err, AaError::Mismatch(_)), "{err:?}");

    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|(method, params)| {
        method == "eth_getUserOperationReceipt" && params == &json!([HASH])
    }));
}
