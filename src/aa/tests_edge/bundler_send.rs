//! Edge-case tests for `Bundler::send`: the request it makes, the hash it accepts, and the
//! failures it turns into errors.

use alloy::primitives::{Address, Bytes, bytes, hex};
use serde_json::json;

use crate::aa::bundler::Bundler;
use crate::aa::tests_edge::support::{V07, V08, serve};
use crate::aa::userop::tests::{full, minimal};
use crate::aa::{AaError, EntryPoint};

#[tokio::test]
async fn send_posts_the_full_operation_and_returns_its_local_hash() {
    let op = full();
    let expected = op.hash(EntryPoint::V07, 1).unwrap();
    let (url, calls) = serve(move |_, _| Ok(json!(expected))).await;

    let sent = Bundler::new(url, EntryPoint::V07, 1).send(&op).await;

    assert_eq!(sent, Ok(expected));
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "eth_sendUserOperation");
    assert_eq!(calls[0].1[0], op.to_rpc());
    let entry_point: Address = calls[0].1[1].as_str().unwrap().parse().unwrap();
    assert_eq!(entry_point.to_string().to_lowercase(), V07);
}

#[tokio::test]
async fn send_accepts_an_upper_case_hash_from_the_bundler() {
    let op = minimal();
    let expected = op.hash(EntryPoint::V07, 1).unwrap();
    let upper = format!("0x{}", hex::encode(expected).to_uppercase());
    let (url, calls) = serve(move |_, _| Ok(json!(upper.as_str()))).await;

    let sent = Bundler::new(url, EntryPoint::V07, 1).send(&op).await;

    assert_eq!(sent, Ok(expected));
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn send_refuses_a_v07_hash_from_a_v08_bundler_after_the_request() {
    let op = minimal();
    let v07_hash = op.hash(EntryPoint::V07, 1).unwrap();
    let (url, calls) = serve(move |_, _| Ok(json!(v07_hash))).await;

    let sent = Bundler::new(url, EntryPoint::V08, 1).send(&op).await;

    assert_eq!(
        sent,
        Err(AaError::Mismatch(
            "bundler returned the hash of a different operation".into()
        ))
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "eth_sendUserOperation");
    let entry_point: Address = calls[0].1[1].as_str().unwrap().parse().unwrap();
    assert_eq!(entry_point.to_string().to_lowercase(), V08);
}

#[tokio::test]
async fn send_refuses_a_well_formed_hash_for_another_operation() {
    let op = minimal();
    let other = full().hash(EntryPoint::V07, 1).unwrap();
    assert_ne!(other, op.hash(EntryPoint::V07, 1).unwrap());
    let (url, calls) = serve(move |_, _| Ok(json!(other))).await;

    let sent = Bundler::new(url, EntryPoint::V07, 1).send(&op).await;

    assert_eq!(
        sent,
        Err(AaError::Mismatch(
            "bundler returned the hash of a different operation".into()
        ))
    );
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn send_turns_null_and_short_hash_replies_into_transport_errors() {
    for reply in [json!(null), json!("0xdeadbeef")] {
        let label = reply.to_string();
        let (url, calls) = serve(move |_, _| Ok(reply.clone())).await;
        let sent = Bundler::new(url, EntryPoint::V07, 1).send(&minimal()).await;

        assert_eq!(calls.lock().unwrap().len(), 1, "{label}");
        assert!(
            matches!(sent, Err(AaError::Transport(_))),
            "{label}: {sent:?}"
        );
    }
}

#[tokio::test]
async fn send_refuses_a_v09_paymaster_signature_before_any_request() {
    let (url, calls) =
        serve(|_, _| unreachable!("preflight refusal must not reach the network")).await;
    let mut op = full();
    op.paymaster.as_mut().unwrap().data = bytes!("aa000122e325a297439656");

    let sent = Bundler::new(url, EntryPoint::V09, 1).send(&op).await;

    assert_eq!(
        sent,
        Err(AaError::Unsupported(
            "paymaster signatures (EntryPoint v0.9) are not supported".into()
        ))
    );
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn send_compares_the_unsigned_hash_whatever_the_signature() {
    let mut unsigned = full();
    unsigned.signature = Bytes::new();
    let expected = unsigned.hash(EntryPoint::V07, 1).unwrap();
    let (url, calls) = serve(move |_, _| Ok(json!(expected))).await;

    let mut signed = unsigned.clone();
    signed.signature = bytes!("0123456789abcdef");
    let sent = Bundler::new(url, EntryPoint::V07, 1).send(&signed).await;

    assert_eq!(sent, Ok(expected));
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1[0], signed.to_rpc());
    assert_eq!(calls[0].1[0]["signature"], json!("0x0123456789abcdef"));
}

#[tokio::test]
async fn send_propagates_a_validation_rejection_with_its_code() {
    let (url, calls) = serve(|_, _| {
        Err(json!({
            "code": -32500,
            "message": "AA25 invalid account nonce",
        }))
    })
    .await;

    let err = Bundler::new(url, EntryPoint::V07, 1)
        .send(&minimal())
        .await
        .unwrap_err();

    assert_eq!(
        err,
        AaError::Rejected {
            code: -32500,
            message: "AA25 invalid account nonce".into(),
        }
    );
    assert!(
        err.to_string().starts_with("bundler error -32500:"),
        "{err}"
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "eth_sendUserOperation");
}

#[tokio::test]
async fn send_reports_an_unreachable_endpoint_without_its_url_secret() {
    // Bind then drop, so the port is closed.
    let port = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = format!("http://127.0.0.1:{port}/v2/TOPSECRET/rpc?apikey=TOPSECRET")
        .parse()
        .unwrap();

    let err = Bundler::new(url, EntryPoint::V07, 1)
        .send(&minimal())
        .await
        .unwrap_err();
    let text = err.to_string();

    assert!(matches!(err, AaError::Transport(_)), "{err:?}");
    assert!(text.starts_with("bundler unreachable:"), "{text}");
    assert!(!text.contains("TOPSECRET"), "{text}");
}

#[tokio::test]
async fn two_sends_make_one_request_each_and_return_the_same_hash() {
    let op = minimal();
    let expected = op.hash(EntryPoint::V07, 1).unwrap();
    let (url, calls) = serve(move |_, _| Ok(json!(expected))).await;
    let bundler = Bundler::new(url, EntryPoint::V07, 1);

    assert_eq!(bundler.send(&op).await, Ok(expected));
    assert_eq!(bundler.send(&op).await, Ok(expected));

    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    for call in calls.iter() {
        assert_eq!(call.0, "eth_sendUserOperation");
        assert_eq!(call.1[0], op.to_rpc());
    }
}
