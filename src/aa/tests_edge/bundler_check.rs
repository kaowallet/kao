//! Edge-case tests for [`Bundler::check`]: what it asks, in what order, and what it accepts.
//!
//! The in-module test covers one matching endpoint and the two ordinary mismatches. These pin
//! short-circuiting, chain boundaries, EntryPoint list shape and address case, malformed lists,
//! JSON-RPC errors, constructor accessors, and that a check leaves no state behind.

use serde_json::json;

use super::support::{Calls, V07, V08, V09, serve};
use crate::aa::bundler::Bundler;
use crate::aa::{AaError, EntryPoint};

fn methods(calls: &Calls) -> Vec<String> {
    calls
        .lock()
        .unwrap()
        .iter()
        .map(|(m, _)| m.clone())
        .collect()
}

#[tokio::test]
async fn check_accepts_every_supported_entry_point_once_in_order() {
    let (url, calls) = serve(|method, _| match method {
        "eth_chainId" => Ok(json!("0x1")),
        // A real list can carry every deployment, and duplicates change nothing.
        "eth_supportedEntryPoints" => Ok(json!([V07, V08, V09, V07])),
        _ => unreachable!(),
    })
    .await;

    let check = Bundler::new(url, EntryPoint::V07, 1).check().await;

    assert_eq!(check, Ok(()));
    assert_eq!(methods(&calls), ["eth_chainId", "eth_supportedEntryPoints"]);
}

#[tokio::test]
async fn check_stops_after_a_chain_mismatch() {
    let (url, calls) = serve(|method, _| match method {
        "eth_chainId" => Ok(json!("0x1")),
        // Answering this would hide a missing short-circuit, so the assertion below catches it.
        "eth_supportedEntryPoints" => Ok(json!([V07])),
        _ => unreachable!(),
    })
    .await;

    let err = Bundler::new(url, EntryPoint::V07, 8453)
        .check()
        .await
        .unwrap_err();

    assert_eq!(
        err,
        AaError::Mismatch("bundler serves chain 1, not chain 8453".into())
    );
    assert_eq!(methods(&calls), ["eth_chainId"]);
}

#[tokio::test]
async fn check_accepts_the_chain_id_boundaries() {
    for (configured, wire) in [(0u64, "0x0"), (u64::MAX, "0xffffffffffffffff")] {
        let (url, calls) = serve(move |method, _| match method {
            "eth_chainId" => Ok(json!(wire)),
            "eth_supportedEntryPoints" => Ok(json!([V07])),
            _ => unreachable!(),
        })
        .await;

        let check = Bundler::new(url, EntryPoint::V07, configured).check().await;
        assert_eq!(check, Ok(()), "configured chain {configured}");

        assert_eq!(methods(&calls), ["eth_chainId", "eth_supportedEntryPoints"]);
    }
}

#[tokio::test]
async fn check_refuses_entry_point_lists_without_the_configured_version() {
    for supported in [json!([]), json!([V07, V09])] {
        let answer = supported.clone();
        let (url, calls) = serve(move |method, _| match method {
            "eth_chainId" => Ok(json!("0x1")),
            "eth_supportedEntryPoints" => Ok(answer.clone()),
            _ => unreachable!(),
        })
        .await;

        let err = Bundler::new(url, EntryPoint::V08, 1)
            .check()
            .await
            .unwrap_err();

        assert_eq!(
            err,
            AaError::Mismatch("bundler does not support EntryPoint v0.8".into()),
            "supported list {supported}"
        );
        assert_eq!(methods(&calls), ["eth_chainId", "eth_supportedEntryPoints"]);
    }
}

#[tokio::test]
async fn check_matches_entry_points_by_address_not_hex_case() {
    // The EIP-55 checksum of EntryPoint v0.7; `V07` is the same address in lower case.
    const CHECKSUMMED: &str = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";

    for supported in [V07, CHECKSUMMED] {
        let (url, _) = serve(move |method, _| match method {
            "eth_chainId" => Ok(json!("0x1")),
            "eth_supportedEntryPoints" => Ok(json!([supported])),
            _ => unreachable!(),
        })
        .await;

        let check = Bundler::new(url, EntryPoint::V07, 1).check().await;
        assert_eq!(check, Ok(()), "list entry {supported}");
    }
}

#[tokio::test]
async fn check_reports_a_malformed_entry_point_list_without_panicking() {
    let (url, calls) = serve(|method, _| match method {
        "eth_chainId" => Ok(json!("0x1")),
        "eth_supportedEntryPoints" => Ok(json!([V07, "0x1234\nforged\u{202e}"])),
        _ => unreachable!(),
    })
    .await;

    let err = Bundler::new(url, EntryPoint::V07, 1)
        .check()
        .await
        .unwrap_err();

    // Which variant alloy reports for a bad result depends on where it fails; both are safe.
    assert!(
        matches!(err, AaError::Transport(_) | AaError::Rejected { .. }),
        "unexpected variant: {err:?}"
    );
    let text = err.to_string();
    assert!(!text.is_empty(), "the display text still says something");
    assert!(
        !text.contains('\n') && !text.contains('\u{202e}'),
        "unsafe display text: {text:?}"
    );
    assert_eq!(methods(&calls), ["eth_chainId", "eth_supportedEntryPoints"]);
}

#[tokio::test]
async fn check_maps_json_rpc_errors_on_either_request_to_rejections() {
    // A failed chain id is reported as the vendored JSON-RPC error, not a transport failure.
    let (url, calls) = serve(|method, _| match method {
        "eth_chainId" => Err(json!({"code": -32000, "message": "chain unavailable"})),
        "eth_supportedEntryPoints" => Ok(json!([V07])),
        _ => unreachable!(),
    })
    .await;
    let err = Bundler::new(url, EntryPoint::V07, 1)
        .check()
        .await
        .unwrap_err();
    assert_eq!(
        err,
        AaError::Rejected {
            code: -32000,
            message: "chain unavailable".into(),
        }
    );
    assert_eq!(methods(&calls), ["eth_chainId"]);

    // A failed EntryPoint lookup happens only after the chain id was accepted.
    let (url, calls) = serve(|method, _| match method {
        "eth_chainId" => Ok(json!("0x1")),
        "eth_supportedEntryPoints" => Err(json!({"code": -32601, "message": "method not found"})),
        _ => unreachable!(),
    })
    .await;
    let err = Bundler::new(url, EntryPoint::V07, 1)
        .check()
        .await
        .unwrap_err();
    assert_eq!(
        err,
        AaError::Rejected {
            code: -32601,
            message: "method not found".into(),
        }
    );
    assert_eq!(methods(&calls), ["eth_chainId", "eth_supportedEntryPoints"]);
}

#[test]
fn accessors_round_trip_every_entry_point_and_chain_boundary() {
    let url: url::Url = "http://127.0.0.1:1".parse().unwrap();

    for entry_point in EntryPoint::ALL {
        for chain_id in [0, 1, u64::MAX] {
            let bundler = Bundler::new(url.clone(), entry_point, chain_id);
            assert_eq!(bundler.entry_point(), entry_point);
            assert_eq!(bundler.chain_id(), chain_id);
        }
    }
}

#[tokio::test]
async fn check_is_stateless_and_repeats_both_requests() {
    let (url, calls) = serve(|method, _| match method {
        "eth_chainId" => Ok(json!("0x1")),
        "eth_supportedEntryPoints" => Ok(json!([V07])),
        _ => unreachable!(),
    })
    .await;
    let bundler = Bundler::new(url, EntryPoint::V07, 1);

    assert_eq!(bundler.check().await, Ok(()));
    assert_eq!(bundler.check().await, Ok(()));

    // Nothing was cached: each check asked both questions again.
    assert_eq!(
        methods(&calls),
        [
            "eth_chainId",
            "eth_supportedEntryPoints",
            "eth_chainId",
            "eth_supportedEntryPoints",
        ]
    );
}
