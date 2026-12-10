//! Edge-case tests for how remote failures become `AaError`s: JSON-RPC rejections keep their
//! code, remote text is escaped and clamped, and transport failures hide the endpoint URL.
//!
//! The in-module tests cover one escaped rejection and one unreachable URL; these pin the code
//! boundaries, the exact escape/clamp lengths, the HTTP-status paths, and that failures are not
//! retried.

use serde_json::json;

use crate::aa::bundler::Bundler;
use crate::aa::tests_edge::support::{serve, serve_http};
use crate::aa::userop::tests::minimal;
use crate::aa::{AaError, EntryPoint};

/// Send a bare operation to a bundler that rejects it with `code`/`message`.
/// Returns the error and how many requests the server saw.
async fn rejected_send(code: i64, message: &str) -> (AaError, usize) {
    let message = message.to_owned();
    let (url, calls) =
        serve(move |_, _| Err(json!({ "code": code, "message": message.clone() }))).await;
    let err = Bundler::new(url, EntryPoint::V07, 1)
        .send(&minimal())
        .await
        .unwrap_err();
    let requests = calls.lock().unwrap().len();
    (err, requests)
}

#[tokio::test]
async fn a_rejection_keeps_its_code_and_exact_message_and_ignores_data() {
    let (url, calls) = serve(|_, _| {
        Err(json!({
            "code": -32500,
            "message": "AA21 didn't pay prefund",
            // A rejection's `data` is not part of the error's contract; only code + message are.
            "data": { "detail": "IGNORED", "recheck": "\u{202e}" },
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
            message: "AA21 didn't pay prefund".into(),
        }
    );
    assert_eq!(
        err.to_string(),
        "bundler error -32500: AA21 didn't pay prefund"
    );
    assert!(!format!("{err:?}").contains("IGNORED"), "{err:?}");
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "eth_sendUserOperation");
}

#[tokio::test]
async fn rejection_codes_keep_every_i64_boundary() {
    // 429 is retryable to alloy, but this client has no retry layer: one request, one error.
    for code in [i64::MIN, -1, 0, 1, 429, i64::MAX] {
        let (err, requests) = rejected_send(code, "code boundary").await;
        assert_eq!(requests, 1, "code {code} was retried");
        let AaError::Rejected { code: got, message } = err else {
            panic!("code {code} did not produce a rejection");
        };
        assert_eq!(got, code);
        assert_eq!(message, "code boundary");
    }
}

#[tokio::test]
async fn a_rejection_escapes_controls_and_bidi_instead_of_dropping_text() {
    let raw = "AA21 didn't pay prefund\n\r\t\u{1b}[31m\u{202e}done\u{200b}!";
    let escaped =
        "AA21 didn't pay prefund\\u{000A}\\u{000D}\\u{0009}\\u{001B}[31m\\u{202E}done\\u{200B}!";

    let (err, requests) = rejected_send(-32500, raw).await;

    assert_eq!(requests, 1);
    let AaError::Rejected { code, message } = err else {
        panic!("expected a rejection");
    };
    assert_eq!(code, -32500);
    assert_eq!(message, escaped);
    assert!(message.starts_with("AA21 didn't pay prefund"));
    assert!(!message.chars().any(|c| c.is_control()), "{message:?}");
    assert!(!message.contains('\u{202e}') && !message.contains('\u{200b}'));
    // The escapes are visible text, not the bytes they stand for.
    assert!(message.contains("\\u{001B}") && message.contains("\\u{202E}"));
}

#[tokio::test]
async fn rejection_messages_are_clamped_to_300_chars_with_an_ellipsis() {
    for (len, clipped) in [(300usize, false), (301, true), (1000, true)] {
        let sent = "a".repeat(len);
        let (err, requests) = rejected_send(-32000, &sent).await;
        assert_eq!(requests, 1, "{len} chars");

        let AaError::Rejected { code, message } = err else {
            panic!("{len} chars: expected a rejection");
        };
        assert_eq!(code, -32000);
        if clipped {
            assert_eq!(message.chars().count(), 301, "{len} chars");
            let body = message
                .strip_suffix('…')
                .expect("a clamped message ends with an ellipsis");
            assert_eq!(body.chars().count(), 300, "{len} chars");
            assert!(body.chars().all(|c| c == 'a'), "{len} chars");
        } else {
            assert_eq!(message, sent, "exactly 300 chars is not truncated");
            assert!(!message.ends_with('…'));
        }
    }
}

#[tokio::test]
async fn clamping_counts_characters_not_bytes_for_multibyte_rejections() {
    // 400 two-byte chars: a byte-based cut would stop at 150 chars.
    let sent = "é".repeat(400);
    let (err, requests) = rejected_send(-32000, &sent).await;

    assert_eq!(requests, 1);
    let AaError::Rejected { code, message } = err else {
        panic!("expected a rejection");
    };
    assert_eq!(code, -32000);
    assert_eq!(message.chars().count(), 301);
    let body = message
        .strip_suffix('…')
        .expect("a clamped message ends with an ellipsis");
    assert_eq!(body.chars().count(), 300);
    assert!(body.chars().all(|c| c == 'é'));
    assert_eq!(message.len(), 300 * 'é'.len_utf8() + '…'.len_utf8());
}

#[tokio::test]
async fn empty_and_overlong_rejections_keep_the_code_and_are_sanitized() {
    let (err, requests) = rejected_send(-32602, "").await;
    assert_eq!(requests, 1);
    assert_eq!(
        err,
        AaError::Rejected {
            code: -32602,
            message: String::new(),
        }
    );
    // Everything after the colon comes from the bundler; here, nothing does.
    assert_eq!(err.to_string(), "bundler error -32602: ");

    // The unsafe char is escaped and the result is still cut at 300 chars.
    let raw = format!("AA21 invalid\n{}", "b".repeat(1000));
    let (err, requests) = rejected_send(-32500, &raw).await;
    assert_eq!(requests, 1);
    let AaError::Rejected { code, message } = err else {
        panic!("expected a rejection");
    };
    assert_eq!(code, -32500);
    assert!(message.starts_with("AA21 invalid"));
    assert!(message.contains("\\u{000A}"), "{message}");
    assert!(!message.contains('\n'), "{message:?}");
    assert_eq!(message.chars().count(), 301);
    assert!(message.ends_with('…'));
}

#[tokio::test]
async fn an_unreachable_endpoint_hides_the_path_and_query_secret() {
    // Bind then drop, so the port is closed.
    let port = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = format!("http://127.0.0.1:{port}/v2/SECRETKEY/rpc?apikey=SECRETKEY")
        .parse()
        .unwrap();

    let err = Bundler::new(url, EntryPoint::V07, 1)
        .check()
        .await
        .unwrap_err();

    assert!(matches!(err, AaError::Transport(_)), "{err:?}");
    let text = err.to_string();
    assert!(text.starts_with("bundler unreachable: "), "{text}");
    assert!(!text.contains("SECRETKEY"), "{text}");
    assert!(!text.contains("/v2/"), "{text}");
    assert!(!text.contains("apikey"), "{text}");
    assert!(text.contains("127.0.0.1"), "the host survives: {text}");
    assert!(!text.chars().any(|c| c.is_control()), "{text:?}");
}

#[tokio::test]
async fn a_500_with_a_json_rpc_error_body_is_still_a_rejection() {
    let (url, calls) = serve_http(|req| {
        (
            500,
            json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "error": { "code": -32500, "message": "AA21 didn't pay prefund" },
            })
            .to_string(),
        )
    })
    .await;

    let err = Bundler::new(url, EntryPoint::V07, 1)
        .send(&minimal())
        .await
        .unwrap_err();

    // The body is a JSON-RPC error, so alloy hands it through despite the HTTP status.
    assert_eq!(
        err,
        AaError::Rejected {
            code: -32500,
            message: "AA21 didn't pay prefund".into(),
        }
    );
    assert_eq!(
        err.to_string(),
        "bundler error -32500: AA21 didn't pay prefund"
    );
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn malformed_http_and_json_replies_are_transport_errors() {
    let cases = [
        (500u16, "upstream exploded\n".to_string(), "500 non-JSON"),
        (200, "{not json".to_string(), "invalid JSON"),
        (200, String::new(), "empty body"),
        (
            200,
            r#"{"jsonrpc":"2.0","id":1,"error":"boom"}"#.to_string(),
            "string error member",
        ),
    ];

    for (status, body, label) in cases {
        let reply = body.clone();
        let (url, calls) = serve_http(move |_| (status, reply.clone())).await;
        let err = Bundler::new(url, EntryPoint::V07, 1)
            .send(&minimal())
            .await
            .unwrap_err();

        assert_eq!(calls.lock().unwrap().len(), 1, "{label}");
        assert!(matches!(err, AaError::Transport(_)), "{label}: {err:?}");
        let text = err.to_string();
        assert!(text.starts_with("bundler unreachable: "), "{label}: {text}");
        assert!(!text.chars().any(|c| c.is_control()), "{label}: {text:?}");
    }
}

#[tokio::test]
async fn a_rejection_quoting_a_url_keeps_the_escape_contract() {
    // The rejection branch escapes and clamps the remote text; URL redaction is documented
    // for transport failures. Pin only the escaping here, not whether the key survives.
    let raw = "policy refused: see https://bundler.example/v2/SECRETKEY/rpc?apikey=x\u{202e}!";
    let (err, requests) = rejected_send(-32000, raw).await;

    assert_eq!(requests, 1);
    let AaError::Rejected { code, message } = err else {
        panic!("expected a rejection");
    };
    assert_eq!(code, -32000);
    assert!(message.starts_with("policy refused: see "));
    assert!(message.ends_with("\\u{202E}!"));
    assert!(!message.contains('\u{202e}'));
    assert!(!message.chars().any(|c| c.is_control()), "{message:?}");
}

#[tokio::test]
async fn a_failed_call_is_sent_exactly_once_without_retries() {
    // 429 is the code alloy considers retryable.
    let (url, calls) = serve(|_, _| Err(json!({"code": 429, "message": "slow down"}))).await;
    let err = Bundler::new(url, EntryPoint::V07, 1)
        .send(&minimal())
        .await
        .unwrap_err();
    assert!(matches!(err, AaError::Rejected { .. }), "{err:?}");
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "a rejection must not be retried"
    );

    let (url, calls) = serve_http(|_| (503, "try later".to_string())).await;
    let err = Bundler::new(url, EntryPoint::V07, 1)
        .send(&minimal())
        .await
        .unwrap_err();
    assert!(matches!(err, AaError::Transport(_)), "{err:?}");
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "an HTTP 503 must not be retried"
    );

    let (url, calls) = serve_http(|_| (200, "not json".to_string())).await;
    let err = Bundler::new(url, EntryPoint::V07, 1)
        .send(&minimal())
        .await
        .unwrap_err();
    assert!(matches!(err, AaError::Transport(_)), "{err:?}");
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "a malformed 200 must not be retried"
    );
}
