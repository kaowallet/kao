//! Shared harness for the edge-case tests: a loopback HTTP JSON-RPC server.
//!
//! Each test file in this module owns its `#[test]`s; only the server lives here so the
//! bundler tests don't each carry a copy of it.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Every request the server saw, as `(method, params)`.
pub type Calls = Arc<Mutex<Vec<(String, Value)>>>;

pub const V07: &str = "0x0000000071727de22e5e9d8baf0edac6f37da032";
pub const V08: &str = "0x4337084d9e255ff0702461cf8895ce9e3b5ff108";
pub const V09: &str = "0x433709009b8330fda32311df1c2afa402ed8d009";

/// A loopback JSON-RPC server answering each request with `answer(method, params)`:
/// `Ok` becomes a result, `Err` a JSON-RPC error object. Returns its URL and the calls seen.
pub async fn serve(
    answer: impl Fn(&str, &Value) -> Result<Value, Value> + Send + Sync + 'static,
) -> (url::Url, Calls) {
    serve_http(move |req| {
        let method = req["method"].as_str().unwrap_or_default().to_string();
        let reply = match answer(&method, &req["params"]) {
            Ok(result) => json!({"jsonrpc": "2.0", "id": req["id"], "result": result}),
            Err(error) => json!({"jsonrpc": "2.0", "id": req["id"], "error": error}),
        };
        (200, reply.to_string())
    })
    .await
}

/// Like [`serve`], but `answer` returns a complete HTTP `(status, body)` pair. Use this for
/// replies a JSON-RPC client must treat as a transport failure or a malformed response.
pub async fn serve_http(
    answer: impl Fn(&Value) -> (u16, String) + Send + Sync + 'static,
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
            let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                continue;
            };
            let method = req["method"].as_str().unwrap_or_default().to_string();
            let params = req["params"].clone();
            seen.lock().unwrap().push((method, params));
            let (status, reply) = answer(&req);
            let response = format!(
                "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                reply.len()
            );
            sock.write_all(response.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
        }
    });
    (url, calls)
}
