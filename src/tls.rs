//! One TLS policy for every connection Kao opens itself: hybrid post-quantum key exchange first.
//!
//! An adversary recording traffic today can decrypt any classical (X25519 / ECDHE) TLS session
//! once a cryptographically relevant quantum computer exists. Recorded traffic reveals which
//! addresses a user queries, their balances, Safe activity, and quotes ("harvest now, decrypt
//! later"). `X25519MLKEM768` is the IETF hybrid group (X25519 combined with ML-KEM-768, FIPS 203):
//! breaking it takes breaking *both*, so it is never weaker than plain X25519.
//!
//! Every config here is built on [`provider`]: rustls' aws-lc-rs provider with `X25519MLKEM768`
//! moved to the front of the key-exchange groups. rustls sends a key share for the first group only.
//! With the hybrid group last, which is the aws-lc-rs default without `prefer-post-quantum`, it is
//! only used after a HelloRetryRequest, i.e. practically never. With the hybrid group first,
//! rustls also sends its X25519 half as a separate share, so a server without ML-KEM still
//! connects over plain X25519 in the same round trip. The remaining classical groups stay as
//! fallbacks.
//!
//! ring, which Kao's `reqwest` 0.12 would otherwise pick, has no ML-KEM at all.
//!
//! Entry points, one per client family:
//! - [`http_client_builder`]: Kao's own `reqwest` 0.12 clients (indexers, Safe service, CoW, ASP,
//!   relayer, checkpoint refresh). Mozilla roots, as reqwest 0.12's `rustls-tls` bundles.
//! - [`rpc_client_builder`]: alloy's re-exported `reqwest` 0.13 for JSON-RPC. Platform roots, as
//!   reqwest 0.13 uses by default, so a self-hosted RPC behind a private CA keeps working.
//! - [`relay_config`]: the WalletConnect relay's WebSocket TLS.
//!
//! As in the WalletConnect transport, nothing here installs a process-wide default provider:
//! both ring and aws-lc-rs are compiled in, and a default would silently re-point every client
//! that consults it.
//!
//! [`probe`] checks what a given endpoint actually negotiates with these settings.
//!
//! Not covered: helios builds its own reqwest clients internally (consensus/checkpoint fetches),
//! which stay classical until helios accepts a caller-supplied client.

use std::sync::{Arc, OnceLock};

use rustls::ClientConfig;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use tracing::error;

pub(crate) mod probe;

/// The aws-lc-rs provider with `X25519MLKEM768` first, then the classical defaults.
///
/// Explicit rather than the `prefer-post-quantum` cargo feature: the order is visible here, pinned
/// by a test, and independent of what feature unification happens to enable.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            Arc::new(CryptoProvider {
                kx_groups: vec![
                    kx_group::X25519MLKEM768,
                    kx_group::X25519,
                    kx_group::SECP256R1,
                    kx_group::SECP384R1,
                ],
                ..aws_lc_rs::default_provider()
            })
        })
        .clone()
}

/// Builder stage with [`provider`] and TLS 1.2 + 1.3. Hybrid key exchange is TLS 1.3 only; 1.2
/// stays for the odd legacy endpoint, as before.
fn builder() -> rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier> {
    ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        // Static: aws-lc-rs' default provider ships suites for both safe versions.
        .expect("aws-lc-rs provider supports TLS 1.2 and 1.3")
}

fn mozilla_roots() -> rustls::RootCertStore {
    rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// Mozilla roots, no ALPN (tokio-tungstenite's own default). Cached.
pub(crate) fn relay_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            Arc::new(
                builder()
                    .with_root_certificates(mozilla_roots())
                    .with_no_client_auth(),
            )
        })
        .clone()
}

/// What reqwest 0.12 builds for itself with `rustls-tls` + `http2`: Mozilla roots, ALPN `h2` then
/// `http/1.1`. A preconfigured config is used as-is, so ALPN must be set here. `http2` is declared
/// on Kao's reqwest dependency, so an `h2` the server picks is always one reqwest can speak.
fn http_config() -> ClientConfig {
    static CONFIG: OnceLock<ClientConfig> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut config = builder()
                .with_root_certificates(mozilla_roots())
                .with_no_client_auth();
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            config
        })
        .clone()
}

/// What reqwest 0.13 builds for itself with alloy's features: the platform verifier and ALPN
/// `http/1.1` only (alloy doesn't enable reqwest 0.13's `http2`, so offering `h2` could negotiate
/// a protocol the client can't speak). If the platform verifier can't be built, falls back to
/// Mozilla roots: still hybrid, and better than the panic reqwest's own `Client::new()` gives.
fn rpc_config() -> ClientConfig {
    static CONFIG: OnceLock<ClientConfig> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let builder = builder();
            let mut config = match rustls_platform_verifier::Verifier::new(provider()) {
                Ok(verifier) => builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(verifier)),
                Err(e) => {
                    error!(error = %e, "platform TLS verifier unavailable; using bundled roots");
                    builder.with_root_certificates(mozilla_roots())
                }
            }
            .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            config
        })
        .clone()
}

/// `reqwest::Client::builder()` (0.12) with the hybrid TLS config. Use this for every client Kao
/// builds on its own `reqwest` dependency.
pub(crate) fn http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().use_preconfigured_tls(http_config())
}

/// alloy's re-exported `reqwest` (0.13) builder with the hybrid TLS config, for JSON-RPC
/// transports handed to `RpcClient::new_http_with_client`.
pub(crate) fn rpc_client_builder() -> alloy::transports::http::reqwest::ClientBuilder {
    alloy::transports::http::reqwest::Client::builder().tls_backend_preconfigured(rpc_config())
}

#[cfg(test)]
mod tests {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{
        ClientConnection, DigitallySignedStruct, HandshakeKind, NamedGroup, ServerConfig,
        ServerConnection, SignatureScheme,
    };

    use super::*;

    // Throwaway self-signed Ed25519 pair for the in-memory handshake below; certificate checks are
    // swapped out there, as this is about key exchange, not trust.
    const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIBkkEnKqAe6gqhMURYM8UC4uPa8oaosQ2KXBY524n7TN
-----END PRIVATE KEY-----";
    const TEST_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBGTCBzKADAgECAhQSp5+b1WSE9X1Ms1tlV6ALOzYwmDAFBgMrZXAwEjEQMA4G
A1UEAwwHcHEudGVzdDAgFw0yNjEyMDQwODQyMjFaGA8yMTI2MTExMDA4NDIyMVow
EjEQMA4GA1UEAwwHcHEudGVzdDAqMAUGAytlcAMhAHBT0MfGwUqVmLUOIBnxiURE
Egwsw2IVOK212gHSOTu0ozIwMDAdBgNVHQ4EFgQUtoMIYs2sYo9NvqnDwOqe4441
wS4wDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQDXa1XEasEUipqaTITYE4pYgzUf
SKmWj7Pv74F1jNmaTTm50nE3DEHb9ueW4+ZqN4CnJlq5dsk3NXBrBBS4mUMO
-----END CERTIFICATE-----";

    #[derive(Debug)]
    pub(super) struct AcceptAnyCert;

    impl ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// A TLS 1.3 server that accepts only `groups`.
    pub(super) fn server(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> Arc<ServerConfig> {
        let provider = CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        };
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(TEST_CERT.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(TEST_KEY.as_bytes()).unwrap(),
            )
            .unwrap();
        Arc::new(config)
    }

    /// Run `config` (with certificate checks swapped out) against `server` in memory and return
    /// the negotiated group and whether the first ClientHello was accepted as-is.
    fn handshake(
        mut config: ClientConfig,
        server: Arc<ServerConfig>,
    ) -> (NamedGroup, HandshakeKind) {
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(AcceptAnyCert));
        let mut client =
            ClientConnection::new(Arc::new(config), ServerName::try_from("pq.test").unwrap())
                .unwrap();
        let mut server = ServerConnection::new(server).unwrap();
        let mut buf = Vec::new();
        for _ in 0..16 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            while client.wants_write() {
                buf.clear();
                client.write_tls(&mut buf).unwrap();
                let mut rd = &buf[..];
                while !rd.is_empty() {
                    server.read_tls(&mut rd).unwrap();
                    server.process_new_packets().unwrap();
                }
            }
            while server.wants_write() {
                buf.clear();
                server.write_tls(&mut buf).unwrap();
                let mut rd = &buf[..];
                while !rd.is_empty() {
                    client.read_tls(&mut rd).unwrap();
                    client.process_new_packets().unwrap();
                }
            }
        }
        assert!(!client.is_handshaking(), "handshake did not complete");
        (
            client.negotiated_key_exchange_group().unwrap().name(),
            client.handshake_kind().unwrap(),
        )
    }

    /// Clones of the real configs, each with its own empty session store. The cached configs share
    /// one store, and rustls remembers per server name which group the server last chose (the
    /// "kx hint") and leads with it next time. Without a fresh store, a classical handshake to
    /// `pq.test` in one test makes the next ClientHello to `pq.test` start with X25519 alone, so the
    /// outcome would depend on test order.
    fn configs() -> [(&'static str, ClientConfig); 3] {
        [
            ("relay", (*relay_config()).clone()),
            ("http", http_config()),
            ("rpc", rpc_config()),
        ]
        .map(|(name, mut config)| {
            config.resumption = rustls::client::Resumption::in_memory_sessions(32);
            (name, config)
        })
    }

    #[test]
    fn provider_offers_hybrid_first_with_classical_fallbacks() {
        let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
    }

    #[test]
    fn every_config_uses_the_hybrid_provider() {
        let expected: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        for (name, config) in configs() {
            let groups: Vec<NamedGroup> = config
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect();
            assert_eq!(groups, expected, "{name}");
        }
        assert!(
            CryptoProvider::get_default().is_none(),
            "building Kao's TLS configs must not install a process-wide provider"
        );
    }

    #[test]
    fn alpn_matches_what_each_client_can_speak() {
        assert!(relay_config().alpn_protocols.is_empty());
        assert_eq!(
            http_config().alpn_protocols,
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(rpc_config().alpn_protocols, [b"http/1.1".to_vec()]);
    }

    /// The ClientHello must carry the hybrid key share up front: a server that only speaks
    /// `X25519MLKEM768` completes in one round trip, with no HelloRetryRequest.
    #[test]
    fn hybrid_negotiated_on_first_flight() {
        for (name, config) in configs() {
            let (group, kind) = handshake(config, server(vec![kx_group::X25519MLKEM768]));
            assert_eq!(group, NamedGroup::X25519MLKEM768, "{name}");
            assert_eq!(kind, HandshakeKind::Full, "{name}");
        }
    }

    /// A classical-only server still connects over X25519 with no extra round trip: rustls sends
    /// the hybrid's X25519 half as its own key share alongside the hybrid one.
    #[test]
    fn classical_server_connects_without_retry() {
        for (name, config) in configs() {
            let (group, kind) = handshake(config, server(vec![kx_group::X25519]));
            assert_eq!(group, NamedGroup::X25519, "{name}");
            assert_eq!(kind, HandshakeKind::Full, "{name}");
        }
    }

    /// The preconfigured config must actually be accepted by both reqwest versions: a type that
    /// fails the downcast (e.g. a second rustls version) makes `build()` fail instead.
    #[test]
    fn both_reqwest_versions_accept_the_config() {
        http_client_builder().build().expect("reqwest 0.12");
        rpc_client_builder().build().expect("reqwest 0.13");
    }

    /// Every reqwest client in `src/` goes through this module, so none can fall back to reqwest's
    /// own classical TLS. Comment lines may name the banned calls.
    #[test]
    fn src_builds_reqwest_clients_only_through_this_module() {
        let banned = [
            concat!("reqwest::Client::", "builder()"),
            concat!("reqwest::Client::", "new()"),
            concat!("RootProvider::<Ethereum>::", "new_http("),
            concat!("RpcClient::", "new_http("),
            concat!("ring::", "default_provider"),
            concat!("aws_lc_rs::", "default_provider"),
        ];
        let mut stack = vec![std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src"
        ))];
        let mut hits = Vec::new();
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs")
                    && !path.ends_with("src/tls.rs")
                {
                    let text = std::fs::read_to_string(&path).unwrap();
                    for (n, line) in text.lines().enumerate() {
                        if line.trim_start().starts_with("//") {
                            continue;
                        }
                        for b in banned {
                            if line.contains(b) {
                                hits.push(format!("{}:{}: {b}", path.display(), n + 1));
                            }
                        }
                    }
                }
            }
        }
        assert!(
            hits.is_empty(),
            "TLS clients built outside src/tls.rs: {hits:#?}"
        );
    }

    /// Play a SOCKS5 proxy for one request from a client built here: answer the greeting with
    /// "no auth", then return the CONNECT request the client sends, or `None` if it never dialled
    /// the proxy.
    async fn connect_request_seen_by_socks_proxy(
        send: impl FnOnce(String) -> futures::future::BoxFuture<'static, ()>,
    ) -> Option<Vec<u8>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let request = tokio::spawn(send(format!("socks5h://{addr}")));
        let wait = std::time::Duration::from_secs(5);
        let accepted = tokio::time::timeout(wait, listener.accept()).await;
        let Ok(Ok((mut sock, _))) = accepted else {
            request.abort();
            return None;
        };
        let mut greeting = [0u8; 3];
        tokio::time::timeout(wait, sock.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            greeting,
            [0x05, 0x01, 0x00],
            "SOCKS5 greeting, no-auth only"
        );
        sock.write_all(&[0x05, 0x00]).await.unwrap();
        let mut buf = vec![0u8; 64];
        let n = tokio::time::timeout(wait, sock.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        request.abort();
        buf.truncate(n);
        Some(buf)
    }

    /// CONNECT to `rpc.example:443` by name (ATYP 0x03): the proxy resolves the host, so no DNS
    /// query leaves this machine.
    fn connect_by_name() -> Vec<u8> {
        let mut expected = vec![0x05, 0x01, 0x00, 0x03, 11];
        expected.extend_from_slice(b"rpc.example");
        expected.extend_from_slice(&443u16.to_be_bytes());
        expected
    }

    /// A preconfigured TLS config must not change routing: Kao's reqwest 0.12 clients still tunnel
    /// through a `socks5h://` proxy (Tor) and leave DNS to it.
    #[tokio::test]
    async fn http_client_tunnels_through_socks5h() {
        let seen = connect_request_seen_by_socks_proxy(|proxy| {
            Box::pin(async move {
                let client = http_client_builder()
                    .proxy(reqwest::Proxy::all(proxy).unwrap())
                    .build()
                    .unwrap();
                let _ = client.get("https://rpc.example/").send().await;
            })
        })
        .await;
        assert_eq!(seen, Some(connect_by_name()));
    }

    /// alloy's reqwest 0.13 has `socks` on (declared in Cargo.toml for exactly this). Without it,
    /// a `socks5h://` proxy failed every JSON-RPC request with "unsupported scheme socks5h".
    #[tokio::test]
    async fn rpc_client_tunnels_through_socks5h() {
        let seen = connect_request_seen_by_socks_proxy(|proxy| {
            Box::pin(async move {
                use alloy::transports::http::reqwest as reqwest13;
                let client = rpc_client_builder()
                    .proxy(reqwest13::Proxy::all(proxy).unwrap())
                    .build()
                    .unwrap();
                let _ = client.get("https://rpc.example/").send().await;
            })
        })
        .await;
        assert_eq!(seen, Some(connect_by_name()));
    }
}
