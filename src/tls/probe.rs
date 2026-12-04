//! Does an RPC endpoint actually negotiate post-quantum key exchange with Kao?
//!
//! Kao offers `X25519MLKEM768` first on every connection it builds ([`super::provider`]), but the
//! server picks the group. A server without ML-KEM silently settles on X25519, so the only way to
//! know is to shake hands and read what was negotiated. reqwest doesn't expose that, so this module
//! runs the handshake itself, on the JSON-RPC TLS config ([`super::rpc_config`]) with certificate
//! verification on: a verdict always comes from the real, authenticated server.
//!
//! What a probe sends: a TCP connection to the endpoint's `host:port` and a TLS handshake for that
//! host, then a close. No HTTP request, so the URL's path and query, where providers put API keys,
//! never leave the machine. Routing follows the rest of Kao: through the SOCKS5h proxy whenever one
//! applies (DNS included), directly only to loopback or when no proxy is configured at all.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{NamedGroup, ProtocolVersion};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;

/// Whole-probe budget (TCP + SOCKS + TLS). A Tor circuit build can take a while.
const PROXIED_BUDGET: Duration = Duration::from_secs(30);
const DIRECT_BUDGET: Duration = Duration::from_secs(10);

/// One endpoint to check: where to connect, and what in Kao uses it. Holds only scheme, host and
/// port: the rest of the URL (which can carry an API key) is dropped when the target is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    host: url::Host<String>,
    port: u16,
    tls: bool,
    /// What uses this endpoint ("Mainnet execution", "Sepolia", …); several when shared.
    pub(crate) uses: Vec<String>,
}

impl Target {
    /// `host`, or `host:port` for a non-default port. Safe to show and log: never the path.
    pub(crate) fn display(&self) -> String {
        let default = if self.tls { 443 } else { 80 };
        if self.port == default {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub(crate) fn is_loopback(&self) -> bool {
        crate::net::is_loopback_host(Some(&self.host.to_string()))
    }
}

/// Endpoints to probe from `(use, url)` pairs, in first-seen order. URLs sharing scheme, host and
/// port collapse into one target listing every use (one handshake answers for all of them).
/// Unparseable, host-less or non-HTTP(S) URLs are skipped.
pub(crate) fn targets<I, U, S>(endpoints: I) -> Vec<Target>
where
    I: IntoIterator<Item = (U, S)>,
    U: Into<String>,
    S: AsRef<str>,
{
    let mut out: Vec<Target> = Vec::new();
    for (uses, raw) in endpoints {
        let Ok(url) = url::Url::parse(raw.as_ref().trim()) else {
            continue;
        };
        let tls = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => continue,
        };
        let (Some(host), Some(port)) = (url.host(), url.port_or_known_default()) else {
            continue;
        };
        let host = host.to_owned();
        let uses = uses.into();
        match out
            .iter_mut()
            .find(|t| t.host == host && t.port == port && t.tls == tls)
        {
            Some(t) => {
                if !t.uses.contains(&uses) {
                    t.uses.push(uses);
                }
            }
            None => out.push(Target {
                host,
                port,
                tls,
                uses: vec![uses],
            }),
        }
    }
    out
}

/// What a probe found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The handshake settled on a hybrid post-quantum group.
    PostQuantum { group: String },
    /// The server picked a classical group: traffic is open to "harvest now, decrypt later".
    Classical {
        group: String,
        version: &'static str,
    },
    /// A plain `http://` endpoint: no TLS at all.
    Plaintext,
    /// No verdict: couldn't connect, or the handshake failed (certificate included).
    Failed(String),
}

/// The SOCKS5h proxy (`host:port`) probes go through, given the wizard draft's proxy.
///
/// The draft's proxy when it has one: that is what the user is configuring. Otherwise the proxy this
/// launch installed, if any: a draft that turns the proxy off only takes effect after a restart,
/// and until then everything else Kao sends still goes through it, so the probe doesn't step
/// outside it. An installed proxy Kao can't tunnel through fails closed.
pub(crate) fn proxy_for(draft_proxy: Option<String>) -> Result<Option<String>, String> {
    if let Some(p) = draft_proxy.filter(|p| !p.trim().is_empty()) {
        return Ok(Some(p.trim().to_owned()));
    }
    match proxy_env::installed_url() {
        Some(url) => crate::walletconnect::transport::installed_proxy_authority(url)
            .map(Some)
            .map_err(|_| "the installed proxy setting can't be used for this check".to_owned()),
        None => Ok(None),
    }
}

/// Probe every target concurrently, returning verdicts in `targets` order.
pub(crate) async fn probe_all(
    targets: Vec<Target>,
    proxy: Result<Option<String>, String>,
) -> Vec<(Target, Verdict)> {
    let config = Arc::new(probe_config());
    let probes = targets.into_iter().map(|target| {
        let config = Arc::clone(&config);
        let proxy = proxy.clone();
        async move {
            let verdict = match proxy {
                Ok(proxy) => probe(&target, proxy.as_deref(), config).await,
                Err(e) => Verdict::Failed(e),
            };
            (target, verdict)
        }
    });
    futures::future::join_all(probes).await
}

/// The JSON-RPC config with resumption off. Two reasons: a resumed session reports no fresh key
/// exchange, and rustls' per-server "kx hint" would lead with whatever group the server chose last
/// time instead of the hybrid one, so the probe would measure history rather than the server.
fn probe_config() -> rustls::ClientConfig {
    let mut config = super::rpc_config();
    config.resumption = rustls::client::Resumption::disabled();
    config
}

async fn probe(target: &Target, proxy: Option<&str>, config: Arc<rustls::ClientConfig>) -> Verdict {
    if !target.tls {
        return Verdict::Plaintext;
    }
    // Loopback never leaves the machine, and a remote proxy can't reach it (`net::provider_for_url`).
    let proxy = proxy.filter(|_| !target.is_loopback());
    let budget = if proxy.is_some() {
        PROXIED_BUDGET
    } else {
        DIRECT_BUDGET
    };
    match tokio::time::timeout(budget, handshake(target, proxy, config)).await {
        Ok(Ok(verdict)) => verdict,
        Ok(Err(e)) => Verdict::Failed(e),
        Err(_) if proxy.is_some() => Verdict::Failed("timed out through your proxy".into()),
        Err(_) => Verdict::Failed("timed out".into()),
    }
}

async fn handshake(
    target: &Target,
    proxy: Option<&str>,
    config: Arc<rustls::ClientConfig>,
) -> Result<Verdict, String> {
    let mut tls = connect(target, proxy, config).await?;
    let verdict = verdict_for(tls.get_ref().1);
    // Best effort: send close_notify so the server sees a clean goodbye.
    let _ = tls.shutdown().await;
    Ok(verdict)
}

/// TCP (direct or tunnelled) plus the TLS handshake for `target`'s host.
async fn connect(
    target: &Target,
    proxy: Option<&str>,
    config: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    use crate::walletconnect::transport::{dial_direct, socks5h_connect};

    let host = borrow_host(&target.host);
    let tcp = match proxy {
        Some(proxy) => socks5h_connect(proxy, host, target.port)
            .await
            .map_err(|e| format!("couldn't connect through your proxy: {e}"))?,
        None => dial_direct(&host, target.port)
            .await
            .map_err(|e| format!("couldn't connect: {e}"))?,
    };
    let name = server_name(&target.host)?;
    TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))
}

fn verdict_for(conn: &rustls::ClientConnection) -> Verdict {
    let version = match conn.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(ProtocolVersion::TLSv1_2) => "TLS 1.2",
        _ => "TLS",
    };
    match conn.negotiated_key_exchange_group().map(|g| g.name()) {
        Some(group) if is_post_quantum(group) => Verdict::PostQuantum {
            group: group_name(group),
        },
        Some(group) => Verdict::Classical {
            group: group_name(group),
            version,
        },
        // A completed full handshake always names its group; resumption is off.
        None => Verdict::Failed("the handshake reported no key exchange".into()),
    }
}

/// Groups whose secret also rests on ML-KEM. Kao offers only `X25519MLKEM768`, so only these can
/// be negotiated; the list just keeps the classification honest if the offer grows.
fn is_post_quantum(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
            | NamedGroup::MLKEM512
    )
}

fn group_name(group: NamedGroup) -> String {
    match group {
        NamedGroup::secp256r1 => "P-256".into(),
        NamedGroup::secp384r1 => "P-384".into(),
        NamedGroup::secp521r1 => "P-521".into(),
        other => format!("{other:?}"),
    }
}

fn borrow_host(host: &url::Host<String>) -> url::Host<&str> {
    match host {
        url::Host::Domain(d) => url::Host::Domain(d.as_str()),
        url::Host::Ipv4(ip) => url::Host::Ipv4(*ip),
        url::Host::Ipv6(ip) => url::Host::Ipv6(*ip),
    }
}

fn server_name(host: &url::Host<String>) -> Result<ServerName<'static>, String> {
    match host {
        url::Host::Domain(d) => ServerName::try_from(d.clone())
            .map_err(|_| "the host name isn't valid for TLS".to_owned()),
        url::Host::Ipv4(ip) => Ok(ServerName::IpAddress(std::net::IpAddr::V4(*ip).into())),
        url::Host::Ipv6(ip) => Ok(ServerName::IpAddress(std::net::IpAddr::V6(*ip).into())),
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::aws_lc_rs::kx_group;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn targets_drop_paths_and_merge_shared_hosts() {
        let got = targets([
            ("Mainnet execution", "https://lb.drpc.live/ethereum/SECRET"),
            ("Base execution", "https://lb.drpc.live/base/SECRET"),
            ("Mainnet consensus", "https://api.kaowallet.com/beacon"),
            ("Anvil", "http://127.0.0.1:8545"),
            ("Local TLS", "https://localhost:8443/x?key=SECRET"),
            ("bad", "not a url"),
            ("ws", "wss://relay.example"),
            ("blank", "  "),
        ]);
        let shown: Vec<(String, Vec<String>)> =
            got.iter().map(|t| (t.display(), t.uses.clone())).collect();
        assert_eq!(
            shown,
            [
                (
                    "lb.drpc.live".to_owned(),
                    vec!["Mainnet execution".to_owned(), "Base execution".to_owned()]
                ),
                (
                    "api.kaowallet.com".to_owned(),
                    vec!["Mainnet consensus".to_owned()]
                ),
                ("127.0.0.1:8545".to_owned(), vec!["Anvil".to_owned()]),
                ("localhost:8443".to_owned(), vec!["Local TLS".to_owned()]),
            ]
        );
        assert!(!format!("{got:?}").contains("SECRET"), "{got:?}");
        assert!(got[2].is_loopback() && got[3].is_loopback() && !got[0].is_loopback());
    }

    #[test]
    fn same_host_on_another_port_or_scheme_is_another_target() {
        let got = targets([
            ("a", "https://rpc.example"),
            ("b", "https://rpc.example:8443"),
            ("c", "http://rpc.example"),
            ("a", "https://rpc.example/again"),
        ]);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].uses, ["a"]);
    }

    #[tokio::test]
    async fn plain_http_is_reported_without_connecting() {
        let target = targets([("Anvil", "http://127.0.0.1:1")]).remove(0);
        let verdict = probe(&target, None, Arc::new(probe_config())).await;
        assert_eq!(verdict, Verdict::Plaintext);
    }

    /// A classical handshake must not teach the next probe to lead with X25519. rustls remembers
    /// per server name which group a server chose (the "kx hint", kept in the session store) and
    /// then sends only that share. Many servers simply accept it, so the probe would report
    /// "classical" for a server that speaks ML-KEM. The probe config turns the store off, so the
    /// second ClientHello still carries the hybrid share: no HelloRetryRequest.
    #[tokio::test]
    async fn an_earlier_classical_handshake_doesnt_skew_the_next_probe() {
        let config = trusting_config();
        let classical = tls_server(vec![kx_group::X25519]).await;
        let target = targets([("t", format!("https://localhost:{classical}"))]).remove(0);
        let first = probe(&target, None, Arc::clone(&config)).await;
        assert!(matches!(first, Verdict::Classical { .. }), "{first:?}");

        let hybrid = tls_server(vec![kx_group::X25519MLKEM768]).await;
        let target = targets([("t", format!("https://localhost:{hybrid}"))]).remove(0);
        let tls = connect(&target, None, config).await.unwrap();
        let conn = tls.get_ref().1;
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(conn.handshake_kind(), Some(rustls::HandshakeKind::Full));
    }

    /// A local TLS 1.3 server that accepts only `groups`; returns its port.
    async fn tls_server(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> u16 {
        let config = super::super::tests::server(groups);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(config);
            while let Ok((sock, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(sock).await {
                        let _ = tls.read(&mut [0u8; 16]).await;
                    }
                });
            }
        });
        port
    }

    /// The probe config with the certificate check swapped out for the test server's self-signed
    /// cert: this checks what the probe reads, not trust.
    fn trusting_config() -> Arc<rustls::ClientConfig> {
        let mut config = probe_config();
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(super::super::tests::AcceptAnyCert));
        Arc::new(config)
    }

    #[tokio::test]
    async fn hybrid_server_is_post_quantum() {
        let port = tls_server(vec![kx_group::X25519MLKEM768]).await;
        let target = targets([("t", format!("https://localhost:{port}"))]).remove(0);
        let verdict = probe(&target, None, trusting_config()).await;
        assert_eq!(
            verdict,
            Verdict::PostQuantum {
                group: "X25519MLKEM768".into()
            }
        );
    }

    #[tokio::test]
    async fn classical_server_is_classical() {
        let port = tls_server(vec![kx_group::X25519]).await;
        let target = targets([("t", format!("https://localhost:{port}"))]).remove(0);
        let verdict = probe(&target, None, trusting_config()).await;
        assert_eq!(
            verdict,
            Verdict::Classical {
                group: "X25519".into(),
                version: "TLS 1.3"
            }
        );
    }

    /// The real config verifies certificates: a self-signed server is a failure, never a verdict.
    #[tokio::test]
    async fn untrusted_certificate_fails() {
        let port = tls_server(vec![kx_group::X25519MLKEM768]).await;
        let target = targets([("t", format!("https://localhost:{port}"))]).remove(0);
        let verdict = probe(&target, None, Arc::new(probe_config())).await;
        assert!(
            matches!(&verdict, Verdict::Failed(e) if e.starts_with("TLS handshake failed")),
            "{verdict:?}"
        );
    }

    /// With a proxy, a remote endpoint is reached only through it, by name (ATYP 0x03, so DNS
    /// happens at the proxy), and the TLS ClientHello is the next thing on the wire.
    #[tokio::test]
    async fn remote_endpoint_goes_through_the_proxy_by_name() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap().to_string();
        let target = targets([("t", "https://rpc.example/secret-key")]).remove(0);
        let probe =
            tokio::spawn(
                async move { probe(&target, Some(&proxy), Arc::new(probe_config())).await },
            );
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        sock.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        sock.write_all(&[0x05, 0x00]).await.unwrap();
        let mut connect = vec![0u8; 5 + 11 + 2];
        sock.read_exact(&mut connect).await.unwrap();
        let mut expected = vec![0x05, 0x01, 0x00, 0x03, 11];
        expected.extend_from_slice(b"rpc.example");
        expected.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(connect, expected);
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut record = [0u8; 6];
        sock.read_exact(&mut record).await.unwrap();
        assert_eq!(record[0], 0x16, "a TLS handshake record");
        assert_eq!(record[5], 0x01, "a ClientHello");
        drop(sock);
        assert!(matches!(probe.await.unwrap(), Verdict::Failed(_)));
    }

    /// Loopback skips the proxy (a remote proxy can't reach this machine's loopback).
    #[tokio::test]
    async fn loopback_endpoint_goes_direct_even_with_a_proxy() {
        let port = tls_server(vec![kx_group::X25519MLKEM768]).await;
        let target = targets([("t", format!("https://127.0.0.1:{port}"))]).remove(0);
        // Nothing listens at the "proxy": using it would fail.
        let verdict = probe(&target, Some("127.0.0.1:1"), trusting_config()).await;
        assert!(
            matches!(verdict, Verdict::PostQuantum { .. }),
            "{verdict:?}"
        );
    }

    #[test]
    fn draft_proxy_wins() {
        assert_eq!(
            proxy_for(Some(" 127.0.0.1:9150 ".into())),
            Ok(Some("127.0.0.1:9150".into()))
        );
    }
}
