//! Which bundler an operation is sent to: the user's choice.
//!
//! A bundler is a JSON-RPC endpoint, and each hosted provider puts the chain and the API key in
//! its URL in its own way. This module holds that knowledge and nothing else: given the user's
//! settings and a chain, it produces the URL [`super::bundler::Bundler`] talks to.
//!
//! The URL formats are taken from each provider's documentation, not from memory:
//! - Pimlico: `public.pimlico.io/v2/{chain_id}/rpc` without a key (rate-limited per IP), and
//!   `api.pimlico.io/v2/{chain_id}/rpc?apikey={key}` with one,
//! - Alchemy: `{network}.g.alchemy.com/v2/{key}`, the same endpoint as its node RPC,
//! - Candide: `api.candide.dev/api/v3/{chain_id}/{key}`.
//!
//! A bundler sees the sender's IP address and every operation before it lands, exactly as an RPC
//! provider does, and a key ties that traffic to a developer account.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::AaError;

/// A bundler the user can pick.
///
/// Stored in the wallet with each smart account (postcard, by position): append variants only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub enum BundlerProvider {
    /// Works without a key, through its public endpoint; a key lifts the rate limit.
    #[default]
    Pimlico,
    Alchemy,
    Candide,
    /// A URL the user supplies: a self-hosted bundler, or any other provider.
    Custom,
}

impl BundlerProvider {
    pub const ALL: [Self; 4] = [Self::Pimlico, Self::Alchemy, Self::Candide, Self::Custom];

    /// The name stored in `settings.toml`.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Pimlico => "pimlico",
            Self::Alchemy => "alchemy",
            Self::Candide => "candide",
            Self::Custom => "custom",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.key() == key)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Pimlico => "Pimlico",
            Self::Alchemy => "Alchemy",
            Self::Candide => "Candide",
            Self::Custom => "Custom URL",
        }
    }

    /// Whether the provider takes an API key at all, and whether it works without one.
    pub const fn key_need(self) -> KeyNeed {
        match self {
            Self::Pimlico => KeyNeed::Optional,
            Self::Alchemy | Self::Candide => KeyNeed::Required,
            Self::Custom => KeyNeed::None,
        }
    }
}

/// How a provider treats an API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyNeed {
    /// The endpoint is the URL; there is no separate key.
    None,
    Optional,
    Required,
}

/// One smart account's bundler settings. Each provider keeps its own key, so switching provider
/// never sends one company's key to another.
///
/// Stored in the wallet beside the account it belongs to (postcard, by position): a field added
/// here needs a legacy rung in the store's decoder, as `SafeDescriptor`'s have.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BundlerSettings {
    pub provider: BundlerProvider,
    pub pimlico_key: Option<String>,
    pub alchemy_key: Option<String>,
    pub candide_key: Option<String>,
    /// For [`BundlerProvider::Custom`]. May contain `{chain_id}`, replaced per chain.
    pub custom_url: Option<String>,
}

// Not derived: keys never reach a log. A custom URL can carry one too, so it is shown as
// present or absent.
impl fmt::Debug for BundlerSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let presence = |v: &Option<String>| if v.is_some() { "<set>" } else { "<none>" };
        f.debug_struct("BundlerSettings")
            .field("provider", &self.provider)
            .field("pimlico_key", &presence(&self.pimlico_key))
            .field("alchemy_key", &presence(&self.alchemy_key))
            .field("candide_key", &presence(&self.candide_key))
            .field("custom_url", &presence(&self.custom_url))
            .finish()
    }
}

impl BundlerSettings {
    /// The stored key of `provider`, if it has one.
    pub fn key_of(&self, provider: BundlerProvider) -> Option<&str> {
        match provider {
            BundlerProvider::Pimlico => self.pimlico_key.as_deref(),
            BundlerProvider::Alchemy => self.alchemy_key.as_deref(),
            BundlerProvider::Candide => self.candide_key.as_deref(),
            BundlerProvider::Custom => None,
        }
    }

    /// Drop anything that could not be used: blank or malformed keys, a malformed URL. What is
    /// left is safe to build a URL from. Applied on load and on save.
    pub fn sanitized(mut self) -> Self {
        let clean = |key: &mut Option<String>| {
            *key = key
                .take()
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty() && valid_api_key(k));
        };
        clean(&mut self.pimlico_key);
        clean(&mut self.alchemy_key);
        clean(&mut self.candide_key);
        self.custom_url = self
            .custom_url
            .take()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty() && valid_custom_url(u));
        self
    }

    /// The most private setting that needs neither an API key nor a server of one's own:
    /// Pimlico's public endpoint. Every key is dropped, since a key ties each operation to an
    /// account at the provider. A custom URL is kept as it is, along with the choice of it:
    /// it may well be self-hosted, which is more private still.
    pub fn without_keys(self) -> Self {
        let provider = match self.provider {
            BundlerProvider::Custom => BundlerProvider::Custom,
            _ => BundlerProvider::Pimlico,
        };
        Self {
            provider,
            pimlico_key: None,
            alchemy_key: None,
            candide_key: None,
            custom_url: self.custom_url,
        }
    }

    /// Why the chosen provider can't be used as configured, in words for the settings pane.
    /// `None` means [`Self::endpoint`] will produce a URL (for a chain the provider serves).
    pub fn problem(&self) -> Option<&'static str> {
        match self.provider {
            BundlerProvider::Pimlico => None,
            BundlerProvider::Alchemy if self.alchemy_key.is_none() => {
                Some("Alchemy needs an API key")
            }
            BundlerProvider::Candide if self.candide_key.is_none() => {
                Some("Candide needs an API key")
            }
            BundlerProvider::Custom if self.custom_url.is_none() => Some("Enter a bundler URL"),
            _ => None,
        }
    }

    /// The bundler URL for `chain_id`.
    ///
    /// The result usually contains the API key: it must never be logged or shown (see
    /// `net::redact_urls`).
    pub fn endpoint(&self, chain_id: u64) -> Result<url::Url, AaError> {
        if let Some(problem) = self.problem() {
            return Err(AaError::Unsupported(problem.to_string()));
        }
        let key = |provider| {
            self.key_of(provider)
                .filter(|k| valid_api_key(k))
                .ok_or_else(|| AaError::Unsupported("the bundler API key is not usable".into()))
        };
        let text = match self.provider {
            BundlerProvider::Pimlico => match self.pimlico_key.as_deref() {
                Some(_) => format!(
                    "https://api.pimlico.io/v2/{chain_id}/rpc?apikey={}",
                    key(BundlerProvider::Pimlico)?
                ),
                None => format!("https://public.pimlico.io/v2/{chain_id}/rpc"),
            },
            BundlerProvider::Alchemy => {
                let network = alchemy_network(chain_id).ok_or_else(|| {
                    AaError::Unsupported(format!(
                        "Kao has no Alchemy bundler endpoint for chain {chain_id}"
                    ))
                })?;
                format!(
                    "https://{network}.g.alchemy.com/v2/{}",
                    key(BundlerProvider::Alchemy)?
                )
            }
            BundlerProvider::Candide => format!(
                "https://api.candide.dev/api/v3/{chain_id}/{}",
                key(BundlerProvider::Candide)?
            ),
            BundlerProvider::Custom => {
                let template = self.custom_url.as_deref().unwrap_or_default();
                if !valid_custom_url(template) {
                    return Err(AaError::Unsupported("the bundler URL is not usable".into()));
                }
                template.replace(CHAIN_ID_PLACEHOLDER, &chain_id.to_string())
            }
        };
        url::Url::parse(&text)
            .map_err(|_| AaError::Unsupported("the bundler URL is not usable".into()))
    }
}

/// In a custom URL, replaced by the chain id, so one setting serves every chain.
pub const CHAIN_ID_PLACEHOLDER: &str = "{chain_id}";

/// Alchemy names its networks; these are the chains Kao's accounts were checked on.
fn alchemy_network(chain_id: u64) -> Option<&'static str> {
    match chain_id {
        1 => Some("eth-mainnet"),
        10 => Some("opt-mainnet"),
        8453 => Some("base-mainnet"),
        _ => None,
    }
}

/// Whether `key` can be placed in a provider's URL as it is. Keys are pasted, and go into a
/// path or a query string: anything outside this set could change which URL is requested.
pub fn valid_api_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `text` is a usable custom bundler URL: `https`, or plain `http` to this machine only
/// (a self-hosted bundler), since an operation and any key in the URL would otherwise cross the
/// network in the clear.
pub fn valid_custom_url(text: &str) -> bool {
    // Parsed with a stand-in chain id: braces are not valid in every URL position.
    let Ok(url) = url::Url::parse(&text.replace(CHAIN_ID_PLACEHOLDER, "1")) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    match url.scheme() {
        "https" => true,
        "http" => matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_keys_is_keyless_pimlico_unless_a_custom_url_was_chosen() {
        let keyed = BundlerSettings {
            provider: BundlerProvider::Alchemy,
            pimlico_key: Some("pim_abcdef0123456789".into()),
            alchemy_key: Some("alch_abcdef0123456789".into()),
            candide_key: Some("cand_abcdef0123456789".into()),
            custom_url: Some("http://127.0.0.1:4337".into()),
        };
        let private = keyed.clone().without_keys();
        assert_eq!(private.provider, BundlerProvider::Pimlico);
        assert_eq!(private.problem(), None, "usable as it is");
        assert!(private.pimlico_key.is_none() && private.alchemy_key.is_none());
        assert!(private.candide_key.is_none());

        let own = BundlerSettings {
            provider: BundlerProvider::Custom,
            ..keyed
        }
        .without_keys();
        assert_eq!(own.provider, BundlerProvider::Custom);
        assert_eq!(own.custom_url.as_deref(), Some("http://127.0.0.1:4337"));
        assert!(own.pimlico_key.is_none() && own.alchemy_key.is_none());
        assert_eq!(
            BundlerSettings::default().without_keys(),
            BundlerSettings::default()
        );
    }

    fn with(provider: BundlerProvider) -> BundlerSettings {
        BundlerSettings {
            provider,
            pimlico_key: Some("pim_KEY-1".into()),
            alchemy_key: Some("alch_KEY-2".into()),
            candide_key: Some("cand_KEY-3".into()),
            custom_url: Some("https://bundler.example/{chain_id}/rpc".into()),
        }
    }

    fn url(settings: &BundlerSettings, chain: u64) -> String {
        settings.endpoint(chain).unwrap().to_string()
    }

    #[test]
    fn pimlico_works_without_a_key_and_uses_one_when_given() {
        let keyless = BundlerSettings::default();
        assert_eq!(keyless.provider, BundlerProvider::Pimlico);
        assert_eq!(keyless.problem(), None);
        assert_eq!(url(&keyless, 1), "https://public.pimlico.io/v2/1/rpc");
        assert_eq!(url(&keyless, 8453), "https://public.pimlico.io/v2/8453/rpc");
        assert_eq!(
            url(&with(BundlerProvider::Pimlico), 10),
            "https://api.pimlico.io/v2/10/rpc?apikey=pim_KEY-1"
        );
    }

    #[test]
    fn alchemy_and_candide_need_their_key() {
        for provider in [BundlerProvider::Alchemy, BundlerProvider::Candide] {
            let keyless = BundlerSettings {
                provider,
                // Another provider's key is no substitute.
                pimlico_key: Some("pim".into()),
                ..BundlerSettings::default()
            };
            assert!(keyless.problem().is_some(), "{provider:?}");
            assert!(matches!(keyless.endpoint(1), Err(AaError::Unsupported(_))));
            assert_eq!(provider.key_need(), KeyNeed::Required);
        }
        assert_eq!(
            url(&with(BundlerProvider::Alchemy), 1),
            "https://eth-mainnet.g.alchemy.com/v2/alch_KEY-2"
        );
        assert_eq!(
            url(&with(BundlerProvider::Alchemy), 10),
            "https://opt-mainnet.g.alchemy.com/v2/alch_KEY-2"
        );
        assert_eq!(
            url(&with(BundlerProvider::Alchemy), 8453),
            "https://base-mainnet.g.alchemy.com/v2/alch_KEY-2"
        );
        assert_eq!(
            url(&with(BundlerProvider::Candide), 8453),
            "https://api.candide.dev/api/v3/8453/cand_KEY-3"
        );
        // A chain with no known Alchemy network name is refused, not guessed.
        assert!(with(BundlerProvider::Alchemy).endpoint(137).is_err());
    }

    #[test]
    fn a_custom_url_is_used_as_written_with_the_chain_filled_in() {
        assert_eq!(
            url(&with(BundlerProvider::Custom), 10),
            "https://bundler.example/10/rpc"
        );
        let fixed = BundlerSettings {
            provider: BundlerProvider::Custom,
            custom_url: Some("http://localhost:4337/rpc".into()),
            ..BundlerSettings::default()
        };
        assert_eq!(url(&fixed, 1), "http://localhost:4337/rpc");
        let missing = BundlerSettings {
            provider: BundlerProvider::Custom,
            ..BundlerSettings::default()
        };
        assert_eq!(missing.problem(), Some("Enter a bundler URL"));
        assert!(missing.endpoint(1).is_err());
    }

    #[test]
    fn only_encrypted_or_local_custom_urls_are_accepted() {
        for good in [
            "https://bundler.example/rpc",
            "https://bundler.example/{chain_id}/rpc?apikey=abc",
            "http://localhost:4337",
            "http://127.0.0.1:4337/rpc",
            "http://[::1]:4337/rpc",
        ] {
            assert!(valid_custom_url(good), "{good}");
        }
        for bad in [
            "",
            "bundler.example",
            "http://bundler.example/rpc",
            "http://192.168.1.5:4337",
            "ws://localhost:4337",
            "file:///etc/passwd",
            "https://",
        ] {
            assert!(!valid_custom_url(bad), "{bad}");
        }
    }

    /// A pasted key can't steer the request somewhere else.
    #[test]
    fn keys_that_could_change_the_url_are_refused() {
        for bad in [
            "",
            "two words",
            "abc/../../x",
            "abc?x=1",
            "abc#frag",
            "abc@evil.example",
            "abc&apikey=other",
            "ключ",
            "line\nbreak",
            &"a".repeat(129),
        ] {
            assert!(!valid_api_key(bad), "{bad:?}");
            let settings = BundlerSettings {
                provider: BundlerProvider::Candide,
                candide_key: Some(bad.to_string()),
                ..BundlerSettings::default()
            };
            assert!(settings.endpoint(1).is_err(), "{bad:?}");
        }
        assert!(valid_api_key("AbC-123_xyz"));
    }

    #[test]
    fn sanitizing_drops_what_cannot_be_used() {
        let dirty = BundlerSettings {
            provider: BundlerProvider::Alchemy,
            pimlico_key: Some("  pim_ok  ".into()),
            alchemy_key: Some("bad key".into()),
            candide_key: Some("   ".into()),
            custom_url: Some("http://not-local.example".into()),
        }
        .sanitized();
        assert_eq!(dirty.pimlico_key.as_deref(), Some("pim_ok"));
        assert_eq!(dirty.alchemy_key, None);
        assert_eq!(dirty.candide_key, None);
        assert_eq!(dirty.custom_url, None);
        // The choice survives; it is reported as needing a key instead.
        assert_eq!(dirty.provider, BundlerProvider::Alchemy);
        assert!(dirty.problem().is_some());
    }

    #[test]
    fn provider_names_round_trip_and_keys_stay_out_of_debug() {
        for provider in BundlerProvider::ALL {
            assert_eq!(BundlerProvider::from_key(provider.key()), Some(provider));
        }
        assert_eq!(BundlerProvider::from_key("stackup"), None);
        let debug = format!("{:?}", with(BundlerProvider::Pimlico));
        for secret in ["pim_KEY-1", "alch_KEY-2", "cand_KEY-3", "bundler.example"] {
            assert!(!debug.contains(secret), "{debug}");
        }
    }

    #[test]
    fn custom_url_replaces_every_chain_placeholder() {
        let repeated = BundlerSettings {
            provider: BundlerProvider::Custom,
            custom_url: Some("https://bundler.example/{chain_id}/rpc/{chain_id}".into()),
            ..BundlerSettings::default()
        };
        assert_eq!(url(&repeated, 10), "https://bundler.example/10/rpc/10");

        let fixed = BundlerSettings {
            provider: BundlerProvider::Custom,
            custom_url: Some("https://bundler.example/rpc".into()),
            ..BundlerSettings::default()
        };
        assert_eq!(url(&fixed, 1), "https://bundler.example/rpc");
        assert_eq!(url(&fixed, 8453), "https://bundler.example/rpc");

        let in_path = BundlerSettings {
            provider: BundlerProvider::Custom,
            custom_url: Some("https://bundler.example/rpc/{chain_id}".into()),
            ..BundlerSettings::default()
        };
        assert!(valid_custom_url("https://bundler.example/rpc/{chain_id}"));
        assert_eq!(url(&in_path, 10), "https://bundler.example/rpc/10");
    }

    #[test]
    fn endpoint_survives_large_and_zero_chain_ids() {
        let cases = [
            ("pimlico keyless", BundlerSettings::default()),
            ("candide with key", with(BundlerProvider::Candide)),
            ("custom with placeholder", with(BundlerProvider::Custom)),
        ];
        for (name, settings) in cases {
            for chain in [0u64, u64::MAX] {
                let endpoint = settings
                    .endpoint(chain)
                    .unwrap_or_else(|_| panic!("{name} has no endpoint for chain {chain}"));
                let text = endpoint.to_string();
                assert!(
                    url::Url::parse(&text).is_ok(),
                    "{name} made an unparseable URL for chain {chain}: {text}"
                );
                assert!(
                    text.contains(&chain.to_string()),
                    "{name} chain {chain} missing from {text}"
                );
            }
        }
    }

    #[test]
    fn provider_metadata_is_consistent() {
        use std::collections::HashSet;

        assert_eq!(
            BundlerProvider::ALL,
            [
                BundlerProvider::Pimlico,
                BundlerProvider::Alchemy,
                BundlerProvider::Candide,
                BundlerProvider::Custom,
            ]
        );
        let unique_variants: HashSet<_> = BundlerProvider::ALL.into_iter().collect();
        assert_eq!(unique_variants.len(), BundlerProvider::ALL.len());

        let mut labels = HashSet::new();
        for provider in BundlerProvider::ALL {
            assert_eq!(BundlerProvider::from_key(provider.key()), Some(provider));
            assert!(!provider.label().is_empty(), "{provider:?} has no label");
            assert!(
                labels.insert(provider.label()),
                "duplicate label {:?}",
                provider.label()
            );
        }
        assert_eq!(labels.len(), BundlerProvider::ALL.len());

        assert_eq!(BundlerProvider::Pimlico.key_need(), KeyNeed::Optional);
        assert_eq!(BundlerProvider::Alchemy.key_need(), KeyNeed::Required);
        assert_eq!(BundlerProvider::Candide.key_need(), KeyNeed::Required);
        assert_eq!(BundlerProvider::Custom.key_need(), KeyNeed::None);

        let dirty = BundlerSettings {
            provider: BundlerProvider::Custom,
            pimlico_key: Some("  pim_SECRET-1  ".into()),
            alchemy_key: Some("alch_SECRET-2".into()),
            candide_key: Some("cand_SECRET-3".into()),
            custom_url: Some(
                "  https://bundler.example/{chain_id}/rpc?apikey=custom_SECRET-4  ".into(),
            ),
        };
        let once = dirty.clone().sanitized();
        let twice = once.clone().sanitized();
        assert_eq!(once, twice);
        assert_eq!(once.pimlico_key.as_deref(), Some("pim_SECRET-1"));
        assert_eq!(once.alchemy_key.as_deref(), Some("alch_SECRET-2"));
        assert_eq!(once.candide_key.as_deref(), Some("cand_SECRET-3"));
        assert!(once.custom_url.is_some());

        let debug = format!("{once:?}");
        for secret in [
            "pim_SECRET-1",
            "alch_SECRET-2",
            "cand_SECRET-3",
            "custom_SECRET-4",
        ] {
            assert!(!debug.contains(secret), "{debug}");
        }
    }
}
