//! Bunker key derivation — hardened BIP-32 from the dedicated bunker seed.
//!
//! Path: `m/44'/60'/{slot}'/0'/{index}'`, every component hardened.
//!
//! Hardened all the way down on purpose. With a non-hardened step, the
//! child private key plus the parent's extended *public* key yields the
//! parent private key — and bunker mode assumes child private keys WILL be
//! recovered by an attacker once they have signed (that is the threat). A
//! fully hardened chain keeps one broken key from saying anything about its
//! siblings or parents. The `0'` change level also keeps these paths apart
//! from every standard Ethereum path (`…/0/N`, Ledger Live's `…/N'/0/0`), so
//! the bunker seed imported into another wallet never collides with them.
//!
//! The path is plain BIP-32, so any BIP-32 tool can recover the keys from the
//! bunker phrase alone (e.g. `cast wallet address --mnemonic …
//! --mnemonic-derivation-path "m/44'/60'/3'/0'/12'"`).

use alloy::primitives::Address;
use alloy::signers::local::coins_bip39::English;
use alloy::signers::local::{MnemonicBuilder, MnemonicKey, PrivateKeySigner};
use secrecy::{ExposeSecret, SecretString};

/// BIP-32 hardened-index bit.
pub const HARDENED: u32 = 0x8000_0000;

/// The human-readable path of bunker key `(slot, index)`.
pub fn path(slot: u32, index: u32) -> String {
    format!("m/44'/60'/{slot}'/0'/{index}'")
}

/// The bunker seed, opened to `m/44'/60'`, from which every bunker key is a
/// few cheap HMAC steps away (the PBKDF2 stretch of the phrase is paid once,
/// in [`BunkerRoot::from_phrase`]).
#[derive(Clone)]
pub struct BunkerRoot {
    coin: MnemonicKey,
}

impl std::fmt::Debug for BunkerRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BunkerRoot(..)")
    }
}

impl BunkerRoot {
    /// Open the seed. Expensive (BIP-39 PBKDF2, 2048 rounds): run it off the
    /// UI thread and keep the result.
    pub fn from_phrase(phrase: &SecretString) -> Result<Self, String> {
        // `build_parent_key` derives every component but the last, so a
        // three-component path yields the key at `m/44'/60'`.
        let coin = MnemonicBuilder::<English>::default()
            .phrase(phrase.expose_secret())
            .derivation_path("m/44'/60'/0'")
            .map_err(|e| format!("bunker seed: {e}"))?
            .build_parent_key()
            .map_err(|e| format!("bunker seed: {e}"))?;
        Ok(Self { coin })
    }

    /// The private key of bunker key `(slot, index)`.
    pub fn signer(&self, slot: u32, index: u32) -> Result<PrivateKeySigner, String> {
        if slot >= HARDENED || index >= HARDENED {
            return Err(format!(
                "bunker path component out of range: {slot}/{index}"
            ));
        }
        let key = self
            .coin
            .child(slot | HARDENED)
            .and_then(|k| k.child(HARDENED))
            .and_then(|k| k.child(index | HARDENED))
            .map_err(|e| format!("bunker derive {}: {e}", path(slot, index)))?;
        Ok(key.signer())
    }

    /// The address of bunker key `(slot, index)` — safe to show and store:
    /// an address only commits to the hash of the key.
    pub fn address(&self, slot: u32, index: u32) -> Result<Address, String> {
        self.signer(slot, index).map(|s| s.address())
    }
}

/// A fresh random 24-word phrase for a new bunker seed.
pub fn generate_phrase() -> Result<SecretString, String> {
    crate::wallet::generate_pp_mnemonic().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::address;

    const PHRASE: &str = "test test test test test test test test test test test junk";

    fn root() -> BunkerRoot {
        BunkerRoot::from_phrase(&SecretString::from(PHRASE)).unwrap()
    }

    /// Pinned with `cast wallet address --mnemonic "test … junk"
    /// --mnemonic-derivation-path <path>` (foundry), not with this crate.
    #[test]
    fn derivation_matches_cast() {
        let r = root();
        for (slot, index, want) in [
            (0, 0, address!("0x5d2d1735e986a9e0fCBc75DE222d55D3D3B4D272")),
            (0, 1, address!("0x9d07203Eceb69228840Ba958aB495668c2F6Cee7")),
            (7, 3, address!("0x41Ba2F28f2227B37D52637EA53E7776423a13836")),
            (7, 1, address!("0xF93Fb82fF672A47bE57Be8751e21c8C7e2C611F4")),
        ] {
            assert_eq!(
                r.address(slot, index).unwrap(),
                want,
                "{}",
                path(slot, index)
            );
        }
    }

    #[test]
    fn child_steps_equal_full_path_derivation() {
        let r = root();
        let direct = MnemonicBuilder::<English>::default()
            .phrase(PHRASE)
            .derivation_path(path(5, 9))
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(r.address(5, 9).unwrap(), direct.address());
    }

    #[test]
    fn slots_and_indices_are_distinct_keys() {
        let r = root();
        let a = r.address(1, 1).unwrap();
        assert_ne!(a, r.address(1, 2).unwrap());
        assert_ne!(a, r.address(2, 1).unwrap());
    }

    #[test]
    fn out_of_range_components_are_refused() {
        let r = root();
        assert!(r.signer(HARDENED, 1).is_err());
        assert!(r.signer(1, HARDENED).is_err());
    }

    #[test]
    fn generated_phrase_is_24_words_and_opens() {
        let p = generate_phrase().unwrap();
        assert_eq!(p.expose_secret().split_whitespace().count(), 24);
        BunkerRoot::from_phrase(&p).unwrap();
    }
}
