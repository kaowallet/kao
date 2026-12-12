//! Bunker mode — a 1-of-1 Safe whose single owner key is used exactly once.
//!
//! The motivation is Justin Drake's "bunker mode" (Oct 2026): if ECDSA
//! breaks (AI-found cryptanalysis, or eventually a quantum computer), every
//! public key that has ever appeared on-chain is a liability. An Ethereum
//! address only commits to the *hash* of its public key; the key itself is
//! revealed the first time the address signs. So the defence is to keep
//! funds behind keys that have never signed, and to retire a key the moment
//! it has.
//!
//! A bunker Safe does that on every operation. Each one is a single Safe
//! transaction that batches, atomically:
//!
//! 1. the user's own legs (a send, a swap's presign, a message signature …);
//! 2. `swapOwner(0x1, K_n, K_n+1)` — the current owner hands the Safe to the
//!    next key of the chain, which has never signed anything;
//! 3. an ETH top-up to `K_n+1`, so it can pay gas for the next operation.
//!
//! The transaction is sent *by* `K_n` and approved through Safe's
//! pre-validated signature (`v = 1`, "`msg.sender` is the owner"), so the
//! outer transaction is the only ECDSA signature ever produced by `K_n` —
//! and by the time it is mined, `K_n` owns nothing.
//!
//! Keys come from a dedicated, sealed bunker seed (see [`keys`]); each bunker
//! Safe gets its own derivation branch (`slot`), never reused. Key 0 of a
//! branch is reserved, keys 1, 2, 3 … are the successive owners.
//!
//! Layout:
//! - [`contracts`] — the Safe 1.4.1 deployments bunker mode builds on,
//!   verified against safe-deployments and on-chain code on every chain.
//! - [`keys`] — hardened BIP-32 derivation from the bunker seed.
//! - [`deploy`] — `setup` initializer, deterministic `saltNonce`, CREATE2
//!   address prediction, `createProxyWithNonce` calldata.
//! - [`rotate`] — wrap legs + rotation into one MultiSend `SafeTxInput`, the
//!   pre-validated signature, and recognising the rotation legs for review.
//! - [`exec`] — prepare (read, preflight, pin), execute, confirm, reconcile.

// The engine lands ahead of its UI; until every flow is wired, some of it is
// only reached from tests.

pub mod contracts;
pub mod deploy;
#[cfg(test)]
mod e2e;
pub mod exec;
pub mod keys;
pub mod rotate;
pub mod setup;

use serde::{Deserialize, Serialize};

/// Where a bunker Safe is in its key chain. Persisted on the Safe's
/// [`crate::wallet::SafeDescriptor`].
///
/// `owner = keys::path(slot, index)`. `index` only ever grows: the operation
/// that retires `index` installs `index + 1`. A crash between broadcast and
/// persisting the new index is healed by [`exec::reconcile`], which walks the
/// chain forward from `index` until it finds the Safe's actual owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerState {
    /// This Safe's derivation branch, unique per bunker Safe for the life of
    /// the bunker seed (allocated from the seed record's counter, never
    /// reused — a reused branch would make a key that already signed for one
    /// Safe the fresh owner of another).
    pub slot: u32,
    /// The current owner's index within the branch (≥ 1; 0 is reserved).
    pub index: u32,
}

impl BunkerState {
    /// The first owner of a freshly deployed bunker Safe.
    pub const FIRST_OWNER_INDEX: u32 = 1;

    pub fn new(slot: u32) -> Self {
        Self {
            slot,
            index: Self::FIRST_OWNER_INDEX,
        }
    }

    /// The state after one rotation.
    pub fn next(self) -> Result<Self, String> {
        let index = self
            .index
            .checked_add(1)
            .filter(|i| *i < keys::HARDENED)
            .ok_or_else(|| "bunker key chain exhausted".to_string())?;
        Ok(Self { index, ..self })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_advances_index_only() {
        let s = BunkerState::new(4);
        assert_eq!(s.index, 1);
        assert_eq!(s.next().unwrap(), BunkerState { slot: 4, index: 2 });
    }

    #[test]
    fn next_refuses_past_hardened_range() {
        let s = BunkerState {
            slot: 0,
            index: keys::HARDENED - 1,
        };
        assert!(s.next().is_err());
        // The last step that still has a hardened index to land on.
        let s = BunkerState {
            slot: 0,
            index: keys::HARDENED - 2,
        };
        assert_eq!(s.next().unwrap().index, keys::HARDENED - 1);
        let s = BunkerState {
            slot: 0,
            index: u32::MAX,
        };
        assert!(s.next().is_err());
    }

    /// The first owner is never the setup key (index 0).
    #[test]
    fn a_new_state_starts_past_the_setup_key() {
        assert_eq!(BunkerState::FIRST_OWNER_INDEX, 1);
        assert_ne!(BunkerState::FIRST_OWNER_INDEX, setup::SETUP_INDEX);
        assert_eq!(BunkerState::new(9), BunkerState { slot: 9, index: 1 });
    }

    /// `BunkerState` is persisted (postcard, inside `SafeDescriptor`): two
    /// varints, slot then index. Reordering or widening the fields would
    /// re-read every stored bunker Safe at the wrong key.
    #[test]
    fn persisted_layout_is_slot_then_index() {
        let s = BunkerState {
            slot: 3,
            index: 300,
        };
        let bytes = postcard::to_stdvec(&s).unwrap();
        assert_eq!(bytes, [0x03, 0xac, 0x02]);
        assert_eq!(postcard::from_bytes::<BunkerState>(&bytes).unwrap(), s);
        let some = postcard::to_stdvec(&Some(s)).unwrap();
        assert_eq!(some, [0x01, 0x03, 0xac, 0x02]);
        assert_eq!(postcard::to_stdvec(&None::<BunkerState>).unwrap(), [0x00]);
    }
}
