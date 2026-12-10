//! Wrapping an operation into a rotating bunker batch.
//!
//! A bunker operation is ONE Safe transaction — a delegatecall into a
//! MultiSend library — whose sub-calls are, in order:
//!
//! ```text
//!   user legs …                         (what the user asked for)
//!   Safe.swapOwner(0x1, K_n, K_n+1)     (hand the Safe to the next key)
//!   K_n+1 ← top-up ETH                  (omitted when the top-up is 0)
//! ```
//!
//! All or nothing: if any leg reverts, the rotation reverts with it (and the
//! Safe's nonce is untouched — the preflight in [`super::exec`] exists so
//! that is caught before `K_n` signs anything).
//!
//! Batches without a message leg go through `MultiSendCallOnly`. A message
//! leg is a delegatecall to `SignMessageLib`, which only full `MultiSend`
//! allows; [`wrap`] then switches library, and no other delegatecall target
//! is ever emitted.

use alloy::primitives::{Address, B256, Bytes, U256};
use alloy::sol;
use alloy::sol_types::SolCall;

use crate::safe::tx::{Operation, SafeTxInput};
use crate::txbuilder::multisend::{MULTISEND_SELECTOR, encode_multisend_calldata};

use super::contracts::{MULTISEND, MULTISEND_CALL_ONLY, SENTINEL, SIGN_MESSAGE_LIB};

sol! {
    function swapOwner(address prevOwner, address oldOwner, address newOwner) external;
    function signMessage(bytes _data) external;
    function multiSend(bytes transactions) external payable;
}

/// One thing the user asked a bunker Safe to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leg {
    /// A plain call from the Safe.
    Call {
        to: Address,
        value: U256,
        data: Bytes,
    },
    /// Record `digest` (an EIP-191 or EIP-712 hash a dapp will hand to
    /// `isValidSignature`) as signed by the Safe, on-chain, through
    /// `SignMessageLib`. Unlike an owner's off-chain EIP-1271 signature, the
    /// record survives the owner being rotated away.
    SignMessage { digest: B256 },
}

/// The key handover riding on an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rotation {
    /// `K_n` — the owner now; sends and approves this transaction.
    pub current: Address,
    /// `K_n+1` — the owner after; has never signed.
    pub next: Address,
    /// Wei sent from the Safe to `next` for the following operation's gas.
    pub topup: U256,
}

/// One packed MultiSend sub-transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Packed {
    operation: u8,
    to: Address,
    value: U256,
    data: Bytes,
}

/// `swapOwner(0x1, current, next)` — valid for the only owner of a 1-of-1.
pub fn swap_owner_calldata(current: Address, next: Address) -> Bytes {
    Bytes::from(
        swapOwnerCall {
            prevOwner: SENTINEL,
            oldOwner: current,
            newOwner: next,
        }
        .abi_encode(),
    )
}

/// `signMessage(digest)` — `SignMessageLib` hashes its `bytes` argument the
/// way `CompatibilityFallbackHandler.isValidSignature(bytes32 h, …)` hashes
/// `abi.encode(h)`, i.e. the 32 bytes of `digest`.
pub fn sign_message_calldata(digest: B256) -> Bytes {
    Bytes::from(
        signMessageCall {
            _data: Bytes::copy_from_slice(digest.as_slice()),
        }
        .abi_encode(),
    )
}

/// Safe's pre-validated signature for `owner` (`v = 1`): `r` = the owner,
/// `s` = 0. `checkSignatures` accepts it when `msg.sender == owner` — i.e.
/// when the owner itself sends `execTransaction`, which a bunker owner
/// always does. No signature over the SafeTx hash is ever produced.
pub fn prevalidated_signature(owner: Address) -> Bytes {
    let mut out = [0u8; 65];
    out[12..32].copy_from_slice(owner.as_slice());
    out[64] = 1;
    Bytes::copy_from_slice(&out)
}

fn packed_legs(safe: Address, legs: &[Leg], rot: &Rotation) -> Result<Vec<Packed>, String> {
    if rot.current == rot.next {
        return Err("bunker rotation must change the owner".into());
    }
    if rot.next == Address::ZERO || rot.next == SENTINEL || rot.next == safe {
        return Err("bunker rotation: invalid next owner".into());
    }
    let mut out = Vec::with_capacity(legs.len() + 2);
    for leg in legs {
        out.push(match leg {
            Leg::Call { to, value, data } => {
                // The Safe calling itself is how owners, threshold, modules,
                // guards and the fallback handler change. A bunker Safe's
                // only sanctioned self-call is the rotation below; anything
                // else could break the one-owner-one-use invariant.
                if *to == safe {
                    return Err(
                        "a bunker Safe can't call itself (owner/module/guard changes are refused)"
                            .into(),
                    );
                }
                Packed {
                    operation: Operation::Call as u8,
                    to: *to,
                    value: *value,
                    data: data.clone(),
                }
            }
            Leg::SignMessage { digest } => Packed {
                operation: Operation::DelegateCall as u8,
                to: SIGN_MESSAGE_LIB,
                value: U256::ZERO,
                data: sign_message_calldata(*digest),
            },
        });
    }
    out.push(Packed {
        operation: Operation::Call as u8,
        to: safe,
        value: U256::ZERO,
        data: swap_owner_calldata(rot.current, rot.next),
    });
    if !rot.topup.is_zero() {
        out.push(Packed {
            operation: Operation::Call as u8,
            to: rot.next,
            value: rot.topup,
            data: Bytes::new(),
        });
    }
    Ok(out)
}

fn encode_packed(calls: &[Packed]) -> Vec<u8> {
    let mut out = Vec::new();
    for c in calls {
        out.push(c.operation);
        out.extend_from_slice(c.to.as_slice());
        out.extend_from_slice(&c.value.to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(c.data.len()).to_be_bytes::<32>());
        out.extend_from_slice(&c.data);
    }
    out
}

/// The one Safe transaction input for `legs` plus `rot`, on `safe`.
pub fn wrap(safe: Address, legs: &[Leg], rot: &Rotation) -> Result<SafeTxInput, String> {
    let calls = packed_legs(safe, legs, rot)?;
    let library = if calls.iter().any(|c| c.operation != 0) {
        MULTISEND
    } else {
        MULTISEND_CALL_ONLY
    };
    Ok(SafeTxInput {
        to: library,
        value: U256::ZERO,
        data: encode_multisend_calldata(&encode_packed(&calls)),
        operation: Operation::DelegateCall,
    })
}

/// Read a bunker batch back — the inverse of [`wrap`], and stricter than it:
/// refuses anything [`wrap`] would not have produced for this `safe`. The
/// review renders from this (so what the user reads is derived from the
/// exact bytes), and execution re-checks it against what was asked.
pub fn unwrap(safe: Address, input: &SafeTxInput) -> Result<(Vec<Leg>, Rotation), String> {
    let bad = |why: &str| Err(format!("not a bunker batch: {why}"));
    if input.operation != Operation::DelegateCall {
        return bad("not a delegatecall");
    }
    if !input.value.is_zero() {
        return bad("outer value is not zero");
    }
    let full = match input.to {
        MULTISEND_CALL_ONLY => false,
        MULTISEND => true,
        _ => return bad("unknown library"),
    };
    let data = &input.data[..];
    if data.len() < 4 || data[..4] != MULTISEND_SELECTOR {
        return bad("not multiSend");
    }
    let blob = multiSendCall::abi_decode(data)
        .map_err(|e| format!("not a bunker batch: {e}"))?
        .transactions;
    let mut calls = Vec::new();
    let mut rest = &blob[..];
    while !rest.is_empty() {
        if rest.len() < 85 {
            return bad("truncated sub-transaction");
        }
        let operation = rest[0];
        let to = Address::from_slice(&rest[1..21]);
        let value = U256::from_be_slice(&rest[21..53]);
        let len = usize::try_from(U256::from_be_slice(&rest[53..85]))
            .map_err(|_| "not a bunker batch: length overflow".to_string())?;
        let end = 85usize
            .checked_add(len)
            .filter(|e| *e <= rest.len())
            .ok_or_else(|| "not a bunker batch: data overruns blob".to_string())?;
        calls.push(Packed {
            operation,
            to,
            value,
            data: Bytes::copy_from_slice(&rest[85..end]),
        });
        rest = &rest[end..];
    }

    // The rotation: `swapOwner` to self, optionally followed by a top-up.
    let topup_call = match calls.last() {
        Some(c) if c.to != safe && c.data.is_empty() && c.operation == 0 => calls.pop(),
        _ => None,
    };
    let Some(swap) = calls.pop() else {
        return bad("no rotation");
    };
    let Ok(sw) = swapOwnerCall::abi_decode(&swap.data) else {
        return bad("last call is not swapOwner");
    };
    if swap.to != safe || swap.operation != 0 || !swap.value.is_zero() || sw.prevOwner != SENTINEL {
        return bad("malformed swapOwner");
    }
    let topup = match &topup_call {
        Some(c) if c.to == sw.newOwner => c.value,
        Some(_) => return bad("top-up does not go to the next owner"),
        None => U256::ZERO,
    };
    let rot = Rotation {
        current: sw.oldOwner,
        next: sw.newOwner,
        topup,
    };

    let mut legs = Vec::with_capacity(calls.len());
    for c in calls {
        legs.push(match c.operation {
            0 => Leg::Call {
                to: c.to,
                value: c.value,
                data: c.data,
            },
            1 if full && c.to == SIGN_MESSAGE_LIB && c.value.is_zero() => {
                let Ok(m) = signMessageCall::abi_decode(&c.data) else {
                    return bad("malformed signMessage");
                };
                if m._data.len() != 32 {
                    return bad("signMessage payload is not a 32-byte digest");
                }
                Leg::SignMessage {
                    digest: B256::from_slice(&m._data),
                }
            }
            _ => return bad("unexpected delegatecall"),
        });
    }
    // Same validation as on the way in (no stray self-calls, sane rotation),
    // and the library must be the one `wrap` would have picked.
    let rewrapped = wrap(safe, &legs, &rot)?;
    if rewrapped.to != input.to || rewrapped.data != input.data {
        return bad("does not round-trip");
    }
    Ok((legs, rot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{address, b256};

    const SAFE: Address = address!("0x5287901D3F64D087165574F04AE3e963c89910C6");
    const K1: Address = address!("0xF93Fb82fF672A47bE57Be8751e21c8C7e2C611F4");
    const K2: Address = address!("0x1111111111111111111111111111111111111111");
    const BOB: Address = address!("0x2222222222222222222222222222222222222222");

    fn rot(topup: u64) -> Rotation {
        Rotation {
            current: K1,
            next: K2,
            topup: U256::from(topup),
        }
    }

    fn send(value: u64) -> Leg {
        Leg::Call {
            to: BOB,
            value: U256::from(value),
            data: Bytes::new(),
        }
    }

    #[test]
    fn selectors_match_cast() {
        // cast sig "swapOwner(address,address,address)" / "signMessage(bytes)"
        assert_eq!(swapOwnerCall::SELECTOR, [0xe3, 0x18, 0xb5, 0x2b]);
        assert_eq!(signMessageCall::SELECTOR, [0x85, 0xa5, 0xaf, 0xfe]);
        assert_eq!(multiSendCall::SELECTOR, MULTISEND_SELECTOR);
    }

    #[test]
    fn prevalidated_signature_layout() {
        let sig = prevalidated_signature(K1);
        assert_eq!(sig.len(), 65);
        assert!(sig[..12].iter().all(|b| *b == 0));
        assert_eq!(&sig[12..32], K1.as_slice());
        assert!(sig[32..64].iter().all(|b| *b == 0));
        assert_eq!(sig[64], 1);
    }

    #[test]
    fn plain_batch_uses_call_only_and_round_trips() {
        let legs = vec![send(5)];
        let input = wrap(SAFE, &legs, &rot(7)).unwrap();
        assert_eq!(input.to, MULTISEND_CALL_ONLY);
        assert_eq!(input.operation, Operation::DelegateCall);
        let (back, r) = unwrap(SAFE, &input).unwrap();
        assert_eq!(back, legs);
        assert_eq!(r, rot(7));
    }

    #[test]
    fn zero_topup_is_omitted_and_round_trips() {
        let input = wrap(SAFE, &[send(1)], &rot(0)).unwrap();
        let (_, r) = unwrap(SAFE, &input).unwrap();
        assert_eq!(r.topup, U256::ZERO);
        let with = wrap(SAFE, &[send(1)], &rot(1)).unwrap();
        assert!(with.data.len() > input.data.len());
    }

    #[test]
    fn rotation_only_batch_round_trips() {
        let input = wrap(SAFE, &[], &rot(3)).unwrap();
        let (legs, r) = unwrap(SAFE, &input).unwrap();
        assert!(legs.is_empty());
        assert_eq!(r, rot(3));
    }

    #[test]
    fn message_leg_switches_to_full_multisend() {
        let d = b256!("0x00000000000000000000000000000000000000000000000000000000deadbeef");
        let legs = vec![Leg::SignMessage { digest: d }];
        let input = wrap(SAFE, &legs, &rot(0)).unwrap();
        assert_eq!(input.to, MULTISEND);
        let (back, _) = unwrap(SAFE, &input).unwrap();
        assert_eq!(back, legs);
    }

    #[test]
    fn self_call_legs_are_refused() {
        let leg = Leg::Call {
            to: SAFE,
            value: U256::ZERO,
            data: swap_owner_calldata(K1, BOB),
        };
        assert!(wrap(SAFE, &[leg], &rot(0)).is_err());
    }

    #[test]
    fn degenerate_rotations_are_refused() {
        let same = Rotation {
            current: K1,
            next: K1,
            topup: U256::ZERO,
        };
        assert!(wrap(SAFE, &[], &same).is_err());
        for next in [Address::ZERO, SENTINEL, SAFE] {
            let r = Rotation {
                current: K1,
                next,
                topup: U256::ZERO,
            };
            assert!(wrap(SAFE, &[], &r).is_err());
        }
    }

    #[test]
    fn unwrap_refuses_foreign_batches() {
        // A Transaction Builder batch: no rotation.
        let mut input = wrap(SAFE, &[send(1)], &rot(0)).unwrap();
        let txb =
            crate::txbuilder::multisend::encode_multisend_calldata(&encode_packed(&[Packed {
                operation: 0,
                to: BOB,
                value: U256::from(1),
                data: Bytes::new(),
            }]));
        input.data = txb;
        assert!(unwrap(SAFE, &input).is_err());

        // Right bytes, wrong Safe: the swapOwner targets another address.
        let ours = wrap(SAFE, &[send(1)], &rot(0)).unwrap();
        assert!(unwrap(BOB, &ours).is_err());

        // A plain call is not a batch.
        let call = SafeTxInput {
            to: BOB,
            value: U256::ZERO,
            data: Bytes::new(),
            operation: Operation::Call,
        };
        assert!(unwrap(SAFE, &call).is_err());
    }

    #[test]
    fn unwrap_refuses_message_leg_under_call_only() {
        let d = B256::repeat_byte(9);
        let mut input = wrap(SAFE, &[Leg::SignMessage { digest: d }], &rot(0)).unwrap();
        input.to = MULTISEND_CALL_ONLY;
        assert!(unwrap(SAFE, &input).is_err());
    }

    #[test]
    fn unwrap_refuses_topup_to_someone_else() {
        let calls = vec![
            Packed {
                operation: 0,
                to: SAFE,
                value: U256::ZERO,
                data: swap_owner_calldata(K1, K2),
            },
            Packed {
                operation: 0,
                to: BOB,
                value: U256::from(9),
                data: Bytes::new(),
            },
        ];
        let input = SafeTxInput {
            to: MULTISEND_CALL_ONLY,
            value: U256::ZERO,
            data: encode_multisend_calldata(&encode_packed(&calls)),
            operation: Operation::DelegateCall,
        };
        assert!(unwrap(SAFE, &input).is_err());
    }
}
