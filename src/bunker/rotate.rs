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

    // ── Byte layout ─────────────────────────────────────────────────────

    fn call(to: Address, value: u64, data: &[u8]) -> Packed {
        Packed {
            operation: 0,
            to,
            value: U256::from(value),
            data: Bytes::copy_from_slice(data),
        }
    }

    fn swap() -> Packed {
        call(SAFE, 0, &swap_owner_calldata(K1, K2))
    }

    /// A batch of exactly these sub-transactions, through `library`.
    fn raw(library: Address, calls: &[Packed]) -> SafeTxInput {
        SafeTxInput {
            to: library,
            value: U256::ZERO,
            data: encode_multisend_calldata(&encode_packed(calls)),
            operation: Operation::DelegateCall,
        }
    }

    fn word(tail: &[u8]) -> Vec<u8> {
        let mut w = vec![0u8; 32 - tail.len()];
        w.extend_from_slice(tail);
        w
    }

    /// MultiSend's packed format, written out by hand: `operation (1) ‖ to
    /// (20) ‖ value (32) ‖ length (32) ‖ data`, sub-transactions back to back.
    #[test]
    fn packed_encoding_is_multisends_layout() {
        let data = [0xde, 0xad, 0xbe, 0xef, 0x01];
        let mut want = vec![0u8];
        want.extend_from_slice(BOB.as_slice());
        want.extend_from_slice(&word(&[0x01, 0x02]));
        want.extend_from_slice(&word(&[5]));
        want.extend_from_slice(&data);
        want.push(1);
        want.extend_from_slice(SIGN_MESSAGE_LIB.as_slice());
        want.extend_from_slice(&word(&[]));
        want.extend_from_slice(&word(&[]));
        let got = encode_packed(&[
            call(BOB, 0x0102, &data),
            Packed {
                operation: 1,
                to: SIGN_MESSAGE_LIB,
                value: U256::ZERO,
                data: Bytes::new(),
            },
        ]);
        assert_eq!(got, want);
    }

    #[test]
    fn swap_owner_calldata_is_selector_sentinel_old_new() {
        let mut want = vec![0xe3, 0x18, 0xb5, 0x2b];
        want.extend_from_slice(&word(&[1]));
        want.extend_from_slice(&word(K1.as_slice()));
        want.extend_from_slice(&word(K2.as_slice()));
        assert_eq!(&swap_owner_calldata(K1, K2)[..], &want[..]);
    }

    /// `signMessage(bytes)` with the 32 bytes of the digest — what
    /// `CompatibilityFallbackHandler.isValidSignature(bytes32, bytes)`
    /// re-derives as `abi.encode(digest)`.
    #[test]
    fn sign_message_calldata_carries_the_digest_as_32_bytes() {
        let d = B256::repeat_byte(0x42);
        let mut want = vec![0x85, 0xa5, 0xaf, 0xfe];
        want.extend_from_slice(&word(&[0x20]));
        want.extend_from_slice(&word(&[0x20]));
        want.extend_from_slice(d.as_slice());
        assert_eq!(&sign_message_calldata(d)[..], &want[..]);
    }

    /// The whole `execTransaction` a bunker key sends: the batch, no refund
    /// terms, and the 65-byte pre-validated signature naming the sender.
    #[test]
    fn exec_transaction_carries_the_batch_and_the_prevalidated_signature() {
        let input = wrap(SAFE, &[send(5)], &rot(7)).unwrap();
        let tx = crate::safe::tx::build_safe_tx_with_nonce(input.clone(), 9);
        let data = crate::safe::tx::encode_exec_transaction(&tx, prevalidated_signature(K1));
        let call = crate::safe::execTransactionCall::abi_decode(&data).unwrap();
        assert_eq!(call.to, input.to);
        assert_eq!(call.value, U256::ZERO);
        assert_eq!(call.data, input.data);
        assert_eq!(call.operation, Operation::DelegateCall as u8);
        // No refund: with `safeTxGas == 0 && gasPrice == 0` a failing batch
        // reverts the whole transaction (GS013) instead of burning the nonce
        // — which is what lets the preflight catch it.
        assert_eq!(call.safeTxGas, U256::ZERO);
        assert_eq!(call.baseGas, U256::ZERO);
        assert_eq!(call.gasPrice, U256::ZERO);
        assert_eq!(call.gasToken, Address::ZERO);
        assert_eq!(call.refundReceiver, Address::ZERO);
        assert_eq!(call.signatures, prevalidated_signature(K1));
    }

    // ── wrap ────────────────────────────────────────────────────────────

    #[test]
    fn legs_keep_their_order_and_the_rotation_comes_last() {
        let d = B256::repeat_byte(7);
        let legs = vec![
            send(1),
            Leg::SignMessage { digest: d },
            Leg::Call {
                to: BOB,
                value: U256::ZERO,
                data: Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
            },
        ];
        let calls = packed_legs(SAFE, &legs, &rot(3)).unwrap();
        assert_eq!(calls.len(), 5);
        assert_eq!(calls[0], call(BOB, 1, &[]));
        assert_eq!(calls[1].operation, 1);
        assert_eq!(calls[1].to, SIGN_MESSAGE_LIB);
        assert_eq!(calls[2], call(BOB, 0, &[0xaa, 0xbb, 0xcc, 0xdd]));
        assert_eq!(calls[3], swap());
        assert_eq!(calls[4], call(K2, 3, &[]));

        let input = wrap(SAFE, &legs, &rot(3)).unwrap();
        assert_eq!(input.to, MULTISEND);
        assert_eq!(input.value, U256::ZERO);
        let (back, r) = unwrap(SAFE, &input).unwrap();
        assert_eq!(back, legs);
        assert_eq!(r, rot(3));
    }

    /// The only delegatecall `wrap` can emit targets `SignMessageLib`; a
    /// user call is a plain call whatever it is aimed at.
    #[test]
    fn user_calls_are_never_delegatecalls() {
        for to in [SIGN_MESSAGE_LIB, MULTISEND, MULTISEND_CALL_ONLY, K1, K2] {
            let leg = Leg::Call {
                to,
                value: U256::ZERO,
                data: sign_message_calldata(B256::repeat_byte(1)),
            };
            let calls = packed_legs(SAFE, std::slice::from_ref(&leg), &rot(0)).unwrap();
            assert_eq!(calls[0].operation, 0, "{to}");
            let input = wrap(SAFE, std::slice::from_ref(&leg), &rot(0)).unwrap();
            assert_eq!(input.to, MULTISEND_CALL_ONLY, "{to}");
            assert_eq!(unwrap(SAFE, &input).unwrap().0, vec![leg]);
        }
    }

    /// A user's plain ETH send to the next key is not mistaken for the
    /// top-up, with or without one.
    #[test]
    fn a_send_to_the_next_key_is_not_the_topup() {
        let to_next = Leg::Call {
            to: K2,
            value: U256::from(5),
            data: Bytes::new(),
        };
        for topup in [0, 9] {
            let input = wrap(SAFE, std::slice::from_ref(&to_next), &rot(topup)).unwrap();
            let (legs, r) = unwrap(SAFE, &input).unwrap();
            assert_eq!(legs, vec![to_next.clone()], "topup {topup}");
            assert_eq!(r, rot(topup));
        }
    }

    #[test]
    fn self_calls_are_refused_wherever_they_sit_and_whatever_they_carry() {
        for data in [
            Bytes::new(),
            swap_owner_calldata(K1, BOB),
            Bytes::from_static(&[0x61, 0x0b, 0x59, 0x25]), // enableModule
        ] {
            let evil = Leg::Call {
                to: SAFE,
                value: U256::from(1),
                data,
            };
            assert!(wrap(SAFE, std::slice::from_ref(&evil), &rot(0)).is_err());
            assert!(wrap(SAFE, &[send(1), evil.clone(), send(2)], &rot(4)).is_err());
        }
    }

    /// Deterministic pseudo-random batches survive `wrap` → `unwrap`
    /// unchanged, and never through the wrong library.
    #[test]
    fn random_batches_round_trip() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200 {
            let mut legs = Vec::new();
            for _ in 0..(next() % 5) {
                if next() % 4 == 0 {
                    legs.push(Leg::SignMessage {
                        digest: B256::from(U256::from(next())),
                    });
                } else {
                    let len = (next() % 70) as usize;
                    let data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                    // Never the Safe itself (refused), otherwise anything.
                    let mut to = Address::from_word(B256::from(U256::from(next())));
                    if to == SAFE {
                        to = BOB;
                    }
                    legs.push(Leg::Call {
                        to,
                        value: U256::from(next() % 3),
                        data: Bytes::from(data),
                    });
                }
            }
            let r = rot(next() % 3);
            let input = wrap(SAFE, &legs, &r).unwrap();
            let has_message = legs.iter().any(|l| matches!(l, Leg::SignMessage { .. }));
            assert_eq!(input.to == MULTISEND, has_message);
            assert_eq!(unwrap(SAFE, &input).unwrap(), (legs, r));
        }
    }

    // ── unwrap: everything `wrap` would not have produced ───────────────

    #[test]
    fn unwrap_refuses_the_wrong_outer_shape() {
        let good = wrap(SAFE, &[send(1)], &rot(2)).unwrap();
        assert!(unwrap(SAFE, &good).is_ok());

        let mut valued = good.clone();
        valued.value = U256::from(1);
        assert!(unwrap(SAFE, &valued).is_err(), "outer value");

        let mut called = good.clone();
        called.operation = Operation::Call;
        assert!(unwrap(SAFE, &called).is_err(), "a call to the library");

        let mut elsewhere = good.clone();
        elsewhere.to = SIGN_MESSAGE_LIB;
        assert!(unwrap(SAFE, &elsewhere).is_err(), "unknown library");

        // A batch that needs no delegatecall must not go through the library
        // that allows them.
        let mut full = good.clone();
        full.to = MULTISEND;
        assert!(unwrap(SAFE, &full).is_err(), "full MultiSend without need");

        let mut short = good.clone();
        short.data = Bytes::copy_from_slice(&good.data[..3]);
        assert!(unwrap(SAFE, &short).is_err(), "no selector");

        let mut other = good.data.to_vec();
        other[0] ^= 0xff;
        let mut wrong_fn = good.clone();
        wrong_fn.data = Bytes::from(other);
        assert!(unwrap(SAFE, &wrong_fn).is_err(), "not multiSend");

        let mut empty = good.clone();
        empty.data = encode_multisend_calldata(&[]);
        assert!(unwrap(SAFE, &empty).is_err(), "no sub-transactions");
    }

    /// Bytes that decode to the same batch but aren't the canonical encoding
    /// are refused: what is reviewed must be byte-for-byte what `wrap` makes.
    #[test]
    fn unwrap_refuses_non_canonical_encodings() {
        let good = wrap(SAFE, &[send(1)], &rot(2)).unwrap();
        let mut padded = good.data.to_vec();
        padded.extend_from_slice(&[0u8; 32]);
        let mut input = good.clone();
        input.data = Bytes::from(padded);
        assert!(unwrap(SAFE, &input).is_err(), "trailing bytes");

        // A zero-value top-up `wrap` would have omitted.
        let zero_topup = raw(MULTISEND_CALL_ONLY, &[swap(), call(K2, 0, &[])]);
        assert!(unwrap(SAFE, &zero_topup).is_err(), "explicit zero top-up");
    }

    #[test]
    fn unwrap_refuses_malformed_blobs() {
        let blob = encode_packed(&[call(BOB, 1, &[1, 2, 3]), swap()]);
        // Cut inside the first header, and inside the last call's data.
        for cut in [40, 84, blob.len() - 1] {
            let input = SafeTxInput {
                to: MULTISEND_CALL_ONLY,
                value: U256::ZERO,
                data: encode_multisend_calldata(&blob[..cut]),
                operation: Operation::DelegateCall,
            };
            assert!(unwrap(SAFE, &input).is_err(), "cut at {cut}");
        }
        // A length field that overruns the blob — up to one that overflows.
        for len in [U256::from(4), U256::from(u64::MAX), U256::MAX] {
            let mut bad = vec![0u8];
            bad.extend_from_slice(BOB.as_slice());
            bad.extend_from_slice(&[0u8; 32]);
            bad.extend_from_slice(&len.to_be_bytes::<32>());
            bad.extend_from_slice(&[1, 2, 3]);
            let input = SafeTxInput {
                to: MULTISEND_CALL_ONLY,
                value: U256::ZERO,
                data: encode_multisend_calldata(&bad),
                operation: Operation::DelegateCall,
            };
            assert!(unwrap(SAFE, &input).is_err(), "length {len}");
        }
    }

    #[test]
    fn unwrap_refuses_a_malformed_rotation() {
        let with = |f: &dyn Fn(&mut Packed)| {
            let mut s = swap();
            f(&mut s);
            raw(MULTISEND_CALL_ONLY, &[call(BOB, 1, &[]), s])
        };
        assert!(unwrap(SAFE, &with(&|_| {})).is_ok());
        assert!(
            unwrap(SAFE, &with(&|s| s.value = U256::from(1))).is_err(),
            "swapOwner with value"
        );
        assert!(
            unwrap(SAFE, &with(&|s| s.to = BOB)).is_err(),
            "swapOwner on another contract"
        );
        // prevOwner must be the sentinel: anything else isn't a 1-of-1 swap.
        let other_prev = swapOwnerCall {
            prevOwner: BOB,
            oldOwner: K1,
            newOwner: K2,
        }
        .abi_encode();
        assert!(
            unwrap(SAFE, &with(&|s| s.data = Bytes::from(other_prev.clone()))).is_err(),
            "prevOwner"
        );
        // swapOwner as a delegatecall (under the library that allows one).
        let mut delegated = swap();
        delegated.operation = 1;
        assert!(unwrap(SAFE, &raw(MULTISEND, &[delegated])).is_err());
        // Degenerate handovers are refused on the way out as on the way in.
        for next in [K1, Address::ZERO, SENTINEL, SAFE] {
            let s = call(SAFE, 0, &swap_owner_calldata(K1, next));
            assert!(
                unwrap(SAFE, &raw(MULTISEND_CALL_ONLY, &[s])).is_err(),
                "next owner {next}"
            );
        }
    }

    #[test]
    fn unwrap_refuses_a_rotation_that_is_not_last_or_not_alone() {
        // A call after the handover: the last call isn't `swapOwner`.
        let after = raw(MULTISEND_CALL_ONLY, &[swap(), call(BOB, 0, &[0xaa; 4])]);
        assert!(unwrap(SAFE, &after).is_err(), "call after the rotation");
        // Two value transfers after it: only one can be the top-up.
        let two = raw(
            MULTISEND_CALL_ONLY,
            &[swap(), call(BOB, 1, &[]), call(K2, 1, &[])],
        );
        assert!(unwrap(SAFE, &two).is_err(), "two trailing transfers");
        // Two handovers: the first is a self-call leg, which is refused —
        // one transaction rotates exactly once.
        let k3 = address!("0x3333333333333333333333333333333333333333");
        let twice = raw(
            MULTISEND_CALL_ONLY,
            &[swap(), call(SAFE, 0, &swap_owner_calldata(K2, k3))],
        );
        assert!(unwrap(SAFE, &twice).is_err(), "two rotations");
        // A self-call smuggled in as raw bytes ahead of a valid rotation.
        let smuggled = raw(
            MULTISEND_CALL_ONLY,
            &[call(SAFE, 0, &[0x61, 0x0b, 0x59, 0x25]), swap()],
        );
        assert!(unwrap(SAFE, &smuggled).is_err(), "self-call leg");
    }

    #[test]
    fn unwrap_refuses_every_delegatecall_but_a_clean_sign_message() {
        let msg = |f: &dyn Fn(&mut Packed)| {
            let mut m = Packed {
                operation: 1,
                to: SIGN_MESSAGE_LIB,
                value: U256::ZERO,
                data: sign_message_calldata(B256::repeat_byte(3)),
            };
            f(&mut m);
            raw(MULTISEND, &[m, swap()])
        };
        assert!(unwrap(SAFE, &msg(&|_| {})).is_ok());
        assert!(
            unwrap(SAFE, &msg(&|m| m.to = BOB)).is_err(),
            "delegatecall to an arbitrary contract"
        );
        assert!(
            unwrap(SAFE, &msg(&|m| m.value = U256::from(1))).is_err(),
            "delegatecall with value"
        );
        assert!(
            unwrap(SAFE, &msg(&|m| m.operation = 2)).is_err(),
            "unknown operation"
        );
        assert!(
            unwrap(
                SAFE,
                &msg(&|m| m.data = Bytes::from_static(&[0x85, 0xa5, 0xaf, 0xfe]))
            )
            .is_err(),
            "truncated signMessage"
        );
        // `signMessage` of something that isn't a 32-byte digest.
        for len in [0usize, 31, 33, 64] {
            let data = signMessageCall {
                _data: Bytes::from(vec![7u8; len]),
            }
            .abi_encode();
            assert!(
                unwrap(SAFE, &msg(&|m| m.data = Bytes::from(data.clone()))).is_err(),
                "{len}-byte payload"
            );
        }
        // Another function of the library's address.
        assert!(
            unwrap(SAFE, &msg(&|m| m.data = swap_owner_calldata(K1, K2))).is_err(),
            "not signMessage"
        );
    }
}
