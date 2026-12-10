//! ERC-7579 execution: the one `execute` ABI every modular account shares.
//!
//! ERC-4337 leaves how an account runs a call to each implementation. ERC-7579 fixes it:
//! `execute(bytes32 mode, bytes executionCalldata)`, where the mode's first byte says whether the
//! payload is one call or a batch. Kernel v3 and Nexus both implement it, so a [`UserOp`]'s
//! `call_data` for either is built, and read back for review, by this module alone.
//!
//! [`UserOp`]: super::UserOp

use alloy::primitives::{Address, B256, Bytes, U256};
use alloy::sol;
use alloy::sol_types::{SolCall, SolValue};

use super::AaError;

sol! {
    struct Execution {
        address target;
        uint256 value;
        bytes callData;
    }

    function execute(bytes32 mode, bytes executionCalldata) external payable;
}

/// Mode byte 0, the call type: one call, packed as `target ‖ value ‖ callData`.
const CALLTYPE_SINGLE: u8 = 0x00;
/// Mode byte 0, the call type: `abi.encode(Execution[])`.
const CALLTYPE_BATCH: u8 = 0x01;
/// `target (20) ‖ value (32)`: the shortest single-call payload, a plain transfer.
const SINGLE_HEAD: usize = 52;

/// One call an account makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub to: Address,
    pub value: U256,
    pub data: Bytes,
}

/// The mode word for a call type with everything else default: revert on failure (exec type
/// `0x00`), no mode selector, no payload.
fn mode(call_type: u8) -> B256 {
    let mut mode = [0u8; 32];
    mode[0] = call_type;
    B256::new(mode)
}

/// `execute` calldata running `calls` in order, all or nothing.
///
/// One call uses the single mode, which is cheaper and is what a plain send should look like
/// on-chain; more use the batch mode. An empty list is refused: it would be an operation that
/// pays gas to do nothing.
pub fn encode_execute(calls: &[Call]) -> Result<Bytes, AaError> {
    let (mode, payload) = match calls {
        [] => {
            return Err(AaError::Unsupported(
                "an operation needs at least one call".into(),
            ));
        }
        [call] => (
            mode(CALLTYPE_SINGLE),
            [
                call.to.as_slice(),
                &call.value.to_be_bytes::<32>(),
                &call.data,
            ]
            .concat(),
        ),
        many => (
            mode(CALLTYPE_BATCH),
            many.iter()
                .map(|c| Execution {
                    target: c.to,
                    value: c.value,
                    callData: c.data.clone(),
                })
                .collect::<Vec<_>>()
                .abi_encode(),
        ),
    };
    Ok(executeCall {
        mode,
        executionCalldata: payload.into(),
    }
    .abi_encode()
    .into())
}

/// The calls an `execute` calldata makes: the inverse of [`encode_execute`].
///
/// A review must be built from this, over the exact bytes about to be signed, never from the
/// list those bytes were encoded from.
///
/// Only the two modes [`encode_execute`] produces are accepted. Anything else is refused rather
/// than approximated, because the other modes change what the calls *mean*: a delegatecall
/// (`0xff`) runs foreign code as the account, and try-mode (exec type `0x01`) lets calls fail
/// without reverting the rest.
pub fn decode_execute(call_data: &[u8]) -> Result<Vec<Call>, AaError> {
    let call = executeCall::abi_decode_validate(call_data)
        .map_err(|e| AaError::Decode(format!("not an ERC-7579 execute call: {e}")))?;
    let payload = &call.executionCalldata;
    if call.mode == mode(CALLTYPE_SINGLE) {
        if payload.len() < SINGLE_HEAD {
            return Err(AaError::Decode(
                "single execution is shorter than a target and a value".into(),
            ));
        }
        Ok(vec![Call {
            to: Address::from_slice(&payload[..20]),
            value: U256::from_be_slice(&payload[20..SINGLE_HEAD]),
            data: Bytes::copy_from_slice(&payload[SINGLE_HEAD..]),
        }])
    } else if call.mode == mode(CALLTYPE_BATCH) {
        let batch = <Vec<Execution>>::abi_decode_validate(payload)
            .map_err(|e| AaError::Decode(format!("malformed execution batch: {e}")))?;
        if batch.is_empty() {
            return Err(AaError::Decode("execution batch is empty".into()));
        }
        Ok(batch
            .into_iter()
            .map(|e| Call {
                to: e.target,
                value: e.value,
                data: e.callData,
            })
            .collect())
    } else {
        Err(AaError::Unsupported(format!(
            "execution mode {} is not supported",
            call.mode
        )))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use alloy::primitives::{address, bytes, hex};

    pub(in crate::aa) fn transfer() -> Call {
        Call {
            to: address!("0x00000000000000000000000000000000000Ca0fE"),
            value: U256::from(1_234_567u64),
            data: Bytes::new(),
        }
    }

    fn batch() -> Vec<Call> {
        vec![
            Call {
                to: address!("0x00000000000000000000000000000000000Ca0fE"),
                value: U256::from(11u8),
                data: Bytes::new(),
            },
            Call {
                to: address!("0x000000000000000000000000000000000000B0b0"),
                value: U256::from(22u8),
                data: bytes!("deadbeef"),
            },
        ]
    }

    /// The calldata of the first operation run on a mainnet fork (`cast calldata`), which a
    /// Kernel v3.3 account executed: the recipient received exactly 1234567 wei.
    #[test]
    fn single_call_matches_what_a_kernel_account_executed() {
        let encoded = encode_execute(&[transfer()]).unwrap();
        assert_eq!(
            encoded,
            Bytes::from(hex!(
                "e9ae5c53"
                "0000000000000000000000000000000000000000000000000000000000000000"
                "0000000000000000000000000000000000000000000000000000000000000040"
                "0000000000000000000000000000000000000000000000000000000000000034"
                "00000000000000000000000000000000000ca0fe"
                "000000000000000000000000000000000000000000000000000000000012d687"
                "000000000000000000000000"
            ))
        );
    }

    /// Likewise for the second fork operation: both recipients were paid (11 and 22 wei).
    #[test]
    fn batch_matches_what_a_kernel_account_executed() {
        let encoded = encode_execute(&batch()).unwrap();
        assert_eq!(
            encoded,
            Bytes::from(hex!(
                "e9ae5c53"
                "0100000000000000000000000000000000000000000000000000000000000000"
                "0000000000000000000000000000000000000000000000000000000000000040"
                "00000000000000000000000000000000000000000000000000000000000001a0"
                "0000000000000000000000000000000000000000000000000000000000000020"
                "0000000000000000000000000000000000000000000000000000000000000002"
                "0000000000000000000000000000000000000000000000000000000000000040"
                "00000000000000000000000000000000000000000000000000000000000000c0"
                "00000000000000000000000000000000000000000000000000000000000ca0fe"
                "000000000000000000000000000000000000000000000000000000000000000b"
                "0000000000000000000000000000000000000000000000000000000000000060"
                "0000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000000000000000b0b0"
                "0000000000000000000000000000000000000000000000000000000000000016"
                "0000000000000000000000000000000000000000000000000000000000000060"
                "0000000000000000000000000000000000000000000000000000000000000004"
                "deadbeef00000000000000000000000000000000000000000000000000000000"
            ))
        );
    }

    #[test]
    fn decode_inverts_encode() {
        let with_data = Call {
            data: bytes!(
                "a9059cbb0000000000000000000000000000000000000000000000000000000000000001"
            ),
            ..transfer()
        };
        for calls in [vec![transfer()], vec![with_data], batch()] {
            let encoded = encode_execute(&calls).unwrap();
            assert_eq!(decode_execute(&encoded).unwrap(), calls);
        }
    }

    #[test]
    fn an_empty_operation_is_refused_both_ways() {
        assert!(matches!(encode_execute(&[]), Err(AaError::Unsupported(_))));
        let empty_batch = executeCall {
            mode: mode(CALLTYPE_BATCH),
            executionCalldata: Vec::<Execution>::new().abi_encode().into(),
        }
        .abi_encode();
        assert!(matches!(
            decode_execute(&empty_batch),
            Err(AaError::Decode(_))
        ));
    }

    #[test]
    fn modes_that_change_the_meaning_are_refused() {
        let payload: Bytes = [transfer().to.as_slice(), &[0u8; 32]].concat().into();
        let with_mode = |edit: fn(&mut [u8; 32])| {
            let mut m = [0u8; 32];
            edit(&mut m);
            executeCall {
                mode: B256::new(m),
                executionCalldata: payload.clone(),
            }
            .abi_encode()
        };
        // Sanity: the untouched mode decodes.
        assert!(decode_execute(&with_mode(|_| {})).is_ok());
        let refused: [fn(&mut [u8; 32]); 5] = [
            |m| m[0] = 0xff,  // delegatecall
            |m| m[0] = 0xfe,  // staticcall
            |m| m[1] = 0x01,  // try: failures don't revert
            |m| m[6] = 0x01,  // a mode selector
            |m| m[31] = 0x01, // a mode payload
        ];
        for (i, edit) in refused.into_iter().enumerate() {
            assert!(
                matches!(
                    decode_execute(&with_mode(edit)),
                    Err(AaError::Unsupported(_))
                ),
                "mode edit {i}"
            );
        }
    }

    #[test]
    fn malformed_calldata_is_refused() {
        // Another selector with otherwise valid arguments.
        let mut other = encode_execute(&[transfer()]).unwrap().to_vec();
        other[..4].copy_from_slice(&hex!("b61d27f6"));
        assert!(matches!(decode_execute(&other), Err(AaError::Decode(_))));
        assert!(matches!(decode_execute(&[]), Err(AaError::Decode(_))));

        // A single execution cut inside the value word.
        let short = executeCall {
            mode: mode(CALLTYPE_SINGLE),
            executionCalldata: Bytes::from(vec![0u8; SINGLE_HEAD - 1]),
        }
        .abi_encode();
        assert!(matches!(decode_execute(&short), Err(AaError::Decode(_))));

        // A batch payload that isn't an `Execution[]`.
        let junk = executeCall {
            mode: mode(CALLTYPE_BATCH),
            executionCalldata: bytes!("deadbeef"),
        }
        .abi_encode();
        assert!(matches!(decode_execute(&junk), Err(AaError::Decode(_))));
    }
}
