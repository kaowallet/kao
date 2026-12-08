//! The `EntryPoint` singleton: its deployments, and the calls a wallet reads from it.
//!
//! The functions here only encode calldata and decode results. Sending the `eth_call` is the
//! caller's job, so it can go through whichever verified read path the chain has.

use alloy::primitives::aliases::U192;
use alloy::primitives::{Address, Bytes, U256, address};
use alloy::sol;
use alloy::sol_types::{SolCall, SolError};

use super::AaError;

sol! {
    interface IEntryPoint {
        function getNonce(address sender, uint192 key) external view returns (uint256 nonce);
        function getSenderAddress(bytes initCode) external;
        function balanceOf(address account) external view returns (uint256);

        error SenderAddressResult(address sender);
    }
}

/// An `EntryPoint` release. Each is a separate singleton at its own address (the same on every
/// chain), and an account is bound to one: its `validateUserOp` only accepts calls from the
/// `EntryPoint` it was built for.
///
/// v0.6 is not supported: it has a different operation layout and no new account should use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryPoint {
    V07,
    /// No account Kao supports uses v0.8; it is kept with the address and hash vector checked
    /// against mainnet, so a later account doesn't have to recall them.
    V08,
    V09,
}

impl EntryPoint {
    pub const ALL: [Self; 3] = [Self::V07, Self::V08, Self::V09];

    /// The canonical deployment. Checked against mainnet: each address has code, and returned
    /// the hashes pinned in the `userop` tests from its own `getUserOpHash`.
    pub const fn address(self) -> Address {
        match self {
            Self::V07 => address!("0x0000000071727De22E5E9d8BAf0edAc6f37da032"),
            Self::V08 => address!("0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108"),
            Self::V09 => address!("0x433709009B8330FDa32311DF1C2AFA402eD8D009"),
        }
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "only the tests walk every version or look one up by address"
        )
    )]
    pub fn from_address(address: Address) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.address() == address)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::V07 => "EntryPoint v0.7",
            Self::V08 => "EntryPoint v0.8",
            Self::V09 => "EntryPoint v0.9",
        }
    }
}

/// Calldata for `getNonce(sender, key)`.
///
/// A 4337 nonce is two-dimensional: a 192-bit `key` chosen by the wallet and a 64-bit sequence
/// the `EntryPoint` counts per `(sender, key)`. Key 0 gives the ordinary one-after-another
/// behaviour; other keys are independent lanes that can be in flight at the same time.
pub fn get_nonce_call(sender: Address, key: U192) -> Bytes {
    IEntryPoint::getNonceCall { sender, key }
        .abi_encode()
        .into()
}

/// The full nonce (`key << 64 | sequence`) from `getNonce` return data, ready for
/// [`UserOp::nonce`](super::UserOp::nonce).
pub fn decode_nonce(ret: &[u8]) -> Result<U256, AaError> {
    IEntryPoint::getNonceCall::abi_decode_returns(ret)
        .map_err(|e| AaError::Decode(format!("getNonce returned unexpected data: {e}")))
}

/// Calldata for `getSenderAddress(initCode)`, which answers through a revert: see
/// [`decode_sender_address`].
pub fn get_sender_address_call(init_code: Bytes) -> Bytes {
    IEntryPoint::getSenderAddressCall {
        initCode: init_code,
    }
    .abi_encode()
    .into()
}

/// The address `initCode` would deploy to, from the *revert data* of `getSenderAddress`.
///
/// The `EntryPoint` runs the factory and always reverts with `SenderAddressResult(address)`, so
/// asking never deploys anything. This is how an account gets an address it can receive funds
/// at before it exists on-chain. A zero address means the factory call itself failed.
pub fn decode_sender_address(revert_data: &[u8]) -> Result<Address, AaError> {
    let sender = IEntryPoint::SenderAddressResult::abi_decode_validate(revert_data)
        .map_err(|e| AaError::Decode(format!("getSenderAddress did not return an address: {e}")))?
        .sender;
    if sender.is_zero() {
        return Err(AaError::Decode(
            "the account factory failed to produce an address".into(),
        ));
    }
    Ok(sender)
}

/// Whether `getSenderAddress` answered with the zero address: the `EntryPoint` ran the factory
/// and the factory call failed, so no account can be created from that `initCode` (a validator
/// that refuses its install data, a factory that isn't the one the account was built for).
pub fn factory_refused(revert_data: &[u8]) -> bool {
    IEntryPoint::SenderAddressResult::abi_decode_validate(revert_data)
        .is_ok_and(|r| r.sender.is_zero())
}

/// Calldata for `balanceOf(account)`: the account's deposit held by the `EntryPoint`, which gas
/// is charged against before the account's own balance.
pub fn deposit_call(account: Address) -> Bytes {
    IEntryPoint::balanceOfCall { account }.abi_encode().into()
}

pub fn decode_deposit(ret: &[u8]) -> Result<U256, AaError> {
    IEntryPoint::balanceOfCall::abi_decode_returns(ret)
        .map_err(|e| AaError::Decode(format!("balanceOf returned unexpected data: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::hex;

    #[test]
    fn addresses_round_trip_and_are_distinct() {
        for e in EntryPoint::ALL {
            assert_eq!(EntryPoint::from_address(e.address()), Some(e));
        }
        assert_eq!(EntryPoint::from_address(Address::ZERO), None);
    }

    /// Selectors as `cast sig` prints them.
    #[test]
    fn selectors_match_the_deployed_interface() {
        let sender = Address::repeat_byte(0x22);
        assert_eq!(get_nonce_call(sender, U192::from(7))[..4], hex!("35567e1a"));
        assert_eq!(get_sender_address_call(Bytes::new())[..4], hex!("9b249f69"));
        assert_eq!(deposit_call(sender)[..4], hex!("70a08231"));
    }

    #[test]
    fn nonce_call_encodes_sender_and_key() {
        let call = get_nonce_call(Address::repeat_byte(0x22), U192::from(7));
        assert_eq!(call.len(), 4 + 64);
        assert_eq!(call[4 + 12..4 + 32], [0x22; 20]);
        assert_eq!(call[4 + 63], 7);
    }

    /// `getNonce(0x22…22, 7)` on mainnet v0.7 for an account that never sent: key 7, sequence 0.
    #[test]
    fn nonce_decodes_key_and_sequence() {
        let ret: U256 = U256::from(7u8) << 64;
        assert_eq!(decode_nonce(&ret.to_be_bytes::<32>()).unwrap(), ret);
        assert_eq!(ret.to_string(), "129127208515966861312");
        assert!(matches!(decode_nonce(&[1, 2, 3]), Err(AaError::Decode(_))));
    }

    /// Revert data mainnet's v0.7 `EntryPoint` gave for the v0.7 `SimpleAccountFactory`
    /// (`0x91E6…8985`) with `createAccount(0x55…55, 42)`; the factory's own `getAddress` agrees.
    #[test]
    fn sender_address_decodes_real_revert_data() {
        let revert =
            hex!("6ca7b8060000000000000000000000008ea14c23d76a9f626f104a3b8884d627bf2b3501");
        assert_eq!(
            decode_sender_address(&revert).unwrap(),
            address!("0x8Ea14C23d76A9F626F104a3b8884d627bf2B3501")
        );
    }

    #[test]
    fn sender_address_refuses_other_reverts_and_a_failed_factory() {
        // Empty revert data: what an EntryPoint gives for an empty initCode.
        assert!(matches!(
            decode_sender_address(&[]),
            Err(AaError::Decode(_))
        ));
        // `Error(string)` selector, not `SenderAddressResult`.
        let other =
            hex!("08c379a00000000000000000000000000000000000000000000000000000000000000020");
        assert!(matches!(
            decode_sender_address(&other),
            Err(AaError::Decode(_))
        ));
        let zero = hex!("6ca7b8060000000000000000000000000000000000000000000000000000000000000000");
        assert!(matches!(
            decode_sender_address(&zero),
            Err(AaError::Decode(_))
        ));
    }

    #[test]
    fn deposit_decodes() {
        let ret = U256::from(123_456u64).to_be_bytes::<32>();
        assert_eq!(decode_deposit(&ret).unwrap(), U256::from(123_456u64));
        assert!(matches!(decode_deposit(&[]), Err(AaError::Decode(_))));
    }
}
