//! The Safe 1.4.1 deployments a bunker Safe is built from.
//!
//! Every address here was checked on 2026-12-10 against
//! `safe-global/safe-deployments` (`src/assets/v1.4.1/*.json`, the
//! `canonical` deployment, listed for chain ids 1, 10 and 8453) AND against
//! the live chains: `cast codehash` on Mainnet, Base and Optimism returns the
//! registry's `codeHash` for each, identical across the three.
//!
//! 1.4.1 rather than 1.5.0: it is the release the rest of Kao batches against
//! (`txbuilder::multisend`), its `CompatibilityFallbackHandler` validates
//! EIP-1271 behind it, and nothing bunker mode needs is new in 1.5.0. The L1
//! `Safe` singleton (not `SafeL2`) is used on every chain: `SafeL2` only adds
//! events for the Transaction Service's indexer, which a bunker Safe never
//! uses.

use alloy::primitives::{Address, B256, address, b256};

/// `Safe` 1.4.1 singleton (`canonical`). `VERSION()` = "1.4.1".
pub const SAFE_SINGLETON: Address = address!("0x41675C099F32341bf84BFc5382aF534df5C7461a");

/// `SafeProxyFactory` 1.4.1 (`canonical`).
pub const PROXY_FACTORY: Address = address!("0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67");

/// `CompatibilityFallbackHandler` 1.4.1 — answers `isValidSignature`, which
/// is how a message recorded by [`SIGN_MESSAGE_LIB`] is checked.
pub const FALLBACK_HANDLER: Address = address!("0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99");

/// `MultiSendCallOnly` 1.4.1 — the batch library for every operation that
/// has no delegatecall leg (all of them except an on-chain message
/// signature). Same address as `txbuilder::multisend::MULTISEND_CALL_ONLY_1_4_1`.
pub const MULTISEND_CALL_ONLY: Address = address!("0x9641d764fc13c8B624c04430C7356C1C7C8102e2");

/// `MultiSend` 1.4.1 — allows inner delegatecalls. Used only when a batch
/// carries a [`SIGN_MESSAGE_LIB`] leg, and every delegatecall leg in such a
/// batch must target `SIGN_MESSAGE_LIB` (enforced in [`super::rotate`]).
pub const MULTISEND: Address = address!("0x38869bf66a61cF6bDB996A6aE40D5853Fd43B526");

/// `SignMessageLib` 1.4.1 — `signMessage(bytes)`, delegatecalled, records a
/// message as signed in the Safe's own `signedMessages` mapping, so it stays
/// valid after the key that approved it is rotated away.
pub const SIGN_MESSAGE_LIB: Address = address!("0xd53cd0aB83D845Ac265BE939c57F53AD838012c9");

/// `keccak256(proxyCreationCode ‖ uint256(SAFE_SINGLETON))` — the CREATE2
/// init-code hash of a `SafeProxy` pointing at [`SAFE_SINGLETON`], deployed
/// by [`PROXY_FACTORY`]. `proxyCreationCode()` was read from the factory on
/// all three chains (keccak `0x1856e0ee…caf5f` everywhere). The deploy path
/// additionally `eth_call`s `createProxyWithNonce` and refuses unless the
/// factory itself returns the predicted address.
pub const PROXY_INIT_CODE_HASH: B256 =
    b256!("0x76733d705f71b79841c0ee960a0ca880f779cde7ef446c989e6d23efc0a4adfb");

/// Safe's owner-list sentinel: the `prevOwner` of the first owner. In a
/// 1-of-1 Safe, the only owner's predecessor.
pub const SENTINEL: Address = address!("0x0000000000000000000000000000000000000001");

/// The Safe version a bunker Safe is deployed at.
pub const SAFE_VERSION: &str = "1.4.1";

/// Every contract a bunker operation depends on having code — checked before
/// the first signature of a deploy or an operation, because a delegatecall to
/// an empty address silently "succeeds".
pub const REQUIRED_CODE: [Address; 6] = [
    SAFE_SINGLETON,
    PROXY_FACTORY,
    FALLBACK_HANDLER,
    MULTISEND_CALL_ONLY,
    MULTISEND,
    SIGN_MESSAGE_LIB,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multisend_call_only_matches_txbuilder() {
        assert_eq!(
            MULTISEND_CALL_ONLY,
            crate::txbuilder::multisend::MULTISEND_CALL_ONLY_1_4_1
        );
        assert_eq!(
            crate::txbuilder::multisend::multisend_call_only(SAFE_VERSION).unwrap(),
            MULTISEND_CALL_ONLY
        );
    }

    #[test]
    fn singleton_is_a_known_canonical_1_4_1() {
        assert_eq!(
            crate::safe::classify_implementation(SAFE_SINGLETON),
            Some("1.4.1")
        );
    }

    #[test]
    fn fallback_handler_validates_eip1271_behind_1_4_1() {
        assert!(crate::safe::validates_eip1271(
            FALLBACK_HANDLER,
            SAFE_VERSION
        ));
    }
}
