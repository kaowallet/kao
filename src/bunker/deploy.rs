//! Deploying a bunker Safe: a `SafeProxy` (Safe 1.4.1) with one owner — the
//! branch's first key, which has never signed — and threshold 1.
//!
//! Everything here is deterministic in `(owner, slot)`: the initializer, the
//! `saltNonce` and therefore the CREATE2 address. That is what lets a bunker
//! seed be recovered without any other record: for each slot, derive key 1,
//! predict the address, and look for code there.
//!
//! Anyone may submit the deployment — the result is the same Safe with the
//! same owner whoever pays for it — so a front-run deploy is harmless.

use alloy::primitives::{Address, B256, Bytes, U256, keccak256};
use alloy::sol;
use alloy::sol_types::SolCall;

use super::contracts::{FALLBACK_HANDLER, PROXY_FACTORY, PROXY_INIT_CODE_HASH, SAFE_SINGLETON};

sol! {
    function setup(
        address[] _owners,
        uint256 _threshold,
        address to,
        bytes data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address paymentReceiver
    ) external;

    function createProxyWithNonce(address _singleton, bytes initializer, uint256 saltNonce)
        external returns (address proxy);
}

/// Domain tag for [`salt_nonce`], so a bunker Safe's address can't collide
/// with a Safe someone else deployed from the same owner.
const SALT_TAG: &[u8] = b"kao-bunker-v1";

/// `setup(...)` calldata: `[owner]`, threshold 1, no setup delegatecall, the
/// 1.4.1 `CompatibilityFallbackHandler`, no deployment payment.
pub fn initializer(owner: Address) -> Bytes {
    Bytes::from(
        setupCall {
            _owners: vec![owner],
            _threshold: U256::from(1),
            to: Address::ZERO,
            data: Bytes::new(),
            fallbackHandler: FALLBACK_HANDLER,
            paymentToken: Address::ZERO,
            payment: U256::ZERO,
            paymentReceiver: Address::ZERO,
        }
        .abi_encode(),
    )
}

/// `keccak256("kao-bunker-v1" ‖ be32(slot))` as the factory's `saltNonce`.
pub fn salt_nonce(slot: u32) -> U256 {
    let mut pre = SALT_TAG.to_vec();
    pre.extend_from_slice(&slot.to_be_bytes());
    U256::from_be_bytes(keccak256(pre).0)
}

/// The CREATE2 address [`PROXY_FACTORY`] will deploy the bunker Safe of
/// `(owner, slot)` at — `SafeProxyFactory.createProxyWithNonce` salts with
/// `keccak256(keccak256(initializer) ‖ saltNonce)`.
pub fn predict_address(owner: Address, slot: u32) -> Address {
    let mut pre = Vec::with_capacity(64);
    pre.extend_from_slice(keccak256(initializer(owner)).as_slice());
    pre.extend_from_slice(&salt_nonce(slot).to_be_bytes::<32>());
    let salt: B256 = keccak256(pre);
    PROXY_FACTORY.create2(salt, PROXY_INIT_CODE_HASH)
}

/// `(to, calldata)` of the deployment transaction.
pub fn deploy_call(owner: Address, slot: u32) -> (Address, Bytes) {
    (
        PROXY_FACTORY,
        Bytes::from(
            createProxyWithNonceCall {
                _singleton: SAFE_SINGLETON,
                initializer: initializer(owner),
                saltNonce: salt_nonce(slot),
            }
            .abi_encode(),
        ),
    )
}

/// Decode what `createProxyWithNonce` returned from an `eth_call`.
pub fn decode_deployed_address(ret: &[u8]) -> Result<Address, String> {
    createProxyWithNonceCall::abi_decode_returns(ret).map_err(|e| format!("decode proxy: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{address, b256};

    const OWNER: Address = address!("0xF93Fb82fF672A47bE57Be8751e21c8C7e2C611F4");

    #[test]
    fn salt_nonce_matches_cast() {
        // cast keccak 0x$(printf kao-bunker-v1 | xxd -p)00000007
        assert_eq!(
            B256::from(salt_nonce(7).to_be_bytes::<32>()),
            b256!("0x14ebf825283715c7c7c04d1f058d638c08dedfde91b3d3ca0abfda14c30d6433")
        );
    }

    #[test]
    fn initializer_selector_is_setup() {
        // cast sig "setup(address[],uint256,address,bytes,address,address,uint256,address)"
        assert_eq!(&initializer(OWNER)[..4], &[0xb6, 0x3e, 0x80, 0x0d]);
    }

    /// Two independent derivations agree: `cast compute-address --create2`
    /// over the factory's own `proxyCreationCode()`, and an `eth_call` of
    /// `createProxyWithNonce` against the live 1.4.1 factory on Base — both
    /// return this address for owner `m/44'/60'/7'/0'/1'` of the test phrase.
    #[test]
    fn predicted_address_matches_factory() {
        assert_eq!(
            predict_address(OWNER, 7),
            address!("0x5287901D3F64D087165574F04AE3e963c89910C6")
        );
    }

    #[test]
    fn deploy_call_targets_factory_with_create_proxy_with_nonce() {
        let (to, data) = deploy_call(OWNER, 7);
        assert_eq!(to, PROXY_FACTORY);
        // cast sig "createProxyWithNonce(address,bytes,uint256)"
        assert_eq!(&data[..4], &[0x16, 0x88, 0xf0, 0xb9]);
        let call = createProxyWithNonceCall::abi_decode(&data).unwrap();
        assert_eq!(call._singleton, SAFE_SINGLETON);
        assert_eq!(call.initializer, initializer(OWNER));
        assert_eq!(call.saltNonce, salt_nonce(7));
    }

    #[test]
    fn different_slots_give_different_safes() {
        assert_ne!(predict_address(OWNER, 1), predict_address(OWNER, 2));
    }

    /// Key 1 of branch 1 of the test phrase (`m/44'/60'/1'/0'/1'`, by cast).
    const OWNER_1: Address = address!("0x30d72615eB7d68436055b14b8b6De8f353a47d83");

    /// The initializer, byte for byte, as `cast calldata "setup(address[],
    /// uint256,address,bytes,address,address,uint256,address)" "[OWNER_1]" 1
    /// 0x0 0x <fallback handler> 0x0 0 0x0` encodes it. The CREATE2 salt is
    /// the hash of these bytes, so any other encoding is another address.
    #[test]
    fn initializer_matches_cast() {
        let want = alloy::hex::decode(concat!(
            "b63e800d",
            "0000000000000000000000000000000000000000000000000000000000000100",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000140",
            "000000000000000000000000fd0732dc9e303f09fcef3a7388ad10a83459ec99",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "00000000000000000000000030d72615eb7d68436055b14b8b6de8f353a47d83",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ))
        .unwrap();
        assert_eq!(&initializer(OWNER_1)[..], &want[..]);
    }

    /// One owner, threshold 1, nothing delegatecalled during setup, the
    /// 1.4.1 fallback handler, and nobody paid.
    #[test]
    fn initializer_sets_up_a_bare_one_of_one() {
        let s = setupCall::abi_decode(&initializer(OWNER)).unwrap();
        assert_eq!(s._owners, vec![OWNER]);
        assert_eq!(s._threshold, U256::from(1));
        assert_eq!(s.to, Address::ZERO, "no setup delegatecall");
        assert!(s.data.is_empty());
        assert_eq!(s.fallbackHandler, FALLBACK_HANDLER);
        assert_eq!(s.paymentToken, Address::ZERO);
        assert_eq!(s.payment, U256::ZERO);
        assert_eq!(s.paymentReceiver, Address::ZERO);
    }

    #[test]
    fn salt_nonce_is_tagged_and_differs_per_slot() {
        // cast keccak 0x$(printf kao-bunker-v1 | xxd -p)0000000{0,1}
        assert_eq!(
            B256::from(salt_nonce(0).to_be_bytes::<32>()),
            b256!("0xaaaea712a0530b35400b8fec51be586706404637d98110cb89af96a27f590404")
        );
        assert_eq!(
            B256::from(salt_nonce(1).to_be_bytes::<32>()),
            b256!("0xf907b5d23ada0a0fd82f73611e85d4a24f656e20cf81ef0c0feda425d8624c72")
        );
        // Not the bare slot number another tool would pick.
        assert_ne!(salt_nonce(0), U256::ZERO);
        assert_ne!(salt_nonce(1), U256::from(1));
        // The slot is big-endian and fixed-width: 1 and 256 don't collide.
        assert_ne!(salt_nonce(1), salt_nonce(256));
        assert_ne!(salt_nonce(1), salt_nonce(1 << 24));
    }

    /// A second, independent vector: `cast create2 --deployer <factory>
    /// --salt keccak(keccak(initializer) ‖ saltNonce) --init-code-hash
    /// <PROXY_INIT_CODE_HASH>` for `(OWNER_1, slot 1)`.
    #[test]
    fn predicted_address_matches_cast_create2() {
        assert_eq!(
            predict_address(OWNER_1, 1),
            address!("0x69a8AD6B35e17decB280D45689Ebb99C835E20AB")
        );
    }

    /// The address commits to the owner: nobody can pre-deploy a Safe with
    /// another owner where a bunker Safe is going to be.
    #[test]
    fn predicted_address_commits_to_the_owner() {
        assert_ne!(predict_address(OWNER, 7), predict_address(OWNER_1, 7));
    }

    #[test]
    fn deployed_address_decodes_and_garbage_does_not() {
        let safe = address!("0x5287901D3F64D087165574F04AE3e963c89910C6");
        let ret = createProxyWithNonceCall::abi_encode_returns(&safe);
        assert_eq!(decode_deployed_address(&ret).unwrap(), safe);
        assert!(decode_deployed_address(&[]).is_err());
        assert!(decode_deployed_address(&ret[..31]).is_err());
    }
}
