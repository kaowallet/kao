//! ZeroDev's `WebAuthnValidator` 0.0.3: the ERC-7579 validator module that lets a P-256 security
//! key own an account.
//!
//! The module is account-agnostic. It keeps one public key per account that installed it and, on
//! `validateUserOp`, checks a WebAuthn assertion over the operation hash against that key. It was
//! written for Kernel, and a mainnet-fork run showed it validating for a Nexus account as well,
//! so both [`super::kernel`] and [`super::nexus`] install it and share everything here: the
//! install data, the client data a key signs, and the signature layout.
//!
//! It stores exactly **one** key per account, and a FIDO2 credential can't be exported. A lost
//! or broken key is a lost account unless a second validator was installed while the key still
//! worked.

use alloy::primitives::{Address, B256, Bytes, U256, address, keccak256, uint};
use alloy::sol;
use alloy::sol_types::SolValue;

use super::AaError;
use super::webauthn::{Assertion, TYPE_LOCATION, client_data_json};

sol! {
    struct WebAuthnValidatorData {
        uint256 pubKeyX;
        uint256 pubKeyY;
    }
}

/// ZeroDev `WebAuthnValidator` 0.0.3, the same address on every chain. The two earlier versions
/// are marked unpatched by ZeroDev and must never be used for a new account.
pub const WEBAUTHN_VALIDATOR: Address = address!("0x7ab16Ff354AcB328452F1D445b3Ddee9a91e9e69");

/// The WebAuthn relying-party id Kao creates credentials under. A credential is bound to it for
/// life: a key will only sign for the id it was created with, so this can never change without
/// orphaning every existing account's credential.
pub const RP_ID: &str = "kaowallet.com";

/// Where Kao says a signing request comes from, in the client data a key signs. The validator
/// doesn't check it; it only has to be the same shape in real and placeholder signatures.
pub const ORIGIN: &str = "https://kaowallet.com";

/// Whether `chain_id` has the P-256 precompile (RIP-7212 / EIP-7951, address `0x100`).
///
/// A signature tells the validator which verifier to call. The precompile is far cheaper; the
/// fallback is Daimo's Solidity verifier. Only chains where the precompile was seen returning a
/// correct result are listed. Elsewhere the fallback is used, which is only right if that
/// verifier is deployed there, so an unlisted chain needs checking before an account is offered.
pub fn has_p256_precompile(chain_id: u64) -> bool {
    matches!(chain_id, 1 | 10 | 8453)
}

/// A FIDO2 credential's public half: what an account is created from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnKey {
    /// P-256 public key coordinates.
    pub x: U256,
    pub y: U256,
    /// The credential id the key returned at creation. Needed again to ask the key to sign.
    /// Its hash is part of the account's initialization, and so of its address.
    pub credential_id: Bytes,
}

impl WebAuthnKey {
    /// Refuses a zero coordinate, which the validator rejects at install: an account on such a
    /// key could be given an address but never deployed.
    pub fn validate(&self) -> Result<(), AaError> {
        if self.x.is_zero() || self.y.is_zero() {
            return Err(AaError::Unsupported(
                "security key returned an invalid public key".into(),
            ));
        }
        Ok(())
    }

    /// The validator's `onInstall` data: `abi.encode(WebAuthnValidatorData, bytes32 idHash)`.
    pub fn install_data(&self) -> Bytes {
        (
            WebAuthnValidatorData {
                pubKeyX: self.x,
                pubKeyY: self.y,
            },
            keccak256(&self.credential_id),
        )
            .abi_encode_params()
            .into()
    }
}

/// The `clientDataJSON` to have the key sign for an operation hash.
pub fn client_data(user_op_hash: B256) -> Result<String, AaError> {
    client_data_json(user_op_hash, ORIGIN)
}

/// An operation's `signature` from the key's assertion over [`client_data`].
///
/// The assertion is checked first against `user_op_hash`, so a response the validator would
/// reject fails here with its reason.
pub fn signature(
    assertion: &Assertion,
    user_op_hash: B256,
    chain_id: u64,
) -> Result<Bytes, AaError> {
    assertion.check(user_op_hash)?;
    Ok(encode_signature(assertion, has_p256_precompile(chain_id)))
}

/// A placeholder with the size and shape of a real signature, for gas estimation. It fails
/// validation, as an estimate expects, with `r` and `s` valid scalars so the verifier is not
/// handed something it could reject before doing its work.
pub fn dummy_signature(chain_id: u64) -> Bytes {
    let assertion = Assertion {
        // rpIdHash, flags UP|UV, signCount: the 37 bytes a hardware key returns.
        authenticator_data: [&[0x11u8; 32][..], &[0x05, 0, 0, 0, 1]].concat().into(),
        client_data_json: client_data_json(B256::repeat_byte(0x11), ORIGIN)
            .expect("ORIGIN is plain ASCII"),
        r: uint!(0x635bc6d0f68ff895cae8a288ecf7542a6a9cd555df784b73e1e2ea7e9104b1db_U256),
        s: uint!(0x15e9015d280cb19527881c625fee43fd3a405d5b0d199a8c8e6589a7381209e4_U256),
    };
    encode_signature(&assertion, has_p256_precompile(chain_id))
}

/// `abi.encode(authenticatorData, clientDataJSON, responseTypeLocation, r, s, usePrecompiled)`,
/// the layout the validator decodes.
fn encode_signature(assertion: &Assertion, use_precompile: bool) -> Bytes {
    (
        assertion.authenticator_data.clone(),
        assertion.client_data_json.clone(),
        U256::from(TYPE_LOCATION),
        assertion.r,
        assertion.s,
        use_precompile,
    )
        .abi_encode_params()
        .into()
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use alloy::primitives::{b256, bytes};

    /// The openssl-generated key and made-up credential id of the mainnet-fork runs.
    pub(in crate::aa) fn fork_key() -> WebAuthnKey {
        WebAuthnKey {
            x: uint!(0x1a95ef719e7507b81bc314e69a400069e66af53c7e5f9088ad044848317926b0_U256),
            y: uint!(0xd45de53b172da38834ac9c8e0b60e5762559e552142549f237f4baea6c855908_U256),
            credential_id: bytes!(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            ),
        }
    }

    #[test]
    fn install_data_is_the_key_and_the_credential_id_hash() {
        let key = fork_key();
        let data = key.install_data();
        assert_eq!(data.len(), 96);
        assert_eq!(data[..32], key.x.to_be_bytes::<32>());
        assert_eq!(data[32..64], key.y.to_be_bytes::<32>());
        // `cast keccak` of the credential id.
        assert_eq!(
            data[64..],
            b256!("0x8ae1aa597fa146ebd3aa2ceddf360668dea5e526567e92b0321816a4e895bd2d")[..]
        );
    }

    #[test]
    fn origin_is_the_relying_party_over_https() {
        assert_eq!(ORIGIN, format!("https://{RP_ID}"));
    }

    #[test]
    fn precompile_is_claimed_only_where_it_was_checked() {
        for chain in [1, 10, 8453] {
            assert!(has_p256_precompile(chain));
        }
        for chain in [0, 100, 137, 42161, 11155111] {
            assert!(!has_p256_precompile(chain));
        }
    }
}
