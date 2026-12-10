//! Who owns an account: the one key whose signatures its validator module accepts.
//!
//! Both account implementations ([`super::kernel`], [`super::nexus`]) install exactly one
//! validator at deployment and select it by nonce. Which validator, what it is installed with
//! and what a signature looks like depend only on the owner, so they live here and the
//! implementations stay owner-agnostic:
//! - [`Owner::SecurityKey`]: a FIDO2 credential (P-256), ZeroDev's `WebAuthnValidator`
//!   ([`super::zerodev`]). Not post-quantum.
//! - [`Owner::PostQuantum`]: an ML-DSA-44 or ETHFALCON key ([`super::pq`]), through Kao's
//!   validator for its verifier. That validator doesn't exist yet, so such an owner can only be
//!   built with an explicit validator address, which nothing outside tests has.

use alloy::primitives::{Address, Bytes};

use super::AaError;
use super::pq::{PqPublicKey, Verifier};
use super::zerodev::{self, WebAuthnKey};

/// Verification gas added to the bundler's estimate for a security key. The estimate runs with
/// a placeholder signature, which the validator rejects at its first check (the challenge in
/// the client data) before it verifies a P-256 signature; a real signature goes on to do that
/// work. Unused verification gas is refunded, so erring high costs nothing.
const SECURITY_KEY_VERIFICATION_MARGIN: u128 = 40_000;

/// A post-quantum key and the validator that checks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqOwner {
    key: PqPublicKey,
    validator: Address,
}

impl PqOwner {
    /// `key` under the validator at `validator`. Kao's own validators come from
    /// [`Verifier::validator`] through [`Owner::post_quantum`]; this is for an explicit address.
    pub fn new(key: PqPublicKey, validator: Address) -> Self {
        Self { key, validator }
    }

    pub fn key(&self) -> &PqPublicKey {
        &self.key
    }

    pub fn verifier(&self) -> Verifier {
        self.key.verifier()
    }
}

/// The key that owns an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    SecurityKey(WebAuthnKey),
    PostQuantum(PqOwner),
}

impl From<WebAuthnKey> for Owner {
    fn from(key: WebAuthnKey) -> Self {
        Self::SecurityKey(key)
    }
}

impl From<PqOwner> for Owner {
    fn from(owner: PqOwner) -> Self {
        Self::PostQuantum(owner)
    }
}

impl Owner {
    /// `key` under Kao's validator for its verifier. Refused while that validator isn't
    /// deployed: an account's address depends on its validator's, so without one there is no
    /// address that could ever be opened.
    pub fn post_quantum(key: PqPublicKey) -> Result<Self, AaError> {
        let verifier = key.verifier();
        let validator = verifier.validator().ok_or_else(|| {
            AaError::Unsupported(format!(
                "Kao's {} validator is not deployed yet, so no {} account can be created",
                verifier.label(),
                verifier.label()
            ))
        })?;
        Ok(Self::PostQuantum(PqOwner::new(key, validator)))
    }

    /// Refuses an owner the validator would reject at install: an account on it could be given
    /// an address but never deployed.
    pub fn validate(&self) -> Result<(), AaError> {
        match self {
            Self::SecurityKey(key) => key.validate(),
            Self::PostQuantum(owner) if owner.validator.is_zero() => Err(AaError::Unsupported(
                "a post-quantum owner needs a validator".into(),
            )),
            Self::PostQuantum(_) => Ok(()),
        }
    }

    /// The validator module the account installs for this owner and selects by nonce.
    pub fn validator(&self) -> Address {
        match self {
            Self::SecurityKey(_) => zerodev::WEBAUTHN_VALIDATOR,
            Self::PostQuantum(owner) => owner.validator,
        }
    }

    /// The validator's `onInstall` data. Part of the account's initialization, and so of its
    /// address.
    pub fn install_data(&self) -> Bytes {
        match self {
            Self::SecurityKey(key) => key.install_data(),
            Self::PostQuantum(owner) => owner.key.verifier_key(),
        }
    }

    /// A placeholder of the size and shape of a real signature, for gas estimation.
    pub fn dummy_signature(&self, chain_id: u64) -> Bytes {
        match self {
            Self::SecurityKey(_) => zerodev::dummy_signature(chain_id),
            Self::PostQuantum(owner) => owner.verifier().dummy_signature(),
        }
    }

    /// Verification gas to add to the bundler's estimate, which ran with
    /// [`Self::dummy_signature`]: a placeholder fails early, a real signature does the whole
    /// verification.
    pub fn verification_gas_margin(&self) -> u128 {
        match self {
            Self::SecurityKey(_) => SECURITY_KEY_VERIFICATION_MARGIN,
            // The verifier's own figure plus the validator's call into it and its key reads.
            Self::PostQuantum(owner) => owner.verifier().verify_gas() as u128 + 150_000,
        }
    }

    /// The security key, if this owner is one.
    #[cfg(test)]
    pub fn security_key(&self) -> Option<&WebAuthnKey> {
        match self {
            Self::SecurityKey(key) => Some(key),
            Self::PostQuantum(_) => None,
        }
    }

    /// What kind of key this is, for messages: "security-key" or "post-quantum".
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SecurityKey(_) => "security-key",
            Self::PostQuantum(_) => "post-quantum",
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::pq::PqSecret;
    use super::super::zerodev::tests::fork_key;
    use super::*;
    use alloy::primitives::address;
    use zeroize::Zeroizing;

    /// A stand-in validator address for tests: no Kao validator exists yet.
    pub(in crate::aa) const TEST_PQ_VALIDATOR: Address =
        address!("0x000000000000000000000000000000000000Ba5e");

    pub(in crate::aa) fn pq_secret(verifier: Verifier) -> PqSecret {
        PqSecret::from_seed(verifier, Zeroizing::new([7u8; 32]))
    }

    pub(in crate::aa) fn pq_owner(verifier: Verifier) -> Owner {
        PqOwner::new(pq_secret(verifier).public_key(), TEST_PQ_VALIDATOR).into()
    }

    #[test]
    fn a_post_quantum_owner_needs_a_deployed_validator() {
        for verifier in Verifier::ALL {
            let key = pq_secret(verifier).public_key();
            assert!(matches!(
                Owner::post_quantum(key.clone()),
                Err(AaError::Unsupported(_))
            ));
            assert!(
                Owner::from(PqOwner::new(key, Address::ZERO))
                    .validate()
                    .is_err()
            );
            assert!(pq_owner(verifier).validate().is_ok());
        }
    }

    #[test]
    fn each_owner_names_its_own_validator_and_install_data() {
        let key = Owner::from(fork_key());
        assert_eq!(key.validator(), zerodev::WEBAUTHN_VALIDATOR);
        assert_eq!(key.install_data(), fork_key().install_data());
        assert_eq!(key.dummy_signature(1), zerodev::dummy_signature(1));
        for verifier in Verifier::ALL {
            let owner = pq_owner(verifier);
            assert_eq!(owner.validator(), TEST_PQ_VALIDATOR);
            assert_eq!(
                owner.install_data(),
                pq_secret(verifier).public_key().verifier_key()
            );
            assert_eq!(owner.dummy_signature(1).len(), verifier.signature_len());
            assert!(owner.verification_gas_margin() > verifier.verify_gas() as u128);
            assert!(owner.security_key().is_none());
        }
    }

    #[test]
    fn a_post_quantum_owner_gets_its_own_account_under_each_implementation() {
        use super::super::account::Implementation;
        use alloy::primitives::U256;
        let security_key: Vec<_> = Implementation::ALL
            .iter()
            .map(|i| i.account(fork_key(), U256::ZERO).unwrap().address())
            .collect();
        let mut seen = std::collections::HashSet::new();
        for verifier in Verifier::ALL {
            for implementation in Implementation::ALL {
                let account = implementation
                    .account(pq_owner(verifier), U256::ZERO)
                    .unwrap();
                assert!(!security_key.contains(&account.address()));
                assert!(
                    seen.insert(account.address()),
                    "{verifier:?} {implementation:?}"
                );
                // The nonce selects the post-quantum validator, and the deployment installs it
                // with the verifier's form of the key.
                let nonce = account.nonce_key().to_be_bytes::<24>();
                assert!(nonce.windows(20).any(|w| w == TEST_PQ_VALIDATOR.as_slice()));
                let factory = account.factory().data;
                let key = pq_secret(verifier).public_key().verifier_key();
                assert!(factory.windows(key.len()).any(|w| w == &key[..]));
            }
        }
    }

    #[test]
    fn a_post_quantum_owner_signs_only_with_its_own_key() {
        use super::super::send::{Credential, owner_signature};
        use alloy::primitives::keccak256;
        let hash = keccak256(b"operation");
        for verifier in Verifier::ALL {
            let owner = pq_owner(verifier);
            let secret = pq_secret(verifier);
            let signature =
                owner_signature(&owner, hash, 1, &Credential::PostQuantum(&secret)).unwrap();
            assert!(secret.public_key().verify(hash, &signature));

            let other = PqSecret::from_seed(verifier, Zeroizing::new([8u8; 32]));
            assert!(matches!(
                owner_signature(&owner, hash, 1, &Credential::PostQuantum(&other)),
                Err(AaError::Mismatch(_))
            ));
            let pin: secrecy::SecretString = "0000".to_string().into();
            assert!(matches!(
                owner_signature(&owner, hash, 1, &Credential::Pin(&pin)),
                Err(AaError::Signer(_))
            ));
            // A security-key account is never handed a vault key.
            assert!(matches!(
                owner_signature(
                    &fork_key().into(),
                    hash,
                    1,
                    &Credential::PostQuantum(&secret)
                ),
                Err(AaError::Signer(_))
            ));
        }
    }
}
