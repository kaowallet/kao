//! Post-quantum owners: a lattice signature key that owns an ERC-4337 account through a
//! validator module, in place of a security key.
//!
//! Two schemes, each with the on-chain verifier it was matched to ([`Verifier`]):
//! - **ML-DSA-44** (FIPS 204, the NIST standard), checked by Fireblocks' `MLDSA44Verifier`.
//!   Signatures are the standard 2420-byte encoding over the 32-byte operation hash, pure mode
//!   with an empty context, signed deterministically. The verifier doesn't take the 1312-byte
//!   public key but a 20,545-byte expansion of it ([`PqPublicKey::verifier_key`]) that saves
//!   it from running `ExpandA` and an NTT on every call.
//! - **ETHFALCON** (Falcon-512 with Keccak in place of SHAKE256), checked by ZKNOX's
//!   `ZKNOX_ethfalcon` through its ERC-7913 entry point. Not a NIST scheme. The key the
//!   verifier stores is the public polynomial in the NTT domain (1024 bytes); a signature is
//!   its 40-byte salt followed by `s2` packed the same way (1064 bytes).
//!
//! Both keys come from the wallet's seed phrase, using ZKNOX's extension of SLIP-0010 to
//! post-quantum schemes ([`derive_seed`]), so the twelve words the user wrote down restore the
//! account. What Kao stores is the 32-byte key-generation seed, never the expanded key.
//!
//! **What does not exist yet**: the validator module that installs one of these keys into an
//! account and checks its signatures. No post-quantum ERC-7579 validator is deployed on
//! Ethereum, Optimism or Base, so [`Verifier::validator`] is `None` for every scheme and no
//! account can be created. This module defines what Kao will hand that validator, so the
//! contract can be written against it:
//! - `onInstall(data)`: `data` is [`PqPublicKey::verifier_key`] exactly, no other framing. One
//!   validator contract per verifier, at the same address on every chain, so the account's
//!   address is the same everywhere.
//! - `validateUserOp(op, userOpHash)`: `op.signature` is [`PqSecret::sign`] over `userOpHash`.
//! - `isValidSignatureWithSender(_, hash, sig)`: `sig` is [`PqSecret::sign`] over `hash` (the
//!   account wraps a dapp's digest first; see [`super::account::Account::message_challenge`]).
//!
//! Nothing in this space has been audited: not the verifiers, not the signers.

use alloy::primitives::{Address, B256, Bytes};
use hmac::{Hmac, Mac};
use sha2::Sha512;
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use zeroize::Zeroizing;

use super::AaError;

/// The post-quantum verifiers a user can choose between.
///
/// Stored in the wallet file as postcard, which numbers variants by position: append new ones,
/// never reorder or remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Verifier {
    /// ML-DSA-44 (FIPS 204), Fireblocks `MLDSA44Verifier`.
    MlDsa44,
    /// ETHFALCON (Falcon-512 with Keccak), ZKNOX `ZKNOX_ethfalcon`.
    EthFalcon,
}

impl Verifier {
    pub const ALL: [Self; 2] = [Self::MlDsa44, Self::EthFalcon];

    /// The scheme's name.
    pub const fn label(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::EthFalcon => "ETHFALCON",
        }
    }

    /// What the scheme is, in a few words.
    pub const fn standard(self) -> &'static str {
        match self {
            Self::MlDsa44 => "FIPS 204 · NIST standard lattice signature",
            Self::EthFalcon => "Falcon-512 with Keccak · not a NIST standard",
        }
    }

    /// Whose verifier contract checks the signatures.
    pub const fn maker(self) -> &'static str {
        match self {
            Self::MlDsa44 => "Fireblocks evm-ml-dsa-verifier",
            Self::EthFalcon => "ZKNOX ETHFALCON",
        }
    }

    /// Roughly what verifying one signature costs on-chain, as the verifier's authors measured
    /// it. Shown so the user can compare; never used to set a gas limit.
    pub const fn verify_gas(self) -> u64 {
        match self {
            Self::MlDsa44 => 1_230_000,
            Self::EthFalcon => 1_400_000,
        }
    }

    /// A sentence on what sets the scheme apart, for the screen where one is chosen.
    pub const fn note(self) -> &'static str {
        match self {
            Self::MlDsa44 => {
                "The standardised scheme, signed with the RustCrypto implementation. The \
                 account's first transaction also stores a 20 KB form of the key on-chain, \
                 which costs about 4.5M gas once."
            }
            Self::EthFalcon => {
                "Smaller keys and signatures. Uses Keccak so the EVM can verify it cheaply, \
                 which makes it a variant only ZKNOX-compatible signers produce."
            }
        }
    }

    /// Kao's validator module for this verifier: the same address on every chain.
    ///
    /// `None` for every verifier: none has been written or deployed (see the module
    /// documentation for the interface it must implement). Until there is one, no account can
    /// be created under this verifier, because its address depends on the validator's.
    pub const fn validator(self) -> Option<Address> {
        match self {
            Self::MlDsa44 | Self::EthFalcon => None,
        }
    }

    /// The SLIP-0010 master-key string, `"<scheme>-v1 seed"`.
    const fn seed_key(self) -> &'static [u8] {
        match self {
            Self::MlDsa44 => b"ML-DSA-44-v1 seed",
            Self::EthFalcon => b"Falcon-512-v1 seed",
        }
    }

    /// Length of the scheme's standard public-key encoding.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => MLDSA44_PUBLIC_KEY_LEN,
            Self::EthFalcon => FALCON512_PUBLIC_KEY_LEN,
        }
    }

    /// Length of the signature the verifier takes.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => MLDSA44_SIGNATURE_LEN,
            Self::EthFalcon => ETHFALCON_SIGNATURE_LEN,
        }
    }

    /// A placeholder of the size of a real signature, for gas estimation. It fails
    /// verification, as an estimate expects.
    pub fn dummy_signature(self) -> Bytes {
        vec![0x11; self.signature_len()].into()
    }
}

const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
const MLDSA44_SIGNATURE_LEN: usize = 2420;
const FALCON_LOGN: u32 = tectonic_fn_dsa_comm::FN_DSA_LOGN_512;
const FALCON512_PUBLIC_KEY_LEN: usize = tectonic_fn_dsa_comm::vrfy_key_size(FALCON_LOGN);
const FALCON512_SIGNING_KEY_LEN: usize = tectonic_fn_dsa_comm::sign_key_size(FALCON_LOGN);
const FALCON512_SIGNATURE_LEN: usize = tectonic_fn_dsa_comm::signature_size(FALCON_LOGN);
const FALCON_SALT_LEN: usize = tectonic_fn_dsa_comm::eth_falcon::SALT_LEN;
const ETHFALCON_SIGNATURE_LEN: usize =
    FALCON_SALT_LEN + tectonic_fn_dsa_comm::eth_falcon::SIGNATURE_ABI_PACKED_LENGTH;

const HARDENED: u32 = 0x8000_0000;

/// The 32-byte key-generation seed for `verifier`'s account number `index`, from the wallet's
/// 64-byte BIP-39 seed.
///
/// ZKNOX's SLIP-0010 extension (`ZKNoxHQ/pq-wallet`, `slip10ext.ts`): the master is
/// `HMAC-SHA512(key = "<scheme>-v1 seed", data = bip39_seed)`, then hardened child steps
/// `HMAC-SHA512(chain, 0x00 ‖ key ‖ ser32(i | 2^31))` along `m/44'/60'/0'/0'/index'`. The final
/// 32-byte key is the scheme's `KeyGen` seed (ξ in FIPS 204 for ML-DSA). Same words, same
/// path, same key as in ZKNOX's wallet.
pub fn derive_seed(verifier: Verifier, bip39_seed: &[u8; 64], index: u32) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    let mut chain = Zeroizing::new([0u8; 32]);
    let split = |out: &[u8], key: &mut [u8; 32], chain: &mut [u8; 32]| {
        key.copy_from_slice(&out[..32]);
        chain.copy_from_slice(&out[32..]);
    };
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(verifier.seed_key())
        .expect("HMAC takes any key length");
    Mac::update(&mut mac, bip39_seed);
    split(&mac.finalize().into_bytes(), &mut key, &mut chain);
    for step in [44, 60, 0, 0, index] {
        assert!(step < HARDENED, "path components are below 2^31");
        let mut mac =
            <Hmac<Sha512> as Mac>::new_from_slice(&*chain).expect("HMAC takes any key length");
        let mut data = Zeroizing::new([0u8; 37]);
        data[1..33].copy_from_slice(&*key);
        data[33..].copy_from_slice(&(step | HARDENED).to_be_bytes());
        Mac::update(&mut mac, &*data);
        split(&mac.finalize().into_bytes(), &mut key, &mut chain);
    }
    key
}

/// A post-quantum public key in its scheme's standard encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqPublicKey {
    verifier: Verifier,
    bytes: Bytes,
}

impl PqPublicKey {
    /// Refuses bytes that are not a well-formed key of the scheme.
    pub fn new(verifier: Verifier, bytes: Bytes) -> Result<Self, AaError> {
        let refuse = || AaError::Unsupported(format!("not a {} public key", verifier.label()));
        if bytes.len() != verifier.public_key_len() {
            return Err(refuse());
        }
        if verifier == Verifier::EthFalcon {
            tectonic_fn_dsa_comm::eth_falcon::decode_pubkey_to_ntt_packed(&bytes)
                .map_err(|_| refuse())?;
        }
        Ok(Self { verifier, bytes })
    }

    pub fn verifier(&self) -> Verifier {
        self.verifier
    }

    /// The standard encoding: 1312 bytes for ML-DSA-44, 897 for Falcon-512.
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }

    /// The key in the form the verifier contract reads, which is what the validator is
    /// installed with.
    pub fn verifier_key(&self) -> Bytes {
        match self.verifier {
            Verifier::MlDsa44 => mldsa_blob::build(&self.bytes).into(),
            Verifier::EthFalcon => {
                tectonic_fn_dsa_comm::eth_falcon::decode_pubkey_to_ntt_packed(&self.bytes)
                    .expect("checked in PqPublicKey::new")
                    .to_vec()
                    .into()
            }
        }
    }

    /// Whether `signature` (in the verifier's format) is this key's over `digest`.
    pub fn verify(&self, digest: B256, signature: &[u8]) -> bool {
        if signature.len() != self.verifier.signature_len() {
            return false;
        }
        match self.verifier {
            Verifier::MlDsa44 => {
                use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
                let Ok(encoded) = EncodedVerifyingKey::<MlDsa44>::try_from(&self.bytes[..]) else {
                    return false;
                };
                let Ok(signature) = Signature::<MlDsa44>::try_from(signature) else {
                    return false;
                };
                VerifyingKey::<MlDsa44>::decode(&encoded).verify_with_context(
                    digest.as_slice(),
                    &[],
                    &signature,
                )
            }
            Verifier::EthFalcon => {
                use tectonic_fn_dsa_comm::eth_falcon::{
                    PUBKEY_NTT_PACKED_LENGTH, SIGNATURE_ABI_PACKED_LENGTH,
                };
                use tectonic_fn_dsa_vrfy::eth_falcon::EthFalconVerifyingKey;
                let key: [u8; PUBKEY_NTT_PACKED_LENGTH] = self.verifier_key()[..]
                    .try_into()
                    .expect("the NTT key has a fixed length");
                let salt: [u8; FALCON_SALT_LEN] = signature[..FALCON_SALT_LEN]
                    .try_into()
                    .expect("length checked above");
                let s2: [u8; SIGNATURE_ABI_PACKED_LENGTH] = signature[FALCON_SALT_LEN..]
                    .try_into()
                    .expect("length checked above");
                // The crate's verifier takes the packed `s2` as is: a 16-bit field of `q` or
                // more becomes a large signed coefficient and overflows its norm sum (a panic
                // in a debug build, a wrapped sum in a release one). A compressed signature
                // can't hold such a coefficient, so refuse it here.
                if !falcon_s2_in_range(&s2) {
                    return false;
                }
                EthFalconVerifyingKey::decode(&key).verify(digest.as_slice(), &salt, &s2)
            }
        }
    }
}

/// Whether every coefficient of a packed ETHFALCON `s2` (16-bit fields, values mod `q`) is
/// within the `[-2047, 2047]` a compressed Falcon signature can encode.
fn falcon_s2_in_range(packed: &[u8]) -> bool {
    const Q: u16 = 12289;
    packed.chunks(2).all(|field| {
        let c = u16::from_be_bytes([field[0], field[1]]);
        c <= 2047 || (Q - 2047..Q).contains(&c)
    })
}

/// A post-quantum signing key, held as its 32-byte generation seed.
///
/// The expanded key is rebuilt for every signature and dropped (zeroized) after it.
pub struct PqSecret {
    verifier: Verifier,
    seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for PqSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqSecret")
            .field("verifier", &self.verifier)
            .finish_non_exhaustive()
    }
}

impl PqSecret {
    pub fn from_seed(verifier: Verifier, seed: Zeroizing<[u8; 32]>) -> Self {
        Self { verifier, seed }
    }

    pub fn verifier(&self) -> Verifier {
        self.verifier
    }

    /// The 32-byte seed, for storing in the vault.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_key(&self) -> PqPublicKey {
        let bytes: Bytes = match self.verifier {
            Verifier::MlDsa44 => self
                .mldsa_key()
                .expanded_key()
                .verifying_key()
                .encode()
                .to_vec()
                .into(),
            Verifier::EthFalcon => self.falcon_keys().1.to_vec().into(),
        };
        PqPublicKey::new(self.verifier, bytes).expect("key generation gives a valid key")
    }

    /// The signature the verifier takes, over `digest`. The signature is checked against the
    /// public key before it is returned, so a signer fault never reaches the chain.
    pub fn sign(&self, digest: B256) -> Result<Bytes, AaError> {
        let signature: Bytes = match self.verifier {
            Verifier::MlDsa44 => self
                .mldsa_key()
                .expanded_key()
                .sign_deterministic(digest.as_slice(), &[])
                .map_err(|_| AaError::Signer("ML-DSA signing failed".into()))?
                .encode()
                .to_vec()
                .into(),
            Verifier::EthFalcon => {
                use tectonic_fn_dsa_sign::eth_falcon::{
                    EthFalconSigningKeyRandomized, generate_salt,
                };
                use tectonic_fn_dsa_sign::{SigningKey, SigningKey512};
                let (signing_key, _) = self.falcon_keys();
                let mut key = SigningKey512::decode(&*signing_key)
                    .ok_or_else(|| AaError::Signer("Falcon key did not decode".into()))?;
                let salt = generate_salt();
                let mut raw = [0u8; FALCON512_SIGNATURE_LEN];
                key.sign_eth_randomized(digest.as_slice(), &salt, &mut raw);
                let s2 = tectonic_fn_dsa_comm::eth_falcon::decode_signature_to_packed(&raw)
                    .map_err(|e| AaError::Signer(format!("Falcon signature: {e}")))?;
                [&salt[..], &s2[..]].concat().into()
            }
        };
        if !self.public_key().verify(digest, &signature) {
            return Err(AaError::Signer(format!(
                "the {} signature did not verify",
                self.verifier.label()
            )));
        }
        Ok(signature)
    }

    fn mldsa_key(&self) -> ml_dsa::SigningKey<ml_dsa::MlDsa44> {
        ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&ml_dsa::Seed::from(*self.seed))
    }

    /// `(signing key, verifying key)`, generated from the seed (`keygen_from_seed` expands it
    /// with SHAKE256, so the same seed always gives the same pair).
    fn falcon_keys(
        &self,
    ) -> (
        Zeroizing<[u8; FALCON512_SIGNING_KEY_LEN]>,
        [u8; FALCON512_PUBLIC_KEY_LEN],
    ) {
        use tectonic_fn_dsa_kgen::{KeyPairGenerator, KeyPairGenerator512};
        let mut signing = Zeroizing::new([0u8; FALCON512_SIGNING_KEY_LEN]);
        let mut verifying = [0u8; FALCON512_PUBLIC_KEY_LEN];
        KeyPairGenerator512::default().keygen_from_seed(
            FALCON_LOGN,
            &*self.seed,
            &mut *signing,
            &mut verifying,
        );
        (signing, verifying)
    }
}

/// The public-key blob Fireblocks' `MLDSA44Verifier` reads, a port of its `prepare/prepare.py`.
///
/// Layout (20,545 bytes): `0x00` (deployed code may not start with `0xEF`), then
/// `tr = SHAKE256(pk, 64)`, then `NTT(2^13 · t1)` as 4 polynomials, then `ExpandA(ρ)` as 16
/// polynomials row-major. Each polynomial is 32 words; word `w` holds coefficients `8w..8w+7`,
/// coefficient `8w+s` at bit `32s`, serialised big-endian.
mod mldsa_blob {
    use super::*;

    const Q: u32 = 8_380_417;
    const N: usize = 256;
    const K: usize = 4;
    const L: usize = 4;
    const D: u32 = 13;
    pub(super) const BLOB_LEN: usize = 1 + 64 + (K + K * L) * 32 * 32;

    /// `ζ^brv8(i) mod q`, FIPS 204 Algorithm 41's table.
    fn zetas() -> [u32; N] {
        let mut out = [0u32; N];
        for (i, z) in out.iter_mut().enumerate() {
            *z = pow_mod(1753, (i as u8).reverse_bits() as u64);
        }
        out
    }

    fn pow_mod(base: u64, mut exp: u64) -> u32 {
        let (mut acc, mut b) = (1u64, base % Q as u64);
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc * b % Q as u64;
            }
            b = b * b % Q as u64;
            exp >>= 1;
        }
        acc as u32
    }

    /// FIPS 204 Algorithm 41 (NTT), standard coefficient order.
    fn ntt(w: &mut [u32; N], zetas: &[u32; N]) {
        let mut m = 0;
        let mut len = 128;
        while len >= 1 {
            let mut start = 0;
            while start < N {
                m += 1;
                let z = zetas[m] as u64;
                for j in start..start + len {
                    let t = (z * w[j + len] as u64 % Q as u64) as u32;
                    w[j + len] = (w[j] + Q - t) % Q;
                    w[j] = (w[j] + t) % Q;
                }
                start += 2 * len;
            }
            len /= 2;
        }
    }

    /// FIPS 204 Algorithm 30 (RejNTTPoly) over SHAKE128(ρ ‖ j ‖ i).
    fn rej_ntt_poly(rho: &[u8], j: u8, i: u8) -> [u32; N] {
        let mut xof = sha3::Shake128::default();
        xof.update(rho);
        xof.update(&[j, i]);
        let mut reader = xof.finalize_xof();
        let mut out = [0u32; N];
        let mut n = 0;
        let mut b = [0u8; 3];
        while n < N {
            reader.read(&mut b);
            let v = b[0] as u32 | (b[1] as u32) << 8 | ((b[2] & 0x7f) as u32) << 16;
            if v < Q {
                out[n] = v;
                n += 1;
            }
        }
        out
    }

    fn push_poly(blob: &mut Vec<u8>, coefficients: &[u32; N]) {
        for word in coefficients.chunks(8) {
            let mut be = [0u8; 32];
            for (s, c) in word.iter().enumerate() {
                be[28 - 4 * s..32 - 4 * s].copy_from_slice(&c.to_be_bytes());
            }
            blob.extend_from_slice(&be);
        }
    }

    pub(super) fn build(pk: &[u8]) -> Vec<u8> {
        assert_eq!(
            pk.len(),
            MLDSA44_PUBLIC_KEY_LEN,
            "checked in PqPublicKey::new"
        );
        let zetas = zetas();
        let (rho, t1_bytes) = pk.split_at(32);
        let mut blob = Vec::with_capacity(BLOB_LEN);
        blob.push(0);
        let mut tr = [0u8; 64];
        let mut xof = Shake256::default();
        xof.update(pk);
        xof.finalize_xof().read(&mut tr);
        blob.extend_from_slice(&tr);
        for row in t1_bytes.chunks(320) {
            // 256 coefficients of 10 bits, little-endian bit order.
            let mut t1 = [0u32; N];
            for (i, c) in t1.iter_mut().enumerate() {
                let bit = i * 10;
                let v = row[bit / 8] as u32 | (*row.get(bit / 8 + 1).unwrap_or(&0) as u32) << 8;
                *c = ((v >> (bit % 8)) & 0x3ff) << D;
            }
            ntt(&mut t1, &zetas);
            push_poly(&mut blob, &t1);
        }
        for i in 0..K as u8 {
            for j in 0..L as u8 {
                push_poly(&mut blob, &rej_ntt_poly(rho, j, i));
            }
        }
        assert_eq!(blob.len(), BLOB_LEN);
        blob
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{b256, keccak256};

    /// `mnemonicToSeedSync("abandon … about")`: the BIP-39 test-vector seed.
    fn abandon_seed() -> [u8; 64] {
        use alloy::signers::local::coins_bip39::{English, Mnemonic};
        let mnemonic = Mnemonic::<English>::new_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon about",
        )
        .unwrap();
        let seed = mnemonic.to_seed(None).unwrap();
        let mut out = [0u8; 64];
        out.copy_from_slice(&seed[..]);
        out
    }

    /// ZKNOX's own vector (`pq-wallet/app/packages/core/test/mldsa44.test.ts`): the ML-DSA-44
    /// seed at `m/44'/60'/0'/0'/0'` for the "abandon … about" phrase.
    #[test]
    fn mldsa_seed_derivation_matches_zknox() {
        assert_eq!(
            *derive_seed(Verifier::MlDsa44, &abandon_seed(), 0),
            b256!("0x0f2e6178b06ddff10673dd4e02f5579cd7faf0a6cea4f1cb8b195ea778e67578").0
        );
    }

    #[test]
    fn each_scheme_and_index_gets_its_own_seed() {
        let seed = abandon_seed();
        let a = derive_seed(Verifier::MlDsa44, &seed, 0);
        let b = derive_seed(Verifier::MlDsa44, &seed, 1);
        let c = derive_seed(Verifier::EthFalcon, &seed, 0);
        assert_ne!(*a, *b);
        assert_ne!(*a, *c);
        assert_eq!(*a, *derive_seed(Verifier::MlDsa44, &seed, 0));
    }

    fn secret(verifier: Verifier) -> PqSecret {
        PqSecret::from_seed(verifier, derive_seed(verifier, &abandon_seed(), 0))
    }

    #[test]
    fn keys_have_the_standard_sizes() {
        for verifier in Verifier::ALL {
            let key = secret(verifier).public_key();
            assert_eq!(key.bytes().len(), verifier.public_key_len());
        }
        assert_eq!(Verifier::MlDsa44.public_key_len(), 1312);
        assert_eq!(Verifier::EthFalcon.public_key_len(), 897);
        assert_eq!(Verifier::MlDsa44.signature_len(), 2420);
        assert_eq!(Verifier::EthFalcon.signature_len(), 1064);
        assert_eq!(
            secret(Verifier::EthFalcon)
                .public_key()
                .verifier_key()
                .len(),
            1024
        );
        assert_eq!(
            secret(Verifier::MlDsa44).public_key().verifier_key().len(),
            20_545
        );
    }

    #[test]
    fn the_same_seed_always_gives_the_same_key() {
        for verifier in Verifier::ALL {
            assert_eq!(secret(verifier).public_key(), secret(verifier).public_key());
        }
    }

    #[test]
    fn signatures_verify_for_their_digest_only() {
        let digest = keccak256(b"x");
        for verifier in Verifier::ALL {
            let secret = secret(verifier);
            let key = secret.public_key();
            let signature = secret.sign(digest).unwrap();
            assert_eq!(signature.len(), verifier.signature_len());
            assert!(key.verify(digest, &signature), "{verifier:?}");
            assert!(!key.verify(keccak256(b"y"), &signature), "{verifier:?}");
            let mut flipped = signature.to_vec();
            flipped[100] ^= 1;
            assert!(!key.verify(digest, &flipped), "{verifier:?}");
            assert!(
                !key.verify(digest, &verifier.dummy_signature()),
                "{verifier:?}"
            );
            let other = PqSecret::from_seed(verifier, derive_seed(verifier, &abandon_seed(), 1));
            assert!(
                !other.public_key().verify(digest, &signature),
                "{verifier:?}"
            );
        }
    }

    /// ML-DSA signing is deterministic (as ZKNOX's signer is); Falcon draws a fresh salt and
    /// sampler seed for every signature.
    #[test]
    fn mldsa_signs_deterministically_and_falcon_does_not() {
        let digest = keccak256(b"x");
        let mldsa = secret(Verifier::MlDsa44);
        assert_eq!(mldsa.sign(digest).unwrap(), mldsa.sign(digest).unwrap());
        let falcon = secret(Verifier::EthFalcon);
        let (a, b) = (falcon.sign(digest).unwrap(), falcon.sign(digest).unwrap());
        assert_ne!(a[..FALCON_SALT_LEN], b[..FALCON_SALT_LEN]);
        assert_ne!(a[FALCON_SALT_LEN..], b[FALCON_SALT_LEN..]);
    }

    #[test]
    fn malformed_public_keys_are_refused() {
        for verifier in Verifier::ALL {
            let good = secret(verifier).public_key();
            let short = good.bytes()[1..].to_vec().into();
            assert!(PqPublicKey::new(verifier, short).is_err());
        }
        // A Falcon key whose header names another degree.
        let mut wrong = secret(Verifier::EthFalcon).public_key().bytes().to_vec();
        wrong[0] = 0x0a;
        assert!(PqPublicKey::new(Verifier::EthFalcon, wrong.into()).is_err());
    }

    #[test]
    fn no_verifier_has_a_validator_yet() {
        for verifier in Verifier::ALL {
            assert_eq!(verifier.validator(), None);
        }
    }

    #[test]
    fn the_secret_never_prints() {
        let printed = format!("{:?}", secret(Verifier::MlDsa44));
        assert!(!printed.contains("seed:"), "{printed}");
    }

    // Checked once against the contracts themselves (2026-12-06), for the key from seed
    // `[7; 32]` and the digest `keccak256("kao")`:
    // - ETHFALCON: the raw `ZKNOX_ethfalcon` on Ethereum mainnet at
    //   0xe7581500D3ce52f23f78380f5bd720ec183b3f55, `verify(bytes,bytes,uint256[],uint256[])`,
    //   returned true for the signature and false for the same signature over another digest.
    // - ML-DSA-44: Fireblocks' `MLDSA44Verifier` (@cca262b) deployed on anvil with this key's
    //   blob deployed beside it, `verify(address,bytes,bytes)`: true, then false for another
    //   digest; 1,289,950 gas estimated for the call.

    /// The blob for the "abandon … about" ML-DSA-44 key, against Fireblocks' own
    /// `prepare/prepare.py` (fireblocks-labs/evm-ml-dsa-verifier @cca262b) run on the same
    /// public key: its keccak256 is pinned here.
    #[test]
    fn mldsa_blob_matches_fireblocks_prepare() {
        let blob = secret(Verifier::MlDsa44).public_key().verifier_key();
        assert_eq!(blob.len(), mldsa_blob::BLOB_LEN);
        assert_eq!(blob[0], 0);
        assert_eq!(keccak256(&blob), FIREBLOCKS_BLOB_KECCAK);
    }

    const FIREBLOCKS_BLOB_KECCAK: B256 =
        b256!("0x11e75962899bdf53ab1cddf0b719d3870a4092d8cb849bdcddc29813b1b10636");
}
