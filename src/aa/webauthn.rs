//! WebAuthn assertions as account signatures: what a FIDO2 security key (YubiKey, Nitrokey)
//! produces, and what an on-chain WebAuthn validator checks.
//!
//! A security key never signs a caller's hash directly. It signs
//! `authenticatorData ‖ sha256(clientDataJSON)`, where `clientDataJSON` is a small JSON document
//! written by the *client* (in a browser, the browser; here, Kao) that carries the caller's
//! challenge. For an account signature the challenge is the operation hash. The contract is
//! given both blobs, checks that the JSON really contains the hash it is validating, and
//! verifies the P-256 signature over them.
//!
//! This is hardware-held and has no EOA key behind it, but it is **not** post-quantum: P-256
//! falls to the same attack as secp256k1.
//!
//! Nothing here talks to a device. It builds the JSON to be signed, and turns the device's
//! answer into a checked [`Assertion`].

use alloy::primitives::{B256, Bytes, U256, uint};

use super::AaError;

/// Order of the P-256 group.
pub const P256_N: U256 =
    uint!(0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551_U256);

/// `P256_N / 2`. Validators reject `s` above it, so that a signature has one encoding.
pub const P256_HALF_N: U256 =
    uint!(0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8_U256);

/// Byte offset of `"type":"webauthn.get"` in [`client_data_json`]'s output.
pub const TYPE_LOCATION: usize = 1;
/// Byte offset of `"challenge":"…"` in [`client_data_json`]'s output. ZeroDev's validator
/// hardcodes this, so the layout below is not free to change.
pub const CHALLENGE_LOCATION: usize = 23;

/// Authenticator data: `rpIdHash (32) ‖ flags (1) ‖ signCount (4)`, then optional extensions.
const AUTH_DATA_MIN: usize = 37;
const FLAGS_OFFSET: usize = 32;
/// User present: the key was touched.
const FLAG_UP: u8 = 0x01;
/// User verified: the PIN (or fingerprint) was given.
const FLAG_UV: u8 = 0x04;
/// Backup eligible / backed up: a synced passkey. Hardware keys set neither.
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;

/// Unpadded base64url (RFC 4648 §5), the encoding WebAuthn uses for a challenge.
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]));
        }
    }
    out
}

/// The `clientDataJSON` to have a security key sign for `challenge`.
///
/// Field order and spacing are fixed: `type` first and `challenge` second, with nothing between,
/// which puts them at [`TYPE_LOCATION`] and [`CHALLENGE_LOCATION`] where the validator looks.
/// `origin` is not checked on-chain; it is refused if it holds anything that would need JSON
/// escaping, so the document can't be bent out of that shape.
pub fn client_data_json(challenge: B256, origin: &str) -> Result<String, AaError> {
    if origin.is_empty()
        || !origin
            .chars()
            .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
    {
        return Err(AaError::Unsupported(
            "WebAuthn origin must be plain printable ASCII".into(),
        ));
    }
    Ok(format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
        base64url(challenge.as_slice())
    ))
}

/// A security key's answer to one signing request, with `s` in canonical low form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub authenticator_data: Bytes,
    pub client_data_json: String,
    pub r: U256,
    pub s: U256,
}

impl Assertion {
    /// Build from what CTAP2 `getAssertion` returns: the authenticator data, the JSON that was
    /// sent for signing, and the DER-encoded ECDSA signature.
    ///
    /// A high `s` is replaced by `n - s`. Both verify, but validators accept only the low one,
    /// and a key returns either at random, so without this about half of all signatures would be
    /// rejected on-chain.
    pub fn from_der(
        authenticator_data: Bytes,
        client_data_json: String,
        der_signature: &[u8],
    ) -> Result<Self, AaError> {
        let (r, s) = parse_der_signature(der_signature)?;
        let s = if s > P256_HALF_N { P256_N - s } else { s };
        Ok(Self {
            authenticator_data,
            client_data_json,
            r,
            s,
        })
    }

    /// Check everything the on-chain validator checks short of the curve arithmetic, for the
    /// operation hash `challenge`.
    ///
    /// A failed validation on-chain costs a bundler round trip and comes back as an opaque
    /// `AA24 signature error`; here it has a reason. It also catches the one failure that is
    /// not the user's doing: a key with no PIN set answers without the user-verified flag, and
    /// the validator requires it.
    pub fn check(&self, challenge: B256) -> Result<(), AaError> {
        let refuse = |why: &str| Err(AaError::Signer(why.into()));

        let Some(&flags) = self.authenticator_data.get(FLAGS_OFFSET) else {
            return refuse("security key returned truncated authenticator data");
        };
        if self.authenticator_data.len() < AUTH_DATA_MIN {
            return refuse("security key returned truncated authenticator data");
        }
        if flags & FLAG_UP == 0 {
            return refuse("security key did not confirm a touch");
        }
        if flags & FLAG_UV == 0 {
            return refuse("security key did not verify its PIN; set a FIDO2 PIN on the key");
        }
        if flags & FLAG_BS != 0 && flags & FLAG_BE == 0 {
            return refuse("security key returned inconsistent backup flags");
        }

        let json = self.client_data_json.as_bytes();
        let at = |location: usize, expected: &[u8]| {
            json.get(location..location + expected.len()) == Some(expected)
        };
        if !at(TYPE_LOCATION, br#""type":"webauthn.get""#) {
            return refuse("signed client data is not a WebAuthn assertion");
        }
        let property = format!(r#""challenge":"{}""#, base64url(challenge.as_slice()));
        if !at(CHALLENGE_LOCATION, property.as_bytes()) {
            return refuse("signed client data is for a different operation");
        }

        let in_range = |v: U256| !v.is_zero() && v < P256_N;
        if !in_range(self.r) || !in_range(self.s) || self.s > P256_HALF_N {
            return refuse("security key returned an out-of-range signature");
        }
        Ok(())
    }
}

/// `(r, s)` from a DER `ECDSA-Sig-Value`: `SEQUENCE { INTEGER r, INTEGER s }`.
///
/// Strict: definite short-form lengths, positive minimally-encoded integers, nothing trailing.
/// A security key emits exactly this; anything looser is not a signature to guess at.
fn parse_der_signature(der: &[u8]) -> Result<(U256, U256), AaError> {
    let malformed = || AaError::Signer("security key returned a malformed signature".into());

    let [0x30, len, body @ ..] = der else {
        return Err(malformed());
    };
    if *len >= 0x80 || usize::from(*len) != body.len() {
        return Err(malformed());
    }
    let integer = |input: &mut &[u8]| -> Option<U256> {
        let [0x02, len, rest @ ..] = *input else {
            return None;
        };
        let len = usize::from(*len);
        if len == 0 || len > 33 || rest.len() < len {
            return None;
        }
        let (value, rest) = rest.split_at(len);
        *input = rest;
        let magnitude = match value {
            // A sign byte is only allowed where the next byte's top bit needs it.
            [0x00, next, ..] if next & 0x80 == 0 => return None,
            [0x00, magnitude @ ..] => magnitude,
            // Top bit set with no sign byte: negative.
            [first, ..] if first & 0x80 != 0 => return None,
            magnitude => magnitude,
        };
        (magnitude.len() <= 32).then(|| U256::from_be_slice(magnitude))
    };

    let mut rest = body;
    let r = integer(&mut rest).ok_or_else(malformed)?;
    let s = integer(&mut rest).ok_or_else(malformed)?;
    if !rest.is_empty() {
        return Err(malformed());
    }
    Ok((r, s))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use alloy::primitives::{b256, bytes, hex};

    /// The operation hash, and what an openssl P-256 key signed for it, from the mainnet-fork
    /// run in which ZeroDev's `WebAuthnValidator` accepted exactly these values.
    pub(in crate::aa) const FORK_HASH: B256 =
        b256!("0x8426ebe4d0146562d76e3b2120e4a70c7d719f965f6fd91a29074050f4a39ff2");
    pub(in crate::aa) const FORK_ORIGIN: &str = "https://kao.invalid";
    const FORK_JSON: &str = r#"{"type":"webauthn.get","challenge":"hCbr5NAUZWLXbjshIOSnDH1xn5Zfb9kaKQdAUPSjn_I","origin":"https://kao.invalid","crossOrigin":false}"#;
    const FORK_DER: [u8; 69] = hex!(
        "304302206323dd8f944df2160ceffe4f516491e59fe613d33cea14040d2718bbac3d1124"
        "021f13b21fd485294bae63395cddb72ed3e3218b0b79b839da7198784c9372dc97"
    );

    pub(in crate::aa) fn fork_assertion() -> Assertion {
        Assertion::from_der(
            bytes!("c3c04b08f3c1e4158c8f146b0e9785511676e29e23c99f3239535b3498d490f90500000007"),
            client_data_json(FORK_HASH, FORK_ORIGIN).unwrap(),
            &FORK_DER,
        )
        .unwrap()
    }

    #[test]
    fn base64url_matches_rfc_4648_vectors_without_padding() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64url(input.as_bytes()), expected);
        }
        // The two characters that differ from standard base64.
        assert_eq!(base64url(&[0xfb, 0xff, 0xfe]), "-__-");
    }

    #[test]
    fn client_data_json_is_the_document_the_validator_accepted() {
        let json = client_data_json(FORK_HASH, FORK_ORIGIN).unwrap();
        assert_eq!(json, FORK_JSON);
        assert_eq!(&json[TYPE_LOCATION..][..21], r#""type":"webauthn.get""#);
        assert_eq!(&json[CHALLENGE_LOCATION..][..13], r#""challenge":""#);
        // A 32-byte hash is always 43 characters, so the layout never shifts.
        assert_eq!(base64url(&[0u8; 32]).len(), 43);
        assert!(serde_json::from_str::<serde_json::Value>(&json).is_ok());
    }

    #[test]
    fn client_data_json_refuses_an_origin_that_could_reshape_it() {
        for origin in [
            "",
            "https://a\"b",
            "https://a\\b",
            "https://a b",
            "https://a\nb",
            "https://é",
        ] {
            assert!(
                matches!(
                    client_data_json(FORK_HASH, origin),
                    Err(AaError::Unsupported(_))
                ),
                "{origin:?}"
            );
        }
    }

    #[test]
    fn der_signature_parses_including_a_short_integer() {
        // `s` here is 31 bytes: DER drops leading zeros, a fixed-width parser would misread it.
        let assertion = fork_assertion();
        assert_eq!(
            assertion.r,
            uint!(0x6323dd8f944df2160ceffe4f516491e59fe613d33cea14040d2718bbac3d1124_U256)
        );
        assert_eq!(
            assertion.s,
            uint!(0x0013b21fd485294bae63395cddb72ed3e3218b0b79b839da7198784c9372dc97_U256)
        );
        assert_eq!(assertion.check(FORK_HASH), Ok(()));
    }

    fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut out = vec![0x30, (4 + r.len() + s.len()) as u8, 0x02, r.len() as u8];
        out.extend_from_slice(r);
        out.extend_from_slice(&[0x02, s.len() as u8]);
        out.extend_from_slice(s);
        out
    }

    #[test]
    fn der_signature_handles_sign_bytes_and_normalizes_high_s() {
        // 33-byte integers: a zero sign byte before a magnitude with the top bit set.
        let high = [&[0x00][..], &[0xff; 32][..]].concat();
        let (r, s) = parse_der_signature(&der(&high, &high)).unwrap();
        assert_eq!((r, s), (U256::MAX, U256::MAX));

        // s = n - 1 is high and becomes 1; s = n/2 is the largest low value and is kept.
        let n_minus_1 = (P256_N - U256::from(1u8)).to_be_bytes::<32>();
        let sig = der(&[0x01], &[&[0x00][..], &n_minus_1[..]].concat());
        let a = Assertion::from_der(Bytes::new(), String::new(), &sig).unwrap();
        assert_eq!((a.r, a.s), (U256::from(1u8), U256::from(1u8)));

        let half = P256_HALF_N.to_be_bytes::<32>();
        let a = Assertion::from_der(Bytes::new(), String::new(), &der(&[0x01], &half)).unwrap();
        assert_eq!(a.s, P256_HALF_N);
        assert_eq!(P256_HALF_N, P256_N / U256::from(2u8));
        // The constant the deployed validator's P256 library uses.
        assert_eq!(
            P256_HALF_N.to_string(),
            "57896044605178124381348723474703786764998477612067880171211129530534256022184"
        );
    }

    #[test]
    fn malformed_der_is_refused() {
        let good = der(&[0x01], &[0x02]);
        assert!(parse_der_signature(&good).is_ok());

        let mut trailing = good.clone();
        trailing.push(0x00);
        let mut inner_trailing = der(&[0x01], &[0x02]);
        inner_trailing.push(0x00);
        inner_trailing[1] += 1;
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            (
                "not a sequence",
                vec![0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02],
            ),
            ("length short of the body", trailing),
            ("data after s", inner_trailing),
            (
                "long-form length",
                vec![0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02],
            ),
            (
                "r is not an integer",
                vec![0x30, 0x06, 0x04, 0x01, 0x01, 0x02, 0x01, 0x02],
            ),
            (
                "empty integer",
                vec![0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x02],
            ),
            ("negative integer", der(&[0x80], &[0x02])),
            ("needless sign byte", der(&[0x00, 0x01], &[0x02])),
            ("integer over 256 bits", der(&[0x01; 33], &[0x02])),
            (
                "34-byte integer",
                der(&[&[0x00][..], &[0xff; 33][..]].concat(), &[0x02]),
            ),
            (
                "integer runs past the end",
                vec![0x30, 0x04, 0x02, 0x05, 0x01, 0x02],
            ),
            ("missing s", vec![0x30, 0x03, 0x02, 0x01, 0x01]),
        ];
        for (name, bytes) in cases {
            assert!(
                matches!(parse_der_signature(&bytes), Err(AaError::Signer(_))),
                "{name}"
            );
        }
    }

    #[test]
    fn check_refuses_what_the_validator_would() {
        let good = fork_assertion();
        let refused = |edit: fn(&mut Assertion)| {
            let mut a = fork_assertion();
            edit(&mut a);
            match a.check(FORK_HASH) {
                Err(AaError::Signer(why)) => why,
                other => panic!("expected a refusal, got {other:?}"),
            }
        };
        fn set_flags(a: &mut Assertion, flags: u8) {
            let mut data = a.authenticator_data.to_vec();
            data[FLAGS_OFFSET] = flags;
            a.authenticator_data = data.into();
        }

        assert!(refused(|a| set_flags(a, FLAG_UV)).contains("touch"));
        assert!(refused(|a| set_flags(a, FLAG_UP)).contains("PIN"));
        assert!(refused(|a| set_flags(a, FLAG_UP | FLAG_UV | FLAG_BS)).contains("backup"));
        assert!(
            refused(|a| a.authenticator_data = a.authenticator_data.slice(..36))
                .contains("truncated")
        );
        assert!(refused(|a| a.authenticator_data = Bytes::new()).contains("truncated"));
        assert!(
            refused(|a| a.client_data_json = a.client_data_json.replace(".get", ".create"))
                .contains("not a WebAuthn assertion")
        );
        assert!(refused(|a| a.client_data_json.insert(1, ' ')).contains("not a WebAuthn"));
        assert!(refused(|a| a.r = U256::ZERO).contains("out-of-range"));
        assert!(refused(|a| a.r = P256_N).contains("out-of-range"));
        assert!(refused(|a| a.s = U256::ZERO).contains("out-of-range"));
        assert!(refused(|a| a.s = P256_HALF_N + U256::from(1u8)).contains("out-of-range"));

        // The same assertion is not valid for another operation.
        let other = b256!("0x30d1a1a94f13e38c8fc3d6340cf7182a79c2664dca8224b70046ce2d40ff1337");
        assert!(
            matches!(good.check(other), Err(AaError::Signer(why)) if why.contains("different"))
        );

        // A synced passkey (both backup flags) is consistent, as is backup-eligible alone.
        for flags in [FLAG_BE | FLAG_BS, FLAG_BE] {
            let mut a = fork_assertion();
            set_flags(&mut a, FLAG_UP | FLAG_UV | flags);
            assert_eq!(a.check(FORK_HASH), Ok(()));
        }
    }
}
