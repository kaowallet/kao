//! Talking to a FIDO2 security key (YubiKey, Nitrokey) over USB: creating the credential an
//! account is built on, and getting its signature for an operation.
//!
//! Kao plays the part a browser plays in WebAuthn. It speaks CTAP2 to the key directly, chooses
//! the relying-party id ([`RP_ID`]), and writes the client data the key signs. That is what lets
//! this work on every desktop platform without a browser or an OS passkey service, and it is why
//! only hardware keys are supported, not platform passkeys.
//!
//! Two things differ from a hardware wallet:
//! - **The PIN goes through Kao.** A key has no keypad; the client collects the FIDO2 PIN and
//!   proves knowledge of it to the key. It is held only for the duration of one call.
//! - **The key shows nothing.** It asks for a touch and signs. The review on Kao's screen is the
//!   only place the user sees what they approve.
//!
//! Credentials are created *discoverable* (stored on the key), so an account can be found again
//! from the key alone if Kao's own records are lost. Each uses one of the key's credential slots.
//!
//! Every function here blocks on USB and on the user's touch: call them from a blocking task.

use std::panic::{AssertUnwindSafe, catch_unwind};

use alloy::primitives::{B256, Bytes, U256, uint};
use ctap_hid_fido2::fidokey::credential_management::credential_management_params::Credential;
use ctap_hid_fido2::fidokey::{GetAssertionArgsBuilder, MakeCredentialArgsBuilder};
use ctap_hid_fido2::public_key::{PublicKey, PublicKeyType};
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{FidoKeyHid, HidParam, LibCfg};
use secrecy::{ExposeSecret, SecretString};

use super::AaError;
use super::webauthn::Assertion;
use super::zerodev::{self, RP_ID, WebAuthnKey};
use crate::sanitize::escape_and_clamp;

/// Longest device-supplied text kept in a label or an error.
const MAX_DEVICE_TEXT: usize = 120;

/// The P-256 field prime and curve constant `b`, for [`key_from_point`]'s on-curve check.
const P256_P: U256 = uint!(0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff_U256);
const P256_B: U256 = uint!(0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b_U256);

/// A connected security key.
#[derive(Clone)]
pub struct Device {
    /// The key's own product name, escaped for display.
    pub label: String,
    param: HidParam,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl Device {
    /// A device that exists only as a label, for UI tests. Opening it fails.
    pub(crate) fn fake(label: &str) -> Self {
        Self {
            label: label.to_string(),
            param: HidParam::Path("kao-test-device".into()),
        }
    }
}

/// Give the system's HID layer a thread that lives as long as the process. Only macOS needs
/// it; elsewhere this does nothing.
///
/// hidapi keeps one HID manager for the whole process, created on first use and scheduled on
/// the run loop of whichever thread that was. IOKit goes on using that run loop without
/// keeping it alive: every device the manager later discovers is scheduled onto it. Kao's HID
/// work runs on the blocking pool, whose threads exit after a few idle seconds. Once the thread
/// of the first scan was gone, the next enumeration that met a device new to the manager wrote
/// to a freed run loop, and macOS killed the app with a trap inside IOKit (`trace trap`), which
/// is not a panic and so nothing [`guarded`] can catch. Having a parked thread make that first
/// use keeps the run loop valid for good.
///
/// Every entry point here calls it, so the order of calls doesn't matter. It is also called at
/// startup, because the Ledger stack links the same hidapi code and shares the manager: a
/// Ledger connected first would otherwise tie it to one of its own short-lived threads.
pub fn anchor_hid() {
    #[cfg(target_os = "macos")]
    hid_anchor();
}

/// The parked thread that made the process's first use of hidapi, started on the first call.
/// `None` if the system refused a new thread: HID work then goes on unanchored, as before.
/// Callers arriving while it starts wait for it, so nobody reaches hidapi ahead of it.
#[cfg(target_os = "macos")]
fn hid_anchor() -> Option<&'static std::thread::JoinHandle<()>> {
    static ANCHOR: std::sync::OnceLock<Option<std::thread::JoinHandle<()>>> =
        std::sync::OnceLock::new();
    ANCHOR
        .get_or_init(|| {
            let (done, wait) = std::sync::mpsc::channel();
            let anchor = std::thread::Builder::new()
                .name(HID_ANCHOR_THREAD.into())
                .spawn(move || {
                    // Listing keys is the library's lightest call that initializes hidapi.
                    let _ = guarded(ctap_hid_fido2::get_fidokey_devices);
                    let _ = done.send(());
                    loop {
                        std::thread::park();
                    }
                })
                .ok()?;
            let _ = wait.recv();
            Some(anchor)
        })
        .as_ref()
}

#[cfg(target_os = "macos")]
const HID_ANCHOR_THREAD: &str = "hid-anchor";

/// The FIDO security keys plugged in right now.
pub fn devices() -> Vec<Device> {
    anchor_hid();
    guarded(ctap_hid_fido2::get_fidokey_devices)
        .unwrap_or_default()
        .into_iter()
        .map(|info| Device {
            label: escape_and_clamp(info.product_string.trim(), MAX_DEVICE_TEXT),
            param: info.param,
        })
        .collect()
}

/// PIN attempts left before the key locks its FIDO2 application. Worth showing before asking
/// for the PIN: at zero the only way back is a reset that erases every credential on the key.
pub fn pin_retries(device: &Device) -> Result<u32, AaError> {
    let key = open(device)?;
    let retries = guarded(|| key.get_pin_retries())?.map_err(|e| device_error(&e.to_string()))?;
    Ok(u32::try_from(retries).unwrap_or(0))
}

/// Create a new credential on the key and return its public half.
///
/// `name` is stored on the key beside the credential and shown by key-management tools; it
/// should let the user tell their accounts apart. The key asks for a touch.
///
/// Nothing is on-chain yet. The returned key fixes an account's address under each
/// implementation, and should be proven able to sign ([`sign`]) before that address is funded.
pub fn create_credential(
    device: &Device,
    pin: &SecretString,
    name: &str,
) -> Result<WebAuthnKey, AaError> {
    let key = open(device)?;

    // A key keeps one discoverable credential per (relying party, user id): creating a second
    // with the same id silently replaces the first, and with it the only key to that account.
    // A random id makes every credential its own.
    let mut user_id = [0u8; 16];
    let mut challenge = [0u8; 32];
    getrandom::fill(&mut user_id)
        .and_then(|()| getrandom::fill(&mut challenge))
        .map_err(|_| AaError::Signer("no system randomness available".into()))?;
    let user = PublicKeyCredentialUserEntity::new(Some(&user_id), Some(name), Some(name));

    let args = MakeCredentialArgsBuilder::new(RP_ID, &challenge)
        .pin(pin.expose_secret())
        .user_entity(&user)
        .resident_key()
        .build();
    let attestation = guarded(|| key.make_credential_with_args(&args))?
        .map_err(|e| device_error(&e.to_string()))?;

    if !attestation.flags.user_verified_result {
        return Err(AaError::Signer(
            "security key did not verify its PIN; set a FIDO2 PIN on the key".into(),
        ));
    }
    if !matches!(
        attestation.credential_publickey.key_type,
        PublicKeyType::Ecdsa256
    ) {
        return Err(AaError::Unsupported(
            "security key did not create a P-256 credential".into(),
        ));
    }
    key_from_point(
        &attestation.credential_publickey.der,
        attestation.credential_descriptor.id.into(),
    )
}

/// A Kao credential found on a key: enough to rebuild the account it owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCredential {
    pub key: WebAuthnKey,
    /// The name stored beside it at creation (see [`create_credential`]). Device-supplied
    /// text: a hint for display, never an input to anything that is signed.
    pub name: String,
}

/// The Kao credentials stored on the key, so an account removed from Kao (or a wallet file that
/// was lost) can be rebuilt from the key alone. Needs the PIN but no touch, and signs nothing.
///
/// Empty when the key holds none. Fails on a key without FIDO2 credential management, which
/// can sign for an account but can't list them.
pub fn stored_credentials(
    device: &Device,
    pin: &SecretString,
) -> Result<Vec<StoredCredential>, AaError> {
    let fido = open(device)?;

    let relying_parties =
        match guarded(|| fido.credential_management_enumerate_rps(Some(pin.expose_secret())))? {
            Ok(found) => found,
            // An empty key answers the listing with "no credentials" rather than an empty list.
            Err(e) if e.to_string().contains("CTAP2_ERR_NO_CREDENTIALS") => return Ok(Vec::new()),
            Err(e) => return Err(listing_error(&e.to_string())),
        };
    let Some(kao) = relying_parties
        .iter()
        .find(|rp| rp.public_key_credential_rp_entity.id == RP_ID)
    else {
        return Ok(Vec::new());
    };
    let credentials = match guarded(|| {
        fido.credential_management_enumerate_credentials(Some(pin.expose_secret()), &kao.rpid_hash)
    })? {
        Ok(found) => found,
        Err(e) if e.to_string().contains("CTAP2_ERR_NO_CREDENTIALS") => return Ok(Vec::new()),
        Err(e) => return Err(listing_error(&e.to_string())),
    };

    Ok(credentials
        .into_iter()
        .filter_map(|c| stored_from_credential(&c))
        .collect())
}

/// One credential from a key's listing, when it could be a Kao account.
///
/// A credential that isn't a P-256 key, or whose DER isn't a valid P-256 point, was not made by
/// Kao: skip it rather than fail the whole listing over it.
fn stored_from_credential(c: &Credential) -> Option<StoredCredential> {
    if !matches!(c.public_key.key_type, PublicKeyType::Ecdsa256) {
        return None;
    }
    let key = key_from_point(
        &c.public_key.der,
        c.public_key_credential_descriptor.id.clone().into(),
    )
    .ok()?;
    Some(StoredCredential {
        key,
        name: escape_and_clamp(&c.public_key_credential_user_entity.name, MAX_DEVICE_TEXT),
    })
}

/// Turn a credential-management listing failure into a user-facing error. A key that can sign
/// but not list its credentials answers with a status naming no credential management.
fn listing_error(text: &str) -> AaError {
    if text.contains("CTAP1_ERR_INVALID_COMMAND") || text.contains("CTAP2_ERR_UNSUPPORTED") {
        AaError::Unsupported(
            "this security key can't list the accounts stored on it (it has no FIDO2 \
             credential management)"
                .into(),
        )
    } else {
        device_error(text)
    }
}

/// Have the key sign a hash (an operation's, or a message's challenge) with the credential
/// behind `key`. It asks for a touch.
///
/// The result is checked before it is returned: the assertion's flags and client data against
/// what the validator requires, and the signature itself against `key`. A wrong PIN, a different
/// key plugged in, or a key without a PIN therefore fails here with a reason, not on-chain.
pub fn sign(
    device: &Device,
    key: &WebAuthnKey,
    user_op_hash: B256,
    pin: &SecretString,
) -> Result<Assertion, AaError> {
    let fido = open(device)?;
    let client_data = zerodev::client_data(user_op_hash)?;

    // The library hashes what it is given as the challenge and sends that as the client data
    // hash, so handing it the client data itself makes the key sign exactly
    // `authenticatorData ‖ sha256(clientDataJSON)`.
    let args = GetAssertionArgsBuilder::new(RP_ID, client_data.as_bytes())
        .pin(pin.expose_secret())
        .credential_id(&key.credential_id)
        .build();
    let mut assertions = guarded(|| fido.get_assertion_with_args(&args))?
        .map_err(|e| device_error(&e.to_string()))?;
    if assertions.len() != 1 {
        return Err(AaError::Signer(
            "security key answered for more than one credential".into(),
        ));
    }
    let raw = assertions.remove(0);

    let public_key = PublicKey::with_der(&uncompressed_point(key), PublicKeyType::Ecdsa256);
    if !ctap_hid_fido2::verifier::verify_assertion(RP_ID, &public_key, client_data.as_bytes(), &raw)
    {
        return Err(AaError::Signer(
            "security key's signature does not match this account's key".into(),
        ));
    }

    let assertion = Assertion::from_der(raw.auth_data.into(), client_data, &raw.signature)?;
    assertion.check(user_op_hash)?;
    Ok(assertion)
}

fn open(device: &Device) -> Result<FidoKeyHid, AaError> {
    anchor_hid();
    // The library can print a touch prompt and debug traces to stdout; Kao shows its own.
    let cfg = LibCfg {
        enable_log: false,
        enable_keep_alive_msg: false,
        ..LibCfg::init()
    };
    guarded(|| FidoKeyHid::new(std::slice::from_ref(&device.param), &cfg))?.map_err(|_| {
        AaError::Signer("security key is not connected, or another program is using it".into())
    })
}

/// Run a library call, turning a panic into an error. The library `expect`s on HID
/// initialization, which fails on a machine without USB access (a sandbox, missing udev rules).
fn guarded<T>(call: impl FnOnce() -> T) -> Result<T, AaError> {
    catch_unwind(AssertUnwindSafe(call))
        .map_err(|_| AaError::Signer("USB security keys are not available on this system".into()))
}

/// `0x04 ‖ x ‖ y`, the SEC1 uncompressed point the library takes and returns.
fn uncompressed_point(key: &WebAuthnKey) -> [u8; 65] {
    let mut point = [0x04u8; 65];
    point[1..33].copy_from_slice(&key.x.to_be_bytes::<32>());
    point[33..].copy_from_slice(&key.y.to_be_bytes::<32>());
    point
}

/// A [`WebAuthnKey`] from the SEC1 uncompressed point a key returned at creation.
///
/// The point must be on the P-256 curve. An address is derived from these coordinates and may be
/// funded before the first signature is ever checked on-chain, so a mangled key has to be caught
/// here, where the cost is an error and not an unusable account.
fn key_from_point(point: &[u8], credential_id: Bytes) -> Result<WebAuthnKey, AaError> {
    let invalid = || AaError::Unsupported("security key returned an invalid public key".into());
    let [0x04, coordinates @ ..] = point else {
        return Err(invalid());
    };
    if coordinates.len() != 64 || credential_id.is_empty() {
        return Err(invalid());
    }
    let x = U256::from_be_slice(&coordinates[..32]);
    let y = U256::from_be_slice(&coordinates[32..]);
    if x >= P256_P || y >= P256_P {
        return Err(invalid());
    }
    // y² = x³ − 3x + b (mod p)
    let x_cubed = x.mul_mod(x, P256_P).mul_mod(x, P256_P);
    let three_x = x.mul_mod(U256::from(3u8), P256_P);
    let rhs = x_cubed
        .add_mod(P256_P - three_x, P256_P)
        .add_mod(P256_B, P256_P);
    if y.mul_mod(y, P256_P) != rhs {
        return Err(invalid());
    }
    let key = WebAuthnKey {
        x,
        y,
        credential_id,
    };
    key.validate()?;
    Ok(key)
}

/// A user-facing error from the library's text. CTAP status names are stable (they come from
/// the specification), so the cases a user can act on are matched by name; anything else is
/// passed on escaped, since part of it is device-supplied.
fn device_error(text: &str) -> AaError {
    let known = [
        ("CTAP2_ERR_PIN_INVALID", "wrong security key PIN"),
        (
            "CTAP2_ERR_PIN_BLOCKED",
            "security key PIN is blocked after too many wrong attempts; the key must be reset",
        ),
        (
            "CTAP2_ERR_PIN_AUTH_BLOCKED",
            "too many wrong PIN attempts; unplug the security key and plug it back in",
        ),
        (
            "CTAP2_ERR_PIN_NOT_SET",
            "the security key has no PIN; set a FIDO2 PIN on the key first",
        ),
        (
            "CTAP2_ERR_PIN_REQUIRED",
            "the security key requires its PIN",
        ),
        (
            "CTAP2_ERR_NO_CREDENTIALS",
            "this security key does not hold the account's credential",
        ),
        (
            "CTAP2_ERR_KEY_STORE_FULL",
            "the security key has no free credential slot",
        ),
        (
            "CTAP2_ERR_OPERATION_DENIED",
            "the security key denied the request",
        ),
        (
            "CTAP2_ERR_USER_ACTION_TIMEOUT",
            "the security key was not touched in time",
        ),
        (
            "CTAP2_ERR_ACTION_TIMEOUT",
            "the security key was not touched in time",
        ),
        (
            "CTAP2_ERR_KEEPALIVE_CANCEL",
            "the request was cancelled on the security key",
        ),
    ];
    // Longest name first, so `PIN_AUTH_BLOCKED` is not read as a shorter name's prefix.
    let message = known
        .iter()
        .filter(|(name, _)| text.contains(name))
        .max_by_key(|(name, _)| name.len())
        .map(|(_, message)| (*message).to_string())
        .unwrap_or_else(|| {
            format!(
                "security key error: {}",
                escape_and_clamp(text, MAX_DEVICE_TEXT)
            )
        });
    AaError::Signer(message)
}

#[cfg(test)]
mod tests {
    use super::super::account::Implementation;
    use super::super::zerodev::tests::fork_key;
    use super::*;

    fn fork_point() -> [u8; 65] {
        uncompressed_point(&fork_key())
    }

    #[test]
    fn a_real_p256_point_round_trips() {
        let key = key_from_point(&fork_point(), fork_key().credential_id).unwrap();
        assert_eq!(key, fork_key());
        assert_eq!(uncompressed_point(&key), fork_point());
    }

    /// The P-256 base point, from the curve's definition (SEC 2): proof the equation and
    /// constants are right independently of the fork key.
    #[test]
    fn the_curve_generator_is_on_the_curve() {
        let generator = WebAuthnKey {
            x: uint!(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296_U256),
            y: uint!(0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5_U256),
            credential_id: Bytes::from_static(&[1]),
        };
        let point = uncompressed_point(&generator);
        assert_eq!(
            key_from_point(&point, generator.credential_id.clone()),
            Ok(generator)
        );
    }

    #[test]
    fn points_off_the_curve_or_malformed_are_refused() {
        let id = || Bytes::from_static(&[1]);
        let refused = |point: &[u8], id: Bytes| {
            assert!(
                matches!(key_from_point(point, id), Err(AaError::Unsupported(_))),
                "{point:02x?}"
            );
        };

        let mut off_curve = fork_point();
        off_curve[64] ^= 1;
        refused(&off_curve, id());

        let mut compressed = fork_point();
        compressed[0] = 0x02;
        refused(&compressed, id());

        refused(&fork_point()[..64], id());
        refused(&[fork_point().as_slice(), &[0]].concat(), id());
        refused(&[], id());
        // The point at "x = 0, y = 0" and coordinates at or above the field prime.
        refused(&[&[0x04][..], &[0u8; 64]].concat(), id());
        refused(&[&[0x04][..], &[0xffu8; 64]].concat(), id());
        // A credential with no id can never be asked to sign.
        refused(&fork_point(), Bytes::new());
    }

    #[test]
    fn device_errors_become_actionable_messages() {
        let message = |text: &str| match device_error(text) {
            AaError::Signer(m) => m,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            message("response_status err = 0x31 CTAP2_ERR_PIN_INVALID   PIN Invalid."),
            "wrong security key PIN"
        );
        assert!(message("0x32 CTAP2_ERR_PIN_BLOCKED PIN Blocked.").contains("reset"));
        // Not mistaken for a shorter status name it contains.
        assert!(message("0x34 CTAP2_ERR_PIN_AUTH_BLOCKED").contains("unplug"));
        assert!(message("0x35 CTAP2_ERR_PIN_NOT_SET").contains("no PIN"));
        assert!(message("0x2E CTAP2_ERR_NO_CREDENTIALS").contains("does not hold"));
        assert!(message("0x28 CTAP2_ERR_KEY_STORE_FULL").contains("slot"));

        let unknown = message("read err = something\nodd \u{202e}here");
        assert!(unknown.starts_with("security key error: read err"));
        assert!(!unknown.contains('\n') && !unknown.contains('\u{202e}'));
    }

    /// A credential as credential management would return it, before any filtering.
    fn listed_credential(der: &[u8], id: &[u8], name: &str) -> Credential {
        let mut c = Credential {
            public_key: PublicKey::with_der(der, PublicKeyType::Ecdsa256),
            ..Default::default()
        };
        c.public_key_credential_descriptor.id = id.to_vec();
        c.public_key_credential_user_entity.name = name.into();
        c
    }

    #[test]
    fn a_valid_kao_credential_is_listed_with_its_key_id_and_name() {
        let credential =
            listed_credential(&fork_point(), &fork_key().credential_id, "Kao (Kernel)");
        let stored = stored_from_credential(&credential).expect("valid credential");

        assert_eq!(stored.key, fork_key());
        assert_eq!(stored.key.credential_id, fork_key().credential_id);
        assert_eq!(stored.name, "Kao (Kernel)");
    }

    #[test]
    fn a_stored_credential_keeps_the_credential_id_bytes_exactly() {
        // The id is what `sign` asks the key for, so no trimming, decoding or re-encoding.
        let id = [0x00, 0x01, 0x02, 0xfe, 0xff, 0x00, 0x42];
        let credential = listed_credential(&fork_point(), &id, "Kao");

        let stored = stored_from_credential(&credential).expect("valid credential");
        assert_eq!(stored.key.credential_id.as_ref(), id.as_slice());
    }

    #[test]
    fn credentials_that_are_not_ecdsa_are_skipped() {
        for key_type in [PublicKeyType::Ed25519, PublicKeyType::Unknown] {
            let mut credential =
                listed_credential(&fork_point(), &fork_key().credential_id, "Kao (Kernel)");
            credential.public_key.key_type = key_type;

            assert!(stored_from_credential(&credential).is_none());
        }
    }

    #[test]
    fn credentials_with_invalid_points_are_skipped() {
        let mut off_curve = fork_point();
        off_curve[64] ^= 1;
        let mut compressed = fork_point();
        compressed[0] = 0x02;
        let truncated = fork_point()[..64].to_vec();
        let invalid = [
            off_curve.to_vec(),
            compressed.to_vec(),
            truncated,
            Vec::new(),
            // The point at "x = 0, y = 0".
            [&[0x04][..], &[0u8; 64]].concat(),
        ];

        for der in invalid {
            let credential = listed_credential(&der, &[1], "Kao");
            assert!(stored_from_credential(&credential).is_none(), "{der:02x?}");
        }
    }

    #[test]
    fn credentials_without_a_credential_id_are_skipped() {
        let credential = listed_credential(&fork_point(), &[], "Kao");
        assert!(stored_from_credential(&credential).is_none());
    }

    #[test]
    fn stored_names_are_escaped_and_clamped() {
        let hostile = "Kao\u{202e}\nwallet";
        let credential = listed_credential(&fork_point(), &[1], hostile);
        let stored = stored_from_credential(&credential).expect("valid credential");

        // Escaped visibly (not silently stripped), so the name still says what was stored.
        assert!(!stored.name.contains('\u{202e}') && !stored.name.contains('\n'));
        assert!(!stored.name.chars().any(char::is_control));
        assert!(stored.name.contains("\\u{202E}") && stored.name.contains("\\u{000A}"));

        let long = "x".repeat(MAX_DEVICE_TEXT + 40);
        let credential = listed_credential(&fork_point(), &[1], &long);
        let stored = stored_from_credential(&credential).expect("valid credential");
        assert_eq!(stored.name.chars().count(), MAX_DEVICE_TEXT + 1);
        assert!(stored.name.ends_with('…'));
    }

    #[test]
    fn a_key_without_credential_management_is_unsupported() {
        for text in [
            "response_status err = 0x01 CTAP1_ERR_INVALID_COMMAND Invalid command.",
            "response_status err = 0x3b CTAP2_ERR_UNSUPPORTED Unsupported.",
        ] {
            match listing_error(text) {
                AaError::Unsupported(message) => {
                    assert!(message.contains("credential management"), "{message}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn listing_errors_report_a_wrong_pin_and_escape_unknown_text() {
        assert_eq!(
            listing_error("response_status err = 0x31 CTAP2_ERR_PIN_INVALID PIN Invalid."),
            AaError::Signer("wrong security key PIN".into())
        );

        match listing_error("read err = something\nodd \u{202e}here") {
            AaError::Signer(message) => {
                assert!(message.starts_with("security key error: read err"));
                assert!(!message.contains('\n') && !message.contains('\u{202e}'));
            }
            other => panic!("{other:?}"),
        }
    }

    // ---- Manual tests: need a real security key, so they never run in CI. ----
    //
    //   cargo test --locked aa::ctap::tests::manual -- --ignored --nocapture --test-threads=1

    /// Lists connected keys and their remaining PIN attempts. No PIN, no touch, changes nothing.
    #[test]
    #[ignore = "needs a security key plugged in"]
    fn manual_list_devices() {
        let found = devices();
        println!("{} security key(s) found", found.len());
        for device in &found {
            println!("- {}: PIN retries {:?}", device.label, pin_retries(device));
        }
        assert!(!found.is_empty(), "no FIDO security key found");
    }

    /// Lists the Kao credentials on the plugged-in key, with the address each would own.
    /// Needs the PIN in `KAO_FIDO_PIN`; no touch, and nothing is written to the key.
    #[test]
    #[ignore = "needs a security key and its PIN in KAO_FIDO_PIN"]
    fn manual_list_credentials() {
        let pin: SecretString = std::env::var("KAO_FIDO_PIN")
            .expect("set KAO_FIDO_PIN to the key's FIDO2 PIN")
            .into();
        let found = devices();
        assert_eq!(found.len(), 1, "plug in exactly one security key");
        let stored = stored_credentials(&found[0], &pin).expect("list credentials");
        println!("{} Kao credential(s) on {}", stored.len(), found[0].label);
        for c in stored {
            println!("- {:?}, credential id {}", c.name, c.key.credential_id);
            for implementation in Implementation::ALL {
                let account = implementation.account(c.key.clone(), U256::ZERO).unwrap();
                println!("    {:<22}= {}", implementation.label(), account.address());
            }
        }
    }

    /// Creates a credential, derives both accounts from it, and signs a test hash with it.
    ///
    /// Needs the key's FIDO2 PIN in `KAO_FIDO_PIN` and two touches. It **uses one credential
    /// slot** on the key under `kaowallet.com` (named "Kao manual test"); remove it afterwards
    /// with the vendor's tool, e.g. `ykman fido credentials delete`.
    #[test]
    #[ignore = "needs a security key, its PIN in KAO_FIDO_PIN, and two touches"]
    fn manual_create_and_sign() {
        let pin: SecretString = std::env::var("KAO_FIDO_PIN")
            .expect("set KAO_FIDO_PIN to the key's FIDO2 PIN")
            .into();
        let found = devices();
        assert_eq!(found.len(), 1, "plug in exactly one security key");
        let device = &found[0];
        println!("using {}", device.label);

        println!("touch the key to create the credential...");
        let key = create_credential(device, &pin, "Kao manual test").expect("create credential");
        println!("x             = {:#066x}", key.x);
        println!("y             = {:#066x}", key.y);
        println!("credential id = {}", key.credential_id);
        for implementation in Implementation::ALL {
            let account = implementation.account(key.clone(), U256::ZERO).unwrap();
            println!("{:<22}= {}", implementation.label(), account.address());
        }

        let hash = B256::repeat_byte(0x42);
        println!("touch the key again to sign...");
        let assertion = sign(device, &key, hash, &pin).expect("sign");
        println!("authenticatorData = {}", assertion.authenticator_data);
        println!("clientDataJSON    = {}", assertion.client_data_json);
        println!("r                 = {:#066x}", assertion.r);
        println!("s                 = {:#066x}", assertion.s);
        let signature = zerodev::signature(&assertion, hash, 1).expect("signature");
        println!("userOp signature  = {signature}");

        // An assertion is bound to the hash it was made for.
        assert!(zerodev::signature(&assertion, B256::repeat_byte(0x43), 1).is_err());
        println!("OK");
    }

    /// The crash this guards against can't be staged here (it takes a device arriving after
    /// the first scan's thread has exited), so these pin what prevents it: hidapi's first use
    /// is made by one named thread that is not the caller's and never ends.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_hid_anchor_is_one_parked_thread_that_outlives_its_callers() {
        anchor_hid();
        let anchor = hid_anchor().expect("the anchor thread started");
        assert_eq!(anchor.thread().name(), Some(HID_ANCHOR_THREAD));
        assert_ne!(anchor.thread().id(), std::thread::current().id());

        // Every later call, from any thread, finds the same one.
        let id = anchor.thread().id();
        let seen: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    anchor_hid();
                    hid_anchor().map(|a| a.thread().id())
                })
            })
            .map(|t| t.join().unwrap())
            .collect();
        assert!(seen.iter().all(|s| *s == Some(id)), "{seen:?}");

        // Parked, not finished: its run loop is what the HID manager is scheduled on.
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!anchor.is_finished());
        // A stray wake-up doesn't end it either.
        anchor.thread().unpark();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!anchor.is_finished());
    }

    /// Every way into the key goes through the anchor first, whichever thread asks and
    /// however many of those threads have come and gone since.
    #[cfg(target_os = "macos")]
    #[test]
    fn scans_from_threads_that_come_and_go_all_go_through_the_anchor() {
        for _ in 0..5 {
            let anchored = std::thread::spawn(|| {
                let _ = devices();
                // A device that isn't there: `open` fails, after anchoring.
                assert!(pin_retries(&Device::fake("gone")).is_err());
                hid_anchor().is_some_and(|a| !a.is_finished())
            })
            .join()
            .unwrap();
            assert!(anchored);
        }
    }
}
