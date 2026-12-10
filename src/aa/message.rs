//! Message signatures from a security-key account: ERC-1271, and ERC-6492 while the account is
//! not deployed yet.
//!
//! An account is a contract, so it can't produce the 65-byte signature a dapp recovers an
//! address from. A dapp instead asks the account itself: `isValidSignature(digest, signature)`
//! (ERC-1271), where `digest` is what an EOA would have signed (the EIP-191 hash of a
//! `personal_sign` message, or an EIP-712 digest) and `signature` is whatever the account's code
//! accepts. Here that is a WebAuthn assertion from the account's key, in the validator's format
//! ([`super::zerodev`]), framed the way each contract picks its validator.
//!
//! The two contracts differ in what the key has to sign and how the result is framed, which is
//! [`Account::message_challenge`] and [`Account::message_signature`]:
//!
//! | | the key signs | `signature` |
//! |---|---|---|
//! | Kernel v3.3 | `Kernel(bytes32 hash)` under the account's EIP-712 domain | `0x00 ‖ assertion` |
//! | Nexus 1.3.3 | the digest itself | `validator ‖ assertion` |
//!
//! So a Kernel signature is bound to one account on one chain, and a Nexus signature is not
//! (see [`super::nexus::NexusAccount::message_challenge`]). Kao therefore signs messages from
//! Kernel accounts only ([`super::account::Implementation::signs_messages`]): [`sign`] refuses
//! a Nexus account before its key is asked. The Nexus layout stays here, with its vectors, as
//! the record of what that contract accepts.
//!
//! An account that has never sent an operation has no code to ask. ERC-6492 covers that: the
//! signature is wrapped with the factory call that would deploy the account, and a verifier
//! that knows the standard runs that deployment in simulation first ([`wrap_erc6492`]). A
//! verifier that doesn't will reject it, and nothing Kao sends can change that.
//!
//! Everything here was checked on a mainnet fork (block 26562530) against both deployed
//! contracts, with an openssl-style P-256 key standing in for the security key: both layouts
//! above returned the ERC-1271 magic value, for a `personal_sign` and for typed data, through
//! the precompile and through the fallback verifier; the other candidates (the digest unwrapped
//! for Kernel, an EIP-191 re-hash for either, a missing prefix, the Nexus default lane, an
//! assertion without user verification) were all refused; and before deployment the wrapped
//! form was accepted by viem's `verifyMessage` / `verifyTypedData` and by the ERC-6492
//! reference validator called directly. Those values are the vectors in the tests below.

use super::account::Account;
use super::send::Credential;
use super::userop::Factory;
use super::{AaError, send};
use crate::net::redact_urls;
use crate::sanitize::escape_and_clamp;
use alloy::network::Ethereum;
use alloy::primitives::{Address, B256, Bytes, b256, hex};
use alloy::providers::Provider;
use alloy::rpc::types::TransactionRequest;
use alloy::sol_types::SolValue;

/// The 32 bytes that end an ERC-6492 signature.
pub const ERC6492_SUFFIX: B256 =
    b256!("0x6492649264926492649264926492649264926492649264926492649264926492");

const MAX_REMOTE_TEXT: usize = 200;

/// Creation code of the ERC-6492 reference `ValidateSigOffchain` contract, as viem ships it.
///
/// It is never deployed. Sent as the data of an `eth_call` with no recipient, followed by
/// `abi.encode(signer, hash, signature)`, its constructor checks the signature (deploying a
/// counterfactual account first, inside the simulation) and returns one byte: `0x01` or `0x00`.
/// That is the check most dapps run, which is why [`verify`] runs the same one.
const VALIDATOR_CREATION_CODE: [u8; 1709] = hex!(
    "608060405234801561001057600080fd5b506040516106ad3803806106ad83398101604081905261"
    "002f91610537565b600061003c848484610048565b9050806000526001601ff35b60007f64926492"
    "6492649264926492649264926492649264926492649264926492649261007483610425565b036101"
    "e7576000606080848060200190518101906100929190610590565b60405192955090935091506000"
    "906001600160a01b038516906100b69085906105f6565b6000604051808303816000865af1915050"
    "3d80600081146100f3576040519150601f19603f3d011682016040523d82523d6000602084013e61"
    "00f8565b606091505b50509050876001600160a01b03163b60000361016057806101605760405162"
    "461bcd60e51b815260206004820152601e60248201527f5369676e617475726556616c696461746f"
    "723a206465706c6f796d656e74000060448201526064015b60405180910390fd5b604051630b135d"
    "3f60e11b808252906001600160a01b038a1690631626ba7e90610190908b90879060040161061256"
    "5b602060405180830381865afa1580156101ad573d6000803e3d6000fd5b505050506040513d601f"
    "19601f820116820180604052508101906101d1919061064c565b6001600160e01b03191614945050"
    "50505061041e565b6001600160a01b0384163b1561027a57604051630b135d3f60e11b8082529060"
    "01600160a01b03861690631626ba7e906102279087908790600401610612565b6020604051808303"
    "81865afa158015610244573d6000803e3d6000fd5b505050506040513d601f19601f820116820180"
    "60405250810190610268919061064c565b6001600160e01b03191614905061041e565b8151604114"
    "6102df5760405162461bcd60e51b815260206004820152603a602482015260008051602061068d83"
    "398151915260448201527f3a20696e76616c6964207369676e6174757265206c656e677468000000"
    "0000006064820152608401610157565b6102e761043e565b50602082015160408084015184518593"
    "92600091859190811061030c5761030c610676565b016020015160f81c9050601b81148015906103"
    "2b57508060ff16601c14155b1561038c5760405162461bcd60e51b815260206004820152603b6024"
    "82015260008051602061068d83398151915260448201527f3a20696e76616c6964207369676e6174"
    "75726520762076616c756500000000006064820152608401610157565b6040805160008082526020"
    "82018084528a905260ff841692820192909252606081018590526080810184905260019060a00160"
    "20604051602081039080840390855afa1580156103e0573d6000803e3d6000fd5b5050604051601f"
    "1901519150506001600160a01b038116158015906104165750886001600160a01b03168160016001"
    "60a01b0316145b955050505050505b9392505050565b600060208251101561043657600080fd5b50"
    "8051015190565b60405180606001604052806003906020820280368337509192915050565b600160"
    "0160a01b038116811461047157600080fd5b50565b634e487b7160e01b6000526041600452602460"
    "00fd5b60005b838110156104a557818101518382015260200161048d565b50506000910152565b60"
    "0082601f8301126104bf57600080fd5b81516001600160401b038111156104d8576104d861047456"
    "5b604051601f8201601f19908116603f011681016001600160401b03811182821017156105065761"
    "0506610474565b60405281815283820160200185101561051e57600080fd5b61052f826020830160"
    "20870161048a565b949350505050565b60008060006060848603121561054c57600080fd5b835161"
    "05578161045c565b6020850151604086015191945092506001600160401b0381111561057a576000"
    "80fd5b610586868287016104ae565b9150509250925092565b6000806000606084860312156105a5"
    "57600080fd5b83516105b08161045c565b60208501519093506001600160401b038111156105cc57"
    "600080fd5b6105d8868287016104ae565b604086015190935090506001600160401b038111156105"
    "7a57600080fd5b6000825161060881846020870161048a565b9190910192915050565b8281526040"
    "60208201526000825180604084015261063781606085016020870161048a565b601f01601f191691"
    "9091016060019392505050565b60006020828403121561065e57600080fd5b81516001600160e01b"
    "03198116811461041e57600080fd5b634e487b7160e01b600052603260045260246000fdfe536967"
    "6e617475726556616c696461746f72237265636f7665725369676e6572"
);

/// Whether the account has code on the provider's chain. Until it does, its message signatures
/// have to carry its deployment ([`wrap_erc6492`]).
pub async fn is_deployed<P: Provider<Ethereum>>(
    provider: &P,
    address: Address,
) -> Result<bool, String> {
    provider
        .get_code_at(address)
        .await
        .map(|code| !code.is_empty())
        .map_err(node_error)
}

/// `abi.encode(factory, factoryCalldata, signature) ‖ magic`: a signature a verifier can check
/// before the account exists, by running the factory call first.
pub fn wrap_erc6492(factory: &Factory, signature: &[u8]) -> Bytes {
    let mut out = (
        factory.address,
        factory.data.clone(),
        Bytes::copy_from_slice(signature),
    )
        .abi_encode_params();
    out.extend_from_slice(ERC6492_SUFFIX.as_slice());
    out.into()
}

/// The signature to answer a dapp with, from a security key's assertion over
/// [`Account::message_challenge`] for `digest`: what [`sign`] produces, with the assertion in
/// hand.
///
/// `deployed` is whether the account has code on `chain_id` ([`is_deployed`]). A deployed
/// account answers with the bare ERC-1271 form, which contracts that know nothing of ERC-6492
/// (a token's `permit`, an order book) can check; an undeployed one has only the wrapped form.
#[cfg(test)]
pub fn signature(
    account: &dyn Account,
    assertion: &super::webauthn::Assertion,
    digest: B256,
    chain_id: u64,
    deployed: bool,
) -> Result<Bytes, AaError> {
    let challenge = account.message_challenge(digest, chain_id);
    let inner =
        account.message_signature(&super::zerodev::signature(assertion, challenge, chain_id)?);
    Ok(frame(account, inner, deployed))
}

/// Have the account's key sign a message digest, returning the signature to answer with (see
/// [`signature`] for its forms).
///
/// For a security key this blocks on USB and on the user's touch: call it from a blocking
/// task. Exactly one security key must be plugged in.
pub fn sign(
    account: &dyn Account,
    digest: B256,
    chain_id: u64,
    deployed: bool,
    credential: &Credential<'_>,
) -> Result<Bytes, AaError> {
    if !account.implementation().signs_messages() {
        return Err(AaError::Unsupported(format!(
            "a {} account can't sign messages: its contract doesn't tie a message signature \
             to one account",
            account.implementation().short_label()
        )));
    }
    if !send::supports_chain(chain_id) {
        return Err(AaError::Unsupported(format!(
            "{} accounts are not available on chain {chain_id} yet",
            account.owner().kind()
        )));
    }
    let challenge = account.message_challenge(digest, chain_id);
    let inner = account.message_signature(&send::owner_signature(
        account.owner(),
        challenge,
        chain_id,
        credential,
    )?);
    Ok(frame(account, inner, deployed))
}

/// The bare ERC-1271 signature for a deployed account; wrapped in its deployment otherwise.
fn frame(account: &dyn Account, inner: Bytes, deployed: bool) -> Bytes {
    if deployed {
        inner
    } else {
        wrap_erc6492(&account.factory(), &inner)
    }
}

/// Why [`verify`] didn't confirm a signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unverified {
    /// The chain answered, and the answer is no. Asking again gets the same answer.
    Rejected,
    /// The check couldn't be run or its answer read: nothing was learned about the signature.
    Unreachable(String),
}

/// The `eth_call` data that asks the ERC-6492 validator about a signature.
fn verify_call(account: Address, digest: B256, signature: &[u8]) -> Bytes {
    let mut data = VALIDATOR_CREATION_CODE.to_vec();
    data.extend_from_slice(
        &(account, digest, Bytes::copy_from_slice(signature)).abi_encode_params(),
    );
    data.into()
}

/// Ask the chain whether `signature` is `account`'s signature over `digest`, the way a dapp
/// will: bare ERC-1271 if the account is deployed, through its ERC-6492 wrapping if not.
///
/// A signature should pass this before a dapp sees it. It catches what no local check can: a
/// layout this module got wrong, a key that is no longer the account's, a chain where the
/// contracts behave differently.
pub async fn verify<P: Provider<Ethereum>>(
    provider: &P,
    account: Address,
    digest: B256,
    signature: &[u8],
) -> Result<(), Unverified> {
    let call = TransactionRequest::default().input(verify_call(account, digest, signature).into());
    let answer = provider
        .call(call)
        .await
        .map_err(|e| Unverified::Unreachable(node_error(e)))?;
    match answer.as_ref() {
        [0x01] => Ok(()),
        [0x00] => Err(Unverified::Rejected),
        _ => Err(Unverified::Unreachable(
            "the signature check returned something that isn't a verdict".into(),
        )),
    }
}

/// A node's error as text safe to show: URLs (which often embed an API key) redacted, and
/// whatever the node supplied escaped and clamped.
fn node_error(e: impl std::fmt::Display) -> String {
    escape_and_clamp(&redact_urls(&e.to_string()), MAX_REMOTE_TEXT)
}

#[cfg(test)]
mod tests {
    use alloy::primitives::{U256, address, bytes, keccak256, uint};
    use alloy::providers::ProviderBuilder;
    use serde_json::{Value, json};

    use super::super::account::Implementation;
    use super::super::bundler::tests::serve;
    use super::super::webauthn::Assertion;
    use super::super::zerodev::{self, WEBAUTHN_VALIDATOR, WebAuthnKey};
    use super::*;

    /// The P-256 key of the message-signature fork run (its private half was a fixed test
    /// scalar) and the made-up credential id it was installed under.
    fn fork_key() -> WebAuthnKey {
        WebAuthnKey {
            x: uint!(0x384021fff395fe87b15487ef911b88b6b4dd6a8017dbd72e472077d98df5b175_U256),
            y: uint!(0x1e4b82c87d4a7e7aee9c72bb6d728a8ce228fa0c5fe2808777558f657996cada_U256),
            credential_id: bytes!(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            ),
        }
    }

    const MESSAGE: &str = "Kao fork check: ERC-1271 message";
    /// `personal_sign`'s EIP-191 digest of [`MESSAGE`]: what the dapp passes to
    /// `isValidSignature`.
    const DIGEST: B256 =
        b256!("0xc4528d5dd71a841f504c57396eba42fc59d9708d6a77dd1e94383e03617c0a18");
    /// What Kernel handed its validator for [`DIGEST`] on chain 1.
    const KERNEL_CHALLENGE: B256 =
        b256!("0x8e620bfca57283c70f97c6a7a4701d2c635c9b88184621835cd53bea86623027");

    fn account(implementation: Implementation) -> Box<dyn Account> {
        implementation.account(fork_key(), U256::ZERO).unwrap()
    }

    /// The assertion each account's `isValidSignature` accepted on the fork: the same
    /// authenticator data, and the client data and signature for that account's challenge.
    fn fork_assertion(implementation: Implementation) -> Assertion {
        let (challenge, r, s) = match implementation {
            Implementation::Kernel => (
                KERNEL_CHALLENGE,
                uint!(0x04db36d2dca46031bbdefa00cc723f57d3a020f228f78a299e6bb49443634889_U256),
                uint!(0x2702347ff78f792436519c7303d86436e65a37b4e3696e91820f6a008282252f_U256),
            ),
            Implementation::Nexus => (
                DIGEST,
                uint!(0xf411a6eb341f401389dd59235407016d8700f8e241ae387442c04630dbdac8e7_U256),
                uint!(0x3416350aed4629ab9133ea3948e229e9ed210e24aa19ca2e3404e7139488efed_U256),
            ),
        };
        Assertion {
            authenticator_data: bytes!(
                "23ffd5789ef397ea4ef50194a7cade20af556a28d9a6dbacfbb0e065661e5e0f0500000007"
            ),
            client_data_json: zerodev::client_data(challenge).unwrap(),
            r,
            s,
        }
    }

    #[test]
    fn the_fork_accounts_are_the_ones_this_key_derives() {
        assert_eq!(alloy::primitives::eip191_hash_message(MESSAGE), DIGEST);
        assert_eq!(
            account(Implementation::Kernel).address(),
            address!("0x868ad76f1c750fc1c4f51989f33ad6ee3d4245d6")
        );
        assert_eq!(
            account(Implementation::Nexus).address(),
            address!("0x54732f28e42edc59de1f9df2e1f24bdd0c607417")
        );
    }

    /// Kernel wraps the digest under its own domain; Nexus passes it through. On the fork each
    /// account refused the other's form.
    #[test]
    fn each_contract_has_the_key_sign_the_hash_it_gives_its_validator() {
        let kernel = account(Implementation::Kernel);
        assert_eq!(kernel.message_challenge(DIGEST, 1), KERNEL_CHALLENGE);
        // Bound to the chain and to the account.
        assert_ne!(kernel.message_challenge(DIGEST, 10), KERNEL_CHALLENGE);
        let second = Implementation::Kernel
            .account(fork_key(), U256::from(1u8))
            .unwrap();
        assert_ne!(second.message_challenge(DIGEST, 1), KERNEL_CHALLENGE);

        // Bound to neither: the fork's second Nexus account accepted the first one's signature.
        let nexus = account(Implementation::Nexus);
        assert_eq!(nexus.message_challenge(DIGEST, 1), DIGEST);
        assert_eq!(nexus.message_challenge(DIGEST, 10), DIGEST);
    }

    /// The exact bytes `isValidSignature` returned the magic value for, by hash.
    #[test]
    fn a_deployed_account_answers_with_what_its_contract_accepted() {
        let kernel = Implementation::Kernel;
        let sig = signature(
            account(kernel).as_ref(),
            &fork_assertion(kernel),
            DIGEST,
            1,
            true,
        )
        .unwrap();
        assert_eq!(sig.len(), 481);
        assert_eq!(sig[0], 0x00);
        assert_eq!(
            keccak256(&sig),
            b256!("0xcffc89d8e27e431678b18cd3304925a2fc2770605bcb75358a6bda43cc01d89d")
        );

        let nexus = Implementation::Nexus;
        let sig = signature(
            account(nexus).as_ref(),
            &fork_assertion(nexus),
            DIGEST,
            1,
            true,
        )
        .unwrap();
        assert_eq!(sig.len(), 500);
        assert_eq!(sig[..20], WEBAUTHN_VALIDATOR[..]);
        assert_eq!(
            keccak256(&sig),
            b256!("0x9a44870e184176804cf49b4955ee567db98c31d2a397c86e5b7d52e5a385e91a")
        );
    }

    /// The exact bytes viem's `verifyMessage` and the reference validator accepted while the
    /// accounts had no code, by hash.
    #[test]
    fn an_undeployed_account_answers_with_its_deployment_wrapped_around_it() {
        for (implementation, len, hash) in [
            (
                Implementation::Kernel,
                1248,
                b256!("0xb6d1f7a73bdd5aba2d7b837232c074f57e1bd1e223c72862e3d1e43b0be77863"),
            ),
            (
                Implementation::Nexus,
                1152,
                b256!("0xadf38c29145bf7ced04eb8ec9618f0a28ac898e2d1ef6a642bc124cc2fb8d8dd"),
            ),
        ] {
            let account = account(implementation);
            let assertion = fork_assertion(implementation);
            let wrapped = signature(account.as_ref(), &assertion, DIGEST, 1, false).unwrap();
            assert_eq!(wrapped.len(), len, "{implementation:?}");
            assert_eq!(keccak256(&wrapped), hash, "{implementation:?}");
            assert_eq!(wrapped[len - 32..], ERC6492_SUFFIX[..]);
            // The factory call is the one the account's first operation would make.
            assert_eq!(wrapped[12..32], account.factory().address[..]);
            // What is wrapped is the deployed form, unchanged.
            let bare = signature(account.as_ref(), &assertion, DIGEST, 1, true).unwrap();
            let end = len - 32;
            let padded = bare.len().div_ceil(32) * 32;
            assert_eq!(wrapped[end - padded..end - padded + bare.len()], bare[..]);
        }
    }

    #[test]
    fn an_assertion_over_another_hash_is_refused() {
        // The Nexus assertion signed the bare digest; Kernel needs its wrapping signed.
        let kernel = account(Implementation::Kernel);
        let crossed = fork_assertion(Implementation::Nexus);
        assert!(matches!(
            signature(kernel.as_ref(), &crossed, DIGEST, 1, true),
            Err(AaError::Signer(_))
        ));
        // Right account, another message.
        let good = fork_assertion(Implementation::Kernel);
        assert!(matches!(
            signature(kernel.as_ref(), &good, B256::repeat_byte(0x42), 1, true),
            Err(AaError::Signer(_))
        ));
        // Right message, another chain: Kernel's wrapping names the chain.
        assert!(matches!(
            signature(kernel.as_ref(), &good, DIGEST, 10, true),
            Err(AaError::Signer(_))
        ));
    }

    #[test]
    fn a_chain_without_the_checked_verifier_is_refused_before_the_key_is_asked() {
        let pin: secrecy::SecretString = "0000".to_string().into();
        let pin = Credential::Pin(&pin);
        let kernel = account(Implementation::Kernel);
        assert!(matches!(
            sign(kernel.as_ref(), DIGEST, 137, true, &pin),
            Err(AaError::Unsupported(_))
        ));
    }

    /// Its signature would be good for every Nexus account the key owns, so none is made.
    #[test]
    fn a_nexus_account_is_refused_before_the_key_is_asked() {
        let pin: secrecy::SecretString = "0000".to_string().into();
        let pin = Credential::Pin(&pin);
        let nexus = account(Implementation::Nexus);
        for deployed in [true, false] {
            assert!(matches!(
                sign(nexus.as_ref(), DIGEST, 1, deployed, &pin),
                Err(AaError::Unsupported(why)) if why.contains("Nexus")
            ));
        }
    }

    /// The wrapping read back the way a verifier reads it: strip the magic, decode
    /// `(address, bytes, bytes)`.
    #[test]
    fn an_erc6492_wrapping_decodes_to_its_factory_call_and_signature() {
        let factory = Factory {
            address: address!("0x00000000000000000000000000000000000Fac70"),
            data: bytes!("c5265d5d0011"),
        };
        for inner in [&[][..], &[0x00, 0x01, 0x02][..], &[0x6a; 481][..]] {
            let wrapped = wrap_erc6492(&factory, inner);
            let (body, suffix) = wrapped.split_at(wrapped.len() - 32);
            assert_eq!(suffix, ERC6492_SUFFIX.as_slice());
            assert_eq!(body.len() % 32, 0);
            let (address, data, signature) =
                <(Address, Bytes, Bytes)>::abi_decode_params(body).expect("decodes");
            assert_eq!(address, factory.address);
            assert_eq!(data, factory.data);
            assert_eq!(signature.as_ref(), inner);
        }
    }

    /// A signature is the same for an account whether or not it has code, apart from the
    /// wrapping: the key is asked for the same challenge either way.
    #[test]
    fn deployment_changes_the_wrapping_and_not_what_the_key_signs() {
        let kernel = account(Implementation::Kernel);
        let assertion = fork_assertion(Implementation::Kernel);
        let bare = signature(kernel.as_ref(), &assertion, DIGEST, 1, true).unwrap();
        let wrapped = signature(kernel.as_ref(), &assertion, DIGEST, 1, false).unwrap();
        assert_eq!(wrapped, wrap_erc6492(&kernel.factory(), &bare));
        assert_ne!(bare[bare.len() - 32..], ERC6492_SUFFIX[..]);
    }

    /// A node's error can quote its own URL, API key and all: it is redacted before it can
    /// reach the review.
    #[tokio::test]
    async fn a_failed_check_does_not_leak_the_nodes_url() {
        let (result, _) = verified(Err(json!({
            "code": -32000,
            "message": "upstream https://rpc.example/v2/SECRETKEY123 timed out",
        })))
        .await;
        let Err(Unverified::Unreachable(text)) = result else {
            panic!("unreachable, got {result:?}");
        };
        // The node's own words are there, so the redaction had something to work on.
        assert!(text.contains("timed out"), "{text}");
        assert!(!text.contains("SECRETKEY123"), "{text}");
        assert!(text.len() <= MAX_REMOTE_TEXT + 8, "{text}");
    }

    #[tokio::test]
    async fn a_node_that_cannot_be_asked_leaves_deployment_unknown() {
        let (url, _) = serve(|method, _| match method {
            "eth_getCode" => Err(json!({"code": -32000, "message": "busy"})),
            other => unreachable!("{other}"),
        })
        .await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url);
        let who = account(Implementation::Kernel).address();
        assert!(is_deployed(&provider, who).await.is_err());
    }

    #[test]
    fn the_validator_is_the_reference_bytecode() {
        assert_eq!(
            keccak256(VALIDATOR_CREATION_CODE),
            b256!("0xe5a34b3ba859e76b831596ccddcf86ae87fb56523300c4a4eb7b889301f9f9d9")
        );
    }

    /// The `eth_call` data the fork answered `0x01` to, by hash: wrapped before deployment,
    /// bare after.
    #[test]
    fn the_check_sends_what_the_fork_answered() {
        for (implementation, wrapped_call, bare_call) in [
            (
                Implementation::Kernel,
                b256!("0x8114d6b900d64769fc79e083883b4716e81e37a7f87dbfdc3459de5927101233"),
                b256!("0xc04332cac7c3d59b3ee6ae640746eabc9fb57c6f8ef6ceef3a40046b5bb039aa"),
            ),
            (
                Implementation::Nexus,
                b256!("0xf0af275ef9c3f1f394186378ab10e49ce41cc7150231d7c9d4d518f17478532d"),
                b256!("0xd06282f6f7249128556bf1e5b95bed648e130f07c8419b60317266f2aafc154a"),
            ),
        ] {
            let account = account(implementation);
            let assertion = fork_assertion(implementation);
            for (deployed, expected) in [(false, wrapped_call), (true, bare_call)] {
                let sig = signature(account.as_ref(), &assertion, DIGEST, 1, deployed).unwrap();
                assert_eq!(
                    keccak256(verify_call(account.address(), DIGEST, &sig)),
                    expected,
                    "{implementation:?}, deployed: {deployed}"
                );
            }
        }
    }

    async fn verified(answer: Result<Value, Value>) -> (Result<(), Unverified>, Value) {
        let (url, calls) = serve(move |method, _| match method {
            "eth_call" => answer.clone(),
            other => unreachable!("{other}"),
        })
        .await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url);
        let who = account(Implementation::Kernel).address();
        let result = verify(&provider, who, DIGEST, &[0x00, 0x01]).await;
        let request = calls.lock().unwrap()[0].1[0].clone();
        (result, request)
    }

    #[tokio::test]
    async fn verify_reads_the_validators_one_byte_verdict() {
        let (accepted, request) = verified(Ok(json!("0x01"))).await;
        assert_eq!(accepted, Ok(()));
        // A deployless call: no recipient, and data that starts with the validator's code.
        assert!(request.get("to").is_none_or(Value::is_null), "{request}");
        let data = request["input"]
            .as_str()
            .or(request["data"].as_str())
            .unwrap();
        assert!(data.starts_with(&format!("0x{}", hex::encode(VALIDATOR_CREATION_CODE))));

        assert_eq!(
            verified(Ok(json!("0x00"))).await.0,
            Err(Unverified::Rejected)
        );
    }

    #[tokio::test]
    async fn verify_learns_nothing_from_a_failed_or_shapeless_answer() {
        for answer in [
            Ok(json!("0x")),
            Ok(json!("0x02")),
            Ok(json!("0x0101")),
            // A full word, as a deployed verifier's `isValidSig` would return: not this call.
            Ok(json!(format!("0x{}", "00".repeat(31) + "01"))),
            Err(json!({"code": -32000, "message": "execution reverted"})),
        ] {
            let (result, _) = verified(answer.clone()).await;
            assert!(
                matches!(result, Err(Unverified::Unreachable(_))),
                "{answer:?}"
            );
        }
    }

    #[tokio::test]
    async fn deployment_is_read_from_the_accounts_code() {
        for (code, expected) in [("0x", false), ("0x6001", true)] {
            let (url, _) = serve(move |method, _| match method {
                "eth_getCode" => Ok(json!(code)),
                other => unreachable!("{other}"),
            })
            .await;
            let provider = ProviderBuilder::new()
                .disable_recommended_fillers()
                .connect_http(url);
            let who = account(Implementation::Nexus).address();
            assert_eq!(is_deployed(&provider, who).await, Ok(expected));
        }
    }
}
