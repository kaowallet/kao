//! Asking a chain where it would deploy an account, before that address is given out.
//!
//! An account's address is computed locally ([`Account::address`]): a CREATE2 over the factory
//! and the account's initialization. That computation is pinned against fork runs, but it is
//! still Kao's arithmetic, and the chain only agrees if the same factory, implementation and
//! validator are deployed there. Sending is already safe without asking: the `EntryPoint`
//! refuses a first operation whose factory doesn't produce the operation's sender (AA14).
//! Receiving isn't: funds sent to an address the factory would never deploy can't be moved.
//!
//! So before an address is shown to be funded, each chain is asked directly with
//! `EntryPoint.getSenderAddress(initCode)`, which runs the factory in a simulation and reverts
//! with the address it produced. Nothing is deployed and nothing is signed.

use alloy::network::Ethereum;
use alloy::primitives::{Address, Bytes};
use alloy::providers::Provider;
use alloy::rpc::types::TransactionRequest;

use super::account::Account;
use super::send::{code, node_error};
use super::{AaError, entrypoint};

/// What a chain says about an account's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    /// The chain's factory deploys the account at the address Kao computed.
    Matches,
    /// The chain's factory would deploy it somewhere else: funds sent to Kao's address on this
    /// chain could never be moved.
    Differs { reported: Address },
    /// The factory ran and failed: no account can be created from this initialization on this
    /// chain (a validator refusing its install data, say).
    Refused,
    /// A contract the account needs has no code on this chain.
    Missing { what: &'static str },
}

impl Confirmation {
    /// Whether the address is safe to receive funds at on this chain.
    pub fn is_safe(self) -> bool {
        self == Self::Matches
    }

    /// Why not, in words for the user, naming the chain.
    pub fn problem(self, chain: &str) -> Option<String> {
        match self {
            Self::Matches => None,
            Self::Differs { reported } => Some(format!(
                "On {chain}, the account factory would create this account at {reported:#x}, \
                 not at this address. Anything sent here on {chain} could never be moved."
            )),
            Self::Refused => Some(format!(
                "On {chain}, the account factory refuses to create this account, so anything \
                 sent here on {chain} could never be moved."
            )),
            Self::Missing { what } => Some(format!(
                "The {what} contract isn't deployed on {chain}, so this account can't be \
                 created there. Anything sent here on {chain} would wait until it is."
            )),
        }
    }
}

/// Ask the provider's chain whether `account` would be deployed at [`Account::address`].
///
/// `Err` means the chain couldn't be asked (the node unreachable, an answer that didn't
/// decode): unknown, not unsafe.
pub async fn confirm_address<P: Provider<Ethereum>>(
    provider: &P,
    account: &dyn Account,
) -> Result<Confirmation, AaError> {
    let entry_point = account.entry_point().address();
    let factory = account.factory();
    for (what, address) in [
        ("EntryPoint", entry_point),
        ("account factory", factory.address),
        ("validator", account.owner().validator()),
    ] {
        if code(provider, address).await?.is_empty() {
            return Ok(Confirmation::Missing { what });
        }
    }
    // Already deployed: only the factory can put code at this CREATE2 address, and only from
    // exactly this initialization, so the address is right. Not asked: a factory may answer
    // for a deployed account differently, and the code is the stronger evidence anyway.
    if !code(provider, account.address()).await?.is_empty() {
        return Ok(Confirmation::Matches);
    }
    let init_code: Bytes = [factory.address.as_slice(), &factory.data[..]]
        .concat()
        .into();
    let request = TransactionRequest::default()
        .to(entry_point)
        .input(entrypoint::get_sender_address_call(init_code).into());
    // It always reverts: the answer is in the revert data.
    let revert = match provider.call(request).await {
        Ok(_) => {
            return Err(AaError::Decode(
                "getSenderAddress returned instead of reverting with the address".into(),
            ));
        }
        Err(e) => match e.as_error_resp().and_then(|p| p.as_revert_data()) {
            Some(data) => data,
            None => return Err(node_error(e)),
        },
    };
    if entrypoint::factory_refused(&revert) {
        return Ok(Confirmation::Refused);
    }
    let reported = entrypoint::decode_sender_address(&revert)?;
    Ok(if reported == account.address() {
        Confirmation::Matches
    } else {
        Confirmation::Differs { reported }
    })
}

#[cfg(test)]
mod tests {
    use alloy::primitives::{U256, address, hex};
    use alloy::providers::ProviderBuilder;
    use alloy::sol_types::SolError;
    use serde_json::{Value, json};

    use super::super::account::Implementation;
    use super::super::bundler::tests::serve;
    use super::super::zerodev::tests::fork_key;
    use super::*;

    alloy::sol! {
        error SenderAddressResult(address sender);
    }

    const GET_SENDER_ADDRESS: &str = "0x9b249f69";

    fn account() -> Box<dyn Account> {
        Implementation::Kernel
            .account(fork_key(), U256::ZERO)
            .unwrap()
    }

    /// A node whose `EntryPoint` answers `getSenderAddress` with `answer`, and where everything
    /// but `missing` has code.
    async fn ask(missing: Option<Address>, answer: Result<Address, Value>) -> Confirmation {
        ask_on(missing, false, answer).await
    }

    /// [`ask`], with the account itself deployed or not.
    async fn ask_on(
        missing: Option<Address>,
        deployed: bool,
        answer: Result<Address, Value>,
    ) -> Confirmation {
        let me = format!("{:#x}", account().address());
        let missing = missing.map(|a| format!("{a:#x}"));
        let (url, _) = serve(move |method, params| match method {
            "eth_getCode" => {
                let asked = params[0].as_str().unwrap().to_lowercase();
                let empty = Some(&asked) == missing.as_ref() || (asked == me && !deployed);
                Ok(json!(if empty { "0x" } else { "0x6001" }))
            }
            "eth_call" => {
                let data = params[0]["input"]
                    .as_str()
                    .or(params[0]["data"].as_str())
                    .unwrap();
                assert!(data.starts_with(GET_SENDER_ADDRESS), "{data}");
                match &answer {
                    Ok(sender) => Err(json!({
                        "code": 3,
                        "message": "execution reverted",
                        "data": format!(
                            "0x{}",
                            hex::encode(SenderAddressResult { sender: *sender }.abi_encode())
                        ),
                    })),
                    Err(e) => Err(e.clone()),
                }
            }
            other => unreachable!("{other}"),
        })
        .await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url);
        match confirm_address(&provider, account().as_ref()).await {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        }
    }

    #[tokio::test]
    async fn the_factorys_own_answer_decides() {
        let me = account().address();
        assert_eq!(ask(None, Ok(me)).await, Confirmation::Matches);
        let elsewhere = address!("0x00000000000000000000000000000000DeaDBeef");
        assert_eq!(
            ask(None, Ok(elsewhere)).await,
            Confirmation::Differs {
                reported: elsewhere
            }
        );
        assert_eq!(ask(None, Ok(Address::ZERO)).await, Confirmation::Refused);
    }

    /// A deployed account is its own proof: the factory isn't asked (here it would refuse, as
    /// a factory might for an account that already exists).
    #[tokio::test]
    async fn a_deployed_account_matches_without_asking_the_factory() {
        assert_eq!(
            ask_on(None, true, Ok(Address::ZERO)).await,
            Confirmation::Matches
        );
    }

    #[tokio::test]
    async fn a_contract_missing_on_the_chain_is_said_before_asking() {
        let account = account();
        for (what, address) in [
            ("EntryPoint", account.entry_point().address()),
            ("account factory", account.factory().address),
            ("validator", account.owner().validator()),
        ] {
            assert_eq!(
                ask(Some(address), Ok(account.address())).await,
                Confirmation::Missing { what }
            );
        }
    }

    /// A node that can't answer is unknown, not unsafe.
    #[tokio::test]
    async fn an_unreachable_or_odd_answer_is_an_error_not_a_verdict() {
        let me = format!("{:#x}", account().address());
        let undeployed = move |params: &Value| {
            let asked = params[0].as_str().unwrap().to_lowercase();
            Ok(json!(if asked == me { "0x" } else { "0x6001" }))
        };
        let code = undeployed.clone();
        let (url, _) = serve(move |method, params| match method {
            "eth_getCode" => code(params),
            "eth_call" => Err(json!({"code": -32000, "message": "header not found"})),
            other => unreachable!("{other}"),
        })
        .await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url);
        assert!(matches!(
            confirm_address(&provider, account().as_ref()).await,
            Err(AaError::Transport(_))
        ));

        let (url, _) = serve(move |method, params| match method {
            "eth_getCode" => undeployed(params),
            "eth_call" => Ok(json!("0x")),
            other => unreachable!("{other}"),
        })
        .await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url);
        assert!(matches!(
            confirm_address(&provider, account().as_ref()).await,
            Err(AaError::Decode(_))
        ));
    }

    #[test]
    fn only_a_match_is_safe_and_every_other_answer_says_why() {
        assert!(Confirmation::Matches.is_safe());
        assert_eq!(Confirmation::Matches.problem("Base"), None);
        for c in [
            Confirmation::Differs {
                reported: Address::repeat_byte(1),
            },
            Confirmation::Refused,
            Confirmation::Missing {
                what: "account factory",
            },
        ] {
            assert!(!c.is_safe());
            assert!(c.problem("Base").unwrap().contains("Base"));
        }
    }
}
