//! "Does each chain agree on this account's address?", asked before the address is handed out to
//! be funded: on the last step of creating a smart account, and in Receive.
//!
//! The question itself is [`crate::aa::confirm`]; this holds the answers for one address across
//! the chains a smart account can use, and draws them. Only two answers stop the address being
//! given out: the chain's factory would put the account elsewhere, or refuses to create it.
//! A contract not deployed yet on a chain is a warning (funds wait, they aren't lost), and a
//! chain that couldn't be asked is said plainly without blocking anything.

use std::sync::Arc;

use alloy::primitives::Address;
use iced::border::Radius;
use iced::widget::{column, container, row, text};
use iced::{Background, Border, Element, Length, Padding};

use crate::aa::confirm::{Confirmation, confirm_address};
use crate::chain::Chain;
use crate::net::BalanceFetcher;
use crate::ui::kao_theme::{KaoTheme, with_alpha};
use crate::ui::kao_widgets::{bold, caution_color};
use crate::wallet::AccountDescriptor;

/// One chain's answer: `None` while it is being asked, then the verdict or why it couldn't be
/// asked.
pub type Answer = Option<Result<Confirmation, String>>;

/// Every chain's answer from one [`check`], for the address it asked about.
pub type Answers = Vec<(Chain, Result<Confirmation, String>)>;

/// The answers for one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressChecks {
    address: Address,
    chains: Vec<(Chain, Answer)>,
}

/// The chains a smart account can be used on, so the ones to ask.
pub fn chains() -> Vec<Chain> {
    Chain::ALL
        .into_iter()
        .filter(|c| crate::aa::send::supports_chain(c.chain_id()))
        .collect()
}

impl AddressChecks {
    /// Every chain still being asked.
    pub fn pending(address: Address) -> Self {
        Self {
            address,
            chains: chains().into_iter().map(|c| (c, None)).collect(),
        }
    }

    pub fn address(&self) -> Address {
        self.address
    }

    /// Take the answers a [`check`] for `address` brought back. Answers for another address are
    /// dropped: the screen moved on.
    pub fn land(&mut self, address: Address, answers: Answers) {
        if address != self.address {
            return;
        }
        for (chain, answer) in answers {
            if let Some(slot) = self.chains.iter_mut().find(|(c, _)| *c == chain) {
                slot.1 = Some(answer);
            }
        }
    }

    /// Whether some chain is still being asked.
    pub fn is_pending(&self) -> bool {
        self.chains.iter().any(|(_, a)| a.is_none())
    }

    /// Whether every chain was asked and agreed: nothing more to ask.
    pub fn all_confirmed(&self) -> bool {
        self.chains
            .iter()
            .all(|(_, a)| matches!(a, Some(Ok(c)) if c.is_safe()))
    }

    /// Why the address must not be given out, if a chain said so: its factory would put the
    /// account elsewhere, or won't create it. Funds sent there could never be moved.
    pub fn refusal(&self) -> Option<String> {
        let lines: Vec<String> = self
            .chains
            .iter()
            .filter_map(|(chain, answer)| match answer {
                Some(Ok(c @ (Confirmation::Differs { .. } | Confirmation::Refused))) => {
                    c.problem(chain.display_name())
                }
                _ => None,
            })
            .collect();
        (!lines.is_empty()).then(|| {
            format!(
                "Don't send anything to this account. {} Kao won't show its address to be \
                 funded.",
                lines.join(" ")
            )
        })
    }

    /// The answers as lines: refusal first, then warnings, then a summary of the rest.
    pub fn view<'a, M: 'a>(&self, t: KaoTheme) -> Element<'a, M> {
        let amber = caution_color();
        let mut col = column![].spacing(6).width(Length::Fill);
        if let Some(refusal) = self.refusal() {
            col = col.push(boxed(t, t.down, text(refusal).size(12).color(t.text)));
        }
        for (chain, answer) in &self.chains {
            if let Some(Ok(c @ Confirmation::Missing { .. })) = answer
                && let Some(problem) = c.problem(chain.display_name())
            {
                col = col.push(boxed(t, amber, text(problem).size(12).color(t.text)));
            }
        }
        let confirmed: Vec<&str> = self
            .chains
            .iter()
            .filter(|(_, a)| matches!(a, Some(Ok(c)) if c.is_safe()))
            .map(|(c, _)| c.display_name())
            .collect();
        let pending: Vec<&str> = self
            .chains
            .iter()
            .filter(|(_, a)| a.is_none())
            .map(|(c, _)| c.display_name())
            .collect();
        if !confirmed.is_empty() {
            col = col.push(
                row![
                    text("✓ ").size(12).color(t.up).font(bold()),
                    text(format!(
                        "Each chain's account factory confirms this address: {}.",
                        confirmed.join(", ")
                    ))
                    .size(12)
                    .color(t.sub),
                ]
                .width(Length::Fill),
            );
        }
        if !pending.is_empty() {
            col = col.push(
                text(format!(
                    "Asking each chain's account factory for this address: {}…",
                    pending.join(", ")
                ))
                .size(12)
                .color(t.sub),
            );
        }
        for (chain, answer) in &self.chains {
            if let Some(Err(why)) = answer {
                col = col.push(
                    text(format!(
                        "Couldn't ask {}: {why}. Kao asks again when you open Receive.",
                        chain.display_name()
                    ))
                    .size(12)
                    .color(t.sub),
                );
            }
        }
        col.into()
    }
}

fn boxed<'a, M: 'a>(
    t: KaoTheme,
    tone: iced::Color,
    content: impl Into<Element<'a, M>>,
) -> Element<'a, M> {
    container(content)
        .padding(Padding::from([10, 13]))
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(Background::Color(with_alpha(tone, 0.08))),
            border: Border {
                color: with_alpha(tone, 0.45),
                width: 1.0,
                radius: Radius::from(12),
            },
            text_color: Some(t.text),
            ..container::Style::default()
        })
        .into()
}

/// Ask every chain in [`chains`] about `desc`'s address, all at once. `None` when `desc` isn't
/// a smart account (nothing to ask).
pub fn check(
    network: Arc<dyn BalanceFetcher>,
    desc: &AccountDescriptor,
) -> Option<impl Future<Output = (Address, Answers)> + use<>> {
    let account = match desc {
        AccountDescriptor::SecurityKey { .. } => {
            crate::wallet::security_key_account_of(desc)?.ok()?
        }
        AccountDescriptor::PostQuantum { .. } => crate::wallet::post_quantum_account_of(desc)?
            .ok()
            .map(|(account, _)| account)?,
        _ => return None,
    };
    let address = account.address();
    let account: Arc<dyn crate::aa::account::Account> = Arc::from(account);
    Some(async move {
        let asks = chains().into_iter().map(|chain| {
            let network = network.clone();
            let account = account.clone();
            async move {
                let answer = match network.provider(chain).await {
                    Some(provider) => confirm_address(&provider, account.as_ref())
                        .await
                        .map_err(|e| e.to_string()),
                    None => Err("no RPC is set up for it".to_string()),
                };
                (chain, answer)
            }
        });
        (address, futures::future::join_all(asks).await)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn landed(answers: Vec<(Chain, Result<Confirmation, String>)>) -> AddressChecks {
        let address = Address::repeat_byte(1);
        let mut c = AddressChecks::pending(address);
        c.land(address, answers);
        c
    }

    #[test]
    fn starts_pending_on_every_chain_a_smart_account_can_use() {
        let c = AddressChecks::pending(Address::repeat_byte(1));
        assert!(c.is_pending() && !c.all_confirmed());
        assert_eq!(c.refusal(), None);
        assert_eq!(
            c.chains.iter().map(|(c, _)| *c).collect::<Vec<_>>(),
            chains()
        );
        assert!(!chains().is_empty());
    }

    #[test]
    fn only_a_wrong_or_refused_address_refuses() {
        let ok = |c| chains().into_iter().map(|ch| (ch, Ok(c))).collect();
        assert!(landed(ok(Confirmation::Matches)).all_confirmed());
        assert_eq!(landed(ok(Confirmation::Matches)).refusal(), None);
        assert_eq!(
            landed(ok(Confirmation::Missing { what: "validator" })).refusal(),
            None,
            "funds wait: a warning, not a refusal"
        );
        let unreachable = chains()
            .into_iter()
            .map(|ch| (ch, Err("timeout".to_string())))
            .collect();
        let c = landed(unreachable);
        assert!(!c.is_pending() && !c.all_confirmed() && c.refusal().is_none());

        let base_wrong = chains()
            .into_iter()
            .map(|ch| {
                (
                    ch,
                    Ok(if ch == Chain::Base {
                        Confirmation::Differs {
                            reported: Address::repeat_byte(2),
                        }
                    } else {
                        Confirmation::Matches
                    }),
                )
            })
            .collect();
        let refusal = landed(base_wrong).refusal().unwrap();
        assert!(refusal.contains("Base") && refusal.contains("Don't send"));
        assert!(
            landed(vec![(Chain::Mainnet, Ok(Confirmation::Refused))])
                .refusal()
                .is_some()
        );
    }

    #[test]
    fn answers_for_another_address_are_dropped() {
        let mut c = AddressChecks::pending(Address::repeat_byte(1));
        c.land(
            Address::repeat_byte(9),
            vec![(Chain::Mainnet, Ok(Confirmation::Refused))],
        );
        assert!(c.refusal().is_none());
        assert!(c.chains.iter().all(|(_, a)| a.is_none()));
    }
}
