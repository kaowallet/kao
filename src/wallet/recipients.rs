//! Is this recipient one the user already knows? Two warnings hang off the answer: the first send
//! to a new address, and a send to an address that merely *looks like* a known one.
//!
//! The second is the address-poisoning scam: an attacker grinds an address sharing its first and
//! last characters with one the victim uses, plants it in their transaction history, and waits for
//! it to be copied. Hence the rule for what counts as known: the wallet's own accounts and Safes,
//! saved contacts, and addresses Kao itself sent to. Never the activity feed — a token contract can
//! emit a `Transfer` "from" anyone, so a poisoned address appears there as already sent to.

use alloy::primitives::Address;

use super::{AccountDescriptor, ContactsBook, SafeDescriptor, account_address};

/// Matching hex characters needed at **each** end for two addresses to look alike. Below the 4 + 4
/// Kao shows in a shortened address; a chance match is about one in 16 million.
const LOOKALIKE_ENDS: usize = 3;
/// Two addresses differing in at most this many characters look alike wherever those are (a typo).
const TYPO_CHARS: usize = 4;

/// Why to look twice at a recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientRisk {
    /// Not an own account, not a contact, and Kao never sent to it.
    FirstSend,
    /// Easily mistaken for `known`, which is a different address.
    Lookalike {
        known: Address,
        /// `known`'s contact or account name; `None` for an address only sent to.
        name: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Own,
    Contact,
    Sent,
}

/// Every address the user knows, named ones first.
#[derive(Debug, Clone, Default)]
pub struct KnownRecipients {
    entries: Vec<(Address, Source, Option<String>)>,
}

impl KnownRecipients {
    pub fn new(
        accounts: &[AccountDescriptor],
        safes: &[SafeDescriptor],
        contacts: &ContactsBook,
        sent: Vec<Address>,
    ) -> Self {
        let accounts = accounts.iter().enumerate().filter_map(|(i, a)| {
            account_address(a).map(|addr| (addr, Source::Own, Some(a.display_name(i))))
        });
        let safes = safes
            .iter()
            .enumerate()
            .map(|(i, s)| (s.address(), Source::Own, Some(s.display_name(i))));
        let contacts = contacts
            .iter()
            .map(|c| (c.address(), Source::Contact, Some(c.name.clone())));
        let sent = sent.into_iter().map(|a| (a, Source::Sent, None));
        Self {
            entries: accounts.chain(safes).chain(contacts).chain(sent).collect(),
        }
    }

    /// The warning for sending to `to`, if any. An own account or an address already sent to is
    /// trusted outright. A contact isn't a new address, but one never sent to is still checked for
    /// a lookalike: a poisoned address can be saved as a contact just as easily as sent to.
    pub fn assess(&self, to: Address) -> Option<RecipientRisk> {
        let is = |source| {
            self.entries
                .iter()
                .any(|(a, s, _)| *a == to && *s == source)
        };
        if is(Source::Own) || is(Source::Sent) {
            return None;
        }
        if let Some((known, _, name)) = self.entries.iter().find(|(a, ..)| look_alike(*a, to)) {
            return Some(RecipientRisk::Lookalike {
                known: *known,
                name: name.clone(),
            });
        }
        (!is(Source::Contact)).then_some(RecipientRisk::FirstSend)
    }
}

/// How many leading and trailing hex characters `a` and `b` share.
pub fn shared_ends(a: Address, b: Address) -> (usize, usize) {
    let same: Vec<bool> = nibbles(a).zip(nibbles(b)).map(|(x, y)| x == y).collect();
    (
        same.iter().take_while(|s| **s).count(),
        same.iter().rev().take_while(|s| **s).count(),
    )
}

/// Different addresses a person could take for one another.
fn look_alike(a: Address, b: Address) -> bool {
    if a == b {
        return false;
    }
    let (head, tail) = shared_ends(a, b);
    let differing = nibbles(a).zip(nibbles(b)).filter(|(x, y)| x != y).count();
    (head >= LOOKALIKE_ENDS && tail >= LOOKALIKE_ENDS) || differing <= TYPO_CHARS
}

fn nibbles(a: Address) -> impl Iterator<Item = u8> {
    a.into_array().into_iter().flat_map(|b| [b >> 4, b & 0x0f])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::{Contact, view_only_account};
    use alloy::primitives::address;

    const REAL: Address = address!("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045");
    /// `REAL`'s first and last four characters around a different middle.
    const POISON: Address = address!("0xd8da000000000000000000000000000000006045");
    const OTHER: Address = address!("0x1111111111111111111111111111111111111111");

    fn book(entries: &[(Address, &str)]) -> ContactsBook {
        ContactsBook::from_vec(
            entries
                .iter()
                .map(|(a, name)| Contact {
                    name: (*name).into(),
                    address: a.into_array(),
                    kaomoji: String::new(),
                    notes: String::new(),
                    ens: None,
                })
                .collect(),
        )
    }

    fn known(contacts: &[(Address, &str)], sent: &[Address]) -> KnownRecipients {
        KnownRecipients::new(&[], &[], &book(contacts), sent.to_vec())
    }

    #[test]
    fn a_new_address_is_a_first_send_until_it_is_known() {
        assert_eq!(known(&[], &[]).assess(REAL), Some(RecipientRisk::FirstSend));
        assert_eq!(known(&[], &[REAL]).assess(REAL), None);
        assert_eq!(known(&[(REAL, "alice")], &[]).assess(REAL), None);
        let own = KnownRecipients::new(&[view_only_account(REAL)], &[], &book(&[]), vec![]);
        assert_eq!(own.assess(REAL), None);
    }

    #[test]
    fn a_poisoned_address_is_a_lookalike_of_what_it_imitates() {
        let of = |name: Option<&str>| {
            Some(RecipientRisk::Lookalike {
                known: REAL,
                name: name.map(str::to_string),
            })
        };
        assert_eq!(known(&[], &[REAL]).assess(POISON), of(None));
        // The named entry wins over the bare "sent to" one.
        assert_eq!(
            known(&[(REAL, "alice")], &[REAL]).assess(POISON),
            of(Some("alice"))
        );
        let own = KnownRecipients::new(&[view_only_account(REAL)], &[], &book(&[]), vec![]);
        assert!(matches!(
            own.assess(POISON),
            Some(RecipientRisk::Lookalike { known: REAL, .. })
        ));
    }

    #[test]
    fn saving_the_poisoned_address_does_not_silence_the_warning() {
        let k = known(&[(REAL, "alice"), (POISON, "alice 2")], &[REAL]);
        assert!(matches!(
            k.assess(POISON),
            Some(RecipientRisk::Lookalike { known: REAL, .. })
        ));
        assert_eq!(k.assess(REAL), None, "the real one was sent to");
    }

    #[test]
    fn look_alike_needs_both_ends_or_a_near_identical_address() {
        assert!(look_alike(REAL, POISON));
        assert!(!look_alike(REAL, REAL));
        assert!(!look_alike(REAL, OTHER));
        // Three characters at each end is the line; two at the tail is under it.
        assert!(look_alike(
            REAL,
            address!("0xd8d0000000000000000000000000000000000045")
        ));
        assert!(!look_alike(
            REAL,
            address!("0xd8d0000000000000000000000000000000000145")
        ));
        // One wrong first character: no shared head, still a typo of the same address.
        let typo = address!("0x18dA6BF26964aF9D7eEd9e03E53415D37aA96045");
        assert_eq!(shared_ends(REAL, typo), (0, 39));
        assert!(look_alike(REAL, typo));
        // Vanity addresses share a run of zeros and nothing else.
        assert!(!look_alike(
            address!("0x00000000219ab540356cBB839Cbe05303d7705Fa"),
            address!("0x0000000071727De22E5E9d8BAf0edAc6f37da032"),
        ));
    }
}
