//! The App's half of bunker mode: the bunker seed (it needs the passphrase,
//! which only the App holds) and persisting bunker Safes.
//!
//! Like the Privacy Pools seed, the bunker seed is read from `wallet.redb`
//! synchronously, outside the `DbGate` (the store's path lock makes it wait
//! for whatever holds the file), and a load that fails is never taken for
//! "no seed": the Bunker app offers no "Create" until a load succeeded.

use std::sync::Arc;

use secrecy::SecretString;
use tracing::{info, warn};

use crate::bunker::BunkerState;
use crate::bunker::keys::BunkerRoot;
use crate::chain::Chain;
use crate::wallet::{self, SafeDescriptor};

use super::{App, Message, Screen};

/// What this session knows of the bunker seed. Cleared on lock.
#[derive(Default)]
pub(super) struct BunkerSession {
    /// The phrase, held for "Show backup" (like `pp_seed`).
    seed: Option<SecretString>,
    root: Option<Arc<BunkerRoot>>,
    next_slot: Option<u32>,
    /// A load succeeded this session (finding no seed counts).
    loaded: bool,
}

impl std::fmt::Debug for BunkerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BunkerSession")
            .field("loaded", &self.loaded)
            .field("has_seed", &self.seed.is_some())
            .field("next_slot", &self.next_slot)
            .finish()
    }
}

impl App {
    fn push_bunker(&mut self) {
        let unreadable = !self.bunker.loaded;
        let (root, next) = (self.bunker.root.clone(), self.bunker.next_slot);
        if let Screen::Wallet(ws) = &mut self.screen {
            ws.set_bunker_root(root, next, unreadable);
        }
    }

    fn bunker_error(&mut self, e: String) {
        warn!(error = %e, "bunker");
        if let Screen::Wallet(ws) = &mut self.screen {
            ws.set_bunker_error(e);
        }
    }

    /// Load the bunker seed (until a load succeeds) and push it down.
    pub(super) fn load_bunker_seed(&mut self) {
        if !self.bunker.loaded {
            match self.passphrase.as_ref().map(wallet::load_bunker_seed) {
                Some(Ok(Some(seed))) => match BunkerRoot::from_phrase(&seed.phrase) {
                    Ok(root) => {
                        self.bunker.root = Some(Arc::new(root));
                        self.bunker.next_slot = Some(seed.next_slot);
                        self.bunker.seed = Some(seed.phrase);
                        self.bunker.loaded = true;
                    }
                    Err(e) => warn!(error = %e, "bunker: opening the saved seed failed"),
                },
                Some(Ok(None)) | Some(Err(wallet::WalletError::NotFound)) | None => {
                    self.bunker.loaded = true;
                }
                Some(Err(e)) => warn!(
                    error = %e,
                    "bunker: loading the saved seed failed — retried from the Bunker app"
                ),
            }
        }
        self.push_bunker();
    }

    /// Load the seed at dashboard entry only when the wallet has a bunker
    /// Safe — the load is an Argon2 pass, not worth it otherwise.
    pub(super) fn load_bunker_seed_if_needed(&mut self) {
        let any = self
            .wallet
            .as_ref()
            .is_some_and(|w| w.safes.iter().any(|s| s.bunker.is_some()));
        if any {
            self.load_bunker_seed();
        }
    }

    /// Create the bunker seed and show its backup. Never over an existing
    /// one: refused until a load succeeded, and the store refuses a row that
    /// exists anyway.
    pub(super) fn bunker_create_seed(&mut self) -> iced::Task<Message> {
        let Some(pw) = self.passphrase.clone() else {
            self.bunker_error("wallet is locked".into());
            return iced::Task::none();
        };
        if !self.bunker.loaded {
            self.load_bunker_seed();
            if !self.bunker.loaded {
                self.bunker_error("Couldn't read the bunker seed — not creating a new one.".into());
                return iced::Task::none();
            }
        }
        if self.bunker.seed.is_some() {
            self.push_bunker();
            return iced::Task::none();
        }
        if let Some(why) = self.pool_seed_write_blocked() {
            self.bunker_error(why);
            return iced::Task::none();
        }
        let phrase = match crate::bunker::keys::generate_phrase() {
            Ok(p) => p,
            Err(e) => {
                self.bunker_error(e);
                return iced::Task::none();
            }
        };
        let root = match BunkerRoot::from_phrase(&phrase) {
            Ok(r) => r,
            Err(e) => {
                self.bunker_error(e);
                return iced::Task::none();
            }
        };
        if let Err(e) = wallet::create_bunker_seed(&phrase, &pw) {
            self.bunker_error(e.to_string());
            return iced::Task::none();
        }
        info!("bunker: seed created");
        self.bunker.root = Some(Arc::new(root));
        self.bunker.next_slot = Some(0);
        self.bunker.seed = Some(phrase.clone());
        self.push_bunker();
        if let Screen::Wallet(ws) = &mut self.screen {
            ws.show_bunker_backup(phrase);
        }
        iced::Task::none()
    }

    pub(super) fn bunker_reveal_seed(&mut self) -> iced::Task<Message> {
        if let Some(seed) = self.bunker.seed.clone()
            && let Screen::Wallet(ws) = &mut self.screen
        {
            ws.show_bunker_backup(seed);
        }
        iced::Task::none()
    }

    /// Hand out the next bunker branch (persisted before it is used, so it
    /// can never be handed out twice).
    pub(super) fn bunker_reserve_slot(&mut self, chain: Chain) -> iced::Task<Message> {
        let Some(pw) = self.passphrase.clone() else {
            self.bunker_error("wallet is locked".into());
            return iced::Task::none();
        };
        if let Some(why) = self.pool_seed_write_blocked() {
            self.bunker_error(why);
            return iced::Task::none();
        }
        let slot = match wallet::reserve_bunker_slot(&pw, chain.chain_id()) {
            Ok(s) => s,
            Err(e) => {
                self.bunker_error(e.to_string());
                return iced::Task::none();
            }
        };
        info!(slot, chain = chain.label(), "bunker: branch reserved");
        self.bunker.next_slot = Some(slot.saturating_add(1));
        match &mut self.screen {
            Screen::Wallet(ws) => ws
                .on_bunker_slot_reserved(chain, slot)
                .map(Message::WalletDashboard),
            _ => iced::Task::none(),
        }
    }

    /// Pick an unfinished setup of branch `slot` up again. The branch stays
    /// on the chain it was reserved for (`chain` only pins a branch handed
    /// out before pinning shipped): the same branch on another chain would
    /// be a Safe whose first owner key may already have signed.
    pub(super) fn bunker_resume_slot(&mut self, slot: u32, chain: Chain) -> iced::Task<Message> {
        let Some(pw) = self.passphrase.clone() else {
            self.bunker_error("wallet is locked".into());
            return iced::Task::none();
        };
        if let Some(why) = self.pool_seed_write_blocked() {
            self.bunker_error(why);
            return iced::Task::none();
        }
        let pinned = match wallet::pin_bunker_slot(&pw, slot, chain.chain_id()) {
            Ok(id) => id,
            Err(e) => {
                self.bunker_error(e.to_string());
                return iced::Task::none();
            }
        };
        let Some(pinned) = Chain::from_chain_id(pinned) else {
            self.bunker_error(format!(
                "this branch belongs to chain {pinned}, which this build doesn't know"
            ));
            return iced::Task::none();
        };
        info!(slot, chain = pinned.label(), "bunker: branch resumed");
        match &mut self.screen {
            Screen::Wallet(ws) => ws
                .on_bunker_slot_resumed(pinned, slot, chain)
                .map(Message::WalletDashboard),
            _ => iced::Task::none(),
        }
    }

    /// Add a freshly set-up bunker Safe to the wallet.
    pub(super) fn bunker_add_safe(&mut self, desc: SafeDescriptor) -> iced::Task<Message> {
        let Some(w) = self.wallet.as_mut() else {
            warn!("bunker: add refused — no wallet loaded");
            return iced::Task::none();
        };
        let key = desc.key();
        let state = desc.bunker;
        w.upsert_safe(desc);
        // An entry that was already there (added by address) becomes the
        // bunker Safe it is.
        if let Some(s) = w.safes.iter_mut().find(|s| s.key() == key) {
            s.bunker = state;
        }
        self.push_safes_and_persist("bunker safe created")
    }

    /// Record a bunker Safe's new key-chain position and owner.
    pub(super) fn bunker_advance(
        &mut self,
        address: [u8; 20],
        chain_id: u64,
        state: BunkerState,
        owner: alloy::primitives::Address,
    ) -> iced::Task<Message> {
        let Some(w) = self.wallet.as_mut() else {
            return iced::Task::none();
        };
        let Some(s) = w
            .safes
            .iter_mut()
            .find(|s| s.address == address && s.chain_id == chain_id)
        else {
            warn!(chain_id, "bunker: advance for a Safe not in the wallet");
            return iced::Task::none();
        };
        // Only a bunker Safe, and only ever forward along its own branch.
        if !s
            .bunker
            .is_some_and(|b| b.slot == state.slot && b.index <= state.index)
        {
            warn!("bunker: refusing a key-chain position that isn't this Safe's next");
            return iced::Task::none();
        }
        s.bunker = Some(state);
        s.owners = vec![owner.into()];
        s.threshold = 1;
        self.push_safes_and_persist("bunker key rotated")
    }
}
