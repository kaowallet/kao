//! Bunker mode in the dashboard ([`crate::bunker`]).
//!
//! A bunker Safe's every operation goes through ONE path here, whichever flow
//! asked for it (Send, the Transaction Builder, the Bunker app's "rotate
//! now"): [`WalletScreen::open_bunker_review`] takes the legs, the prepare
//! task wraps them with the key rotation, pins and simulates the batch, and
//! the sign-review overlay shows the decoded result. Confirm has the current
//! owner key send it ([`WalletScreen::dispatch_bunker_execute`]); once the
//! receipt is in and the Safe's owner is the next key, the new key-chain
//! position is persisted ([`Outcome::BunkerAdvance`]) and the originating
//! flow is told the way a smart account's operation tells it.
//!
//! The Safe's existing multisig paths never sign for a bunker Safe: no
//! wallet account owns one (its owner is a bunker-seed key), so they find
//! no signer. The flows that are wired route here before reaching them; the
//! rest refuse with [`BUNKER_UNSUPPORTED`].

use super::*;
use crate::bunker::exec::{self, Prepared};
use crate::bunker::keys::BunkerRoot;
use crate::bunker::rotate::{self, Leg};
use crate::bunker::setup::{self, SetupPlan};
use crate::bunker::{BunkerState, contracts};
use crate::wallet::SafeKey;

/// A bunker operation's legs, built inside the prepare task.
pub(super) type BunkerLegs =
    std::pin::Pin<Box<dyn Future<Output = Result<Vec<Leg>, String>> + Send + 'static>>;

/// A smart account's calls as bunker legs.
pub(super) fn legs_of(calls: Vec<crate::aa::erc7579::Call>) -> Vec<Leg> {
    calls
        .into_iter()
        .map(|c| Leg::Call {
            to: c.to,
            value: c.value,
            data: c.data,
        })
        .collect()
}

/// What a flow that can't run as a bunker Safe yet says.
pub(super) const BUNKER_UNSUPPORTED: &str = "A bunker Safe can't do this yet — every bunker \
     operation has to carry its key rotation, and this flow doesn't route through it.";

/// How long a bunker transaction's receipt is waited for (× 3 s).
const BUNKER_RECEIPT_POLLS: u32 = 80;

impl WalletScreen {
    /// The App pushes the bunker seed in (opened), or `None` when there is
    /// none / it couldn't be read (`unreadable`). `next_slot` is the next
    /// unallocated branch.
    pub fn set_bunker_root(
        &mut self,
        root: Option<Arc<BunkerRoot>>,
        next_slot: Option<u32>,
        unreadable: bool,
    ) {
        self.bunker_root = root.clone();
        self.bunker_next_slot = next_slot;
        let rows = self.bunker_rows();
        self.apps
            .bunker_pane()
            .set_seed(root, next_slot, unreadable, rows);
    }

    /// Show the bunker seed's phrase in the Bunker app (after create, or on
    /// "Show backup").
    pub fn show_bunker_backup(&mut self, phrase: secrecy::SecretString) {
        self.apps.bunker_pane().show_backup(phrase);
    }

    /// An error from App-side bunker work (seed create/load, slot reserve).
    pub fn set_bunker_error(&mut self, e: String) {
        self.apps.bunker_pane().set_error(Some(e));
    }

    /// The App reserved branch `slot` for a new bunker Safe on `chain`.
    pub fn on_bunker_slot_reserved(&mut self, chain: Chain, slot: u32) -> Task<Message> {
        self.bunker_next_slot = Some(slot.saturating_add(1));
        let rows = self.bunker_rows();
        let pane = self.apps.bunker_pane();
        pane.set_rows(rows);
        match pane.on_slot_reserved(chain, slot) {
            Some(o) => self.handle_bunker_outcome(o).0,
            None => Task::none(),
        }
    }

    /// The App resolved branch `slot`'s chain for a resumed setup: `chain`
    /// is where the branch belongs, `asked` what was selected.
    pub fn on_bunker_slot_resumed(
        &mut self,
        chain: Chain,
        slot: u32,
        asked: Chain,
    ) -> Task<Message> {
        let pane = self.apps.bunker_pane();
        let outcome = pane.on_slot_reserved(chain, slot);
        if chain != asked {
            pane.set_error(Some(format!(
                "This branch belongs to {} — its setup continues there, not on {}.",
                chain.label(),
                asked.label()
            )));
        }
        match outcome {
            Some(o) => self.handle_bunker_outcome(o).0,
            None => Task::none(),
        }
    }

    /// The wallet's bunker Safes, for the Bunker app.
    pub(super) fn bunker_rows(&self) -> Vec<super::bunker_app::BunkerRow> {
        self.safes
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                let state = s.bunker?;
                let chain = Chain::from_chain_id(s.chain_id)?;
                Some(super::bunker_app::BunkerRow {
                    key: s.key(),
                    name: s.display_name(i),
                    address: s.address(),
                    chain,
                    state,
                    active: self.active_safe == Some(i),
                })
            })
            .collect()
    }

    /// The active identity, when it is a bunker Safe.
    pub(super) fn active_bunker(&self) -> Option<(SafeKey, Address, Chain, BunkerState)> {
        let d = self.active_safe_descriptor()?;
        let state = d.bunker?;
        let chain = Chain::from_chain_id(d.chain_id)?;
        Some((d.key(), d.address(), chain, state))
    }

    /// Whether the active identity is a bunker Safe.
    pub(super) fn active_is_bunker(&self) -> bool {
        self.active_safe_descriptor()
            .is_some_and(|d| d.bunker.is_some())
    }

    /// Open the review of `legs` made by the active bunker Safe, with the
    /// key rotation. Every flow that has a bunker Safe do something on-chain
    /// comes through here.
    pub(super) fn open_bunker_review(
        &mut self,
        legs: Vec<Leg>,
        title: String,
        subtitle: Option<String>,
        note: Option<String>,
        origin: sign_review::BunkerOrigin,
    ) -> Task<Message> {
        self.open_bunker_review_from(
            Box::pin(async move { Ok(legs) }),
            title,
            subtitle,
            note,
            origin,
        )
    }

    /// [`Self::open_bunker_review`] for legs that take a read to build (an
    /// allowance, a registrar's price): `legs` runs inside the prepare task.
    pub(super) fn open_bunker_review_from(
        &mut self,
        legs: BunkerLegs,
        title: String,
        subtitle: Option<String>,
        note: Option<String>,
        origin: sign_review::BunkerOrigin,
    ) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        let Some((key, safe, chain, state)) = self.active_bunker() else {
            warn!("bunker review: refused — the active identity isn't a bunker Safe");
            return Task::none();
        };
        let Some(root) = self.bunker_root.clone() else {
            let e = "the bunker seed isn't loaded — open the Bunker app".to_string();
            return self.fail_bunker_origin(&origin, e);
        };
        let key_note = "A bunker operation: this operation's one-time key sends it, and the same \
                        transaction hands the Safe to a key that has never signed.";
        let seq = next_task_seq();
        self.sign_review = Some(sign_review::SignReview::pending(
            title,
            subtitle,
            Vec::new(),
            Some(match note {
                Some(n) => format!("{n} {key_note}"),
                None => key_note.to_string(),
            }),
            seq,
            sign_review::SignAction::Bunker {
                safe: key,
                prepared: None,
                origin,
            },
        ));
        let local_names = build_local_names(&self.accounts, &self.safes, &self.contacts);
        spawn_bunker_prepare(
            self.network.clone(),
            seq,
            root,
            safe,
            chain,
            state,
            legs,
            local_names,
        )
    }

    /// Send's review for a bunker Safe: the Safe send's one call as a leg.
    pub(super) fn open_bunker_send_review(
        &mut self,
        req: SafeSendRequest,
        token_idx: usize,
        resolved_name: Option<String>,
    ) -> Task<Message> {
        let Some(tk) = self.portfolio.get(token_idx) else {
            warn!("bunker send: refused — token index out of range");
            return Task::none();
        };
        let amount = alloy::primitives::utils::format_units(req.amount_units, tk.decimals)
            .map(|v| trim_trailing_decimal_zeros(&v))
            .unwrap_or_else(|_| "?".to_string());
        let symbol = tk.symbol.clone();
        let picker = self.recipient_picker(None, self.active_safe);
        let name = picker
            .name_for(req.recipient)
            .map(str::to_string)
            .or(resolved_name)
            .unwrap_or_else(|| short_address(req.recipient));
        let input = req.safe_tx_input();
        if input.operation != crate::safe::tx::Operation::Call {
            return self.fail_bunker_origin(
                &sign_review::BunkerOrigin::Op(sign_review::UserOpOrigin::Send),
                "a bunker Safe only makes plain calls".to_string(),
            );
        }
        self.open_bunker_review(
            vec![Leg::Call {
                to: input.to,
                value: input.value,
                data: input.data,
            }],
            format!("Send {amount} {symbol}"),
            Some(format!(
                "from bunker Safe {} to {name}",
                short_address(req.safe_address)
            )),
            None,
            sign_review::BunkerOrigin::Op(sign_review::UserOpOrigin::Send),
        )
    }

    /// A bunker request refused before any review opened: tell the flow.
    fn fail_bunker_origin(
        &mut self,
        origin: &sign_review::BunkerOrigin,
        e: String,
    ) -> Task<Message> {
        warn!(error = %e, "bunker: refused");
        match origin {
            sign_review::BunkerOrigin::Rotate => {
                self.apps.bunker_pane().set_error(Some(e));
            }
            sign_review::BunkerOrigin::Op(sign_review::UserOpOrigin::Send) => {
                if let Modal::Send(p) = &mut self.modal {
                    let _ = p.update(send::Message::BroadcastDone(Err(e)));
                }
            }
            sign_review::BunkerOrigin::Op(sign_review::UserOpOrigin::TxBuilder) => {
                self.apps.txbuilder_pane().set_error(e);
            }
            sign_review::BunkerOrigin::Op(sign_review::UserOpOrigin::Name(sign)) => {
                let sign = sign.clone();
                self.fail_name_pane(&sign, e);
            }
            sign_review::BunkerOrigin::Op(
                sign_review::UserOpOrigin::Cow { host, .. }
                | sign_review::UserOpOrigin::CowCancel { host, .. },
            ) => match host {
                CowHost::Modal => {
                    if let Modal::Swap(p) = &mut self.modal {
                        p.placement_failed(e);
                    }
                }
                CowHost::Apps => self.apps.placement_failed(e),
            },
            // Privacy Pools never route a Safe here.
            sign_review::BunkerOrigin::Op(sign_review::UserOpOrigin::Pool(_)) => {}
        }
        Task::none()
    }

    /// Confirm on a bunker operation: the current owner key sends the pinned
    /// batch. The overlay stays up through the send and the receipt.
    pub(super) fn dispatch_bunker_execute(&mut self) -> Task<Message> {
        let Some(review) = self.sign_review.as_ref() else {
            return Task::none();
        };
        let sign_review::SignAction::Bunker {
            safe,
            prepared: Some(prepared),
            origin,
        } = &review.action
        else {
            warn!("bunker: confirm dropped — not prepared yet");
            return Task::none();
        };
        if review.confirm_disabled {
            return Task::none();
        }
        let (safe, prepared, origin) = (*safe, prepared.clone(), origin.clone());
        let Some(root) = self.bunker_root.clone() else {
            return self.bunker_review_error("the bunker seed isn't loaded".to_string());
        };
        // The reviewed Safe must still be in the wallet, as the same bunker
        // branch, at or behind the reviewed key (the prepare may have healed
        // a stale index forward, never backward).
        let still_there = self.safes.iter().any(|s| {
            s.key() == safe
                && s.bunker.is_some_and(|b| {
                    b.slot == prepared.state.slot && b.index <= prepared.state.index
                })
        });
        if !still_there {
            return self.bunker_review_error("the Safe changed — review again".to_string());
        }
        if self.is_signing_busy() {
            return self.bunker_review_error(
                "another signing operation is in progress — try again in a moment".to_string(),
            );
        }
        match &origin {
            sign_review::BunkerOrigin::Op(sign_review::UserOpOrigin::Send) => {
                if let Modal::Send(p) = &mut self.modal {
                    p.mark_busy();
                }
            }
            _ => self.order_op_in_flight = true,
        }
        if let Some(r) = self.sign_review.as_mut() {
            r.signing_since = Some(Instant::now());
            r.signing_progress = Some(sign_review::SigningKind::Bunker);
            r.error = None;
        }
        info!(
            safe = %prepared.safe,
            chain = prepared.chain.label(),
            index = prepared.state.index,
            hash = %format!("{:#x}", prepared.safe_tx_hash),
            "bunker: executing with the one-time key",
        );
        // A swap's order goes to the orderbook first: if CoW won't take it,
        // nothing is signed and the key stays unexposed.
        let announce = match &origin {
            sign_review::BunkerOrigin::Op(sign_review::UserOpOrigin::Cow {
                draft, quote, ..
            }) => Some(cow_presign_announce(
                (**draft).clone(),
                (**quote).clone(),
                prepared.safe,
            )),
            _ => None,
        };
        let network = self.network.clone();
        Task::perform(
            async move {
                let result = async {
                    if let Some(a) = announce {
                        a.await.map_err(crate::safe::tx::ExecSendError::NotSent)?;
                    }
                    match network.provider(prepared.chain).await {
                        None => Err(crate::safe::tx::ExecSendError::NotSent(
                            "no execution RPCs configured".to_string(),
                        )),
                        Some(provider) => exec::execute(&provider, &root, &prepared, None).await,
                    }
                }
                .await;
                (safe, Box::new(prepared), result)
            },
            |(safe, prepared, result)| Message::BunkerSent {
                safe,
                prepared,
                result: match result {
                    Ok(sent) => Ok(sent.hash),
                    // On the wire: its fate is the receipt's to tell.
                    Err(crate::safe::tx::ExecSendError::Unconfirmed { hash, msg, .. }) => {
                        warn!(error = %msg, "bunker: broadcast unacknowledged — waiting for it");
                        Ok(hash)
                    }
                    Err(crate::safe::tx::ExecSendError::NotSent(e)) => Err(e),
                },
            },
        )
    }

    fn bunker_review_error(&mut self, message: String) -> Task<Message> {
        warn!(error = %message, "bunker: not sent");
        if let Some(r) = self.sign_review.as_mut() {
            r.error = Some(message);
        }
        Task::none()
    }

    fn bunker_origin(&self) -> Option<sign_review::BunkerOrigin> {
        self.sign_review.as_ref().and_then(|r| match &r.action {
            sign_review::SignAction::Bunker { origin, .. } => Some(origin.clone()),
            _ => None,
        })
    }

    /// The one-time key's transaction left the wallet (`Ok`), or didn't.
    pub(super) fn on_bunker_sent(
        &mut self,
        safe: SafeKey,
        prepared: Prepared,
        result: Result<TxHash, String>,
    ) -> Task<Message> {
        let hash = match result {
            Ok(h) => h,
            Err(e) => return self.finish_bunker(Err(e)).0,
        };
        info!(hash = %format!("{hash:#x}"), "bunker: sent; waiting for the receipt");
        if let Some(r) = self.sign_review.as_mut()
            && matches!(r.action, sign_review::SignAction::Bunker { .. })
        {
            r.signing_progress = Some(sign_review::SigningKind::Broadcasting { hash });
            r.broadcast = Some(hash);
            r.error = None;
        }
        let network = self.network.clone();
        let Some(root) = self.bunker_root.clone() else {
            return self
                .finish_bunker(Err("the bunker seed isn't loaded".to_string()))
                .0;
        };
        Task::perform(
            async move {
                let result = async {
                    let provider = network
                        .provider(prepared.chain)
                        .await
                        .ok_or("no execution RPCs configured")?;
                    crate::cow::onchain::wait_for_receipt(&provider, hash, BUNKER_RECEIPT_POLLS)
                        .await
                        .map_err(|e| exec::receipt_failure(&e, &prepared))?;
                    Ok((
                        hash,
                        settle_rotation(network.as_ref(), &provider, &root, &prepared).await,
                    ))
                }
                .await;
                (safe, result)
            },
            |(safe, result)| Message::BunkerSettled { safe, result },
        )
    }

    /// The bunker transaction is in a block and the Safe's owner moved on —
    /// or it failed. Persist the new key-chain position, then report to the
    /// flow that asked.
    pub(super) fn on_bunker_settled(
        &mut self,
        safe: SafeKey,
        result: Result<(TxHash, Option<(BunkerState, Address)>), String>,
    ) -> (Task<Message>, Option<Outcome>) {
        let (hash, advance) = match result {
            Ok(r) => r,
            Err(e) => return self.finish_bunker(Err(e)),
        };
        // The receipt says the batch — rotation included — went through. If
        // the new owner wasn't seen yet, the operation still succeeded: the
        // position is left as it is and the next prepare walks it forward.
        let outcome = match advance {
            Some((state, owner)) => {
                info!(
                    hash = %format!("{hash:#x}"),
                    index = state.index,
                    "bunker: owner key rotated",
                );
                self.bunker_record_advance(safe, state, owner)
            }
            None => {
                warn!(
                    hash = %format!("{hash:#x}"),
                    "bunker: in a block, new owner not seen yet — the next operation reconciles",
                );
                None
            }
        };
        let (task, notice) = self.finish_bunker(Ok(hash));
        // The App persists the new position; a rotation's notice is folded in
        // as a log line (one outcome per update) unless there is no advance.
        (task, outcome.or(notice))
    }

    /// Mirror a bunker Safe's new key-chain position and owner, and ask the
    /// App to persist it.
    pub(super) fn bunker_record_advance(
        &mut self,
        safe: SafeKey,
        state: BunkerState,
        owner: Address,
    ) -> Option<Outcome> {
        let s = self.safes.iter_mut().find(|s| s.key() == safe)?;
        // Only a bunker Safe, and only ever forward along its own branch.
        if !s
            .bunker
            .is_some_and(|b| b.slot == state.slot && b.index <= state.index)
        {
            warn!("bunker: refusing a key-chain position that isn't this Safe's next");
            return None;
        }
        s.bunker = Some(state);
        s.owners = vec![owner.into()];
        s.threshold = 1;
        let rows = self.bunker_rows();
        self.apps.bunker_pane().set_rows(rows);
        Some(Outcome::BunkerAdvance {
            address: safe.0,
            chain_id: safe.1,
            state,
            owner,
        })
    }

    /// Report a bunker operation's end to the flow that asked: a smart
    /// account's tail for the shared origins, the Bunker app for a rotation.
    fn finish_bunker(
        &mut self,
        result: Result<TxHash, String>,
    ) -> (Task<Message>, Option<Outcome>) {
        let Some(origin) = self.bunker_origin() else {
            // The review is gone (the dashboard was rebuilt under it).
            self.order_op_in_flight = false;
            return (Task::none(), None);
        };
        match origin {
            sign_review::BunkerOrigin::Op(_) => (
                Task::done(Message::Signed {
                    tag: SignTag::UserOp,
                    signer: None,
                    result: result.map(SignOutcome::Tx),
                }),
                None,
            ),
            sign_review::BunkerOrigin::Rotate => {
                self.order_op_in_flight = false;
                match result {
                    Ok(hash) => {
                        self.sign_review = None;
                        info!(hash = %format!("{hash:#x}"), "bunker: rotate-only operation done");
                        (
                            Task::batch([
                                self.refresh_verification_task(),
                                self.fetch_portfolio_task(),
                            ]),
                            Some(Outcome::Notice("Bunker key rotated".to_string())),
                        )
                    }
                    Err(e) => {
                        if let Some(r) = self.sign_review.as_mut() {
                            r.signing_since = None;
                            r.signing_progress = None;
                            r.error = Some(e);
                        }
                        (Task::none(), None)
                    }
                }
            }
        }
    }

    // ── Setup ───────────────────────────────────────────────────────────

    /// Open the review of a bunker Safe's setup: the deployment its setup key
    /// sends, and the forward of the rest of its ETH to the first owner.
    pub(super) fn open_bunker_setup_review(&mut self, plan: SetupPlan) -> Task<Message> {
        if self.sign_review.is_some() {
            return Task::none();
        }
        let Some(root) = self.bunker_root.clone() else {
            self.apps
                .bunker_pane()
                .set_error(Some("the bunker seed isn't loaded".into()));
            return Task::none();
        };
        let seq = next_task_seq();
        self.sign_review = Some(sign_review::SignReview::pending(
            "Create bunker Safe".to_string(),
            Some(format!("on {}", plan.chain.label())),
            Vec::new(),
            Some(
                "The setup key (key 0 of this Safe's branch — never an owner) sends both \
                 transactions. The Safe's only owner is key 1, which has never signed."
                    .to_string(),
            ),
            seq,
            sign_review::SignAction::BunkerSetup { plan },
        ));
        let local_names = build_local_names(&self.accounts, &self.safes, &self.contacts);
        let network = self.network.clone();
        Task::perform(
            async move {
                let steps = async {
                    let check = setup::plan(&root, plan.chain, plan.slot)?;
                    if check != plan {
                        return Err("this setup doesn't match the bunker seed".to_string());
                    }
                    let provider = network
                        .provider(plan.chain)
                        .await
                        .ok_or("no execution RPCs configured")?;
                    let need = setup::funding_needed_now(&provider, plan.chain).await?;
                    let have = network
                        .get_balance_raw(plan.setup_key, plan.chain)
                        .await?
                        .value;
                    let deployed = !network
                        .get_code(plan.safe, plan.chain)
                        .await?
                        .value
                        .is_empty();
                    if !deployed && have < need {
                        return Err(format!(
                            "the setup key holds {} ETH; send it at least {} ETH first",
                            alloy::primitives::utils::format_ether(have),
                            alloy::primitives::utils::format_ether(need),
                        ));
                    }
                    let net = crate::chain::NetworkId::Builtin(plan.chain);
                    let mut steps = Vec::new();
                    if !deployed {
                        let (factory, data) =
                            crate::bunker::deploy::deploy_call(plan.owner, plan.slot);
                        let decoded = decode_leg(
                            network.as_ref(),
                            net,
                            plan.setup_key,
                            factory,
                            data.clone(),
                            U256::ZERO,
                            &local_names,
                        )
                        .await;
                        steps.push(sign_review::SignStep::RawTx(sign_review::ReviewLeg {
                            title: format!(
                                "Deploy the Safe at {} (owner: key 1)",
                                short_address(plan.safe)
                            ),
                            to: factory,
                            value: U256::ZERO,
                            net,
                            self_admin: None,
                            calldata: data,
                            decoded: Box::new(decoded),
                            sub_legs: Vec::new(),
                        }));
                    }
                    let fees = alloy::providers::Provider::estimate_eip1559_fees(&provider)
                        .await
                        .map_err(|e| crate::net::redact_urls(&e.to_string()))?;
                    let spent = if deployed { 0 } else { setup::DEPLOY_GAS } + setup::FORWARD_GAS;
                    let estimate =
                        have.saturating_sub(U256::from(spent) * U256::from(fees.max_fee_per_gas));
                    // A Safe that already rotated is adopted at its current
                    // key, which is the one to fund.
                    let at = setup::locate(network.as_ref(), &root, &plan)
                        .await?
                        .unwrap_or(BunkerState::new(plan.slot));
                    let owner = root.address(at.slot, at.index)?;
                    let decoded = decode_leg(
                        network.as_ref(),
                        net,
                        plan.setup_key,
                        owner,
                        Bytes::new(),
                        estimate,
                        &local_names,
                    )
                    .await;
                    steps.push(sign_review::SignStep::RawTx(sign_review::ReviewLeg {
                        title: format!(
                            "{}: the rest of the setup key's ETH to key {} (≈, for gas)",
                            if deployed {
                                "This Safe already exists"
                            } else {
                                "Then"
                            },
                            at.index
                        ),
                        to: owner,
                        value: estimate,
                        net,
                        self_admin: None,
                        calldata: Bytes::new(),
                        decoded: Box::new(decoded),
                        sub_legs: Vec::new(),
                    }));
                    Ok(steps)
                }
                .await;
                (seq, steps)
            },
            |(seq, steps)| Message::SignReviewPrepared { seq, steps },
        )
    }

    /// Confirm on a bunker Safe's setup: run it, then add the Safe.
    pub(super) fn dispatch_bunker_setup(&mut self) -> Task<Message> {
        let Some(review) = self.sign_review.as_ref() else {
            return Task::none();
        };
        let sign_review::SignAction::BunkerSetup { plan } = &review.action else {
            return Task::none();
        };
        if review.confirm_disabled || review.legs_loading {
            return Task::none();
        }
        let plan = *plan;
        let Some(root) = self.bunker_root.clone() else {
            return self.bunker_review_error("the bunker seed isn't loaded".to_string());
        };
        if self.is_signing_busy() {
            return self.bunker_review_error(
                "another signing operation is in progress — try again in a moment".to_string(),
            );
        }
        self.order_op_in_flight = true;
        if let Some(r) = self.sign_review.as_mut() {
            r.signing_since = Some(Instant::now());
            r.signing_progress = Some(sign_review::SigningKind::Bunker);
            r.error = None;
        }
        let network = self.network.clone();
        let name = format!("Bunker {}", plan.slot + 1);
        Task::perform(
            async move {
                let result = async {
                    let provider = network
                        .provider(plan.chain)
                        .await
                        .ok_or("no execution RPCs configured")?;
                    let done = setup::run(
                        network.as_ref(),
                        &provider,
                        &root,
                        &plan,
                        BUNKER_RECEIPT_POLLS,
                    )
                    .await?;
                    let owner = root.address(done.state.slot, done.state.index)?;
                    bunker_descriptor(network.as_ref(), &plan, done.state, owner, name).await
                }
                .await;
                (plan, result)
            },
            |(plan, result)| Message::BunkerSetupDone {
                plan,
                result: result.map(Box::new),
            },
        )
    }

    /// The setup finished (or didn't). On success the Safe is added to the
    /// wallet via the App.
    pub(super) fn on_bunker_setup_done(
        &mut self,
        plan: SetupPlan,
        result: Result<SafeDescriptor, String>,
    ) -> (Task<Message>, Option<Outcome>) {
        self.order_op_in_flight = false;
        match result {
            Ok(desc) => {
                info!(safe = %plan.safe, slot = plan.slot, "bunker: Safe created");
                self.sign_review = None;
                self.apps.bunker_pane().on_created(plan);
                (Task::none(), Some(Outcome::BunkerAddSafe(Box::new(desc))))
            }
            Err(e) => {
                warn!(error = %e, "bunker: setup failed");
                if let Some(r) = self.sign_review.as_mut() {
                    r.signing_since = None;
                    r.signing_progress = None;
                    r.error = Some(e);
                }
                (Task::none(), None)
            }
        }
    }

    // ── Bunker app ──────────────────────────────────────────────────────

    /// Service a request from the Bunker app.
    pub(super) fn handle_bunker_outcome(
        &mut self,
        o: super::bunker_app::Outcome,
    ) -> (Task<Message>, Option<Outcome>) {
        use super::bunker_app::Outcome as O;
        crate::trace::outcome("bunker", o.name());
        let task = match o {
            O::Close => Task::none(),
            // Answered by the App, which holds the passphrase.
            O::CreateSeed => return (Task::none(), Some(Outcome::BunkerCreateSeed)),
            O::RevealSeed => return (Task::none(), Some(Outcome::BunkerRevealSeed)),
            O::LoadSeed => return (Task::none(), Some(Outcome::BunkerLoadSeed)),
            O::ReserveSlot { chain } => {
                return (Task::none(), Some(Outcome::BunkerReserveSlot { chain }));
            }
            O::ResumeSlot { slot, chain } => {
                return (
                    Task::none(),
                    Some(Outcome::BunkerResumeSlot { slot, chain }),
                );
            }
            O::CheckFunding { seq, plan } => {
                let network = self.network.clone();
                Task::perform(
                    async move {
                        let result = async {
                            let provider = network
                                .provider(plan.chain)
                                .await
                                .ok_or("no execution RPCs configured")?;
                            let need = setup::funding_needed_now(&provider, plan.chain).await?;
                            let have = network
                                .get_balance_raw(plan.setup_key, plan.chain)
                                .await?
                                .value;
                            let deployed = !network
                                .get_code(plan.safe, plan.chain)
                                .await?
                                .value
                                .is_empty();
                            Ok::<_, String>((have, need, deployed))
                        }
                        .await;
                        (seq, result)
                    },
                    |(seq, result)| Message::BunkerFunding { seq, result },
                )
            }
            O::GasKeys { seq, rows } => {
                let (network, root) = (self.network.clone(), self.bunker_root.clone());
                let Some(root) = root else {
                    return (Task::none(), None);
                };
                Task::perform(
                    async move {
                        let mut out = Vec::with_capacity(rows.len());
                        for (key, chain, state) in rows {
                            let r = exec::gas_key_balance(network.as_ref(), &root, chain, state)
                                .await
                                .map(|(_, bal)| bal);
                            out.push((key, r));
                        }
                        (seq, out)
                    },
                    |(seq, balances)| Message::BunkerGasKeys { seq, balances },
                )
            }
            O::Setup(plan) => self.open_bunker_setup_review(plan),
            O::Activate(key) => match self.safes.iter().position(|s| s.key() == key) {
                Some(i) if !self.is_signing_or_reviewing() => {
                    let t = self.activate_safe(i);
                    let rows = self.bunker_rows();
                    self.apps.bunker_pane().set_rows(rows);
                    t
                }
                Some(_) => Task::none(),
                None => {
                    warn!("bunker: activate refused — Safe not in the wallet");
                    Task::none()
                }
            },
            O::Rotate(key) => {
                if self.active_bunker().map(|b| b.0) != Some(key) {
                    self.apps
                        .bunker_pane()
                        .set_error(Some("switch to this Safe first".to_string()));
                    return (Task::none(), None);
                }
                self.open_bunker_review(
                    exec::rotate_only(),
                    "Rotate bunker key".to_string(),
                    None,
                    Some(
                        "Only the handover: retire the current key and make the next one the owner."
                            .to_string(),
                    ),
                    sign_review::BunkerOrigin::Rotate,
                )
            }
            O::CopyText(text) => self.arm_clipboard_clear(text),
        };
        (task, None)
    }
}

/// Prepare a bunker operation and build its review step. The legs shown are
/// decoded from the prepared batch's own bytes, not from `legs`, so the card
/// can't show a call the batch doesn't make.
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_bunker_prepare(
    network: Arc<dyn BalanceFetcher>,
    seq: u64,
    root: Arc<BunkerRoot>,
    safe: Address,
    chain: Chain,
    state: BunkerState,
    legs: BunkerLegs,
    local_names: std::collections::HashMap<Address, String>,
) -> Task<Message> {
    Task::perform(
        async move {
            let steps = async {
                let legs = legs.await?;
                let provider = network
                    .provider(chain)
                    .await
                    .ok_or("no execution RPCs configured")?;
                // Heal a stored index that fell behind (a crash after a
                // broadcast, a receipt that never came back).
                let state = exec::reconcile(network.as_ref(), &root, safe, chain, state).await?;
                let prepared =
                    exec::prepare(network.as_ref(), &provider, &root, safe, chain, state, legs)
                        .await
                        .map_err(|e| e.to_string())?;
                // The same call again, on light-client-verified state.
                exec::verified_preflight(network.clone(), &prepared).await?;
                let (shown, _) = rotate::unwrap(safe, &prepared.input)?;
                let net = crate::chain::NetworkId::Builtin(chain);
                let total = shown
                    .iter()
                    .filter(|l| matches!(l, Leg::Call { .. }))
                    .count();
                let mut calls = Vec::with_capacity(total);
                let mut messages = Vec::new();
                for leg in shown {
                    match leg {
                        Leg::Call { to, value, data } => {
                            let decoded = decode_leg(
                                network.as_ref(),
                                net,
                                safe,
                                to,
                                data.clone(),
                                value,
                                &local_names,
                            )
                            .await;
                            calls.push(sign_review::ReviewLeg {
                                title: if total == 1 {
                                    "Call".to_string()
                                } else {
                                    format!("Call {} of {total}", calls.len() + 1)
                                },
                                to,
                                value,
                                net,
                                self_admin: self_admin_warning(safe, true, to, &data),
                                calldata: data,
                                decoded: Box::new(decoded),
                                sub_legs: Vec::new(),
                            });
                        }
                        Leg::SignMessage { digest } => messages.push(digest),
                    }
                }
                let eip712 = crate::sign::digest::Eip712Digests::of(
                    &prepared.tx,
                    &crate::safe::tx::safe_domain(safe, chain),
                );
                let exec_calldata = crate::safe::tx::encode_exec_transaction(
                    &prepared.tx,
                    rotate::prevalidated_signature(prepared.rotation.current),
                );
                Ok(vec![sign_review::SignStep::Bunker(Box::new(
                    sign_review::BunkerReview {
                        net,
                        calls,
                        messages,
                        prepared,
                        eip712,
                        exec_calldata,
                    },
                ))])
            }
            .await;
            (seq, steps)
        },
        |(seq, steps)| Message::SignReviewPrepared { seq, steps },
    )
}

/// The wallet entry for a freshly set-up bunker Safe, read from the chain.
async fn bunker_descriptor(
    net: &dyn BalanceFetcher,
    plan: &SetupPlan,
    state: BunkerState,
    owner: Address,
    name: String,
) -> Result<SafeDescriptor, String> {
    let skeleton = SafeDescriptor {
        name: Some(name.clone()),
        chain_id: plan.chain.chain_id(),
        address: plan.safe.into(),
        version: contracts::SAFE_VERSION.to_string(),
        trust: crate::wallet::SafeTrust::Canonical,
        threshold: 1,
        owners: vec![owner.into()],
        modules: Vec::new(),
        guard: None,
        fallback_handler: Some(contracts::FALLBACK_HANDLER.into()),
        linked_signer_indices: Vec::new(),
        sibling_chains: Vec::new(),
        cached_at: 0,
        tx_service_url: None,
        module_guard: None,
        bunker: Some(state),
    };
    let (mut fresh, _) = crate::safe::refresh_one(net, &skeleton).await?;
    if !matches!(fresh.trust, crate::wallet::SafeTrust::Canonical)
        || fresh.owners != [<[u8; 20]>::from(owner)]
        || fresh.threshold != 1
        || !fresh.modules.is_empty()
        || fresh.guard.is_some()
    {
        return Err(format!(
            "the Safe at {} isn't the bunker Safe Kao set up — not adding it",
            plan.safe
        ));
    }
    fresh.name = Some(name);
    fresh.bunker = Some(state);
    Ok(fresh)
}

/// After a successful receipt: see the Safe's owner move on (the node that
/// served the receipt can lag on state for a moment), then have the retired
/// key send its unused gas money back to the Safe. `None` when the new owner
/// wasn't seen in time — the transaction still succeeded.
pub(super) async fn settle_rotation(
    net: &dyn BalanceFetcher,
    provider: &alloy::providers::RootProvider<alloy::network::Ethereum>,
    root: &BunkerRoot,
    prepared: &Prepared,
) -> Option<(BunkerState, Address)> {
    let mut advance = None;
    for attempt in 0..10 {
        match exec::confirm(net, prepared).await {
            Ok(state) => {
                advance = Some((state, prepared.rotation.next));
                break;
            }
            Err(e) if attempt == 9 => warn!(error = %e, "bunker: rotation not seen yet"),
            Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    }
    // Only a key seen to be retired sweeps: until then it may still own the
    // Safe and need its gas.
    if advance.is_some() {
        match exec::sweep_retired(provider, root, prepared).await {
            Ok(Some(hash)) => {
                info!(hash = %format!("{hash:#x}"), "bunker: retired key's gas sent back to the Safe");
            }
            Ok(None) => {}
            Err(e) => warn!(error = %e, "bunker: sweeping the retired key failed"),
        }
    }
    advance
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::MockFetcher;
    use crate::wallet::{KaoSigner, view_only_account};
    use secrecy::SecretString;

    const SLOT: u32 = 7;

    fn root() -> Arc<BunkerRoot> {
        Arc::new(
            BunkerRoot::from_phrase(&SecretString::from(
                "test test test test test test test test test test test junk",
            ))
            .unwrap(),
        )
    }

    fn eoa() -> Address {
        Address::repeat_byte(0x01)
    }

    /// The bunker Safe of branch `slot`, as the wallet holds it at `index`:
    /// its one owner is a bunker-seed key, and no wallet account is linked.
    fn bunker_safe(slot: u32, index: u32, chain: Chain) -> SafeDescriptor {
        let r = root();
        let plan = setup::plan(&r, chain, slot).unwrap();
        SafeDescriptor {
            name: None,
            chain_id: chain.chain_id(),
            address: plan.safe.into(),
            version: contracts::SAFE_VERSION.to_string(),
            trust: crate::wallet::SafeTrust::Canonical,
            threshold: 1,
            owners: vec![r.address(slot, index).unwrap().into()],
            modules: Vec::new(),
            guard: None,
            fallback_handler: Some(contracts::FALLBACK_HANDLER.into()),
            linked_signer_indices: Vec::new(),
            sibling_chains: Vec::new(),
            cached_at: 0,
            tx_service_url: None,
            module_guard: None,
            bunker: Some(BunkerState { slot, index }),
        }
    }

    fn plain_safe(byte: u8) -> SafeDescriptor {
        SafeDescriptor {
            address: [byte; 20],
            owners: vec![eoa().into()],
            linked_signer_indices: vec![0],
            fallback_handler: None,
            bunker: None,
            ..bunker_safe(SLOT, 1, Chain::Base)
        }
    }

    fn screen(safes: Vec<SafeDescriptor>) -> WalletScreen {
        WalletScreen::new(
            KaoSigner::ViewOnly(eoa()),
            vec![view_only_account(eoa())],
            safes,
            0,
            Arc::new(MockFetcher::new()),
            crate::portfolio::new_cache(),
            Arc::new(RwLock::new(ContactsBook::new())),
            None,
        )
    }

    /// A dashboard in the bunker Safe of branch [`SLOT`] at key 3, seed loaded.
    fn bunker_screen() -> WalletScreen {
        let mut s = screen(vec![bunker_safe(SLOT, 3, Chain::Base)]);
        s.active_safe = Some(0);
        s.set_bunker_root(Some(root()), Some(SLOT + 1), false);
        s
    }

    fn prepared_for(s: &WalletScreen, index: u32) -> Prepared {
        let d = &s.safes[0];
        exec::test_prepared(
            &root(),
            d.address(),
            Chain::Base,
            BunkerState { slot: SLOT, index },
            vec![Leg::Call {
                to: Address::repeat_byte(0xb0),
                value: U256::from(5),
                data: Bytes::new(),
            }],
        )
    }

    /// Put a prepared, confirmable bunker review on screen.
    fn arm(s: &mut WalletScreen, prepared: Prepared, origin: sign_review::BunkerOrigin) {
        let key = s.safes[0].key();
        let mut review = sign_review::SignReview::pending(
            "Rotate bunker key".to_string(),
            None,
            Vec::new(),
            None,
            1,
            sign_review::SignAction::Bunker {
                safe: key,
                prepared: Some(prepared),
                origin,
            },
        );
        review.legs_loading = false;
        s.sign_review = Some(review);
    }

    fn review_error(s: &WalletScreen) -> Option<&str> {
        s.sign_review.as_ref().and_then(|r| r.error.as_deref())
    }

    // ── Identity ────────────────────────────────────────────────────────

    #[test]
    fn legs_of_keeps_calls_in_order_as_plain_calls() {
        let calls = vec![
            crate::aa::erc7579::Call {
                to: Address::repeat_byte(1),
                value: U256::from(2),
                data: Bytes::from_static(&[3, 4]),
            },
            crate::aa::erc7579::Call {
                to: Address::repeat_byte(5),
                value: U256::ZERO,
                data: Bytes::new(),
            },
        ];
        assert_eq!(
            legs_of(calls),
            vec![
                Leg::Call {
                    to: Address::repeat_byte(1),
                    value: U256::from(2),
                    data: Bytes::from_static(&[3, 4]),
                },
                Leg::Call {
                    to: Address::repeat_byte(5),
                    value: U256::ZERO,
                    data: Bytes::new(),
                },
            ]
        );
    }

    #[test]
    fn only_an_active_bunker_safe_is_the_active_bunker() {
        let mut s = screen(vec![plain_safe(0x55), bunker_safe(SLOT, 3, Chain::Base)]);
        assert!(s.active_bunker().is_none(), "EOA mode");
        assert!(!s.active_is_bunker());
        s.active_safe = Some(0);
        assert!(s.active_bunker().is_none(), "a plain Safe");
        assert!(!s.active_is_bunker());
        s.active_safe = Some(1);
        let (key, address, chain, state) = s.active_bunker().unwrap();
        assert_eq!(key, s.safes[1].key());
        assert_eq!(address, s.safes[1].address());
        assert_eq!(chain, Chain::Base);
        assert_eq!(
            state,
            BunkerState {
                slot: SLOT,
                index: 3
            }
        );
        assert!(s.active_is_bunker());
    }

    #[test]
    fn bunker_rows_are_the_bunker_safes_with_the_active_one_marked() {
        let mut s = screen(vec![
            plain_safe(0x55),
            bunker_safe(SLOT, 3, Chain::Base),
            bunker_safe(SLOT + 1, 1, Chain::Mainnet),
        ]);
        s.active_safe = Some(2);
        let rows = s.bunker_rows();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].key, s.safes[1].key());
        assert_eq!(rows[0].chain, Chain::Base);
        assert_eq!(rows[0].state.index, 3);
        assert!(!rows[0].active);
        assert_eq!(rows[1].key, s.safes[2].key());
        assert_eq!(rows[1].chain, Chain::Mainnet);
        assert!(rows[1].active);
    }

    /// Every rotation persists through the App, which pushes the whole Safe
    /// list back (`SafesUpdated`). A bunker Safe has no linked account — its
    /// signer is the bunker seed — and must not be taken for a watch-only
    /// Safe and dropped out of Safe mode by that update.
    #[test]
    fn a_bunker_safe_stays_active_across_safe_list_updates() {
        let mut s = bunker_screen();
        let _ = s.update(Message::SafesUpdated(vec![bunker_safe(
            SLOT,
            4,
            Chain::Base,
        )]));
        assert_eq!(s.active_safe, Some(0));
        assert_eq!(
            s.active_bunker().map(|b| b.3.index),
            Some(4),
            "the advanced key-chain position is adopted"
        );
        // Still found by key when the list is reordered around it.
        let _ = s.update(Message::SafesUpdated(vec![
            plain_safe(0x55),
            bunker_safe(SLOT, 4, Chain::Base),
        ]));
        assert_eq!(s.active_safe, Some(1));
        // Gone from the wallet: Safe mode ends.
        let _ = s.update(Message::SafesUpdated(vec![plain_safe(0x55)]));
        assert_eq!(s.active_safe, None);
    }

    /// The Safe's co-signer queue is never asked about a bunker Safe: nothing
    /// is ever proposed for one, and the request would name it to the service.
    #[test]
    fn the_transaction_service_queue_is_never_fetched_for_a_bunker_safe() {
        let s = bunker_screen();
        assert!(s.fetch_safe_pending_task(1).is_none());
    }

    // ── Opening a review ────────────────────────────────────────────────

    fn rotate(s: &mut WalletScreen) {
        let _ = s.open_bunker_review(
            exec::rotate_only(),
            "Rotate bunker key".to_string(),
            None,
            None,
            sign_review::BunkerOrigin::Rotate,
        );
    }

    #[test]
    fn a_bunker_review_opens_only_for_the_active_bunker_safe() {
        // EOA mode and a plain Safe: nothing opens.
        let mut s = screen(vec![plain_safe(0x55), bunker_safe(SLOT, 3, Chain::Base)]);
        s.set_bunker_root(Some(root()), Some(SLOT + 1), false);
        rotate(&mut s);
        assert!(s.sign_review.is_none());
        s.active_safe = Some(0);
        rotate(&mut s);
        assert!(s.sign_review.is_none());

        // The bunker Safe: a pending review, nothing prepared yet.
        s.active_safe = Some(1);
        rotate(&mut s);
        let review = s.sign_review.as_ref().expect("a review");
        assert!(review.legs_loading);
        match &review.action {
            sign_review::SignAction::Bunker {
                safe,
                prepared,
                origin,
            } => {
                assert_eq!(*safe, s.safes[1].key());
                assert!(prepared.is_none());
                assert!(matches!(origin, sign_review::BunkerOrigin::Rotate));
            }
            other => panic!("not a bunker review: {other:?}"),
        }
        assert!(
            review
                .note
                .as_deref()
                .is_some_and(|n| n.contains("one-time key"))
        );
    }

    #[test]
    fn a_bunker_review_never_replaces_an_open_review() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        let _ = s.open_bunker_review(
            vec![],
            "Another".to_string(),
            None,
            None,
            sign_review::BunkerOrigin::Rotate,
        );
        assert_eq!(s.sign_review.as_ref().unwrap().title, "Rotate bunker key");
    }

    #[test]
    fn without_the_seed_nothing_opens_and_the_flow_is_told() {
        let mut s = bunker_screen();
        s.set_bunker_root(None, None, true);
        rotate(&mut s);
        assert!(s.sign_review.is_none());
        let e = s.apps.bunker_pane().error().expect("an error").to_string();
        assert!(e.contains("bunker seed isn't loaded"), "{e}");
    }

    /// Confirm before the prepare lands has nothing to send.
    #[test]
    fn confirm_does_nothing_until_the_batch_is_prepared() {
        let mut s = bunker_screen();
        rotate(&mut s);
        let _ = s.dispatch_bunker_execute();
        assert!(!s.is_signing_busy());
        let review = s.sign_review.as_ref().unwrap();
        assert!(review.signing_progress.is_none());
        assert!(review.error.is_none());
    }

    // ── Confirm ─────────────────────────────────────────────────────────

    #[test]
    fn confirm_sends_the_prepared_batch_and_holds_other_signing_out() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        let task = s.dispatch_bunker_execute();
        assert!(task.units() > 0, "the send is dispatched");
        assert!(s.is_signing_busy());
        let review = s.sign_review.as_ref().unwrap();
        assert!(matches!(
            review.signing_progress,
            Some(sign_review::SigningKind::Bunker)
        ));
        assert!(review.error.is_none());
        // A second Confirm while it is out sends nothing more.
        let again = s.dispatch_bunker_execute();
        assert_eq!(again.units(), 0);
        assert!(review_error(&s).is_some_and(|e| e.contains("in progress")));
    }

    #[test]
    fn confirm_is_inert_while_disabled() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        s.sign_review.as_mut().unwrap().confirm_disabled = true;
        assert_eq!(s.dispatch_bunker_execute().units(), 0);
        assert!(!s.is_signing_busy());
    }

    #[test]
    fn confirm_refuses_once_the_seed_is_gone() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        s.set_bunker_root(None, None, true);
        assert_eq!(s.dispatch_bunker_execute().units(), 0);
        assert!(review_error(&s).is_some_and(|e| e.contains("seed isn't loaded")));
        assert!(!s.is_signing_busy());
    }

    /// The reviewed operation is only sent while the wallet still holds that
    /// Safe on the same branch, at or behind the reviewed key.
    #[test]
    fn confirm_refuses_when_the_safe_changed_under_the_review() {
        let changed =
            |s: &WalletScreen| review_error(s).is_some_and(|e| e.contains("Safe changed"));

        // Removed from the wallet.
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        s.safes.clear();
        assert_eq!(s.dispatch_bunker_execute().units(), 0);
        assert!(changed(&s));
        assert!(!s.is_signing_busy());

        // No longer a bunker Safe.
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        s.safes[0].bunker = None;
        assert_eq!(s.dispatch_bunker_execute().units(), 0);
        assert!(changed(&s));

        // Another branch under the same Safe entry.
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        s.safes[0].bunker = Some(BunkerState {
            slot: SLOT + 1,
            index: 3,
        });
        assert_eq!(s.dispatch_bunker_execute().units(), 0);
        assert!(changed(&s));

        // The wallet already moved past the reviewed key: that key signed.
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        s.safes[0].bunker = Some(BunkerState {
            slot: SLOT,
            index: 4,
        });
        assert_eq!(s.dispatch_bunker_execute().units(), 0);
        assert!(changed(&s));
    }

    /// The prepare heals a stored index that fell behind, so the reviewed key
    /// may be ahead of the wallet's record — never behind it.
    #[test]
    fn confirm_accepts_a_review_healed_ahead_of_the_stored_index() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 5);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        assert!(s.dispatch_bunker_execute().units() > 0);
        assert!(review_error(&s).is_none());
    }

    // ── Sent / settled ──────────────────────────────────────────────────

    #[test]
    fn a_send_that_never_left_reports_and_frees_the_review() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p.clone(), sign_review::BunkerOrigin::Rotate);
        let _ = s.dispatch_bunker_execute();
        let key = s.safes[0].key();
        let _ = s.on_bunker_sent(key, p, Err("estimate_gas: reverted".to_string()));
        assert!(!s.is_signing_busy());
        let review = s.sign_review.as_ref().expect("the review stays up");
        assert!(review.signing_progress.is_none());
        assert_eq!(review.error.as_deref(), Some("estimate_gas: reverted"));
        // Nothing was signed: the key-chain position is untouched.
        assert_eq!(s.safes[0].bunker.unwrap().index, 3);
    }

    #[test]
    fn a_sent_transaction_shows_its_hash_while_the_receipt_is_awaited() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p.clone(), sign_review::BunkerOrigin::Rotate);
        let _ = s.dispatch_bunker_execute();
        let key = s.safes[0].key();
        let hash = TxHash::repeat_byte(0xab);
        let task = s.on_bunker_sent(key, p, Ok(hash));
        assert!(task.units() > 0, "the receipt is waited for");
        let review = s.sign_review.as_ref().unwrap();
        assert_eq!(review.broadcast, Some(hash));
        assert!(matches!(
            review.signing_progress,
            Some(sign_review::SigningKind::Broadcasting { hash: h }) if h == hash
        ));
        assert!(s.is_signing_busy(), "still out until it settles");
        // Not recorded as rotated before the chain says so.
        assert_eq!(s.safes[0].bunker.unwrap().index, 3);
    }

    #[test]
    fn a_settled_rotation_advances_the_mirror_and_asks_the_app_to_persist() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p.clone(), sign_review::BunkerOrigin::Rotate);
        let _ = s.dispatch_bunker_execute();
        let key = s.safes[0].key();
        let next = BunkerState {
            slot: SLOT,
            index: 4,
        };
        let (_, outcome) = s.on_bunker_settled(
            key,
            Ok((TxHash::repeat_byte(1), Some((next, p.rotation.next)))),
        );
        match outcome {
            Some(Outcome::BunkerAdvance {
                address,
                chain_id,
                state,
                owner,
            }) => {
                assert_eq!((address, chain_id), key);
                assert_eq!(state, next);
                assert_eq!(owner, p.rotation.next);
            }
            other => panic!("expected BunkerAdvance, got {:?}", other.map(|o| o.name())),
        }
        assert_eq!(s.safes[0].bunker, Some(next));
        assert_eq!(s.safes[0].owners, vec![p.rotation.next.into_array()]);
        assert_eq!(s.safes[0].threshold, 1);
        assert!(s.sign_review.is_none(), "a rotate-only review closes");
        assert!(!s.is_signing_busy());
        // The Bunker app shows the new key.
        assert_eq!(s.apps.bunker_pane().rows()[0].state, next);
    }

    #[test]
    fn a_failed_settlement_changes_nothing_and_says_why() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        let _ = s.dispatch_bunker_execute();
        let key = s.safes[0].key();
        let before = s.safes[0].clone();
        let (_, outcome) = s.on_bunker_settled(key, Err("transaction reverted".to_string()));
        assert!(outcome.is_none());
        assert_eq!(s.safes[0], before);
        assert!(!s.is_signing_busy());
        assert_eq!(review_error(&s), Some("transaction reverted"));
    }

    /// An operation from a shared flow (Send, a swap …) reports through the
    /// smart-account tail; the key-chain advance is recorded all the same.
    #[test]
    fn a_settled_send_still_records_the_advance() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(
            &mut s,
            p.clone(),
            sign_review::BunkerOrigin::Op(sign_review::UserOpOrigin::TxBuilder),
        );
        let _ = s.dispatch_bunker_execute();
        let key = s.safes[0].key();
        let next = BunkerState {
            slot: SLOT,
            index: 4,
        };
        let (task, outcome) = s.on_bunker_settled(
            key,
            Ok((TxHash::repeat_byte(1), Some((next, p.rotation.next)))),
        );
        assert!(task.units() > 0, "the flow's own tail runs");
        assert!(matches!(outcome, Some(Outcome::BunkerAdvance { state, .. }) if state == next));
        assert_eq!(s.safes[0].bunker, Some(next));
    }

    /// In a block, but the new owner wasn't seen in time: the operation
    /// succeeded and says so; the position waits for the next prepare.
    #[test]
    fn a_mined_operation_whose_rotation_was_not_seen_yet_is_still_a_success() {
        let mut s = bunker_screen();
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        let _ = s.dispatch_bunker_execute();
        let key = s.safes[0].key();
        let (_, outcome) = s.on_bunker_settled(key, Ok((TxHash::repeat_byte(1), None)));
        assert!(matches!(outcome, Some(Outcome::Notice(_))));
        assert!(s.sign_review.is_none(), "reported as done, not as an error");
        assert!(!s.is_signing_busy());
        assert_eq!(s.safes[0].bunker.unwrap().index, 3);
    }

    /// The mirror only ever moves a bunker Safe forward along its own branch.
    #[test]
    fn an_advance_never_goes_backwards_across_branches_or_onto_a_plain_safe() {
        let mut s = screen(vec![bunker_safe(SLOT, 3, Chain::Base), plain_safe(0x55)]);
        let before = s.safes.clone();
        let (bunker, plain) = (s.safes[0].key(), s.safes[1].key());
        let owner = Address::repeat_byte(2);
        let at = |slot, index| BunkerState { slot, index };
        assert!(
            s.bunker_record_advance(bunker, at(SLOT, 2), owner)
                .is_none()
        );
        assert!(
            s.bunker_record_advance(bunker, at(SLOT + 1, 4), owner)
                .is_none()
        );
        assert!(s.bunker_record_advance(plain, at(SLOT, 4), owner).is_none());
        assert_eq!(s.safes, before);
        assert!(
            s.bunker_record_advance(bunker, at(SLOT, 6), owner)
                .is_some()
        );
        assert_eq!(s.safes[0].bunker, Some(at(SLOT, 6)));
    }

    #[test]
    fn a_resumed_setup_continues_on_the_branchs_own_chain() {
        use super::super::bunker_app::Outcome as O;
        let mut s = bunker_screen();
        let _ = s.on_bunker_slot_resumed(Chain::Base, SLOT + 3, Chain::Mainnet);
        let e = s.apps.bunker_pane().error().expect("a note").to_string();
        assert!(
            e.contains(Chain::Base.label()) && e.contains(Chain::Mainnet.label()),
            "{e}"
        );
        // Asked for the chain it belongs to: nothing to say.
        let mut s = bunker_screen();
        let _ = s.on_bunker_slot_resumed(Chain::Base, SLOT + 3, Chain::Base);
        assert!(s.apps.bunker_pane().error().is_none());
        // The request itself goes to the App, which knows the branch's chain.
        assert!(matches!(
            s.handle_bunker_outcome(O::ResumeSlot {
                slot: 2,
                chain: Chain::Base
            })
            .1,
            Some(Outcome::BunkerResumeSlot {
                slot: 2,
                chain: Chain::Base
            })
        ));
    }

    #[test]
    fn an_advance_for_a_safe_not_in_the_wallet_is_dropped() {
        let mut s = bunker_screen();
        let before = s.safes.clone();
        let gone = ([0x99; 20], Chain::Base.chain_id());
        let state = BunkerState {
            slot: SLOT,
            index: 4,
        };
        assert!(
            s.bunker_record_advance(gone, state, Address::repeat_byte(2))
                .is_none()
        );
        // The right address on another chain is another Safe.
        let elsewhere = (s.safes[0].address, Chain::Mainnet.chain_id());
        assert!(
            s.bunker_record_advance(elsewhere, state, Address::repeat_byte(2))
                .is_none()
        );
        assert_eq!(s.safes, before);
    }

    // ── Bunker app requests ─────────────────────────────────────────────

    #[test]
    fn rotate_now_is_only_for_the_active_bunker_safe() {
        use super::super::bunker_app::Outcome as O;
        let mut s = screen(vec![
            bunker_safe(SLOT, 3, Chain::Base),
            bunker_safe(SLOT + 1, 1, Chain::Base),
        ]);
        s.set_bunker_root(Some(root()), Some(SLOT + 2), false);
        s.active_safe = Some(0);
        let other = s.safes[1].key();
        let _ = s.handle_bunker_outcome(O::Rotate(other));
        assert!(s.sign_review.is_none());
        assert!(
            s.apps
                .bunker_pane()
                .error()
                .is_some_and(|e| e.contains("switch to this Safe"))
        );
        let active = s.safes[0].key();
        let _ = s.handle_bunker_outcome(O::Rotate(active));
        assert!(matches!(
            s.sign_review.as_ref().map(|r| &r.action),
            Some(sign_review::SignAction::Bunker { safe, .. }) if *safe == active
        ));
    }

    #[test]
    fn switching_safes_from_the_bunker_app_waits_for_an_open_review() {
        use super::super::bunker_app::Outcome as O;
        let mut s = screen(vec![
            bunker_safe(SLOT, 3, Chain::Base),
            bunker_safe(SLOT + 1, 1, Chain::Base),
        ]);
        s.set_bunker_root(Some(root()), Some(SLOT + 2), false);
        let (first, second) = (s.safes[0].key(), s.safes[1].key());
        let _ = s.handle_bunker_outcome(O::Activate(first));
        assert_eq!(s.active_safe, Some(0));
        // A review is open for the first Safe: the identity can't move
        // under it.
        let p = prepared_for(&s, 3);
        arm(&mut s, p, sign_review::BunkerOrigin::Rotate);
        let _ = s.handle_bunker_outcome(O::Activate(second));
        assert_eq!(s.active_safe, Some(0));
        s.sign_review = None;
        let _ = s.handle_bunker_outcome(O::Activate(second));
        assert_eq!(s.active_safe, Some(1));
        // Not in the wallet: nothing changes.
        let _ = s.handle_bunker_outcome(O::Activate(([0x99; 20], 1)));
        assert_eq!(s.active_safe, Some(1));
    }

    #[test]
    fn seed_requests_go_to_the_app_which_holds_the_passphrase() {
        use super::super::bunker_app::Outcome as O;
        let mut s = bunker_screen();
        assert!(matches!(
            s.handle_bunker_outcome(O::CreateSeed).1,
            Some(Outcome::BunkerCreateSeed)
        ));
        assert!(matches!(
            s.handle_bunker_outcome(O::RevealSeed).1,
            Some(Outcome::BunkerRevealSeed)
        ));
        assert!(matches!(
            s.handle_bunker_outcome(O::LoadSeed).1,
            Some(Outcome::BunkerLoadSeed)
        ));
        assert!(matches!(
            s.handle_bunker_outcome(O::ReserveSlot { chain: Chain::Base })
                .1,
            Some(Outcome::BunkerReserveSlot { chain: Chain::Base })
        ));
    }

    // ── Setup ───────────────────────────────────────────────────────────

    #[test]
    fn a_setup_review_needs_the_seed_and_a_free_overlay() {
        let plan = setup::plan(&root(), Chain::Base, SLOT + 5).unwrap();
        let mut s = bunker_screen();
        s.set_bunker_root(None, None, true);
        let _ = s.open_bunker_setup_review(plan);
        assert!(s.sign_review.is_none());

        let mut s = bunker_screen();
        let _ = s.open_bunker_setup_review(plan);
        let review = s.sign_review.as_ref().expect("a review");
        assert!(matches!(
            review.action,
            sign_review::SignAction::BunkerSetup { plan: p } if p == plan
        ));
        assert!(review.legs_loading);
        // Confirm before the steps are in does nothing.
        assert_eq!(s.dispatch_bunker_setup().units(), 0);
        assert!(!s.is_signing_busy());
    }

    #[test]
    fn a_finished_setup_hands_the_safe_to_the_app_and_a_failed_one_stays_up() {
        let plan = setup::plan(&root(), Chain::Base, SLOT + 5).unwrap();
        let mut s = bunker_screen();
        let _ = s.open_bunker_setup_review(plan);
        s.sign_review.as_mut().unwrap().legs_loading = false;
        assert!(s.dispatch_bunker_setup().units() > 0);
        assert!(s.is_signing_busy());

        let (_, outcome) = s.on_bunker_setup_done(plan, Err("deploy preflight: boom".into()));
        assert!(outcome.is_none());
        assert!(!s.is_signing_busy());
        assert_eq!(review_error(&s), Some("deploy preflight: boom"));

        let desc = bunker_safe(SLOT + 5, 1, Chain::Base);
        let (_, outcome) = s.on_bunker_setup_done(plan, Ok(desc.clone()));
        assert!(s.sign_review.is_none());
        match outcome {
            Some(Outcome::BunkerAddSafe(d)) => assert_eq!(*d, desc),
            other => panic!("expected BunkerAddSafe, got {:?}", other.map(|o| o.name())),
        }
    }
}
