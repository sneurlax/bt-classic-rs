//! Internal helpers for transactions, registrations, and events.

use super::*;

impl<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
    const BROWSING_PACKET: usize,
> Engine<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS, BROWSING_PACKET>
{
    pub(super) fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.discovery.start(handle)?;
        self.state = AvrcpState::Discovering;
        Ok(())
    }

    pub(super) fn begin_control(
        &mut self,
        handle: ConnHandle,
        psm: u16,
        browsing_psm: Option<u16>,
    ) -> Result<(), Error> {
        self.push_action(ControlAction::Connect {
            handle,
            psm,
            params: self.config.control_params,
        })?;
        self.state = AvrcpState::Connecting;
        self.ended = false;
        if let Some(browsing_psm) = browsing_psm {
            self.pending_browsing_psm = Some(browsing_psm);
        }
        Ok(())
    }

    pub(super) fn begin_browsing(&mut self, handle: ConnHandle, psm: u16) -> Result<(), Error> {
        debug!("avrcp", "browsing channel connect", |line| {
            line.u16("psm", psm);
            line.text(if self.config.browsing_params.mode.is_ertm() {
                "ertm"
            } else {
                "basic"
            });
        });
        self.push_action(ControlAction::Connect {
            handle,
            psm,
            params: self.config.browsing_params,
        })?;
        self.state = AvrcpState::BrowsingConnecting;
        Ok(())
    }

    /// Ends the session and takes back the channel requests that have not left
    /// yet. A channel that still opens after this is closed.
    pub(super) fn end_session(&mut self) {
        self.ended = true;
        for _ in 0..self.actions.len() {
            match self.actions.pop_front() {
                Some(ControlAction::Connect { handle, psm, .. }) => {
                    self.take_request(handle, psm);
                }
                Some(action) => {
                    let _ = self.actions.push_back(action);
                }
                None => {}
            }
        }
    }

    pub(super) fn require_controller_connected(&self) -> Result<(), Error> {
        if self.role != AvrcpRole::Controller || !self.control.is_open() {
            return Err(Error::UnexpectedState);
        }
        Ok(())
    }

    pub(super) fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    pub(super) fn require_security(&mut self) {
        self.state = AvrcpState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            warn!("avrcp", "security required", u16("handle", handle.raw()));
            self.emit(QueuedEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    pub(super) fn reset_link(&mut self) {
        self.handle = None;
        // A `connect` to another device still waits for its link.
        if self.wanted == self.addr.take() {
            self.wanted = None;
        }
        self.state = if self.wanted.is_some() {
            AvrcpState::WaitingForLink
        } else {
            AvrcpState::Idle
        };
        self.security = SecurityState::NONE;
        self.awaiting_security = false;
        self.ended = true;
        self.control.accepted = None;
        self.browsing.accepted = None;
        self.session_active = false;
        self.forget_peer();
    }

    /// Forgets what the record of the peer said.
    pub(super) fn forget_peer(&mut self) {
        self.peer_features = 0;
        self.peer_version = 0;
        self.pending_browsing_psm = None;
        self.peer_cover_art_psm = None;
    }

    /// Turns to the ACL link `handle`.
    pub(super) fn follow(&mut self, handle: ConnHandle) {
        if self.handle == Some(handle) {
            return;
        }
        if let Some(last) = self.handle.replace(handle) {
            self.discovery.abort(last);
            self.end_session();
        }
        self.addr = None;
        self.awaiting_security = false;
        self.forget_peer();
    }

    /// Returns whether a request for this channel had no answer until now.
    pub(super) fn take_request(&mut self, handle: ConnHandle, psm: u16) -> bool {
        let request = (handle, psm);
        let Some(index) = self.requests.iter().position(|other| *other == request) else {
            return false;
        };
        let _ = self.requests.remove(index);
        true
    }

    pub(super) fn push_action(&mut self, action: ControlAction) -> Result<(), Error> {
        if matches!(action, ControlAction::Connect { .. }) && self.requests.is_full() {
            return Err(Error::NoResources);
        }
        self.actions
            .push_back(action)
            .map_err(|_| Error::NoResources)?;
        match action {
            ControlAction::Connect { handle, psm, .. } => {
                let _ = self.requests.push((handle, psm));
            }
            ControlAction::Disconnect { handle, cid } => {
                let entry = (handle, cid);
                if !self.closing.contains(&entry) {
                    if self.closing.is_full() {
                        let _ = self.closing.remove(0);
                    }
                    let _ = self.closing.push(entry);
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn begin_transaction(&mut self, kind: PendingKind) -> Result<u8, Error> {
        let slot = match self.pending.iter().position(Option::is_none) {
            Some(slot) => slot,
            None => {
                warn!(
                    "avrcp",
                    "transaction rejected",
                    text("no free transaction slot")
                );
                return Err(Error::NoResources);
            }
        };

        let mut transaction = None;
        for _ in 0..16 {
            let candidate = self.next_transaction & 0x0f;
            self.next_transaction = (self.next_transaction + 1) & 0x0f;
            if self
                .pending
                .iter()
                .flatten()
                .all(|pending| pending.transaction != candidate)
            {
                transaction = Some(candidate);
                break;
            }
        }
        let Some(transaction) = transaction else {
            warn!(
                "avrcp",
                "transaction rejected",
                text("all transaction labels are in use")
            );
            return Err(Error::NoResources);
        };
        self.pending[slot] = Some(Pending {
            transaction,
            kind,
            deadline: Some(self.now.wrapping_add(self.config.transaction_timeout)),
        });
        debug!(
            "avrcp",
            "transaction allocated",
            u8("transaction", transaction)
        );
        Ok(transaction)
    }

    pub(super) fn pending_by_transaction(&self, transaction: u8) -> Option<&Pending> {
        self.pending
            .iter()
            .flatten()
            .find(|pending| pending.transaction == transaction)
    }

    pub(super) fn cancel_transaction(&mut self, transaction: u8) {
        if let Some(slot) = self.pending.iter_mut().find(|slot| {
            slot.as_ref()
                .is_some_and(|pending| pending.transaction == transaction)
        }) {
            *slot = None;
        }
    }

    /// Returns the transaction that owns a controller response.
    ///
    /// Normally this is the label carried by the packet. A few targets send a
    /// notification update under a fresh label, so an outstanding registration
    /// for the same event is accepted as well. Rejections are not remapped: the
    /// status octet would otherwise be mistaken for an event identifier.
    pub(super) fn resolve_response_transaction(
        &self,
        transaction: u8,
        ctype: Ctype,
        pdu: u8,
        params: &[u8],
    ) -> Option<u8> {
        if pdu == PDU_REGISTER_NOTIFICATION
            && matches!(ctype, Ctype::Interim | Ctype::ChangedStable)
        {
            // Prefer the registration that owns this label, if any.
            if let Some(pending) = self.pending_by_transaction(transaction)
                && matches!(
                    pending.kind,
                    PendingKind::Vendor {
                        notification: Some(_),
                        ..
                    }
                )
            {
                return Some(transaction);
            }
            if let Some(&raw) = params.first() {
                let event = NotificationEvent::from_raw(raw);
                if let Some(pending) = self.pending.iter().flatten().find(|pending| {
                    matches!(
                        pending.kind,
                        PendingKind::Vendor {
                            notification: Some(registered),
                            ..
                        } if registered == event
                    )
                }) {
                    return Some(pending.transaction);
                }
            }
        }
        self.pending_by_transaction(transaction)
            .map(|_| transaction)
    }

    /// Reports a malformed peer response and releases its transaction.
    ///
    /// Untrusted peers can send short or inconsistent parameters. Completing
    /// the transaction here keeps the profile from waiting for a response that
    /// has already arrived in a form we cannot decode.
    pub(super) fn malformed_response(
        &mut self,
        transaction: u8,
        error: PduError,
    ) -> Result<(), Error> {
        warn!(
            "avrcp",
            "malformed response",
            u8("transaction", transaction),
            text("pending transaction cancelled")
        );
        self.cancel_transaction(transaction);
        self.protocol_errors = self.protocol_errors.saturating_add(1);
        self.emit(QueuedEvent::Error(Error::Pdu(error)));
        Ok(())
    }

    pub(super) fn clear_deadline(&mut self, transaction: u8) {
        if let Some(pending) = self
            .pending
            .iter_mut()
            .flatten()
            .find(|pending| pending.transaction == transaction)
        {
            pending.deadline = None;
        }
    }

    pub(super) fn clear_transactions(&mut self) {
        self.pending = [None; MAX_TRANSACTIONS];
    }

    pub(super) fn reset_registrations(&mut self) {
        self.registrations = [None; MAX_REGISTRATIONS];
    }

    pub(super) fn emit(&mut self, event: QueuedEvent) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
    }
}
