//! Outbound signaling replies, L2CAP action queuing, and events.

use super::*;

impl Session {
    pub(super) fn send_accept(
        &mut self,
        transaction: u8,
        signal: SignalId,
        body: Body<'_>,
    ) -> Result<(), Error> {
        let mut buffer = [0u8; MAX_SIGNAL_MESSAGE];
        let len = signal::encode_body(&mut buffer, body)?;
        self.enqueue_message(
            transaction,
            MessageType::Accept,
            Some(signal),
            body.seid(),
            &buffer[..len],
        )?;
        self.schedule_tx()
    }

    pub(super) fn send_reject(
        &mut self,
        transaction: u8,
        signal: SignalId,
        error: ProtocolError,
    ) -> Result<(), Error> {
        let body = Body::Reject(RejectBody::for_signal(signal, error.as_raw()));
        self.send_reject_body(transaction, signal, body)
    }

    pub(super) fn send_reject_category(
        &mut self,
        transaction: u8,
        signal: SignalId,
        rejection: CapabilityRejection,
    ) -> Result<(), Error> {
        let body = Body::Reject(RejectBody::Category {
            category: rejection.category,
            error: rejection.error.as_raw(),
        });
        self.send_reject_body(transaction, signal, body)
    }

    pub(super) fn send_reject_with_seid(
        &mut self,
        transaction: u8,
        signal: SignalId,
        seid: u8,
        error: ProtocolError,
    ) -> Result<(), Error> {
        let body = Body::Reject(RejectBody::Seid {
            seid,
            error: error.as_raw(),
        });
        self.send_reject_body(transaction, signal, body)
    }

    fn send_reject_body(
        &mut self,
        transaction: u8,
        signal: SignalId,
        body: Body<'_>,
    ) -> Result<(), Error> {
        self.counters.rejected_commands = self.counters.rejected_commands.saturating_add(1);
        let error = match body {
            Body::Reject(reject) => reject.error(),
            _ => 0,
        };
        warn!(
            "avdtp",
            "command rejected",
            u8("signal", signal.as_raw()),
            u8("error", error)
        );
        let mut buffer = [0u8; 2];
        let len = signal::encode_body(&mut buffer, body)?;
        self.enqueue_message(
            transaction,
            MessageType::Reject,
            Some(signal),
            body.seid(),
            &buffer[..len],
        )?;
        self.schedule_tx()
    }

    /// Sends a General Reject (§8.18) echoing the invalid Signal Identifier.
    pub(super) fn send_general_reject(
        &mut self,
        transaction: u8,
        signal: SignalId,
    ) -> Result<(), Error> {
        self.counters.rejected_commands = self.counters.rejected_commands.saturating_add(1);
        warn!(
            "avdtp",
            "general reject sent",
            u8("signal", signal.as_raw())
        );
        let buffer = [signal.as_raw()];
        self.enqueue_message(transaction, MessageType::GeneralReject, None, None, &buffer)?;
        self.schedule_tx()
    }

    pub(super) fn queue_connect(
        &mut self,
        handle: ConnHandle,
        params: L2capChannelParams,
    ) -> Result<(), Error> {
        self.push_action(ActionMeta::Connect {
            handle,
            psm: AVDTP_PSM,
            params,
        })
    }

    pub(super) fn queue_accept(
        &mut self,
        cid: ChannelId,
        params: L2capChannelParams,
    ) -> Result<(), Error> {
        self.push_action(ActionMeta::Accept { cid, params })
    }

    pub(crate) fn queue_reject(
        &mut self,
        cid: ChannelId,
        result: ConnectionResult,
    ) -> Result<(), Error> {
        self.push_action(ActionMeta::Reject { cid, result })
    }

    pub(super) fn queue_disconnect(&mut self, cid: ChannelId) -> Result<(), Error> {
        self.push_action(ActionMeta::Disconnect { cid })
    }

    /// Records `cid` as closing and queues its L2CAP disconnect so its
    /// completion is not mistaken for a later channel.
    pub(super) fn close_channel(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
    ) -> Result<(), Error> {
        if !self
            .closing
            .iter()
            .any(|closing| closing.handle == handle && closing.cid == cid)
        {
            let _ = self.closing.push(ClosingChannel { handle, cid });
        }
        self.queue_disconnect(cid)
    }

    /// Drops any unpolled `Connect` actions for `pending_outbound` and records
    /// already-polled ones so their late open or close events cannot steal or
    /// fail a later connection on the same link.
    pub(super) fn abandon_pending_outbound(&mut self) {
        while let Some(entry) = self.pending_outbound.pop_front() {
            let mut dropped = false;
            self.actions.retain(|action| {
                if !dropped
                    && matches!(
                        action,
                        ActionMeta::Connect { handle, .. } if *handle == entry.handle
                    )
                {
                    dropped = true;
                    return false;
                }
                true
            });
            if !dropped {
                let _ = self.abandoned_outbound.push(entry.handle);
            }
        }
    }

    pub(super) fn queue_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        if self.pending_sends == 0 {
            self.action_data_len = 0;
        }
        if self.actions.is_full() {
            return Err(Error::WouldBlock);
        }
        let end = self.action_data_len + data.len();
        if end > ACTION_DATA_LEN {
            return Err(Error::NoResources);
        }
        self.action_data[self.action_data_len..end].copy_from_slice(data);
        let offset = self.action_data_len;
        self.action_data_len = end;
        self.actions
            .push_back(ActionMeta::Send {
                cid,
                offset,
                len: data.len(),
            })
            .map_err(|_| Error::WouldBlock)?;
        self.pending_sends = self.pending_sends.saturating_add(1);
        Ok(())
    }

    pub(super) fn push_action(&mut self, action: ActionMeta) -> Result<(), Error> {
        self.actions
            .push_back(action)
            .map_err(|_| Error::WouldBlock)
    }

    pub(super) fn emit(&mut self, event: Event) {
        if self.events.is_full() {
            let _ = self.events.pop_front();
            self.counters.events_dropped = self.counters.events_dropped.saturating_add(1);
        }
        let _ = self.events.push_back(event);
    }
}
