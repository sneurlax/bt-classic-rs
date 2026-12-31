//! Bind the multiplexer to an L2CAP link and handle L2CAP callbacks.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    /// Binds the session to the ACL link that the next connection uses.
    ///
    /// The session follows one link at a time, and leaves it for another one
    /// only while it is idle. `own` is the server channel that the calling
    /// profile listens on, if any. It ends with the move, and the profile can
    /// listen again on the new link.
    ///
    /// A multiplexer whose last channel has closed is ended first. Returns
    /// [`Error::WouldBlock`] until that is done, so the caller can try again.
    /// Returns [`Error::UnexpectedState`] while the session is in use, or
    /// another profile listens on the current link.
    pub fn move_to(&mut self, handle: ConnHandle, own: Option<ServerChannel>) -> Result<(), Error> {
        if self.handle == Some(handle) {
            return Ok(());
        }
        let own = own.map_or(0, |channel| 1u32 << (channel.get() - 1));
        let unused = self.server_channels & !own == 0
            && self.dlcs.is_empty()
            && self.pending_outbound.is_empty();
        if !unused {
            return Err(Error::UnexpectedState);
        }
        if matches!(self.mux_state, MuxState::Closing) {
            return Err(Error::WouldBlock);
        }
        if matches!(self.mux_state, MuxState::Open) {
            self.disconnect(self.now)?;
            return Err(Error::WouldBlock);
        }
        if self.cid.is_some() || !matches!(self.mux_state, MuxState::Closed) {
            return Err(Error::UnexpectedState);
        }
        self.handle = Some(handle);
        self.server_channels = 0;
        Ok(())
    }

    /// Returns whether the answer to a request on `handle` belongs to one that
    /// `disconnect` gave up on. Requests on a link are answered in order.
    pub(super) fn take_abandoned(&mut self, handle: ConnHandle) -> bool {
        let Some(index) = self.abandoned.iter().position(|link| *link == handle) else {
            return false;
        };
        let _ = self.abandoned.remove(index);
        true
    }

    pub(super) fn on_l2cap_request(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Result<(), Error> {
        if psm != frame::PSM {
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        if self.server_channels == 0 {
            warn!(
                "rfcomm",
                "channel rejected",
                text("no server channel is listened on")
            );
            self.queue_reject(cid, ConnectionResult::PsmNotSupported)?;
            return Ok(());
        }
        if self.cid.is_some() || !matches!(self.mux_state, MuxState::Closed) {
            warn!(
                "rfcomm",
                "channel rejected",
                text("multiplexer already active")
            );
            self.queue_reject(cid, ConnectionResult::NoResourcesAvailable)?;
            return Ok(());
        }
        self.handle = Some(handle);
        self.cid = Some(cid);
        self.role = Some(RfcommRole::Acceptor);
        self.mux_state = MuxState::WaitSabm;
        self.mux_deadline = None;
        self.peer_l2cap_mtu = self.config.l2cap_params.mtu;
        self.local_frame_size = self.config.max_frame_size;
        self.queue_accept(cid)
    }

    pub(super) fn on_l2cap_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    ) -> Result<(), Error> {
        if psm != frame::PSM {
            return Ok(());
        }
        let ours = self.handle.is_none() || self.handle == Some(handle);
        match self.cid {
            Some(current) if current == cid && ours => {}
            None if ours
                && matches!(direction, ChannelDirection::Inbound)
                && self.server_channels != 0
                && matches!(self.mux_state, MuxState::Closed) =>
            {
                self.handle = Some(handle);
                self.cid = Some(cid);
                self.role = Some(RfcommRole::Acceptor);
                self.mux_state = MuxState::WaitSabm;
            }
            None if ours
                && matches!(direction, ChannelDirection::Outbound)
                && matches!(self.mux_state, MuxState::WaitL2cap) =>
            {
                if self.connect_sent {
                    self.connect_sent = false;
                } else if self.take_abandoned(handle) {
                    // An earlier cancelled request opened before the new
                    // `Connect` left `actions`: adopt it and drop the unsent
                    // `Connect` so `abandoned` stays exact.
                    self.actions
                        .retain(|action| !matches!(action, ActionMeta::Connect { .. }));
                } else {
                    return Ok(());
                }
                self.handle = Some(handle);
                self.cid = Some(cid);
                self.role = Some(RfcommRole::Initiator);
            }
            _ => {
                // `disconnect` gave up on this channel while it was being
                // opened. The session may have moved to another link since.
                if matches!(direction, ChannelDirection::Outbound) && self.take_abandoned(handle) {
                    return self.queue_disconnect(Some(handle), cid);
                }
                return Ok(());
            }
        }

        self.peer_l2cap_mtu = mtu.max(5);
        self.local_frame_size = self.config.max_frame_size.min(mtu.saturating_sub(5)).max(1);

        match direction {
            ChannelDirection::Outbound => {
                self.role = Some(RfcommRole::Initiator);
                self.mux_state = MuxState::WaitUa;
                self.mux_retries = 0;
                self.send_control(0, FrameType::Sabm, true, self.command_bit())?;
                self.mux_deadline = Some(self.now.wrapping_add(self.config.response_timeout));
            }
            ChannelDirection::Inbound => {
                self.role = Some(RfcommRole::Acceptor);
                self.mux_state = MuxState::WaitSabm;
                self.mux_deadline = None;
            }
        }
        debug!("rfcomm", "multiplexer starting", |line| {
            line.text(if matches!(direction, ChannelDirection::Outbound) {
                "sabm sent"
            } else {
                "waiting for peer sabm"
            });
        });
        Ok(())
    }

    pub(super) fn on_l2cap_data(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        if self.cid != Some(cid) {
            return Ok(());
        }
        self.pump_rx();
        // A command that waited for room may have ended the multiplexer.
        if self.cid != Some(cid) {
            return Ok(());
        }
        if self.rx_backlog.push_slice(data).is_err() {
            self.rx_dropped = self.rx_dropped.saturating_add(1);
            warn!(
                "rfcomm",
                "receive backlog full",
                text("sdu dropped"),
                dec("dropped", self.rx_dropped)
            );
            self.emit(EventMeta::Error(Error::NoResources));
            return Err(Error::NoResources);
        }
        self.pump_rx();
        Ok(())
    }

    pub(super) fn on_mux_open(&mut self) -> Result<(), Error> {
        self.mux_state = MuxState::Open;
        self.mux_deadline = None;
        self.mux_retries = 0;
        if let Some(handle) = self.handle {
            info!("rfcomm", "multiplexer open", u16("handle", handle.raw()));
            self.emit(EventMeta::Connected { handle, dlci: 0 });
        }
        self.start_pending_outbound();
        self.pump_tx();
        Ok(())
    }
}
