//! Link and service-level connection lifecycle.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    /// Uses `link` if a `connect` waits for its device, or if there is no other
    /// link for the server.
    pub(super) fn on_link<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        link: Link,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        if self.target == Some(link.addr) {
            return self.serve_target(link, rfcomm);
        }
        if self.handle.is_some() || (self.target.is_some() && !self.listening) {
            return Ok(());
        }
        self.use_link(link, rfcomm)
    }

    /// Starts the `connect` that waits if the link of its device is up already.
    pub(crate) fn find_target<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        if self.target != self.addr
            && let Some(link) = self.target.and_then(|addr| rfcomm.link(addr))
            && let Err(error) = self.serve_target(link, rfcomm)
        {
            self.emit(HspEvent::Error(error));
        }
    }

    /// Starts the `connect` that waits for the device on `link`.
    fn serve_target<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        link: Link,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        let own = self.listening.then_some(self.config.server_channel);
        match rfcomm.move_to(link.handle, own) {
            Ok(()) => self.use_link(link, rfcomm),
            // The next call of `find_target` tries again.
            Err(bt_classic_rfcomm::Error::WouldBlock) => {
                self.state = HspState::WaitingForLink;
                Ok(())
            }
            Err(error) => {
                self.end_attempt();
                Err(error.into())
            }
        }
    }

    fn use_link<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        link: Link,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        if self.handle != Some(link.handle) {
            self.handle = Some(link.handle);
            self.addr = Some(link.addr);
            self.security = link.security;
            self.awaiting_security = false;
        }
        self.session_active = false;
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.link_ready(rfcomm)
    }

    pub(super) fn on_disconnected(&mut self, acl: ConnHandle, reason: Status) -> Result<(), Error> {
        if self.handle != Some(acl) {
            return Ok(());
        }
        let audio = self.sco_handle.is_some();
        let session_active = self.session_active;
        if audio {
            info!(
                "hsp",
                "audio down",
                u16("handle", acl.raw()),
                text("link lost")
            );
            self.emit(HspEvent::AudioDisconnected { handle: acl });
        }
        if session_active {
            info!(
                "hsp",
                "slc closed",
                u16("handle", acl.raw()),
                u8("reason", reason.raw()),
                text("link lost")
            );
            self.emit(HspEvent::Disconnected {
                handle: acl,
                reason,
            });
        }
        self.reset_link();
        Ok(())
    }

    pub(super) fn on_security<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        state: SecurityState,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        // The state of another link says nothing about the next one.
        if self.handle != Some(handle) {
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            self.link_ready(rfcomm)?;
        }
        Ok(())
    }

    pub(super) fn link_ready<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        if self.listening {
            rfcomm.listen(self.now, handle, self.config.server_channel)?;
            self.state = HspState::Listening;
        }
        if self.target.is_none() {
            return Ok(());
        }
        if self.target != self.addr {
            self.state = HspState::WaitingForLink;
            return Ok(());
        }
        self.target = None;
        self.begin_discovery(handle)
    }

    pub(super) fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.state = HspState::Discovering;
        self.discovery.start(handle)?;
        Ok(())
    }

    pub(super) fn begin_rfcomm<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        channel: ServerChannel,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.state = HspState::Connecting;
        self.requested = Some(channel);
        if let Err(error) = rfcomm.connect(self.now, handle, channel) {
            self.end_attempt();
            return Err(error.into());
        }
        Ok(())
    }

    /// Leaves an outgoing connection attempt that failed before it had a DLC.
    pub(super) fn end_attempt(&mut self) {
        self.target = None;
        self.requested = None;
        self.state = if self.listening {
            HspState::Listening
        } else {
            HspState::Idle
        };
    }

    pub(super) fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    pub(super) fn require_security(&mut self) {
        self.state = HspState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        warn!(
            "hsp",
            "security required",
            text("deferring until satisfied")
        );
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            self.emit(HspEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    pub(super) fn reset_link(&mut self) {
        self.discovery.reset();
        self.handle = None;
        // A `connect` to another device still waits for its link.
        if self.target == self.addr.take() {
            self.target = None;
        }
        self.dlci = None;
        self.requested = None;
        self.sco_handle = None;
        self.state = if self.target.is_some() {
            HspState::WaitingForLink
        } else {
            HspState::Idle
        };
        self.awaiting_security = false;
        self.security = SecurityState::NONE;
        self.session_active = false;
        self.peer_volume_control = None;
        self.at.reset();
        self.at_tx.clear();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.next_audio = None;
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
        self.sco_pending = false;
        self.control.clear();
    }

    // ---- RFCOMM and AT -------------------------------------------------

    pub(super) fn is_sdp_input(&self, event: &Event<'_>) -> bool {
        if let Some(l2cap) = event.l2cap() {
            return match l2cap {
                L2capEvent::Closed { psm, direction, .. } => {
                    psm == SDP_PSM && direction == ChannelDirection::Outbound
                }
                L2capEvent::Opened { psm, direction, .. } => {
                    psm == SDP_PSM && direction == ChannelDirection::Outbound
                }
                _ => false,
            };
        }
        event.sdp().is_some()
    }
}
