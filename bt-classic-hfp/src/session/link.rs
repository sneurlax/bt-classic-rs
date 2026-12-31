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
            let link = rfcomm.link(link.addr).unwrap_or(link);
            self.target_link = Some(link);
            if let Err(error) = self.serve_target(link, rfcomm) {
                self.emit(HfpEvent::Error(error));
            }
            return Ok(());
        }
        if self.handle.is_some()
            || (self.target.is_some() && !self.listening)
            || rfcomm
                .handle()
                .is_some_and(|current| current != link.handle)
        {
            return Ok(());
        }
        self.use_link(link, rfcomm)
    }

    /// Starts the `connect` that waits if the link of its device is up already.
    pub(crate) fn find_target<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        if (self.state == HfpState::WaitingForLink
            || self.target != self.addr
            || rfcomm.handle() != self.handle)
            && let Some(link) = self.target.and_then(|addr| {
                rfcomm
                    .link(addr)
                    .or_else(|| self.target_link.filter(|link| link.addr == addr))
                    .or_else(|| {
                        if !addr.is_null() && self.addr == Some(addr) {
                            self.handle.map(|handle| Link {
                                handle,
                                addr,
                                security: self.security,
                            })
                        } else {
                            None
                        }
                    })
            })
        {
            self.target_link = Some(link);
            if let Err(error) = self.serve_target(link, rfcomm) {
                self.emit(HfpEvent::Error(error));
            }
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
                self.state = HfpState::WaitingForLink;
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
            if let Some(old_handle) = self.handle {
                self.discovery.abort(old_handle);
                self.abandon_audio();
                self.reset_peer();
            }
            self.handle = Some(link.handle);
            self.addr = Some(link.addr);
            self.security = link.security;
            // Security requested for another link does not count for this one.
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
        self.discovery.link_down(acl);
        if self.target_link.is_some_and(|link| link.handle == acl) {
            self.target_link = None;
        }
        self.abandoned_sco.retain(|(h, _)| *h != acl);
        self.control.retain(
            |action| !matches!(action, ControlAction::Reject { handle, .. } if *handle == acl),
        );
        if self.handle != Some(acl) {
            return Ok(());
        }
        let audio = self.sco_handle.is_some();
        let aborting_connect = self.state == HfpState::Discovering
            || self.requested.is_some()
            || (self.target.is_some() && self.target == self.addr);
        let report = self.session_active || aborting_connect;
        if audio {
            self.emit(HfpEvent::AudioDisconnected { handle: acl });
        }
        if report {
            info!(
                "hfp",
                "slc closed",
                u16("handle", acl.raw()),
                u8("reason", reason.raw()),
                text("link lost")
            );
            self.emit(HfpEvent::Disconnected {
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
        if let Some(cached) = self
            .target_link
            .as_mut()
            .filter(|link| link.handle == handle)
        {
            cached.security = state;
        }
        // The state of another link says nothing about the next one.
        if self.handle != Some(handle) {
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            let had_target = self.target.is_some() && self.target == self.addr;
            if rfcomm.handle() != Some(handle) {
                if had_target {
                    if self.target_link.is_none() {
                        self.target_link = self.addr.map(|addr| Link {
                            handle,
                            addr,
                            security: self.security,
                        });
                    }
                    self.state = HfpState::WaitingForLink;
                } else if self.listening {
                    self.handle = None;
                    self.addr = None;
                    self.security = SecurityState::NONE;
                    self.state = self.resting_state();
                }
                return Ok(());
            }
            if let Err(error) = self.link_ready(rfcomm) {
                if matches!(error, Error::Rfcomm(bt_classic_rfcomm::Error::WouldBlock)) {
                    if had_target {
                        self.target = self.addr;
                        if self.target_link.is_none() {
                            self.target_link = self.addr.map(|addr| Link {
                                handle,
                                addr,
                                security: self.security,
                            });
                        }
                        self.state = HfpState::WaitingForLink;
                    } else if self.listening {
                        if rfcomm.handle() != Some(handle) {
                            self.handle = None;
                            self.addr = None;
                            self.security = SecurityState::NONE;
                        }
                        self.state = self.resting_state();
                    }
                    return Ok(());
                }
                if had_target {
                    self.end_attempt();
                    self.emit(HfpEvent::Error(error));
                } else if self.listening && rfcomm.handle() != Some(handle) {
                    // Another profile moved the shared RFCOMM session while we
                    // waited for security on this link.
                    self.handle = None;
                    self.addr = None;
                    self.security = SecurityState::NONE;
                    self.state = self.resting_state();
                } else {
                    return Err(error);
                }
            }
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
            self.state = HfpState::Listening;
        }
        if self.target.is_none() {
            return Ok(());
        }
        if self.target != self.addr {
            self.state = HfpState::WaitingForLink;
            return Ok(());
        }
        self.target = None;
        self.target_link = None;
        match self.deferred_channel.take() {
            Some(channel) => self.begin_rfcomm(handle, channel, rfcomm),
            None => self.begin_discovery(handle),
        }
    }

    pub(super) fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.state = HfpState::Discovering;
        self.discovery.start(handle)?;
        Ok(())
    }

    pub(super) fn begin_rfcomm<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        channel: ServerChannel,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.state = HfpState::Connecting;
        if let Err(error) = rfcomm.connect(self.now, handle, channel) {
            if error == bt_classic_rfcomm::Error::WouldBlock {
                self.target = self.addr;
                self.target_link = self.addr.map(|addr| Link {
                    handle,
                    addr,
                    security: self.security,
                });
                self.deferred_channel = Some(channel);
                self.state = HfpState::WaitingForLink;
                return Ok(());
            }
            self.end_attempt();
            return Err(error.into());
        }
        let initiator = matches!(
            rfcomm.role(),
            Some(bt_classic_rfcomm::RfcommRole::Initiator)
        );
        self.requested = Some(bt_classic_rfcomm::frame::dlci_for(channel.get(), initiator));
        Ok(())
    }

    /// Leaves an outgoing connection attempt that failed before it had a DLC.
    pub(super) fn end_attempt(&mut self) {
        self.target = None;
        self.target_link = None;
        self.deferred_channel = None;
        self.requested = None;
        self.state = self.resting_state();
    }

    /// The state without an open SLC or an active attempt to establish one.
    pub(super) fn resting_state(&self) -> HfpState {
        if self.sco_handle.is_some() {
            HfpState::Audio
        } else if self.target.is_some() || (self.listening && self.handle.is_none()) {
            HfpState::WaitingForLink
        } else if self.listening && self.awaiting_security {
            HfpState::WaitingForSecurity
        } else if self.listening {
            HfpState::Listening
        } else {
            HfpState::Idle
        }
    }

    pub(crate) fn can_accept_channel(&self, handle: ConnHandle) -> bool {
        let state_ok = matches!(
            self.state,
            HfpState::Connecting
                | HfpState::Listening
                | HfpState::WaitingForLink
                | HfpState::Discovering
        );
        let handle_ok = self.handle.is_none_or(|current| current == handle)
            && !(self.handle.is_none() && self.target.is_some() && !self.listening);
        let security_ok = self.config.security.is_none()
            || (self.handle == Some(handle) && self.security_satisfied());
        state_ok && handle_ok && security_ok
    }

    pub(super) fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    pub(super) fn require_security(&mut self) {
        self.state = HfpState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        warn!(
            "hfp",
            "security required",
            text("deferring until satisfied")
        );
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            self.emit(HfpEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    pub(super) fn reset_link(&mut self) {
        self.handle = None;
        // A `connect` to another device still waits for its link.
        if self.target == self.addr.take() {
            self.target = None;
            self.target_link = None;
            self.deferred_channel = None;
        }
        self.state = if self.target.is_some() {
            HfpState::WaitingForLink
        } else {
            HfpState::Idle
        };
        self.awaiting_security = false;
        self.security = SecurityState::NONE;
        self.reset_peer();
        self.control.retain(|action| {
            matches!(
                action,
                ControlAction::Disconnect { .. } | ControlAction::Reject { .. }
            )
        });
    }

    /// Forgets what belongs to the device of the current link.
    fn reset_peer(&mut self) {
        self.dlci = None;
        self.requested = None;
        self.sco_handle = None;
        self.session_active = false;
        self.slc_established = false;
        self.peer_features = 0;
        self.peer_profile_version = 0;
        self.peer_chld = 0;
        self.peer_codecs = 1 << 1;
        self.indicator_layout = IndicatorLayout::DEFAULT;
        self.indicator_mode = false;
        self.peer_cli = false;
        self.indicators = Indicators::DEFAULT;
        self.call_state = CallState::Idle;
        self.hf_pending = HfPending::None;
        self.hf_optional_clip = false;
        self.hf_optional_ccwa = false;
        self.hf_optional_nrec = false;
        self.hf_optional_cmee = false;
        self.ag_await = AgAwait::None;
        self.peer_speaker_gain = self.config.speaker_gain;
        self.peer_microphone_gain = self.config.microphone_gain;
        self.selected_codec = AudioCodec::Cvsd;
        self.at.reset();
        self.at_tx.clear();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.encoder.reset();
        self.decoder.reset();
        self.next_audio = None;
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
        self.sco_pending = false;
        self.sco_cmd_sent = false;
        self.sco_setup_fallback = false;
    }
}
