//! SCO audio routing and pacing.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn start_audio(&mut self) -> Result<(), Error> {
        if !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        if self.sco_handle.is_some() || self.sco_pending {
            return Ok(());
        }
        self.sco_pending = true;
        self.push_control(ControlAction::Setup {
            handle,
            params: self.config.sco,
        })
    }

    pub(super) fn stop_audio(&mut self) -> Result<(), Error> {
        self.sco_pending = false;
        self.sco_cmd_sent = false;
        if let Some(handle) = self.sco_handle.take() {
            self.next_audio = None;
            self.push_control(ControlAction::Disconnect { handle })?;
            if let Some(acl) = self.handle {
                self.emit(HspEvent::AudioDisconnected { handle: acl });
            }
        }
        Ok(())
    }

    /// Tears down or abandons any active, pending, or unpolled audio link for
    /// the current peer.
    pub(super) fn abandon_audio(&mut self) {
        let count = self.control.len();
        for _ in 0..count {
            let Some(action) = self.control.pop_front() else {
                break;
            };
            match action {
                ControlAction::Disconnect { .. } | ControlAction::Reject { .. } => {
                    let _ = self.control.push_back(action);
                }
                ControlAction::Accept { handle, .. } => {
                    let _ = self.control.push_back(ControlAction::Reject {
                        handle,
                        reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
                    });
                }
                ControlAction::Setup { .. } => {}
            }
        }
        if self.sco_cmd_sent
            && self.sco_handle.is_none()
            && let Some(old_handle) = self.handle
            && !self.abandoned_sco.iter().any(|(h, _)| *h == old_handle)
        {
            if self.abandoned_sco.is_full() {
                let _ = self.abandoned_sco.remove(0);
            }
            let _ = self.abandoned_sco.push((old_handle, self.addr));
        }
        let _ = self.stop_audio();
    }

    /// Returns whether `event` is a synchronous-link event owned by this core's
    /// active, in-flight, or abandoned voice link.
    pub(crate) fn tracks_sco_event(&self, event: &Event<'_>) -> bool {
        match event {
            Event::ScoConnected {
                handle, acl_handle, ..
            } => {
                self.sco_handle == Some(*handle)
                    || self.abandoned_sco.iter().any(|(h, _)| h == acl_handle)
                    || (self.sco_cmd_sent && self.handle == Some(*acl_handle))
            }
            Event::ScoConnectionFailed { addr, .. } => {
                self.abandoned_sco.iter().any(|(_, a)| *a == Some(*addr))
                    || (self.sco_cmd_sent && self.addr == Some(*addr))
            }
            Event::ScoDisconnected { handle, .. } | Event::ScoData { handle, .. } => {
                self.sco_handle == Some(*handle)
            }
            _ => false,
        }
    }

    pub(super) fn on_sco_request(
        &mut self,
        addr: BdAddr,
        link_type: ScoLinkType,
    ) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Ok(());
        };
        if self.addr.is_some() && self.addr != Some(addr) {
            return Ok(());
        }
        if !self.config.accept_sco || self.sco_handle.is_some() || self.sco_pending {
            warn!(
                "hsp",
                "audio request rejected",
                bool("accept_sco", self.config.accept_sco),
                bool("active", self.sco_handle.is_some())
            );
            return self.push_control(ControlAction::Reject {
                handle,
                reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
            });
        }
        let mut params = self.config.sco;
        if link_type == ScoLinkType::Esco && params.esco.is_none() {
            // A peer may request eSCO for narrowband CVSD. Basic SCO parameters
            // select only SCO packet types, so the accept must carry an eSCO
            // block (Vol 4 Part E §7.1.46).
            params = ScoParams::cvsd_esco(EscoParams::cvsd(
                8_000,
                60,
                params.max_latency,
                params.retransmission_effort,
            ));
        }
        params.link_type = link_type;
        self.sco_pending = true;
        self.push_control(ControlAction::Accept { handle, params })
    }

    pub(super) fn on_sco_connected(
        &mut self,
        handle: ConnHandle,
        acl_handle: ConnHandle,
        addr: BdAddr,
        _link_type: ScoLinkType,
    ) {
        if let Some(pos) = self
            .abandoned_sco
            .iter()
            .position(|(h, _)| *h == acl_handle)
            && (self.handle != Some(acl_handle) || !self.sco_cmd_sent)
        {
            let _ = self.abandoned_sco.remove(pos);
            let _ = self.push_control(ControlAction::Disconnect { handle });
            return;
        }
        if self.sco_handle.is_some() || self.handle != Some(acl_handle) {
            return;
        }
        if self.addr.is_some() && self.addr != Some(addr) {
            return;
        }
        self.sco_handle = Some(handle);
        self.sco_pending = false;
        self.sco_cmd_sent = false;
        self.next_audio = Some(self.now);
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
        self.state = HspState::Audio;
        info!("hsp", "audio up", u16("handle", acl_handle.raw()));
        self.emit(HspEvent::AudioConnected { handle: acl_handle });
    }

    pub(super) fn on_sco_failed(&mut self, addr: BdAddr, status: Status) {
        if let Some(pos) = self
            .abandoned_sco
            .iter()
            .position(|(_, a)| *a == Some(addr))
            && (self.addr != Some(addr) || !self.sco_cmd_sent)
        {
            let _ = self.abandoned_sco.remove(pos);
            return;
        }
        if (self.addr != Some(addr) && !self.sco_pending)
            || self.addr.or(self.target).is_some_and(|peer| peer != addr)
        {
            return;
        }
        self.sco_pending = false;
        self.sco_cmd_sent = false;
        warn!("hsp", "audio setup failed", u8("status", status.raw()));
        self.emit(HspEvent::Error(Error::Status(status)));
    }

    pub(super) fn on_sco_disconnected(&mut self, handle: ConnHandle, _reason: Status) {
        if self.sco_handle != Some(handle) {
            return;
        }
        self.sco_handle = None;
        self.next_audio = None;
        self.sco_pending = false;
        if self.state == HspState::Audio {
            self.state = if self.dlci.is_some() {
                HspState::Connected
            } else {
                self.resting_state()
            };
        }
        if let Some(acl) = self.handle {
            info!("hsp", "audio down", u16("handle", acl.raw()));
            self.emit(HspEvent::AudioDisconnected { handle: acl });
        }
    }

    pub(super) fn on_sco_data(
        &mut self,
        handle: ConnHandle,
        packet_status: PacketStatusFlag,
        data: &[u8],
    ) {
        if self.sco_handle != Some(handle) || packet_status != PacketStatusFlag::CorrectlyReceived {
            return;
        }
        let mut dropped = 0;
        for &byte in data {
            if self.rx_pcm.push_back(byte).is_err() {
                dropped += 1;
            }
        }
        self.rx_underrun_reported = false;
        if dropped > 0 {
            warn!("hsp", "pcm rx overrun", dec("frames", dropped as u32));
            if let Some(acl) = self.handle {
                self.emit(HspEvent::PcmOverrun {
                    handle: acl,
                    frames: dropped,
                });
            }
        }
    }

    pub(super) fn audio_due(&self) -> bool {
        if self.sco_handle.is_none() {
            return false;
        }
        let Some(deadline) = self.next_audio else {
            return false;
        };
        Instant::reached(self.now, deadline)
    }

    pub(super) fn take_audio(&mut self) -> Option<HspAction<'_>> {
        let handle = self.sco_handle?;
        let packet_len = usize::from(self.config.sco_packet_len)
            .min(SCO_PACKET)
            .max(1);

        if self.tx_pcm.is_empty() {
            self.note_audio_underrun();
            return None;
        }

        let len = packet_len.min(self.tx_pcm.len());
        self.tx_pcm.copy_prefix(&mut self.tx_scratch[..len]);
        self.tx_pcm.remove_prefix(len);
        self.advance_audio(len);
        Some(HspAction::SendSco {
            handle,
            data: &self.tx_scratch[..len],
        })
    }

    pub(super) fn note_audio_underrun(&mut self) {
        let packet_len = usize::from(self.config.sco_packet_len)
            .min(SCO_PACKET)
            .max(1);
        if !self.tx_underrun_reported {
            self.tx_underrun_reported = true;
            warn!("hsp", "pcm tx underrun", dec("frames", packet_len as u32));
            if let Some(handle) = self.handle {
                self.emit(HspEvent::PcmUnderrun {
                    handle,
                    frames: packet_len,
                });
            }
        }
        self.advance_audio(packet_len);
    }

    pub(super) fn advance_audio(&mut self, samples: usize) {
        let micros = (samples as u64).saturating_mul(1_000_000) / PCM_SAMPLE_RATE;
        self.next_audio = Some(self.now.wrapping_add(Duration::from_micros(micros.max(1))));
    }
}
