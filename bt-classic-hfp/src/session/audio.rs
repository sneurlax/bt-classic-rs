//! SCO/eSCO audio routing and state.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn start_ag_audio(&mut self) -> Result<(), Error> {
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        if self.sco_handle.is_some() || self.sco_pending {
            return Ok(());
        }
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        if self.resume_audio_setup() {
            return Ok(());
        }
        // Each call gets its own single legacy fallback, so a call that failed
        // after the fallback does not disarm it for the next one.
        self.sco_setup_fallback = false;
        self.sco_pending = true;
        if self.codec_negotiation_supported() {
            let codec = self.select_codec();
            match self.send_u8_report(b"+BCS: ", codec.id()) {
                Ok(()) => {
                    self.ag_await = AgAwait::Bcs(codec);
                    Ok(())
                }
                Err(error) => {
                    self.sco_pending = false;
                    Err(error)
                }
            }
        } else {
            self.select_codec_state(AudioCodec::Cvsd);
            self.push_control(ControlAction::Setup {
                handle,
                params: self.sco_params(AudioCodec::Cvsd),
            })
        }
    }

    pub(super) fn start_hf_audio(&mut self) -> Result<(), Error> {
        if self.role != HfpRole::HandsFree || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        if self.sco_handle.is_some() || self.sco_pending {
            return Ok(());
        }
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        if self.codec_negotiation_supported() {
            // The gateway may refuse the request, or accept it and still open
            // nothing, and this side does not hear of a link that fails there.
            // So nothing is pending here until its synchronous request arrives.
            if self.hf_pending != HfPending::Bcc {
                self.send_command(b"AT+BCC", HfPending::Bcc)?;
            }
            return Ok(());
        }
        // Without codec negotiation there is no AT command to ask with, and the
        // Hands-Free unit opens the link itself (HFP 1.6 section 4.11).
        if self.resume_audio_setup() {
            return Ok(());
        }
        self.select_codec_state(AudioCodec::Cvsd);
        self.push_control(ControlAction::Setup {
            handle,
            params: self.sco_params(AudioCodec::Cvsd),
        })?;
        self.sco_pending = true;
        Ok(())
    }

    pub(super) fn on_ag_ok(&mut self) {
        let await_state = self.ag_await;
        self.ag_await = AgAwait::None;
        let result = match await_state {
            AgAwait::None => Ok(()),
            // Some peers answer `+BCS` with `OK` instead of `AT+BCS`. Accept
            // that as a confirmation so a tolerant Hands-Free unit still gets
            // audio.
            AgAwait::Bcs(codec) => self.open_codec_audio(codec),
        };
        if let Err(error) = result {
            self.emit(HfpEvent::Error(error));
        }
    }

    pub(super) fn on_hf_confirmed_codec(&mut self, id: u8) {
        let awaited = match self.ag_await {
            AgAwait::Bcs(codec) => Some(codec),
            AgAwait::None => None,
        };
        let Some(expected) = awaited else {
            let _ = self.send_line(b"ERROR");
            return;
        };
        self.ag_await = AgAwait::None;
        match AudioCodec::from_id(id) {
            Some(codec) if codec == expected => {
                self.select_codec_state(codec);
                let _ = self.send_line(b"OK");
                self.sco_pending = true;
                if let Some(handle) = self.handle {
                    let params = self.sco_params(codec);
                    // The codec alone does not say which HCI command goes out:
                    // mSBC uses `Enhanced Setup Synchronous Connection` with
                    // explicit codec parameters, CVSD the legacy command, and
                    // the two fail differently on a controller.
                    info!(
                        "hfp",
                        "synchronous link setup",
                        u8("codec", codec.id()),
                        bool("enhanced", params.esco.is_some()),
                        u16("packet_type", params.packet_type)
                    );
                    if let Err(error) = self.push_control(ControlAction::Setup { handle, params }) {
                        self.sco_pending = false;
                        self.emit(HfpEvent::Error(error));
                    }
                }
            }
            _ => {
                warn!(
                    "hfp",
                    "codec confirm mismatch",
                    u8("expected", expected.id()),
                    u8("received", id),
                    text("falling back to CVSD")
                );
                let _ = self.send_line(b"ERROR");
                self.sco_pending = false;
                if let Err(error) = self.open_codec_audio(AudioCodec::Cvsd) {
                    self.emit(HfpEvent::Error(error));
                }
            }
        }
    }

    pub(super) fn open_codec_audio(&mut self, codec: AudioCodec) -> Result<(), Error> {
        self.select_codec_state(codec);
        self.sco_pending = true;
        let Some(handle) = self.handle else {
            self.sco_pending = false;
            return Err(Error::UnexpectedState);
        };
        let params = self.sco_params(codec);
        info!(
            "hfp",
            "synchronous link setup",
            u8("codec", codec.id()),
            bool("enhanced", params.esco.is_some()),
            u16("packet_type", params.packet_type)
        );
        self.push_control(ControlAction::Setup { handle, params })
    }

    pub(super) fn on_ag_error(&mut self) {
        let await_state = self.ag_await;
        self.ag_await = AgAwait::None;
        if matches!(await_state, AgAwait::Bcs(_)) {
            warn!("hfp", "codec offer rejected", text("falling back to CVSD"));
            self.select_codec_state(AudioCodec::Cvsd);
            self.sco_pending = true;
            if let Some(handle) = self.handle {
                let _ = self.push_control(ControlAction::Setup {
                    handle,
                    params: self.sco_params(AudioCodec::Cvsd),
                });
            }
        }
    }

    /// Takes back a link that was given up but is still coming up.
    ///
    /// It carries the new audio. A second setup would only wait for it.
    pub(super) fn resume_audio_setup(&mut self) -> bool {
        let resumed = core::mem::take(&mut self.sco_cancelled);
        self.sco_pending |= resumed;
        self.sco_reused |= resumed;
        resumed
    }

    /// Gives up audio that is not up yet.
    ///
    /// HCI cannot cancel a synchronous setup, so a link that still completes is
    /// closed by [`Self::on_sco_connected`].
    pub(super) fn cancel_audio_setup(&mut self) {
        let offered = matches!(self.ag_await, AgAwait::Bcs(_));
        self.ag_await = AgAwait::None;
        self.sco_cancelled |= self.sco_pending && !offered;
        self.sco_pending = false;
        self.sco_reused = false;
    }

    pub(super) fn stop_audio(&mut self) -> Result<(), Error> {
        if let Some(handle) = self.sco_handle.take() {
            self.ag_await = AgAwait::None;
            self.next_audio = None;
            self.sco_pending = false;
            self.push_control(ControlAction::Disconnect { handle })?;
            if let Some(acl) = self.handle {
                self.emit(HfpEvent::AudioDisconnected { handle: acl });
            }
        } else {
            self.cancel_audio_setup();
        }
        Ok(())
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
        if !self.config.accept_sco
            || self.sco_handle.is_some()
            || (self.sco_cancelled && self.dlci.is_none())
        {
            warn!(
                "hfp",
                "audio request rejected",
                bool("accept_sco", self.config.accept_sco),
                bool("active", self.sco_handle.is_some())
            );
            return self.push_control(ControlAction::Reject {
                handle,
                reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
            });
        }
        // An incoming eSCO link carries the codec selected during the `+BCS`
        // exchange; re-deriving it from the peer's advertised list would fall
        // back to CVSD after a successful mSBC negotiation.
        let codec = if link_type == ScoLinkType::Esco
            && self.codec_negotiation_supported()
            && self.selected_codec == AudioCodec::Msbc
        {
            AudioCodec::Msbc
        } else {
            AudioCodec::Cvsd
        };
        self.select_codec_state(codec);
        let mut params = self.sco_params(codec);
        if link_type == ScoLinkType::Esco && params.esco.is_none() {
            // Some Audio Gateways request eSCO even for narrowband CVSD (for
            // example by always using `Enhanced Setup Synchronous Connection`).
            // Basic SCO parameters select only SCO packet types, so the accept
            // must carry an eSCO block (Vol 4 Part E §7.1.46).
            params = ScoParams::cvsd_esco(EscoParams::cvsd(
                8_000,
                60,
                params.max_latency,
                params.retransmission_effort,
            ));
        }
        params.link_type = link_type;
        let mut removed_setups = 0u8;
        for _ in 0..self.control.len() {
            if let Some(action) = self.control.pop_front() {
                if matches!(action, ControlAction::Setup { .. }) {
                    removed_setups = removed_setups.saturating_add(1);
                } else {
                    let _ = self.control.push_back(action);
                }
            }
        }
        self.sco_setups_unanswered = self.sco_setups_unanswered.saturating_sub(removed_setups);
        self.push_control(ControlAction::Accept { handle, params })?;
        self.sco_pending = true;
        self.sco_cancelled = false;
        self.sco_reused = false;
        self.sco_setups_unanswered = 0;
        // The initiator owns any retry and fallback for an accepted link.
        self.sco_setup_fallback = true;
        self.ag_await = AgAwait::None;
        Ok(())
    }

    pub(super) fn on_sco_connected(
        &mut self,
        handle: ConnHandle,
        acl_handle: ConnHandle,
        addr: BdAddr,
        link_type: ScoLinkType,
    ) {
        if self.sco_handle.is_some() || self.handle != Some(acl_handle) {
            return;
        }
        if self.addr.is_some() && self.addr != Some(addr) {
            return;
        }
        self.sco_setups_unanswered = self.sco_setups_unanswered.saturating_sub(1);
        self.sco_reused = false;
        if core::mem::take(&mut self.sco_cancelled) {
            info!("hfp", "audio no longer wanted", u16("handle", handle.raw()));
            if let Err(error) = self.push_control(ControlAction::Disconnect { handle }) {
                self.emit(HfpEvent::Error(error));
            }
            return;
        }
        if link_type == ScoLinkType::Sco && self.selected_codec == AudioCodec::Msbc {
            // An SCO link cannot carry mSBC. Fall back to narrowband speech.
            warn!("hfp", "codec fallback", text("SCO link cannot carry mSBC"));
            self.select_codec_state(AudioCodec::Cvsd);
        }
        self.sco_handle = Some(handle);
        self.sco_pending = false;
        self.sco_setup_fallback = false;
        self.ag_await = AgAwait::None;
        self.next_audio = Some(self.now);
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
        self.state = HfpState::Audio;
        let codec = self.selected_codec;
        info!(
            "hfp",
            "audio up",
            u16("handle", acl_handle.raw()),
            u8("codec", codec.id())
        );
        self.emit(HfpEvent::AudioConnected {
            handle: acl_handle,
            codec,
        });
    }

    pub(super) fn on_sco_failed(&mut self, addr: BdAddr, status: Status) {
        if self.addr.is_some() && self.addr != Some(addr) {
            return;
        }
        self.sco_setups_unanswered = self.sco_setups_unanswered.saturating_sub(1);
        // The audio is no longer wanted, so its failure needs no fallback.
        if core::mem::take(&mut self.sco_cancelled) {
            self.sco_reused = false;
            return;
        }
        // A call that ended and started again has a setup of its own, or still
        // negotiates the codec. The failure then belongs to the earlier call.
        if self.sco_setups_unanswered > 0 || self.ag_await != AgAwait::None {
            return;
        }
        if core::mem::take(&mut self.sco_reused) && self.sco_pending {
            // The reused setup belonged to the earlier call; start a fresh one
            // for the current call instead of downgrading its codec.
            self.sco_pending = false;
            if let Err(error) = self.start_audio(self.now) {
                self.emit(HfpEvent::Error(error));
            }
            return;
        }
        if self.sco_pending
            && (self.try_basic_setup_after_enhanced(status)
                || self.try_narrowband_after_failure(status))
        {
            return;
        }
        self.sco_pending = false;
        self.ag_await = AgAwait::None;
        warn!("hfp", "audio setup failed", u8("status", status.raw()));
        self.emit(HfpEvent::Error(Error::Status(status)));
    }

    /// Retries the audio setup with the legacy command after a controller
    /// rejects the enhanced codec parameters.
    ///
    /// `Enhanced Setup Synchronous Connection` carries the codec explicitly but
    /// a controller may still reject its parameters with `Invalid HCI Command
    /// Parameters`. The legacy command reaches the same transparent eSCO link
    /// through the packet-type mask and the voice setting, so fall back to it
    /// once instead of failing the call. Also used when the controller only
    /// wires its SCO data path for one of the two commands.
    pub(super) fn try_basic_setup_after_enhanced(&mut self, status: Status) -> bool {
        if self.sco_setup_fallback || status != Status::INVALID_HCI_COMMAND_PARAMETERS {
            return false;
        }
        let Some(handle) = self.handle else {
            return false;
        };
        let Some(esco) = self.sco_params(self.selected_codec).esco else {
            return false;
        };
        self.sco_setup_fallback = true;
        warn!(
            "hfp",
            "enhanced setup rejected",
            text("falling back to the legacy command")
        );
        match self.push_control(ControlAction::Setup {
            handle,
            params: ScoParams::transparent_basic(esco),
        }) {
            Ok(()) => {
                self.sco_pending = true;
                true
            }
            Err(_) => false,
        }
    }

    /// Offers CVSD after the link for the negotiated codec could not be set up.
    ///
    /// The Audio Gateway restarts the codec connection when its link fails, and
    /// tries CVSD before it gives up (HFP 1.6 section 4.11.3).
    fn try_narrowband_after_failure(&mut self, status: Status) -> bool {
        if self.role != HfpRole::AudioGateway
            || !self.slc_established
            || self.selected_codec == AudioCodec::Cvsd
            || self
                .send_u8_report(b"+BCS: ", AudioCodec::Cvsd.id())
                .is_err()
        {
            return false;
        }
        warn!(
            "hfp",
            "wideband setup failed",
            u8("status", status.raw()),
            text("falling back to CVSD")
        );
        self.ag_await = AgAwait::Bcs(AudioCodec::Cvsd);
        true
    }

    pub(super) fn on_sco_disconnected(&mut self, handle: ConnHandle, _reason: Status) {
        if self.sco_handle != Some(handle) {
            return;
        }
        self.sco_handle = None;
        self.next_audio = None;
        self.sco_pending = false;
        self.ag_await = AgAwait::None;
        if self.state == HfpState::Audio {
            self.state = if self.slc_established {
                HfpState::Connected
            } else {
                HfpState::Idle
            };
        }
        if let Some(acl) = self.handle {
            info!("hfp", "audio down", u16("handle", acl.raw()));
            self.emit(HfpEvent::AudioDisconnected { handle: acl });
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
        match self.selected_codec {
            AudioCodec::Cvsd => {
                for sample in data.chunks_exact(self.sco_sample_octets) {
                    let sample = match *sample {
                        [low, high] => i16::from_le_bytes([low, high]),
                        [high] => i16::from_le_bytes([0, high]),
                        _ => 0,
                    };
                    if self.rx_pcm.push_back(sample).is_err() {
                        dropped += 1;
                    }
                }
            }
            AudioCodec::Msbc => {
                let Self {
                    decoder,
                    rx_pcm_scratch,
                    rx_pcm,
                    ..
                } = self;
                let samples = match decoder.decode_packet(data, rx_pcm_scratch) {
                    Ok(frame) => frame.samples,
                    Err(_) => {
                        let _ = decoder.conceal(rx_pcm_scratch);
                        MSBC_PCM_SAMPLES
                    }
                };
                for &sample in &rx_pcm_scratch[..samples] {
                    if rx_pcm.push_back(sample).is_err() {
                        dropped += 1;
                    }
                }
            }
        }
        self.rx_underrun_reported = false;
        if dropped > 0 {
            warn!("hfp", "pcm rx overrun", dec("frames", dropped as u32));
            if let Some(acl) = self.handle {
                self.emit(HfpEvent::PcmOverrun {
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

    pub(super) fn take_audio(&mut self) -> Option<HfpAction<'_>> {
        let handle = self.sco_handle?;
        let codec = self.selected_codec;
        let packet_samples = self.packet_samples(codec);

        if self.tx_pcm.len() < packet_samples {
            self.note_audio_underrun();
            return None;
        }

        let len = match codec {
            AudioCodec::Cvsd => {
                self.tx_pcm
                    .copy_prefix(&mut self.tx_pcm_scratch[..packet_samples]);
                self.tx_pcm.remove_prefix(packet_samples);
                // An 8-bit link takes the high octet of each sample.
                let octets = self.sco_sample_octets;
                for (out, sample) in self
                    .tx_scratch
                    .chunks_exact_mut(octets)
                    .zip(&self.tx_pcm_scratch[..packet_samples])
                {
                    out.copy_from_slice(&sample.to_le_bytes()[2 - octets..]);
                }
                self.advance_audio(codec, packet_samples);
                packet_samples * octets
            }
            AudioCodec::Msbc => {
                if SCO_PACKET < MSBC_PACKET_LEN {
                    return None;
                }
                self.tx_pcm
                    .copy_prefix(&mut self.tx_pcm_scratch[..MSBC_PCM_SAMPLES]);
                self.tx_pcm.remove_prefix(MSBC_PCM_SAMPLES);
                let Self {
                    encoder,
                    tx_pcm_scratch,
                    tx_scratch,
                    ..
                } = self;
                let result =
                    encoder.encode_packet(tx_pcm_scratch, &mut tx_scratch[..MSBC_PACKET_LEN]);
                let len = match result {
                    Ok(len) => len,
                    Err(_) => {
                        self.note_audio_underrun();
                        return None;
                    }
                };
                self.advance_audio(codec, MSBC_PCM_SAMPLES);
                len
            }
        };

        Some(HfpAction::SendSco {
            handle,
            data: &self.tx_scratch[..len],
        })
    }

    /// Returns the samples in one packet of the active codec.
    fn packet_samples(&self, codec: AudioCodec) -> usize {
        match codec {
            AudioCodec::Cvsd => {
                let octets = usize::from(self.config.sco_packet_len).min(SCO_PACKET);
                (octets / self.sco_sample_octets).clamp(1, MSBC_PCM_SAMPLES)
            }
            AudioCodec::Msbc => MSBC_PCM_SAMPLES,
        }
    }

    pub(super) fn note_audio_underrun(&mut self) {
        let samples = self.packet_samples(self.selected_codec);
        if !self.tx_underrun_reported {
            self.tx_underrun_reported = true;
            warn!("hfp", "pcm tx underrun", dec("frames", samples as u32));
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::PcmUnderrun {
                    handle,
                    frames: samples,
                });
            }
        }
        self.advance_audio(self.selected_codec, samples);
    }

    pub(super) fn advance_audio(&mut self, codec: AudioCodec, samples: usize) {
        let micros = (samples as u64).saturating_mul(1_000_000) / u64::from(codec.sample_rate());
        let interval = Duration::from_micros(micros.max(1));
        // The link plays audio at a fixed rate, so a late service pass must not
        // move the schedule. It starts again when the pass comes more than three
        // packets late, as in the A2DP source.
        let next = self.next_audio.unwrap_or(self.now).wrapping_add(interval);
        let late = Instant::reached(self.now, next)
            && self.now.elapsed_since(next).as_micros() > 2 * interval.as_micros();
        self.next_audio = Some(if late {
            self.now.wrapping_add(interval)
        } else {
            next
        });
    }
}
