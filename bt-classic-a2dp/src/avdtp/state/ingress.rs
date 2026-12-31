//! Signal-channel requests, media/data ingress, and message dispatch.

use super::*;

impl Session {
    pub(super) fn handle_channel_request(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Result<(), Error> {
        if psm != AVDTP_PSM {
            // Another profile owns this PSM; its facade decides.
            return Ok(());
        }
        if self.handle.is_some_and(|current| current != handle) {
            return self.queue_reject(cid, ConnectionResult::NoResourcesAvailable);
        }
        if !self.security_ok_for(handle) {
            warn!(
                "avdtp",
                "channel rejected",
                text("security requirements not met")
            );
            self.emit(Event::SecurityRequired {
                handle,
                requirements: self.config.security,
            });
            return self.queue_reject(cid, ConnectionResult::SecurityBlock);
        }
        // A refused peer does not bind the session, so it cannot keep the
        // others out.
        self.handle = Some(handle);

        // A request of our own does not stand in the way: see
        // `handle_signaling_opened`.
        let role = if self.signaling.is_none()
            && self.held_signaling.is_none()
            && !self.peer_signaling_pending()
        {
            ChannelRole::Signaling
        } else if self.media.is_none()
            && self
                .stream
                .map(|stream| matches!(stream.state, StreamState::Open | StreamState::Streaming))
                .unwrap_or(false)
            && !matches!(
                self.stream.map(|stream| stream.media),
                Some(MediaState::Open)
            )
        {
            ChannelRole::Media
        } else {
            warn!(
                "avdtp",
                "channel rejected",
                text("no free signaling or media role")
            );
            return self.queue_reject(cid, ConnectionResult::NoResourcesAvailable);
        };

        debug!("avdtp", "channel accepted", |line| {
            line.text(if role == ChannelRole::Signaling {
                "signaling"
            } else {
                "media"
            });
        });

        match role {
            ChannelRole::Signaling => {
                self.signaling_connecting = true;
                self.pending_inbound
                    .push(PendingInbound { cid, role })
                    .map_err(|_| Error::NoResources)?;
                self.queue_accept(cid, L2capChannelParams::basic(self.config.signaling_mtu))
            }
            ChannelRole::Media => {
                self.pending_inbound
                    .push(PendingInbound { cid, role })
                    .map_err(|_| Error::NoResources)?;
                self.queue_accept(cid, self.media_params())
            }
        }
    }

    pub(super) fn handle_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    ) -> Result<(), Error> {
        if psm != AVDTP_PSM {
            // Another profile owns this PSM; do not tear it down.
            return Ok(());
        }
        if direction == ChannelDirection::Outbound
            && let Some(index) = self
                .abandoned_outbound
                .iter()
                .position(|pending| *pending == handle)
        {
            let _ = self.abandoned_outbound.swap_remove(index);
            return self.close_channel(handle, cid);
        }
        if self.handle.is_some_and(|current| current != handle) {
            return self.close_channel(handle, cid);
        }

        let outbound = direction == ChannelDirection::Outbound;
        let role = match direction {
            ChannelDirection::Inbound => self
                .pending_inbound
                .iter()
                .position(|pending| pending.cid == cid)
                .map(|index| self.pending_inbound.swap_remove(index).role),
            ChannelDirection::Outbound => self
                .pending_outbound
                .iter()
                .position(|pending| pending.handle == handle)
                .map(|index| {
                    self.pending_outbound
                        .swap_remove_back(index)
                        .expect("pending outbound index is valid")
                        .role
                }),
        };

        let Some(role) = role else {
            // An unsolicited or stale channel must not bind the ACL link.
            return self.close_channel(handle, cid);
        };
        if self.handle.is_none() {
            self.handle = Some(handle);
        }

        match role {
            ChannelRole::Signaling => self.handle_signaling_opened(handle, cid, outbound),
            ChannelRole::Media => {
                if self.stream.is_none() || self.media.is_some() {
                    return self.close_channel(handle, cid);
                }
                self.media = Some(cid);
                self.media_peer_mtu = Some(mtu);
                self.media_validated = false;
                if let Some(stream) = self.stream.as_mut() {
                    stream.media = MediaState::Open;
                    stream.media_cid = Some(cid);
                }
                self.emit(Event::MediaConnected { cid, mtu });
                Ok(())
            }
        }
    }

    /// Handles a signaling channel that opened, `outbound` if this side asked for
    /// it.
    ///
    /// Both sides can ask at the same moment. Many stacks refuse the peer's
    /// request while their own is running, so this side accepts it and uses the
    /// channel that is left. When both channels open, both ends have to close the
    /// same one: the channel the source asked for is kept.
    fn handle_signaling_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        outbound: bool,
    ) -> Result<(), Error> {
        if self.signaling.is_some() {
            return self.close_channel(handle, cid);
        }
        let other_pending = !self.pending_outbound.is_empty() || !self.pending_inbound.is_empty();
        if outbound == self.is_source() {
            if let Some(other) = self.held_signaling.take() {
                self.close_channel(handle, other)?;
            }
        } else if other_pending {
            self.held_signaling = Some(cid);
            return Ok(());
        }
        self.use_signaling(handle, cid, outbound);
        Ok(())
    }

    fn use_signaling(&mut self, handle: ConnHandle, cid: ChannelId, outbound: bool) {
        // Forgets the request that lost. Its channel is closed if it opens.
        self.abandon_pending_outbound();
        self.pending_inbound.clear();
        self.signaling_connecting = false;
        self.signaling = Some(cid);
        self.emit(Event::SignalingConnected { handle, outbound });
    }

    fn use_held_signaling(&mut self, handle: ConnHandle) -> bool {
        let Some(cid) = self.held_signaling.take() else {
            return false;
        };
        // Only the channel that would lose is ever held.
        self.use_signaling(handle, cid, !self.is_source());
        true
    }

    /// Handles a signaling channel that ended before it opened.
    pub(super) fn handle_signaling_failed(&mut self, handle: ConnHandle, reason: Status) {
        if self.use_held_signaling(handle)
            || !self.pending_outbound.is_empty()
            || !self.pending_inbound.is_empty()
        {
            // The one the other side asked for is open or still opening.
            return;
        }
        self.signaling_connecting = false;
        self.handle = None;
        self.emit(Event::SignalingClosed { handle, reason });
    }

    pub(super) fn peer_signaling_pending(&self) -> bool {
        self.pending_inbound
            .iter()
            .any(|pending| pending.role == ChannelRole::Signaling)
    }

    fn is_source(&self) -> bool {
        self.local_seps
            .iter()
            .any(|sep| sep.tsep == SepType::Source)
    }

    pub(super) fn handle_data(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), Error> {
        if self.handle != Some(handle) {
            return Ok(());
        }
        if Some(cid) == self.held_signaling {
            // The peer has made its choice.
            self.use_held_signaling(handle);
        }
        if Some(cid) == self.signaling {
            self.handle_signaling_data(data)
        } else if Some(cid) == self.media {
            if self.stream.is_some_and(|stream| {
                matches!(stream.state, StreamState::Closing | StreamState::Aborting)
            }) {
                return Ok(());
            }
            if !self.validate_media(data)? {
                return Ok(());
            }
            let len = u16::try_from(data.len()).map_err(|_| Error::InvalidParameter)?;
            self.emit(Event::MediaData { cid, len });
            Ok(())
        } else {
            // Data for a channel this profile does not own.
            Ok(())
        }
    }

    /// Validates a media PDU for a facade that consumes the payload itself.
    ///
    /// The `A2dpSink` facade decodes the borrowed input directly; the session
    /// never retains media payloads. This performs the same first-packet RTP
    /// check and teardown as [`Self::handle_data`]. Returns `false` when the
    /// first media packet was rejected and the stream was torn down; the
    /// facade uses that result to keep its own malformed counter consistent.
    pub(crate) fn validate_media_data(
        &mut self,
        now: Instant,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<bool, Error> {
        self.now = now;
        if Some(cid) != self.media {
            return Ok(true);
        }
        self.validate_media(data)
    }

    /// Checks that the first media PDU is RTP.
    ///
    /// Returns `false` when the stream was torn down because the channel does
    /// not carry RTP; the caller must not surface the payload in that case.
    pub(super) fn validate_media(&mut self, data: &[u8]) -> Result<bool, Error> {
        if self.media_validated {
            return Ok(true);
        }
        // A2DP media is RTP; the version field distinguishes it from an
        // AVDTP signaling packet that arrived on the wrong channel.
        if data.is_empty() || data[0] >> 6 != 2 {
            self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
            warn!(
                "avdtp",
                "media rejected",
                text("not RTP; tearing down stream")
            );
            self.emit(Event::ProtocolError {
                error: ProtocolError::BadHeaderFormat,
            });
            self.media_validated = false;
            if let Some(stream) = self.stream
                && !matches!(stream.state, StreamState::Closing | StreamState::Aborting)
                && self
                    .send_abort_command(self.now, stream.remote_seid, None)
                    .is_ok()
            {
                // Resynchronize with the peer instead of leaving it in
                // OPEN/STREAMING while the local stream is already gone.
                // Ignore any further media while ABORTING.
                self.media_validated = true;
                self.set_stream_state(StreamState::Aborting);
                return Ok(false);
            }
            self.teardown_stream(true)?;
            return Ok(false);
        }
        self.media_validated = true;
        Ok(true)
    }

    pub(super) fn handle_signaling_data(&mut self, data: &[u8]) -> Result<(), Error> {
        let packet = match signal::decode(data) {
            Ok(packet) => packet,
            Err(error) => {
                // §8.4.6: corrupted messages are discarded and no signaling
                // message is returned to the sender.
                self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
                self.emit(Event::ProtocolError { error });
                return Ok(());
            }
        };

        match packet.packet_type {
            PacketType::Single => self.process_message(
                packet.transaction,
                packet.message_type,
                packet.signal,
                packet.data,
            ),
            PacketType::Start => {
                let Some(signal) = packet.signal else {
                    return self.protocol_failure(ProtocolError::BadHeaderFormat);
                };
                let Some(packets) = packet.num_packets else {
                    return self.protocol_failure(ProtocolError::BadHeaderFormat);
                };
                if self.rx_fragment.active {
                    // Some peers start a new message without finishing the
                    // previous one. Replace the incomplete message instead of
                    // dropping the new Start (matching ESP-IDF's tolerance).
                    self.rx_fragment.reset();
                }
                self.rx_fragment.active = true;
                self.rx_fragment.transaction = packet.transaction;
                self.rx_fragment.message_type = packet.message_type;
                self.rx_fragment.signal = signal;
                self.rx_fragment.packets = packets;
                self.rx_fragment.received = 1;
                self.rx_fragment.deadline = self.now.wrapping_add(self.config.response_timeout);
                if self
                    .rx_fragment
                    .data
                    .extend_from_slice(packet.data)
                    .is_err()
                {
                    self.rx_fragment.reset();
                    return self.protocol_failure(ProtocolError::BadLength);
                }
                Ok(())
            }
            PacketType::Continue | PacketType::End => {
                if !self.rx_fragment.active
                    || self.rx_fragment.transaction != packet.transaction
                    || self.rx_fragment.message_type != packet.message_type
                {
                    self.rx_fragment.reset();
                    return self.protocol_failure(ProtocolError::BadLength);
                }
                // §8.4.5 specifies equal Start/Continue lengths and an End no
                // larger than Start, but some reference stacks do not enforce
                // this and buggy peers may vary fragment sizes. Accept any
                // size as long as the bounded reassembly buffer fits; the
                // NOSP count is advisory and End completes the message.
                self.rx_fragment.received = self.rx_fragment.received.saturating_add(1);
                if self
                    .rx_fragment
                    .data
                    .extend_from_slice(packet.data)
                    .is_err()
                {
                    self.rx_fragment.reset();
                    return self.protocol_failure(ProtocolError::BadLength);
                }
                if packet.packet_type == PacketType::End {
                    let mut buffer = [0u8; MAX_SIGNAL_MESSAGE];
                    let len = self.rx_fragment.data.len();
                    buffer[..len].copy_from_slice(&self.rx_fragment.data);
                    let transaction = self.rx_fragment.transaction;
                    let message_type = self.rx_fragment.message_type;
                    let signal = self.rx_fragment.signal;
                    self.rx_fragment.reset();
                    self.process_message(transaction, message_type, Some(signal), &buffer[..len])?;
                }
                Ok(())
            }
        }
    }

    pub(super) fn protocol_failure(&mut self, error: ProtocolError) -> Result<(), Error> {
        self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
        self.emit(Event::ProtocolError { error });
        Ok(())
    }

    pub(super) fn process_message(
        &mut self,
        transaction: u8,
        message_type: MessageType,
        signal: Option<SignalId>,
        data: &[u8],
    ) -> Result<(), Error> {
        match message_type {
            MessageType::Command => {
                let signal = signal.unwrap_or(SignalId::Unknown(0));
                self.handle_command(transaction, signal, data)
            }
            MessageType::GeneralReject => self.handle_rejection(transaction, None, data),
            MessageType::Accept | MessageType::Reject => {
                let Some(signal) = signal else {
                    return self.protocol_failure(ProtocolError::BadHeaderFormat);
                };
                self.handle_response(transaction, message_type, signal, data)
            }
        }
    }
}
