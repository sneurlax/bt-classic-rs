//! Egress: fragmenting buffered signaling and channel PDUs into ACL packets.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Writes the next L2CAP fragment into `out`.
    pub(crate) fn poll_tx(&mut self, out: &mut [u8], max: usize, now: Instant) -> Option<L2capTx> {
        let max = max.min(out.len());
        if max == 0 {
            return None;
        }

        let connections = self.connections.len();
        let first_conn = self.next_tx_conn;
        for step in 0..connections {
            let conn_index = (first_conn + step) % connections;
            let Some(handle) = self.connections[conn_index]
                .as_ref()
                .map(|conn| conn.handle)
            else {
                continue;
            };

            // A completed signaling PDU frees a slot, so retry commands retained
            // from an earlier C-frame before choosing the next source. Only do
            // this between PDUs: resuming could remove a channel and drop the
            // PDU that is currently being fragmented. The effects they produce
            // are delivered by the host after this poll.
            if self.connections[conn_index]
                .as_ref()
                .is_some_and(|conn| conn.tx_active.is_none())
            {
                let mut resumed = Effects::new();
                self.service_deferred(conn_index, now, &mut resumed);
                self.resume_ready_configurations(conn_index, now, &mut resumed);
                for effect in resumed {
                    let _ = self.deferred_effects.push(effect);
                }
            }

            let source = match self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.tx_active)
            {
                Some(active) => active.source,
                None => {
                    let has_signal = self.connections[conn_index]
                        .as_ref()
                        .is_some_and(|conn| !conn.signal_tx.is_empty());
                    if has_signal {
                        TxSource::Signal
                    } else {
                        let channels = self.channels.len();
                        let first = self.connections[conn_index]
                            .as_ref()
                            .map_or(0, |conn| conn.next_tx_channel);
                        let mut found = None;
                        for step in 0..channels {
                            let index = (first + step) % channels;
                            let Some(channel) = self.channels[index].as_mut() else {
                                continue;
                            };
                            if channel.handle != handle || !application_tx_allowed(channel.state) {
                                continue;
                            }
                            let Channel {
                                segmented,
                                tx_buf,
                                tx_pending,
                                ..
                            } = channel;
                            found = match segmented.as_mut() {
                                Some(engine) if engine.has_tx() => engine
                                    .next_frame(now, tx_buf)
                                    .map(|frame| TxSource::Segmented { index, frame }),
                                None if *tx_pending => Some(TxSource::Channel(index)),
                                _ => None,
                            };
                            if found.is_some() {
                                if let Some(conn) = self.connections[conn_index].as_mut() {
                                    conn.next_tx_channel = index + 1;
                                }
                                break;
                            }
                        }
                        match found {
                            Some(source) => source,
                            None => continue,
                        }
                    }
                }
            };

            let offset = self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.tx_active)
                .map_or(0, |active| active.offset);

            let total = match source {
                TxSource::Signal => {
                    4 + self.connections[conn_index]
                        .as_ref()
                        .and_then(|conn| conn.signal_tx.front())
                        .map(|pdu| pdu.data.len())?
                }
                TxSource::Channel(index) => {
                    4 + self.channels[index].as_ref().map(|ch| ch.tx_buf.len())?
                }
                TxSource::Segmented { index, frame } => {
                    let channel = self.channels[index].as_ref()?;
                    let fcs = channel
                        .segmented
                        .as_ref()
                        .is_some_and(SegmentedChannel::tx_fcs);
                    frame.encoded_len(fcs)
                }
            };

            if offset >= total {
                if let Some(conn) = self.connections[conn_index].as_mut() {
                    conn.tx_active = None;
                }
                continue;
            }

            let len = (total - offset).min(max);
            // Vol 3 Part A §7.5: every PDU on a reliable connection is
            // non-automatically-flushable. The signaling channel and ERTM are
            // always reliable; a Basic-mode channel is reliable only while its
            // negotiated Flush Timeout is infinite (§5.2).
            let reliable = match source {
                TxSource::Signal => true,
                // Streaming PDUs are deliberately flushable: a finite flush
                // timeout is what keeps isochronous traffic timely (§8.7).
                TxSource::Segmented { index, .. } => self.channels[index]
                    .as_ref()
                    .is_some_and(|channel| channel.mode.is_ertm()),
                TxSource::Channel(index) => self.channels[index]
                    .as_ref()
                    .is_some_and(Channel::is_reliable),
            };
            let pb = if offset != 0 {
                PbFlag::Continuing
            } else if reliable {
                PbFlag::FirstNonFlushable
            } else {
                PbFlag::FirstFlushable
            };

            match source {
                TxSource::Signal => {
                    let conn = self.connections[conn_index].as_ref()?;
                    let pdu = conn.signal_tx.front()?;
                    let length = (pdu.data.len() as u16).to_le_bytes();
                    let cid = SIGNALING_CID.to_le_bytes();
                    let header = [length[0], length[1], cid[0], cid[1]];
                    write_pdu(&mut out[..len], &header, &pdu.data, offset);
                }
                TxSource::Channel(index) => {
                    let channel = self.channels[index].as_ref()?;
                    // The CID field names the peer's channel endpoint, not the
                    // local one.
                    let cid = channel.remote_cid?;
                    let length = (channel.tx_buf.len() as u16).to_le_bytes();
                    let cid = cid.to_le_bytes();
                    let header = [length[0], length[1], cid[0], cid[1]];
                    write_pdu(&mut out[..len], &header, &channel.tx_buf, offset);
                }
                TxSource::Segmented { index, frame } => {
                    let channel = self.channels[index].as_ref()?;
                    let fcs = channel
                        .segmented
                        .as_ref()
                        .is_some_and(SegmentedChannel::tx_fcs);
                    let cid = channel.remote_cid.unwrap_or(channel.local_cid);
                    reliability::write_frame(
                        &frame,
                        cid,
                        fcs,
                        &channel.tx_buf,
                        offset,
                        &mut out[..len],
                    );
                }
            }

            let end = offset + len;
            let mut completed_index = None;
            let completed = if end == total {
                match source {
                    TxSource::Signal => {
                        self.connections[conn_index].as_mut()?.signal_tx.pop_front();
                        None
                    }
                    TxSource::Channel(index) => {
                        let channel = self.channels[index].as_mut()?;
                        channel.tx_pending = false;
                        channel.tx_buf.clear();
                        completed_index = Some(index);
                        Some(ChannelId::from_raw(channel.local_cid))
                    }
                    TxSource::Segmented { index, .. } => {
                        let channel = self.channels[index].as_mut()?;
                        // Streaming keeps the SDU buffer alive until the last
                        // I-frame is written; report the SDU as completed only
                        // once the final frame has been fully emitted.
                        let completed = channel
                            .segmented
                            .as_mut()
                            .is_some_and(SegmentedChannel::frame_complete);
                        if completed {
                            completed_index = Some(index);
                        }
                        completed.then(|| ChannelId::from_raw(channel.local_cid))
                    }
                }
            } else {
                None
            };

            if let Some(conn) = self.connections[conn_index].as_mut() {
                conn.tx_active = if end == total {
                    None
                } else {
                    Some(TxActive {
                        source,
                        offset: end,
                    })
                };
            }
            if let Some(index) = completed_index {
                let mut resumed = Effects::new();
                self.resume_deferred_configuration(index, conn_index, now, &mut resumed);
                for effect in resumed {
                    let _ = self.deferred_effects.push(effect);
                }
            }

            self.next_tx_conn = conn_index + 1;
            return Some(L2capTx {
                handle,
                pb,
                len,
                completed,
            });
        }

        None
    }
}

/// Whether application PDUs may still be emitted on a channel in `state`.
///
/// Vol 3 Part A §6.1.5 Table 6.7 requires the outgoing SDU to be complete
/// before the channel enters `CONFIG` for a reconfiguration, so application
/// PDUs are emitted only in `OPEN`. Once the channel enters
/// `WAIT_DISCONNECT`, §4.6 discards outgoing data; the earlier states have no
/// accepted application data. Signaling PDUs are queued on the connection and
/// are not affected by this check.
fn application_tx_allowed(state: ChannelState) -> bool {
    state == ChannelState::Open
}

/// Writes the `offset`-relative slice of `header` followed by `payload` into
/// `out`.
///
/// `out` is one ACL fragment, so the two runs are copied with `copy_from_slice`
/// instead of the per-octet loop the fragment framing used to need. The caller
/// guarantees `offset` is within `header.len() + payload.len()` and that `out`
/// is at most the remaining length.
fn write_pdu(out: &mut [u8], header: &[u8; 4], payload: &[u8], offset: usize) {
    let end = offset + out.len();
    let header_len = header.len();
    let mut written = 0;
    if offset < header_len {
        let take = (header_len - offset).min(out.len());
        out[..take].copy_from_slice(&header[offset..offset + take]);
        written = take;
    }
    if end > header_len {
        let payload_start = offset.max(header_len) - header_len;
        let count = end - offset.max(header_len);
        out[written..written + count]
            .copy_from_slice(&payload[payload_start..payload_start + count]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PSM: u16 = 0x1001;
    const PEER_CID: u16 = 0x0042;

    fn state_with_channel(channel_state: ChannelState) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let local_cid = MIN_DYNAMIC_CID;
        let params = L2capChannelParams::basic(672);
        let index = state.free_channel_slot().expect("free channel slot");
        state.channels[index] = Some(Channel::new(
            handle,
            local_cid,
            Some(PEER_CID),
            TEST_PSM,
            OwnerId::UNOWNED,
            ChannelDirection::Inbound,
            channel_state,
            params,
            params.accept_modes,
            None,
        ));
        (state, handle, local_cid)
    }

    fn state_with_ertm_channel(
        channel_state: ChannelState,
    ) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let local_cid = MIN_DYNAMIC_CID;
        let params = L2capChannelParams::enhanced_retransmission(
            64,
            SegmentedParams { mps: 16, fcs: true },
            ErtmParams::new(),
        );
        let index = state.free_channel_slot().expect("free channel slot");
        let mut channel = Channel::new(
            handle,
            local_cid,
            Some(PEER_CID),
            TEST_PSM,
            OwnerId::UNOWNED,
            ChannelDirection::Inbound,
            channel_state,
            params,
            params.accept_modes,
            None,
        );
        channel.segmented = Some(SegmentedChannel::new_ertm(
            &params.segmented,
            &params.segmented,
            &params.ertm,
            &params.ertm,
        ));
        state.channels[index] = Some(channel);
        (state, handle, local_cid)
    }

    fn channel(state: &L2capState<2, 4, 64>, cid: u16) -> &Channel<64> {
        state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == cid)
            .expect("channel")
    }

    fn set_flush_timeout(state: &mut L2capState<2, 4, 64>, cid: u16, timeout: Option<u16>) {
        let channel = state
            .channels
            .iter_mut()
            .flatten()
            .find(|channel| channel.local_cid == cid)
            .expect("channel");
        channel.params.flush_timeout = timeout;
    }

    fn next_tx(state: &mut L2capState<2, 4, 64>, now: Instant) -> Option<std::vec::Vec<u8>> {
        next_tx_fragment(state, 64, now).map(|(_, bytes)| bytes)
    }

    fn next_tx_fragment(
        state: &mut L2capState<2, 4, 64>,
        max: usize,
        now: Instant,
    ) -> Option<(PbFlag, std::vec::Vec<u8>)> {
        let mut out = [0u8; 64];
        state.poll_tx(&mut out, max, now).map(|tx| {
            if tx.pb.is_first() {
                assert_ne!(tx.pb, PbFlag::Complete, "L2CAP never emits 0b11");
            } else {
                assert_eq!(tx.pb, PbFlag::Continuing);
            }
            (tx.pb, out[..tx.len].to_vec())
        })
    }

    fn assert_disconnect_then_silence(
        state: &mut L2capState<2, 4, 64>,
        local_cid: u16,
        now: Instant,
    ) {
        let request = next_tx(state, now).expect("expected a Disconnection Request");
        assert_eq!(request[4], code::DISCONNECTION_REQUEST);
        assert_eq!(
            u16::from_le_bytes([request[10], request[11]]),
            local_cid,
            "the request must name the local channel"
        );
        assert!(
            next_tx(state, now).is_none(),
            "no application data may follow the Disconnection Request"
        );
    }

    fn add_open_channel(state: &mut L2capState<2, 4, 64>, handle: ConnHandle, local_cid: u16) {
        let params = L2capChannelParams::basic(672);
        let index = state.free_channel_slot().expect("free channel slot");
        state.channels[index] = Some(Channel::new(
            handle,
            local_cid,
            Some(PEER_CID),
            TEST_PSM,
            OwnerId::UNOWNED,
            ChannelDirection::Inbound,
            ChannelState::Open,
            params,
            params.accept_modes,
            None,
        ));
    }

    /// Fragments sent per channel while every channel always has data: two
    /// channels on link 1 and one on link 2.
    fn busy_shares() -> [u32; 3] {
        let now = Instant::from_micros(0);
        let (mut state, first, cid) = state_with_channel(ChannelState::Open);
        let second = ConnHandle::new(2).unwrap();
        state.add_connection(second).unwrap();
        add_open_channel(&mut state, first, cid + 1);
        add_open_channel(&mut state, second, cid + 2);
        let mut shares = [0; 3];
        for _ in 0..12 {
            for offset in 0..3 {
                // `WouldBlock` while the previous SDU is still queued.
                let _ = state.send(ChannelId::from_raw(cid + offset), b"x");
            }
            let mut out = [0u8; 64];
            let tx = state.poll_tx(&mut out, 64, now).unwrap();
            let sent_on = tx.completed.expect("one fragment per SDU").raw();
            shares[usize::from(sent_on - cid)] += 1;
        }
        shares
    }

    #[test]
    fn busy_links_and_channels_take_turns() {
        assert_eq!(busy_shares(), [3, 3, 6]);
    }

    #[test]
    fn fragmented_pdu_stays_contiguous_across_link_rotation_and_signaling() {
        let now = Instant::from_micros(0);
        let (mut state, first, cid) = state_with_channel(ChannelState::Open);
        let second = ConnHandle::new(2).unwrap();
        state.add_connection(second).unwrap();
        add_open_channel(&mut state, first, cid + 1);
        add_open_channel(&mut state, second, cid + 2);

        // 10-byte SDU -> 14-byte Basic L2CAP PDU, which splits into two
        // fragments (8 + 6 octets) when `max = 8`.
        state.send(ChannelId::from_raw(cid), &[0x11; 10]).unwrap();
        state
            .send(ChannelId::from_raw(cid + 1), &[0x22; 10])
            .unwrap();
        state
            .send(ChannelId::from_raw(cid + 2), &[0x33; 2])
            .unwrap();

        let mut out = [0u8; 64];
        // Fragment 1 of `cid` on `first`.
        let tx1 = state.poll_tx(&mut out, 8, now).unwrap();
        assert_eq!(tx1.handle, first);
        assert_eq!(tx1.pb, PbFlag::FirstNonFlushable);
        assert_eq!(tx1.completed, None);

        // Queue a signaling Echo Response on `first` while `cid` is mid-PDU.
        state
            .send_response(0, 7, code::ECHO_RESPONSE, b"hi")
            .unwrap();

        // Links rotate per fragment, so `second` sends next.
        let tx2 = state.poll_tx(&mut out, 8, now).unwrap();
        assert_eq!(tx2.handle, second);
        assert_eq!(tx2.pb, PbFlag::FirstNonFlushable);
        assert_eq!(tx2.completed, Some(ChannelId::from_raw(cid + 2)));

        // Back on `first`: the continuing fragment of `cid` must finish before
        // signaling or `cid + 1` can transmit.
        let tx3 = state.poll_tx(&mut out, 8, now).unwrap();
        assert_eq!(tx3.handle, first);
        assert_eq!(tx3.pb, PbFlag::Continuing);
        assert_eq!(tx3.completed, Some(ChannelId::from_raw(cid)));

        // Re-arm `cid` immediately so both channels on `first` are busy again.
        state.send(ChannelId::from_raw(cid), &[0x44; 2]).unwrap();

        // Signaling goes first between PDUs on `first`.
        let tx4 = state.poll_tx(&mut out, 64, now).unwrap();
        assert_eq!(tx4.handle, first);
        assert_eq!(tx4.pb, PbFlag::FirstNonFlushable);
        assert_eq!(tx4.completed, None);
        assert_eq!(u16::from_le_bytes([out[2], out[3]]), SIGNALING_CID);

        // After signaling, channel rotation picks `cid + 1` ahead of `cid`.
        let tx5 = state.poll_tx(&mut out, 64, now).unwrap();
        assert_eq!(tx5.handle, first);
        assert_eq!(tx5.completed, Some(ChannelId::from_raw(cid + 1)));

        // `reset_links` resets the connection cursor deterministically.
        assert_ne!(state.next_tx_conn, 0);
        state.reset_links();
        assert_eq!(state.next_tx_conn, 0);
    }

    #[test]
    fn ertm_pdu_uses_the_non_flushable_pb_flag() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_ertm_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let (pb, _) = next_tx_fragment(&mut state, 64, now).expect("expected an I-frame");
        assert_eq!(pb, PbFlag::FirstNonFlushable);
    }

    #[test]
    fn fragmented_ertm_pdu_starts_non_flushable_then_continues() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_ertm_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa; 16]).unwrap();

        let (first, _) = next_tx_fragment(&mut state, 8, now).expect("first fragment");
        assert_eq!(first, PbFlag::FirstNonFlushable);
        let (second, _) = next_tx_fragment(&mut state, 8, now).expect("second fragment");
        assert_eq!(second, PbFlag::Continuing);
    }

    #[test]
    fn basic_pdu_without_a_flush_timeout_uses_the_non_flushable_pb_flag() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let (pb, _) = next_tx_fragment(&mut state, 64, now).expect("expected a PDU");
        assert_eq!(pb, PbFlag::FirstNonFlushable);
    }

    #[test]
    fn basic_pdu_with_an_infinite_flush_timeout_uses_the_non_flushable_pb_flag() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        set_flush_timeout(&mut state, local_cid, Some(u16::MAX));
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let (pb, _) = next_tx_fragment(&mut state, 64, now).expect("expected a PDU");
        assert_eq!(pb, PbFlag::FirstNonFlushable);
    }

    #[test]
    fn basic_pdu_with_a_finite_flush_timeout_uses_the_flushable_pb_flag() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        set_flush_timeout(&mut state, local_cid, Some(100));
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let (pb, _) = next_tx_fragment(&mut state, 64, now).expect("expected a PDU");
        assert_eq!(pb, PbFlag::FirstFlushable);
    }

    #[test]
    fn fragmented_basic_pdu_with_a_finite_flush_timeout_stays_flushable() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        set_flush_timeout(&mut state, local_cid, Some(100));
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa; 16]).unwrap();

        let (first, _) = next_tx_fragment(&mut state, 8, now).expect("first fragment");
        assert_eq!(first, PbFlag::FirstFlushable);
        let (second, _) = next_tx_fragment(&mut state, 8, now).expect("second fragment");
        assert_eq!(second, PbFlag::Continuing);
    }

    #[test]
    fn fragmented_basic_pdu_without_a_flush_timeout_stays_non_flushable() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa; 16]).unwrap();

        let (first, _) = next_tx_fragment(&mut state, 8, now).expect("first fragment");
        assert_eq!(first, PbFlag::FirstNonFlushable);
        let (second, _) = next_tx_fragment(&mut state, 8, now).expect("second fragment");
        assert_eq!(second, PbFlag::Continuing);
    }

    #[test]
    fn signaling_pdu_uses_the_non_flushable_pb_flag() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        state
            .disconnect(ChannelId::from_raw(local_cid), now)
            .unwrap();

        let (pb, _) = next_tx_fragment(&mut state, 64, now).expect("expected signaling");
        assert_eq!(pb, PbFlag::FirstNonFlushable);
    }

    #[test]
    fn local_disconnect_in_open_discards_queued_sdu() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let effects = state.disconnect(cid, now).unwrap();
        assert_eq!(
            effects.as_slice(),
            &[L2capEvent::TxReady {
                cid,
                owner: OwnerId::UNOWNED,
            }]
        );

        let channel = channel(&state, local_cid);
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert!(!channel.tx_pending);
        assert!(channel.tx_buf.is_empty());

        assert_disconnect_then_silence(&mut state, local_cid, now);
    }

    #[test]
    fn local_disconnect_in_config_discards_queued_sdu() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Config);
        let cid = ChannelId::from_raw(local_cid);

        // An SDU accepted before a reconfiguration is discarded when the
        // channel is closed, regardless of the state it entered.
        let queued = state.channels.iter_mut().flatten().next().unwrap();
        queued
            .tx_buf
            .extend_from_slice(&[0xaa, 0xbb, 0xcc])
            .unwrap();
        queued.tx_pending = true;

        let effects = state.disconnect(cid, now).unwrap();
        assert_eq!(
            effects.as_slice(),
            &[L2capEvent::TxReady {
                cid,
                owner: OwnerId::UNOWNED,
            }]
        );

        let channel = channel(&state, local_cid);
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert!(!channel.tx_pending);
        assert!(channel.tx_buf.is_empty());

        assert_disconnect_then_silence(&mut state, local_cid, now);
    }

    #[test]
    fn local_disconnect_in_open_discards_ertm_sdu() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_ertm_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let effects = state.disconnect(cid, now).unwrap();
        assert_eq!(
            effects.as_slice(),
            &[L2capEvent::TxReady {
                cid,
                owner: OwnerId::UNOWNED,
            }]
        );

        let channel = channel(&state, local_cid);
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert!(!channel.segmented.as_ref().expect("ERTM state").tx_active());
        assert!(channel.tx_buf.is_empty());

        assert_disconnect_then_silence(&mut state, local_cid, now);
    }
}
