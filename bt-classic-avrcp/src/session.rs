//! The role-neutral AVCTP/AVRCP state machine shared by both facades.

use bt_core::wire::Reader;
use bt_core::{debug, info, warn};

use crate::avc::{
    self, Ctype, Message as AvcMessage, OPCODE_SUBUNIT_INFO, OPCODE_UNIT_INFO, SUBUNIT_ID_IGNORE,
    SUBUNIT_PANEL, SUBUNIT_UNIT,
};
use crate::avctp::{
    self, AvctpError, BROWSING_PSM, CONTROL_PSM, Framer, MessageType, PROFILE_ID, Reassembler,
};
use crate::error::Error;
use crate::pdu::{
    self, AttributeIds, AvrcpStatus, BrowsingCommand, Command, ElementAttribute,
    MEDIA_ATTRIBUTE_ALBUM, MEDIA_ATTRIBUTE_ALL, MEDIA_ATTRIBUTE_ARTIST,
    MEDIA_ATTRIBUTE_DEFAULT_COVER_ART, MEDIA_ATTRIBUTE_GENRE, MEDIA_ATTRIBUTE_SONG_LENGTH,
    MEDIA_ATTRIBUTE_TITLE, MEDIA_ATTRIBUTE_TOTAL_TRACKS, MEDIA_ATTRIBUTE_TRACK, NotificationEvent,
    NotificationValue, PDU_CHANGE_PATH, PDU_GENERAL_REJECT, PDU_GET_CAPABILITIES,
    PDU_GET_ELEMENT_ATTRIBUTES, PDU_GET_FOLDER_ITEMS, PDU_GET_ITEM_ATTRIBUTES, PDU_GET_PLAY_STATUS,
    PDU_GET_TOTAL_NUMBER_OF_ITEMS, PDU_REGISTER_NOTIFICATION, PDU_SEARCH, PDU_SET_ABSOLUTE_VOLUME,
    PDU_SET_BROWSED_PLAYER, PduError, PlayStatus, PlayStatusInfo,
};
use crate::profile::{
    AvrcpConfig, AvrcpEvent, AvrcpRole, AvrcpState, MAX_DEFAULT_COVER_ART, PassthroughOperation,
    TargetConfig,
};
use crate::sdp::{RecordInfo, discovery};
use bt_classic_core::{
    ChannelDirection, ChannelId, ConnectionResult, DEFAULT_MTU, Event, L2capAction,
    L2capChannelParams, L2capEvent, Link, LinkEvent, Links, SecurityRequirements, SecurityState,
    sdp::SDP_PSM, sdp::SdpProbe, sdp::SdpProbeOutcome,
};
use bt_core::collections::{Deque, Vec};
use bt_core::{BdAddr, ConnHandle, Instant, Status};

/// Maximum number of queued control L2CAP operations.
const MAX_ACTIONS: usize = 8;

/// Maximum number of channel requests to remember until the peer answers.
const MAX_REQUESTS: usize = MAX_ACTIONS;

/// Maximum number of outstanding controller transactions.
const MAX_TRANSACTIONS: usize = 8;

/// Maximum number of queued target notification registrations.
const MAX_REGISTRATIONS: usize = 8;

/// Maximum number of queued control messages.
const MAX_CONTROL_OUT: usize = 4;

/// Maximum number of queued browsing messages.
const MAX_BROWSING_OUT: usize = 2;

/// Number of metadata blocks kept for borrowed `Metadata` events.
const MAX_METADATA_BLOCKS: usize = 2;

#[derive(Clone, Copy, Debug)]
struct OutMessage<const MSG: usize> {
    transaction: u8,
    message_type: MessageType,
    len: u16,
    data: [u8; MSG],
}

impl<const MSG: usize> OutMessage<MSG> {
    fn new(transaction: u8, message_type: MessageType, payload: &[u8]) -> Result<Self, Error> {
        if payload.len() > MSG {
            return Err(Error::NoResources);
        }
        let mut data = [0u8; MSG];
        data[..payload.len()].copy_from_slice(payload);
        Ok(Self {
            transaction,
            message_type,
            len: payload.len() as u16,
            data,
        })
    }
}

struct Channel<const OUT: usize, const MSG: usize, const PKT: usize> {
    /// The channel this side accepted, until it is open.
    accepted: Option<ChannelId>,
    cid: Option<ChannelId>,
    mtu: u16,
    rx: Reassembler<MSG>,
    out: Deque<OutMessage<MSG>, OUT>,
    framer: Framer<MSG>,
    frame: [u8; PKT],
    frame_len: usize,
    frame_returned: bool,
}

impl<const OUT: usize, const MSG: usize, const PKT: usize> Channel<OUT, MSG, PKT> {
    const fn new() -> Self {
        Self {
            accepted: None,
            cid: None,
            mtu: DEFAULT_MTU,
            rx: Reassembler::new(),
            out: Deque::new(),
            framer: Framer::new(),
            frame: [0; PKT],
            frame_len: 0,
            frame_returned: false,
        }
    }

    fn open(&mut self, cid: ChannelId, mtu: u16) {
        self.cid = Some(cid);
        self.mtu = mtu.clamp(
            avctp::START_HEADER_LEN as u16,
            PKT.min(u16::MAX as usize) as u16,
        );
        self.rx.reset();
        self.out.clear();
        self.framer = Framer::new();
        self.frame_len = 0;
        self.frame_returned = false;
    }

    fn close(&mut self) {
        self.cid = None;
        self.rx.reset();
        self.out.clear();
        self.framer = Framer::new();
        self.frame_len = 0;
        self.frame_returned = false;
    }

    /// Stops using the channel. The caller closes the one that is returned.
    fn release(&mut self) -> Option<ChannelId> {
        let cid = self.cid?;
        self.close();
        Some(cid)
    }

    const fn is_open(&self) -> bool {
        self.cid.is_some()
    }

    fn enqueue(
        &mut self,
        transaction: u8,
        message_type: MessageType,
        payload: &[u8],
    ) -> Result<(), Error> {
        let message = OutMessage::new(transaction, message_type, payload)?;
        self.out.push_back(message).map_err(|_| Error::NoResources)
    }

    /// Feeds one SDU to the reassembler.
    fn push(&mut self, data: &[u8]) -> Result<bool, AvctpError> {
        let frame = avctp::Frame::decode(data)?;
        if frame.header.packet_type.is_first() && frame.header.profile_id != PROFILE_ID {
            return Err(AvctpError::ProfileMismatch);
        }
        self.rx.push(&frame)
    }

    /// Returns the next encoded AVCTP packet, if any.
    fn poll_frame(&mut self) -> Option<(ChannelId, &[u8])> {
        let cid = self.cid?;

        if self.frame_returned {
            self.frame_returned = false;
            self.frame_len = 0;
        }

        if self.frame_len == 0 {
            if !self.framer.is_active() {
                let message = self.out.pop_front()?;
                self.framer
                    .start(
                        message.transaction,
                        message.message_type,
                        PROFILE_ID,
                        false,
                        &message.data[..usize::from(message.len)],
                    )
                    .ok()?;
            }
            let len = self.framer.next(self.mtu, &mut self.frame).ok()??;
            self.frame_len = len;
        }

        self.frame_returned = true;
        Some((cid, &self.frame[..self.frame_len]))
    }
}

#[derive(Clone, Copy, Debug)]
enum PendingKind {
    Vendor {
        pdu: u8,
        notification: Option<NotificationEvent>,
    },
    Passthrough {
        operation: PassthroughOperation,
        pressed: bool,
    },
    UnitInfo,
    SubunitInfo,
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    transaction: u8,
    kind: PendingKind,
    deadline: Option<Instant>,
}

#[derive(Clone, Copy, Debug)]
struct Registration {
    event: NotificationEvent,
    transaction: u8,
}

#[derive(Clone, Copy, Debug)]
enum ControlAction {
    Connect {
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    },
    Accept {
        cid: ChannelId,
        params: L2capChannelParams,
    },
    Reject {
        cid: ChannelId,
        result: ConnectionResult,
    },
    Disconnect {
        handle: ConnHandle,
        cid: ChannelId,
    },
}

#[derive(Clone, Copy, Debug)]
enum QueuedEvent {
    Connected {
        handle: ConnHandle,
        role: AvrcpRole,
    },
    BrowsingConnected {
        handle: ConnHandle,
    },
    BrowsingDisconnected {
        handle: ConnHandle,
    },
    Passthrough {
        handle: ConnHandle,
        operation: PassthroughOperation,
        pressed: bool,
    },
    Notification {
        handle: ConnHandle,
        event: NotificationEvent,
    },
    Volume {
        handle: ConnHandle,
        absolute: u8,
    },
    Metadata {
        handle: ConnHandle,
        block: u8,
        len: u16,
    },
    PlayStatus {
        handle: ConnHandle,
        status: PlayStatus,
    },
    Capabilities {
        handle: ConnHandle,
        capability: u8,
        data: [u8; 24],
        len: u8,
    },
    UnitInfo {
        handle: ConnHandle,
        unit_type: u8,
        company_id: u32,
        unit_id: [u8; 8],
    },
    SubunitInfo {
        handle: ConnHandle,
        page: u8,
        data: [u8; 4],
    },
    BrowsingResponse {
        handle: ConnHandle,
        pdu: u8,
        status: AvrcpStatus,
        uid_counter: u16,
        item_count: u32,
    },
    Disconnected {
        handle: ConnHandle,
        reason: Status,
    },
    SecurityRequired {
        handle: ConnHandle,
        requirements: SecurityRequirements,
    },
    DiscoveryFallback {
        handle: ConnHandle,
        error: Error,
    },
    Error(Error),
}

/// The shared AVRCP engine.
///
/// `CONTROL_MESSAGE`, `BROWSING_MESSAGE`, `PACKET`, `METADATA`, and `EVENTS`
/// bound the AVCTP reassembly/framing buffers, the metadata blocks kept for
/// borrowed events, and the application event queue.
pub(crate) struct Engine<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
    const BROWSING_PACKET: usize = PACKET,
> {
    role: AvrcpRole,
    config: AvrcpConfig,
    target: TargetConfig,
    discovery: SdpProbe<RecordInfo>,
    control: Channel<MAX_CONTROL_OUT, CONTROL_MESSAGE, PACKET>,
    browsing: Channel<MAX_BROWSING_OUT, BROWSING_MESSAGE, BROWSING_PACKET>,
    actions: Deque<ControlAction, MAX_ACTIONS>,
    events: Deque<QueuedEvent, EVENTS>,
    pending: [Option<Pending>; MAX_TRANSACTIONS],
    registrations: [Option<Registration>; MAX_REGISTRATIONS],
    metadata: [[u8; METADATA]; MAX_METADATA_BLOCKS],
    metadata_next: usize,
    pending_browsing_psm: Option<u16>,
    peer_cover_art_psm: Option<u16>,
    now: Instant,
    links: Links,
    /// The link and the PSM of each channel request that has no answer yet.
    requests: Vec<(ConnHandle, u16), MAX_REQUESTS>,
    /// The channels this side asked to close. A close can arrive while the next
    /// channel is opening, and it is no refusal.
    closing: Vec<(ConnHandle, ChannelId), MAX_ACTIONS>,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    /// The device that a `connect` waits for.
    wanted: Option<BdAddr>,
    state: AvrcpState,
    security: SecurityState,
    awaiting_security: bool,
    /// The application or the peer ended the session. A channel that was still
    /// opening is closed once it opens.
    ended: bool,
    listening: bool,
    session_active: bool,
    next_transaction: u8,
    peer_features: u32,
    peer_version: u16,
    events_dropped: u32,
    protocol_errors: u32,
}

mod api;
mod browsing;
mod controller;
mod core_input;
mod helpers;
mod link;
mod notifications;
mod responses;
mod roles;
mod target;

fn command_ctype(command: &Command<'_>) -> Ctype {
    match command {
        Command::GetCapabilities { .. }
        | Command::ListPlayerApplicationSettingAttributes
        | Command::ListPlayerApplicationSettingValues { .. }
        | Command::GetCurrentPlayerApplicationSettingValue { .. }
        | Command::GetPlayerApplicationSettingAttributeText { .. }
        | Command::GetPlayerApplicationSettingValueText { .. }
        | Command::GetElementAttributes { .. }
        | Command::GetPlayStatus => Ctype::Status,
        Command::RegisterNotification { .. } => Ctype::Notify,
        _ => Ctype::Control,
    }
}

fn pending_pdu(kind: PendingKind) -> u8 {
    match kind {
        PendingKind::Vendor { pdu, .. } => pdu,
        PendingKind::Passthrough { .. } => 0xff,
        PendingKind::UnitInfo => 0xfe,
        PendingKind::SubunitInfo => 0xfd,
    }
}

fn feed_channel<const OUT: usize, const MSG: usize, const PKT: usize>(
    channel: &mut Channel<OUT, MSG, PKT>,
    data: &[u8],
) -> Result<Option<IncomingMessage<MSG>>, AvctpError> {
    if !channel.push(data)? {
        return Ok(None);
    }

    let transaction = channel.rx.transaction();
    let message_type = channel.rx.message_type();
    let mut data = [0u8; MSG];
    let len = channel.rx.payload().len().min(MSG);
    data[..len].copy_from_slice(&channel.rx.payload()[..len]);
    channel.rx.reset();
    Ok(Some(IncomingMessage {
        transaction,
        message_type,
        data,
        len,
    }))
}

struct IncomingMessage<const MSG: usize> {
    transaction: u8,
    message_type: MessageType,
    data: [u8; MSG],
    len: usize,
}

fn format_u16(mut value: u16, out: &mut [u8; 10]) -> usize {
    if value == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut buffer = [0u8; 5];
    let mut len = 0;
    while value > 0 {
        buffer[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }
    for index in 0..len {
        out[index] = buffer[len - 1 - index];
    }
    len
}

fn format_u32(mut value: u32, out: &mut [u8; 10]) -> usize {
    if value == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut buffer = [0u8; 10];
    let mut len = 0;
    while value > 0 {
        buffer[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }
    for index in 0..len {
        out[index] = buffer[len - 1 - index];
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::SdpError;

    #[test]
    fn failed_discovery_falls_back_to_the_control_psm() {
        let mut engine =
            Engine::<512, 512, 672, 512, 16>::new(AvrcpRole::Controller, AvrcpConfig::default())
                .unwrap();
        let addr = BdAddr::new([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        let handle = ConnHandle::new(0x0001).unwrap();
        let now = Instant::ZERO;

        engine.connect(now, addr).unwrap();
        engine
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr,
                    role: bt_core::Role::Central,
                    encryption: bt_classic_core::EncryptionEnabled::Off,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::SdpConnect { .. })
        ));
        engine
            .handle_core_event(
                now,
                &Event::L2capChannelOpened {
                    handle,
                    cid: ChannelId::new(0x40).unwrap(),
                    psm: SDP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::SdpSearch { .. })
        ));

        engine
            .handle_core_event(
                now,
                &Event::SdpError {
                    handle,
                    error: SdpError::Malformed,
                },
            )
            .unwrap();

        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::DiscoveryFallback { handle: event_handle, .. })
                if event_handle == handle
        ));
        // The failed discovery releases its channel before the fallback connect.
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::SdpDisconnect { handle: action_handle })
                if action_handle == handle
        ));
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Connect {
                psm: CONTROL_PSM,
                ..
            })
        ));
    }

    /// A controller that has just asked for its SDP channel.
    fn searching() -> Engine<512, 512, 672, 512, 16> {
        let mut engine = Engine::new(AvrcpRole::Controller, AvrcpConfig::default()).unwrap();
        let addr = BdAddr::new([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        engine.connect(Instant::ZERO, addr).unwrap();
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::Connected {
                    handle: ConnHandle::new(0x0001).unwrap(),
                    addr,
                    role: bt_core::Role::Central,
                    encryption: bt_classic_core::EncryptionEnabled::Off,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::SdpConnect { .. })
        ));
        engine
    }

    /// The peer refuses, or later closes, a channel the controller asked for.
    fn closed(psm: u16) -> Event<'static> {
        Event::L2capChannelClosed {
            handle: ConnHandle::new(0x0001).unwrap(),
            cid: ChannelId::new(0x40).unwrap(),
            psm,
            direction: ChannelDirection::Outbound,
            reason: Status::UNSUPPORTED_FEATURE,
        }
    }

    #[test]
    fn refused_channels_are_reported() {
        let now = Instant::ZERO;
        let mut engine = searching();

        // The search ends with its channel, so the controller falls back.
        engine.handle_core_event(now, &closed(SDP_PSM)).unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::DiscoveryFallback { .. })
        ));
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Connect {
                psm: CONTROL_PSM,
                ..
            })
        ));

        // A refusal that another profile got is not this controller's.
        engine
            .handle_core_event(now, &closed(BROWSING_PSM))
            .unwrap();
        assert!(engine.poll_event().is_none());
        engine.handle_core_event(now, &closed(CONTROL_PSM)).unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Disconnected { .. })
        ));
        assert_eq!(engine.state(), AvrcpState::Idle);
    }

    #[test]
    fn a_refused_browsing_channel_leaves_the_session_connected() {
        let now = Instant::ZERO;
        let mut engine = searching();
        engine.handle_core_event(now, &closed(SDP_PSM)).unwrap();
        engine
            .handle_core_event(
                now,
                &Event::L2capChannelOpened {
                    handle: ConnHandle::new(0x0001).unwrap(),
                    cid: ChannelId::new(0x41).unwrap(),
                    psm: CONTROL_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        while engine.poll_action().is_some() {}
        while engine.poll_event().is_some() {}
        assert_eq!(engine.state(), AvrcpState::BrowsingConnecting);

        engine
            .handle_core_event(now, &closed(BROWSING_PSM))
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::BrowsingDisconnected { .. })
        ));
        assert_eq!(engine.state(), AvrcpState::Connected);
    }

    /// The peer may refuse a second channel while the first one is opening, which
    /// would look like the end of the attempt.
    #[test]
    fn an_attempt_asks_for_each_channel_once() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine = searching();
        let refused = Err(Error::UnexpectedState);
        assert_eq!(engine.connect_direct(now, handle), refused);
        engine.handle_core_event(now, &closed(SDP_PSM)).unwrap();
        assert_eq!(engine.connect_direct(now, handle), refused);
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Connect {
                psm: CONTROL_PSM,
                ..
            })
        ));

        engine
            .handle_core_event(
                now,
                &Event::L2capChannelOpened {
                    handle,
                    cid: ChannelId::new(0x41).unwrap(),
                    psm: CONTROL_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        engine.connect_browsing(now).unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Connect {
                psm: BROWSING_PSM,
                ..
            })
        ));
        assert!(engine.poll_action().is_none());
    }

    /// The security that a `connect` waited for arrives after `connect_direct`.
    #[test]
    fn a_direct_connect_replaces_one_that_waits_for_security() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let addr = BdAddr::new([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        let config = AvrcpConfig {
            security: Some(SecurityRequirements {
                authentication: true,
                ..SecurityRequirements::NONE
            }),
            ..AvrcpConfig::default()
        };
        let mut engine: Engine<512, 512, 672, 512, 16> =
            Engine::new(AvrcpRole::Controller, config).unwrap();
        engine.connect(now, addr).unwrap();
        engine
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr,
                    role: bt_core::Role::Central,
                    encryption: bt_classic_core::EncryptionEnabled::Off,
                },
            )
            .unwrap();
        assert_eq!(engine.state(), AvrcpState::WaitingForSecurity);

        engine.connect_direct(now, handle).unwrap();
        engine
            .handle_core_event(
                now,
                &Event::AuthenticationComplete {
                    handle: Some(handle),
                    addr,
                    status: Status::SUCCESS,
                    security: SecurityState {
                        authenticated: true,
                        ..SecurityState::NONE
                    },
                },
            )
            .unwrap();
        assert_eq!(engine.state(), AvrcpState::Connecting);
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Connect { .. })
        ));
        assert!(engine.poll_action().is_none());
    }

    /// The application disconnects and connects again before the peer answers the
    /// first request. One of the two may still succeed.
    #[test]
    fn an_attempt_ends_with_the_last_refusal() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine: Engine<512, 512, 672, 512, 16> =
            Engine::new(AvrcpRole::Controller, AvrcpConfig::default()).unwrap();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_action().is_some() {}
        engine.disconnect(now).unwrap();
        engine.connect_direct(now, handle).unwrap();

        // The second request has not left yet.
        engine.handle_core_event(now, &closed(CONTROL_PSM)).unwrap();
        assert!(engine.poll_event().is_none());
        assert_eq!(engine.state(), AvrcpState::Connecting);
        while engine.poll_action().is_some() {}
        engine.handle_core_event(now, &closed(CONTROL_PSM)).unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Disconnected { .. })
        ));
        assert_eq!(engine.state(), AvrcpState::Idle);
    }

    /// The close of the previous channel arrives while the next one is opening.
    #[test]
    fn a_reconnect_does_not_mistake_the_previous_close_for_a_refusal() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let opened = |cid, psm| Event::L2capChannelOpened {
            handle,
            cid: ChannelId::new(cid).unwrap(),
            psm,
            mtu: 672,
            direction: ChannelDirection::Outbound,
        };
        let config = AvrcpConfig {
            browsing: false,
            ..AvrcpConfig::default()
        };
        let mut engine: Engine<512, 512, 672, 512, 16> =
            Engine::new(AvrcpRole::Controller, config).unwrap();
        let drain = |engine: &mut Engine<512, 512, 672, 512, 16>| {
            while engine.poll_action().is_some() {}
            while engine.poll_event().is_some() {}
        };

        engine.connect_direct(now, handle).unwrap();
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM))
            .unwrap();
        engine.disconnect(now).unwrap();
        engine.connect_direct(now, handle).unwrap();
        drain(&mut engine);
        engine.handle_core_event(now, &closed(CONTROL_PSM)).unwrap();
        assert!(engine.poll_event().is_none());
        assert_eq!(engine.state(), AvrcpState::Connecting);
        engine
            .handle_core_event(now, &opened(0x41, CONTROL_PSM))
            .unwrap();
        assert_eq!(engine.state(), AvrcpState::Connected);

        engine.connect_browsing(now).unwrap();
        engine
            .handle_core_event(now, &opened(0x40, BROWSING_PSM))
            .unwrap();
        engine.disconnect_browsing(now).unwrap();
        engine.connect_browsing(now).unwrap();
        drain(&mut engine);
        engine
            .handle_core_event(now, &closed(BROWSING_PSM))
            .unwrap();
        assert!(engine.poll_event().is_none());
        assert_eq!(engine.state(), AvrcpState::BrowsingConnecting);
    }

    #[test]
    fn a_full_request_table_fails_connect_without_mutating_state() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine: Engine<512, 512, 672, 512, 16> =
            Engine::new(AvrcpRole::Controller, AvrcpConfig::default()).unwrap();
        for _ in 0..MAX_REQUESTS {
            engine.connect_direct(now, handle).unwrap();
            while engine.poll_action().is_some() {}
            engine.disconnect(now).unwrap();
        }
        assert_eq!(engine.state(), AvrcpState::Idle);
        assert_eq!(engine.connect_direct(now, handle), Err(Error::NoResources));
        assert_eq!(engine.state(), AvrcpState::Idle);
        assert!(engine.poll_action().is_none());
    }

    fn controller() -> Engine<512, 512, 672, 512, 16> {
        Engine::new(AvrcpRole::Controller, AvrcpConfig::default()).unwrap()
    }

    fn opened(cid: u16, psm: u16, direction: ChannelDirection) -> Event<'static> {
        Event::L2capChannelOpened {
            handle: ConnHandle::new(0x0001).unwrap(),
            cid: ChannelId::new(cid).unwrap(),
            psm,
            mtu: 672,
            direction,
        }
    }

    /// Asserts that the engine wants to close `cid` and reports nothing.
    fn assert_closes(engine: &mut Engine<512, 512, 672, 512, 16>, cid: u16) {
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Disconnect { cid: closed }) if closed.raw() == cid
        ));
        assert!(engine.poll_action().is_none());
        assert!(engine.poll_event().is_none());
        assert_eq!(engine.state(), AvrcpState::Idle);
    }

    #[test]
    fn the_close_of_an_unwanted_channel_is_no_refusal() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine = controller();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_action().is_some() {}
        engine.disconnect(now).unwrap();
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        assert_closes(&mut engine, 0x40);

        engine.connect_direct(now, handle).unwrap();
        engine.handle_core_event(now, &closed(CONTROL_PSM)).unwrap();
        assert!(engine.poll_event().is_none());
        assert_eq!(engine.state(), AvrcpState::Connecting);
    }

    /// The last session had two control channels, because the peer accepted both
    /// requests. Both are still closing while the next one opens.
    #[test]
    fn the_close_of_a_second_channel_is_no_refusal() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine = controller();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_action().is_some() {}
        engine.disconnect(now).unwrap();
        engine.connect_direct(now, handle).unwrap();
        for cid in [0x40, 0x41] {
            engine
                .handle_core_event(now, &opened(cid, CONTROL_PSM, ChannelDirection::Outbound))
                .unwrap();
        }
        engine.disconnect(now).unwrap();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_event().is_some() {}

        for cid in [0x41, 0x40] {
            engine
                .handle_core_event(
                    now,
                    &Event::L2capChannelClosed {
                        handle,
                        cid: ChannelId::new(cid).unwrap(),
                        psm: CONTROL_PSM,
                        direction: ChannelDirection::Outbound,
                        reason: Status::SUCCESS,
                    },
                )
                .unwrap();
        }
        assert!(engine.poll_event().is_none());
        assert_eq!(engine.state(), AvrcpState::Connecting);
    }

    #[test]
    fn disconnect_withdraws_a_connect_that_waits_for_the_link() {
        let mut engine = controller();
        let addr = BdAddr::new([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        engine.connect(Instant::ZERO, addr).unwrap();
        engine.disconnect(Instant::ZERO).unwrap();
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::Connected {
                    handle: ConnHandle::new(0x0001).unwrap(),
                    addr,
                    role: bt_core::Role::Central,
                    encryption: bt_classic_core::EncryptionEnabled::Off,
                },
            )
            .unwrap();
        assert_eq!(engine.state(), AvrcpState::Idle);
        assert!(engine.poll_action().is_none());
    }

    #[test]
    fn a_channel_that_opens_after_disconnect_is_closed() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine = controller();
        engine.connect_direct(now, handle).unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Connect { .. })
        ));
        engine.disconnect(now).unwrap();
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        assert_closes(&mut engine, 0x40);

        let mut engine = Engine::new(AvrcpRole::Target, AvrcpConfig::default()).unwrap();
        engine.listen(now).unwrap();
        engine
            .handle_core_event(
                now,
                &Event::L2capChannelRequest {
                    handle,
                    cid: ChannelId::new(0x40).unwrap(),
                    psm: CONTROL_PSM,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Accept { .. })
        ));
        engine.disconnect(now).unwrap();
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Inbound))
            .unwrap();
        assert_closes(&mut engine, 0x40);
    }

    #[test]
    fn a_browsing_channel_that_outlives_the_control_channel_is_closed() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine = controller();
        engine.connect_direct(now, handle).unwrap();
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        engine
            .handle_core_event(
                now,
                &Event::L2capChannelClosed {
                    handle,
                    cid: ChannelId::new(0x40).unwrap(),
                    psm: CONTROL_PSM,
                    direction: ChannelDirection::Outbound,
                    reason: Status::SUCCESS,
                },
            )
            .unwrap();
        while engine.poll_action().is_some() {}
        while engine.poll_event().is_some() {}

        engine
            .handle_core_event(now, &opened(0x41, BROWSING_PSM, ChannelDirection::Outbound))
            .unwrap();
        assert_closes(&mut engine, 0x41);
    }

    /// The application has connected again, but the control channel is not open yet.
    #[test]
    fn a_new_session_does_not_use_the_last_browsing_channel() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine = controller();
        engine.connect_direct(now, handle).unwrap();
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        while engine.poll_action().is_some() {}
        engine.disconnect(now).unwrap();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_action().is_some() {}
        while engine.poll_event().is_some() {}

        engine
            .handle_core_event(now, &opened(0x41, BROWSING_PSM, ChannelDirection::Outbound))
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Disconnect { cid }) if cid.raw() == 0x41
        ));
        assert!(engine.poll_event().is_none());
        assert_eq!(engine.state(), AvrcpState::Connecting);
    }

    /// Turns from the device with the handle 0x0001 to another one, whose link ends.
    fn lose_another_device(engine: &mut Engine<512, 512, 672, 512, 16>) {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0002).unwrap();
        engine.disconnect(now).unwrap();
        engine.connect_direct(now, handle).unwrap();
        engine
            .handle_core_event(
                now,
                &Event::Disconnected {
                    handle,
                    addr: BdAddr::new([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]),
                    reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
                },
            )
            .unwrap();
        while engine.poll_event().is_some() {}
    }

    #[test]
    fn a_channel_to_a_device_that_was_given_up_is_closed() {
        let now = Instant::ZERO;
        let mut engine = controller();
        engine
            .connect_direct(now, ConnHandle::new(0x0001).unwrap())
            .unwrap();
        while engine.poll_action().is_some() {}
        lose_another_device(&mut engine);
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        assert_closes(&mut engine, 0x40);
    }

    #[test]
    fn the_end_of_a_link_keeps_the_close_on_another_one() {
        let now = Instant::ZERO;
        let mut engine = controller();
        engine
            .connect_direct(now, ConnHandle::new(0x0001).unwrap())
            .unwrap();
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        while engine.poll_action().is_some() {}
        lose_another_device(&mut engine);
        assert_closes(&mut engine, 0x40);
    }

    /// The host may have refused the first request, so the next `connect` sends
    /// one of its own. The channel that is not needed is closed.
    #[test]
    fn a_connect_after_disconnect_asks_for_a_channel_again() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine = controller();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_action().is_some() {}
        for _ in 0..2 * MAX_ACTIONS {
            engine.disconnect(now).unwrap();
            engine.connect_direct(now, handle).unwrap();
        }
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Connect { .. })
        ));
        assert!(engine.poll_action().is_none());

        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Connected { .. })
        ));
        while engine.poll_action().is_some() {}
        engine
            .handle_core_event(now, &opened(0x41, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Disconnect { cid }) if cid.raw() == 0x41
        ));
        assert!(engine.poll_event().is_none());
    }

    #[test]
    fn a_request_that_was_taken_back_does_not_hide_a_refusal() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine = controller();
        engine.connect_direct(now, handle).unwrap();
        engine.disconnect(now).unwrap();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_action().is_some() {}
        engine.handle_core_event(now, &closed(CONTROL_PSM)).unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Disconnected { .. })
        ));
    }

    /// The peer refuses one of two requests and accepts the other one.
    #[test]
    fn a_channel_that_opens_after_a_refusal_is_used() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine = controller();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_action().is_some() {}
        engine.disconnect(now).unwrap();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_action().is_some() {}

        engine.handle_core_event(now, &closed(CONTROL_PSM)).unwrap();
        assert!(engine.poll_event().is_none());
        engine
            .handle_core_event(now, &opened(0x41, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Connected { .. })
        ));
    }

    #[test]
    fn disconnect_clears_awaiting_security_so_next_connect_asks_again() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let addr = BdAddr::new([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        let config = AvrcpConfig {
            security: Some(SecurityRequirements {
                authentication: true,
                ..SecurityRequirements::NONE
            }),
            ..AvrcpConfig::default()
        };
        let mut engine: Engine<512, 512, 672, 512, 16> =
            Engine::new(AvrcpRole::Controller, config).unwrap();
        engine
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr,
                    role: bt_core::Role::Central,
                    encryption: bt_classic_core::EncryptionEnabled::Off,
                },
            )
            .unwrap();
        while engine.poll_event().is_some() {}

        engine.connect(now, addr).unwrap();
        assert_eq!(engine.state(), AvrcpState::WaitingForSecurity);
        engine.disconnect(now).unwrap();
        while engine.poll_event().is_some() {}

        engine.connect(now, addr).unwrap();
        assert_eq!(engine.state(), AvrcpState::WaitingForSecurity);
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::SecurityRequired { handle: h, .. }) if h == handle
        ));
    }

    #[test]
    fn closing_channels_are_scoped_to_their_link() {
        let now = Instant::ZERO;
        let h1 = ConnHandle::new(0x0001).unwrap();
        let h2 = ConnHandle::new(0x0002).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        let mut engine = controller();
        engine.connect_direct(now, h1).unwrap();
        while engine.poll_action().is_some() {}
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        while engine.poll_action().is_some() {}
        while engine.poll_event().is_some() {}

        engine.disconnect(now).unwrap();
        engine
            .handle_core_event(
                now,
                &Event::Disconnected {
                    handle: h1,
                    addr: BdAddr::NULL,
                    reason: Status::CONNECTION_TIMEOUT,
                },
            )
            .unwrap();
        while engine.poll_action().is_some() {}
        while engine.poll_event().is_some() {}

        engine.connect_direct(now, h2).unwrap();
        while engine.poll_action().is_some() {}
        engine
            .handle_core_event(
                now,
                &Event::L2capChannelClosed {
                    handle: h2,
                    cid,
                    psm: CONTROL_PSM,
                    direction: ChannelDirection::Outbound,
                    reason: Status::REJECTED_DUE_TO_LIMITED_RESOURCES,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Disconnected { handle, .. }) if handle == h2
        ));
        assert_eq!(engine.state(), AvrcpState::Idle);
    }

    #[test]
    fn target_rejects_duplicate_and_uncontrolled_inbound_requests() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut engine: Engine<512, 512, 672, 512, 16> =
            Engine::new(AvrcpRole::Target, AvrcpConfig::default()).unwrap();
        engine.listen(now).unwrap();

        // Duplicate control requests: first accepted, second rejected.
        engine
            .handle_core_event(
                now,
                &Event::L2capChannelRequest {
                    handle,
                    cid: ChannelId::new(0x40).unwrap(),
                    psm: CONTROL_PSM,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Accept { cid, .. }) if cid.raw() == 0x40
        ));
        engine
            .handle_core_event(
                now,
                &Event::L2capChannelRequest {
                    handle,
                    cid: ChannelId::new(0x41).unwrap(),
                    psm: CONTROL_PSM,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Reject { cid, .. }) if cid.raw() == 0x41
        ));

        // Disconnect closes 0x40 when it opens; browsing without control is rejected
        // and does not wedge the target in Connecting.
        engine.disconnect(now).unwrap();
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Inbound))
            .unwrap();
        assert_closes(&mut engine, 0x40);
        engine
            .handle_core_event(
                now,
                &Event::L2capChannelRequest {
                    handle,
                    cid: ChannelId::new(0x42).unwrap(),
                    psm: BROWSING_PSM,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Reject { cid, .. }) if cid.raw() == 0x42
        ));
        assert_eq!(engine.state(), AvrcpState::Idle);
        engine.listen(now).unwrap();
    }

    #[test]
    fn late_manual_browsing_channel_is_not_adopted_when_browsing_is_disabled() {
        let now = Instant::ZERO;
        let handle = ConnHandle::new(0x0001).unwrap();
        let config = AvrcpConfig {
            browsing: false,
            ..AvrcpConfig::default()
        };
        let mut engine: Engine<512, 512, 672, 512, 16> =
            Engine::new(AvrcpRole::Controller, config).unwrap();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_action().is_some() {}
        engine
            .handle_core_event(now, &opened(0x40, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        engine.connect_browsing(now).unwrap();
        while engine.poll_action().is_some() {}

        engine.disconnect(now).unwrap();
        engine.connect_direct(now, handle).unwrap();
        while engine.poll_action().is_some() {}
        while engine.poll_event().is_some() {}
        engine
            .handle_core_event(now, &opened(0x42, CONTROL_PSM, ChannelDirection::Outbound))
            .unwrap();
        while engine.poll_event().is_some() {}
        assert_eq!(engine.state(), AvrcpState::Connected);

        // Browsing from session 1 arrives while session 2 never requested it.
        engine
            .handle_core_event(now, &opened(0x41, BROWSING_PSM, ChannelDirection::Outbound))
            .unwrap();
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Disconnect { cid }) if cid.raw() == 0x41
        ));
        assert!(engine.poll_event().is_none());
        assert_eq!(engine.state(), AvrcpState::Connected);
    }
}
