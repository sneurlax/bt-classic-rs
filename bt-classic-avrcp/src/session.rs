//! The role-neutral AVCTP/AVRCP state machine shared by both facades.

use bt_core::wire::Reader;
use bt_core::{debug, info, warn};

use crate::avc::{
    self, Ctype, Message as AvcMessage, OPCODE_SUBUNIT_INFO, OPCODE_UNIT_INFO, SUBUNIT_ID_IGNORE,
    SUBUNIT_PANEL, SUBUNIT_UNIT,
};
use crate::avctp::{
    self, AvctpError, BROWSING_PSM, CONTROL_PSM, Framer, MessageType, PROFILE_ID, PacketType,
    Reassembler,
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
    L2capChannelParams, L2capEvent, LinkEvent, SecurityRequirements, SecurityState, sdp::SDP_PSM,
    sdp::SdpProbe, sdp::SdpProbeOutcome,
};
use bt_core::collections::Deque;
use bt_core::{BdAddr, ConnHandle, Instant, Status};

/// Maximum number of queued control L2CAP operations.
const MAX_ACTIONS: usize = 8;

/// Smallest MTU that AVRCP allows on the browsing channel. Peers may refuse a
/// channel that offers less.
const MIN_BROWSING_MTU: u16 = 335;

/// Maximum number of outstanding controller transactions: one for each AVCTP
/// transaction label.
///
/// A registered notification holds its label until the value changes, so a
/// controller that follows every event needs most of them for that alone.
const MAX_TRANSACTIONS: usize = 16;

/// Maximum number of target notification registrations: one for each event.
const MAX_REGISTRATIONS: usize = 13;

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
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    state: AvrcpState,
    security: SecurityState,
    awaiting_security: bool,
    connect_requested: bool,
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

    /// Returns an engine with an open control channel.
    fn connected(role: AvrcpRole) -> (Engine<512, 512, 672, 512, 16>, ConnHandle, ChannelId) {
        let mut engine = Engine::new(role, AvrcpConfig::default()).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        for event in [
            Event::Connected {
                handle,
                addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
                role: bt_core::Role::Central,
                encryption: bt_classic_core::EncryptionEnabled::Off,
            },
            Event::L2capChannelOpened {
                handle,
                cid,
                psm: CONTROL_PSM,
                mtu: 672,
                direction: ChannelDirection::Inbound,
            },
        ] {
            engine.handle_core_event(Instant::ZERO, &event).unwrap();
        }
        while engine.poll_action().is_some() {}
        (engine, handle, cid)
    }

    #[test]
    fn target_holds_a_registration_for_every_event() {
        let (mut engine, handle, cid) = connected(AvrcpRole::Target);
        // Twice: a controller may register again before anything has changed.
        for round in 0..2u8 {
            for event in 1..=13u8 {
                let label = (event + round) << 4;
                let command = [
                    label, 0x11, 0x0e, 0x03, 0x48, 0x00, 0x00, 0x19, 0x58, 0x31, 0, 0, 5, event, 0,
                    0, 0, 0,
                ];
                let data = Event::L2capData {
                    handle,
                    cid,
                    data: &command,
                };
                engine.handle_core_event(Instant::ZERO, &data).unwrap();
                let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
                    panic!("no answer for event {event}");
                };
                assert_eq!((data[0], data[3]), (label | 2, 0x0f), "event {event}");
            }
        }
    }

    #[test]
    fn controller_that_follows_every_event_can_still_send_keys() {
        let (mut engine, handle, cid) = connected(AvrcpRole::Controller);
        for raw in 1..=13u8 {
            let event = NotificationEvent::from_raw(raw);
            let command = Command::RegisterNotification { event, interval: 0 };
            engine.send_command(Instant::ZERO, command).unwrap();
            let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
                panic!("no command for event {raw}");
            };
            let interim = [
                data[0] | 2,
                0x11,
                0x0e,
                0x0f,
                0x48,
                0x00,
                0x00,
                0x19,
                0x58,
                0x31,
                0,
                0,
                1,
                raw,
            ];
            let data = Event::L2capData {
                handle,
                cid,
                data: &interim,
            };
            engine.handle_core_event(Instant::ZERO, &data).unwrap();
        }
        for pressed in [true, false] {
            engine
                .passthrough(Instant::ZERO, PassthroughOperation::Play, pressed)
                .unwrap();
        }
    }

    #[test]
    fn fresh_label_reregistration_frees_the_old_label_without_timeout() {
        let (mut engine, handle, cid) = connected(AvrcpRole::Controller);
        for fresh_label in [9u8, 10u8] {
            let command = Command::RegisterNotification {
                event: NotificationEvent::TrackChanged,
                interval: 0,
            };
            engine.send_command(Instant::ZERO, command).unwrap();
            assert!(matches!(
                engine.poll_action(),
                Some(L2capAction::Send { .. })
            ));
            let interim = [
                (fresh_label << 4) | 2,
                0x11,
                0x0e,
                0x0f,
                0x48,
                0x00,
                0x00,
                0x19,
                0x58,
                0x31,
                0,
                0,
                9,
                NotificationEvent::TrackChanged.as_raw(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            engine
                .handle_core_event(
                    Instant::ZERO,
                    &Event::L2capData {
                        handle,
                        cid,
                        data: &interim,
                    },
                )
                .unwrap();
            assert_eq!(engine.next_deadline(), None);
            assert_eq!(engine.pending.iter().flatten().count(), 1);
        }
        engine.handle_timeout(Instant::from_micros(60_000_000));
        assert_eq!(engine.protocol_errors(), 0);

        let changed = [
            (11u8 << 4) | 2,
            0x11,
            0x0e,
            0x0d,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            0x31,
            0,
            0,
            9,
            NotificationEvent::TrackChanged.as_raw(),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &changed,
                },
            )
            .unwrap();
        assert_eq!(engine.pending.iter().flatten().count(), 0);
    }

    #[test]
    fn fresh_label_notifications_do_not_hijack_other_or_replaced_registrations() {
        // Case 1: all 13 events registered (tx 0..=12); ChangedStable for
        // VolumeChanged arrives under fresh label 0 (owned by PlaybackStatusChanged).
        let (mut engine, handle, cid) = connected(AvrcpRole::Controller);
        for raw in 1..=13u8 {
            let event = NotificationEvent::from_raw(raw);
            engine
                .send_command(
                    Instant::ZERO,
                    Command::RegisterNotification { event, interval: 0 },
                )
                .unwrap();
            let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
                panic!("no command for event {raw}");
            };
            let interim = [
                data[0] | 2,
                0x11,
                0x0e,
                0x0f,
                0x48,
                0x00,
                0x00,
                0x19,
                0x58,
                0x31,
                0,
                0,
                1,
                raw,
            ];
            engine
                .handle_core_event(
                    Instant::ZERO,
                    &Event::L2capData {
                        handle,
                        cid,
                        data: &interim,
                    },
                )
                .unwrap();
        }
        while engine.poll_event().is_some() {}

        let vol_changed_on_tx0 = [
            0x02,
            0x11,
            0x0e,
            0x0d,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            0x31,
            0,
            0,
            2,
            NotificationEvent::VolumeChanged.as_raw(),
            0x42,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &vol_changed_on_tx0,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Notification {
                event: NotificationEvent::VolumeChanged,
                ..
            })
        ));
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Volume { absolute: 0x42, .. })
        ));
        assert_eq!(engine.pending.iter().flatten().count(), 12);
        assert!(engine.pending_by_transaction(0).is_some());
        assert!(engine.pending_by_transaction(12).is_none());

        // Case 2: PlaybackStatusChanged established on tx 0, TrackChanged awaiting
        // Interim on tx 1; Interim for TrackChanged arrives under fresh label 0.
        let (mut engine, handle, cid) = connected(AvrcpRole::Controller);
        engine
            .send_command(
                Instant::ZERO,
                Command::RegisterNotification {
                    event: NotificationEvent::PlaybackStatusChanged,
                    interval: 0,
                },
            )
            .unwrap();
        let _ = engine.poll_action();
        let playback_interim = [
            0x02,
            0x11,
            0x0e,
            0x0f,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            0x31,
            0,
            0,
            2,
            NotificationEvent::PlaybackStatusChanged.as_raw(),
            0x01,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &playback_interim,
                },
            )
            .unwrap();
        engine
            .send_command(
                Instant::ZERO,
                Command::RegisterNotification {
                    event: NotificationEvent::TrackChanged,
                    interval: 0,
                },
            )
            .unwrap();
        let _ = engine.poll_action();
        while engine.poll_event().is_some() {}

        let track_interim_on_tx0 = [
            0x02,
            0x11,
            0x0e,
            0x0f,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            0x31,
            0,
            0,
            9,
            NotificationEvent::TrackChanged.as_raw(),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &track_interim_on_tx0,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Notification {
                event: NotificationEvent::TrackChanged,
                ..
            })
        ));
        assert_eq!(engine.next_deadline(), None);
        engine.handle_timeout(Instant::from_micros(60_000_000));
        assert_eq!(engine.protocol_errors(), 0);
        assert_eq!(engine.pending.iter().flatten().count(), 2);

        // Case 3: TrackChanged established on tx 0, re-registered on tx 1 (awaiting
        // Interim); peer answers Interim for TrackChanged under label 0.
        let (mut engine, handle, cid) = connected(AvrcpRole::Controller);
        for _ in 0..2 {
            engine
                .send_command(
                    Instant::ZERO,
                    Command::RegisterNotification {
                        event: NotificationEvent::TrackChanged,
                        interval: 0,
                    },
                )
                .unwrap();
            let _ = engine.poll_action();
            engine
                .handle_core_event(
                    Instant::ZERO,
                    &Event::L2capData {
                        handle,
                        cid,
                        data: &track_interim_on_tx0,
                    },
                )
                .unwrap();
        }
        assert_eq!(engine.next_deadline(), None);
        assert_eq!(engine.pending.iter().flatten().count(), 1);
        assert!(engine.pending_by_transaction(1).is_some());
        assert!(engine.pending_by_transaction(0).is_none());
        engine.handle_timeout(Instant::from_micros(60_000_000));
        assert_eq!(engine.protocol_errors(), 0);
    }

    #[test]
    fn offered_mtu_fits_the_message_buffers() {
        let default =
            Engine::<512, 512, 672, 512, 16>::new(AvrcpRole::Controller, AvrcpConfig::default())
                .unwrap()
                .config();
        assert_eq!(default.control_params.mtu, 515);
        assert_eq!(default.browsing_params.mtu, 515);

        let small = Engine::<256, 256, 336, 256, 8>::new(AvrcpRole::Target, AvrcpConfig::default())
            .unwrap()
            .config();
        assert_eq!(small.control_params.mtu, 259);
        assert_eq!(small.browsing_params.mtu, 335);

        // A smaller MTU of the application's choice stays.
        let mut config = AvrcpConfig::default();
        config.browsing_params.mtu = 400;
        let chosen = Engine::<512, 512, 672, 512, 16>::new(AvrcpRole::Controller, config)
            .unwrap()
            .config();
        assert_eq!(chosen.browsing_params.mtu, 400);
    }

    #[test]
    fn target_cuts_long_metadata_to_one_frame() {
        static TITLE: &str = "\u{434}"; // two octets
        static LONG: [u8; 400] = {
            let mut text = [0; 400];
            let mut at = 0;
            while at < text.len() {
                text[at] = TITLE.as_bytes()[at % 2];
                at += 1;
            }
            text
        };
        let (mut engine, handle, cid) = connected(AvrcpRole::Target);
        engine.target.metadata.title = &LONG;
        engine.target.metadata.artist = b"artist";
        engine.target.metadata.album = &LONG;
        let command = [
            0x10, 0x11, 0x0e, 0x01, 0x48, 0x00, 0x00, 0x19, 0x58, 0x20, 0, 0, 9, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ];
        let data = Event::L2capData {
            handle,
            cid,
            data: &command,
        };
        engine.handle_core_event(Instant::ZERO, &data).unwrap();
        let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
            panic!("no answer");
        };
        assert!(data.len() <= 515);
        let mut attributes = pdu::parse_element_attributes(&data[13..]).unwrap();
        let title = attributes.next().unwrap().value;
        assert!(title.len() > 200 && core::str::from_utf8(title).is_ok());
        assert_eq!(attributes.next().unwrap().value, b"artist");
    }

    #[test]
    fn controller_keeps_the_first_fragment_of_long_metadata() {
        let (mut engine, handle, cid) = connected(AvrcpRole::Controller);
        while engine.poll_event().is_some() {}
        let command = Command::GetElementAttributes {
            identifier: 0,
            attributes: AttributeIds::new(&[]),
        };
        engine.send_command(Instant::ZERO, command).unwrap();
        let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
            panic!("no command");
        };
        // START: two attributes announced, the second one ends early.
        let mut answer = [0u8; 40];
        answer[..14].copy_from_slice(&[
            data[0] | 2,
            0x11,
            0x0e,
            0x0c,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            0x20,
            1,
            0,
            24,
            2,
        ]);
        answer[14..25].copy_from_slice(&[0, 0, 0, 1, 0, 0x6a, 0, 3, b'o', b'n', b'e']);
        answer[25..37].copy_from_slice(&[0, 0, 0, 2, 0, 0x6a, 0, 9, b't', b'w', b'o', 0xd0]);
        let data = Event::L2capData {
            handle,
            cid,
            data: &answer[..37],
        };
        engine.handle_core_event(Instant::ZERO, &data).unwrap();
        let Some(AvrcpEvent::Metadata { attributes, .. }) = engine.poll_event() else {
            panic!("no metadata");
        };
        let mut attributes = pdu::parse_element_attributes(attributes).unwrap();
        assert_eq!(attributes.next().unwrap().value, b"one");
        assert_eq!(attributes.next().unwrap().value, b"two");
        assert!(attributes.next().is_none());
        assert!(matches!(
            engine.poll_action(),
            Some(L2capAction::Send { data, .. })
                if data[9..] == [pdu::PDU_ABORT_CONTINUING_RESPONSE, 0, 0, 1, PDU_GET_ELEMENT_ATTRIBUTES]
        ));

        // A peer rejecting our internal AbortContinuingResponse must not fail
        // handle_core_event.
        let abort_tx = engine
            .pending
            .iter()
            .flatten()
            .next()
            .expect("pending abort")
            .transaction;
        let abort_rejected = [
            (abort_tx << 4) | 2,
            0x11,
            0x0e,
            0x0a,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            pdu::PDU_ABORT_CONTINUING_RESPONSE,
            0,
            0,
            1,
            AvrcpStatus::InvalidParameter.as_raw(),
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &abort_rejected,
                },
            )
            .unwrap();
        assert_eq!(engine.pending.iter().flatten().count(), 0);
    }

    #[test]
    fn controller_rejects_empty_start_and_stray_continuation_fragments() {
        let (mut engine, handle, cid) = connected(AvrcpRole::Controller);
        while engine.poll_event().is_some() {}

        // Empty START fragment for GetElementAttributes: error event, no Metadata, sends abort.
        engine
            .send_command(
                Instant::ZERO,
                Command::GetElementAttributes {
                    identifier: 0,
                    attributes: AttributeIds::new(&[]),
                },
            )
            .unwrap();
        let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
            panic!("no command");
        };
        let empty_start = [
            data[0] | 2,
            0x11,
            0x0e,
            0x0c,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            PDU_GET_ELEMENT_ATTRIBUTES,
            PacketType::Start.as_raw(),
            0,
            0,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &empty_start,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Error(Error::Pdu(PduError::Malformed)))
        ));
        assert!(engine.poll_event().is_none());
        let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
            panic!("expected abort");
        };
        assert_eq!(
            &data[9..],
            &[
                pdu::PDU_ABORT_CONTINUING_RESPONSE,
                0,
                0,
                1,
                PDU_GET_ELEMENT_ATTRIBUTES
            ]
        );
        // Complete the abort transaction.
        let abort_accepted = [
            data[0] | 2,
            0x11,
            0x0e,
            0x09,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            pdu::PDU_ABORT_CONTINUING_RESPONSE,
            0,
            0,
            0,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &abort_accepted,
                },
            )
            .unwrap();

        // Stray END fragment for SetAbsoluteVolume must not be parsed as Volume.
        engine
            .send_command(Instant::ZERO, Command::SetAbsoluteVolume { volume: 0x20 })
            .unwrap();
        let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
            panic!("no volume command");
        };
        let stray_end = [
            data[0] | 2,
            0x11,
            0x0e,
            0x09,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            PDU_SET_ABSOLUTE_VOLUME,
            PacketType::End.as_raw(),
            0,
            1,
            0x05,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &stray_end,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Error(Error::Pdu(PduError::Malformed)))
        ));
        assert!(engine.poll_event().is_none());
    }

    #[test]
    fn controller_rejects_fragmented_notifications_and_does_not_abort_abort() {
        let (mut engine, handle, cid) = connected(AvrcpRole::Controller);
        let register_volume = |engine: &mut Engine<512, 512, 672, 512, 16>| -> u8 {
            engine
                .send_command(
                    Instant::ZERO,
                    Command::RegisterNotification {
                        event: NotificationEvent::VolumeChanged,
                        interval: 0,
                    },
                )
                .unwrap();
            let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
                panic!("no register command");
            };
            let header = data[0];
            let interim = [
                header | 2,
                0x11,
                0x0e,
                0x0f,
                0x48,
                0x00,
                0x00,
                0x19,
                0x58,
                PDU_REGISTER_NOTIFICATION,
                PacketType::Single.as_raw(),
                0,
                2,
                NotificationEvent::VolumeChanged.as_raw(),
                0x30,
            ];
            engine
                .handle_core_event(
                    Instant::ZERO,
                    &Event::L2capData {
                        handle,
                        cid,
                        data: &interim,
                    },
                )
                .unwrap();
            while engine.poll_event().is_some() {}
            header
        };

        // Stray END on active registration's own label: malformed, no fake Notification/Volume.
        let tx0_hdr = register_volume(&mut engine);
        let stray_end_on_tx0 = [
            tx0_hdr | 2,
            0x11,
            0x0e,
            0x0d,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            PDU_REGISTER_NOTIFICATION,
            PacketType::End.as_raw(),
            0,
            2,
            NotificationEvent::VolumeChanged.as_raw(),
            0x77,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &stray_end_on_tx0,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Error(Error::Pdu(PduError::Malformed)))
        ));
        assert!(engine.poll_event().is_none());
        assert!(engine.poll_action().is_none());

        // Stray END on an unused label must not remap to an active registration.
        let _tx1_hdr = register_volume(&mut engine);
        let stray_end_on_unused = [
            (9u8 << 4) | 2,
            0x11,
            0x0e,
            0x0d,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            PDU_REGISTER_NOTIFICATION,
            PacketType::End.as_raw(),
            0,
            2,
            NotificationEvent::VolumeChanged.as_raw(),
            0x77,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &stray_end_on_unused,
                },
            )
            .unwrap();
        assert!(engine.poll_event().is_none());
        assert_eq!(engine.pending.iter().flatten().count(), 1);

        // START notification (even under fresh label): malformed + sends AbortContinuingResponse.
        let start_notif = [
            (10u8 << 4) | 2,
            0x11,
            0x0e,
            0x0d,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            PDU_REGISTER_NOTIFICATION,
            PacketType::Start.as_raw(),
            0,
            2,
            NotificationEvent::VolumeChanged.as_raw(),
            0x77,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &start_notif,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Error(Error::Pdu(PduError::Malformed)))
        ));
        assert!(engine.poll_event().is_none());
        let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
            panic!("expected abort for START notification");
        };
        assert_eq!(
            &data[9..],
            &[
                pdu::PDU_ABORT_CONTINUING_RESPONSE,
                0,
                0,
                1,
                PDU_REGISTER_NOTIFICATION
            ]
        );

        // L1: peer answering AbortContinuingResponse with START must NOT trigger another abort.
        let start_abort_reply = [
            data[0] | 2,
            0x11,
            0x0e,
            0x09,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            pdu::PDU_ABORT_CONTINUING_RESPONSE,
            PacketType::Start.as_raw(),
            0,
            0,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &start_abort_reply,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.poll_event(),
            Some(AvrcpEvent::Error(Error::Pdu(PduError::Malformed)))
        ));
        assert!(engine.poll_action().is_none());
        assert_eq!(engine.pending.iter().flatten().count(), 0);
    }

    #[test]
    fn target_rejects_fragmented_vendor_commands() {
        let (mut engine, handle, cid) = connected(AvrcpRole::Target);
        engine.target.volume = 0x40;
        while engine.poll_event().is_some() {}

        let stray_end_vol = [
            0x10,
            0x11,
            0x0e,
            0x00,
            0x48,
            0x00,
            0x00,
            0x19,
            0x58,
            PDU_SET_ABSOLUTE_VOLUME,
            PacketType::End.as_raw(),
            0,
            1,
            0x11,
        ];
        engine
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid,
                    data: &stray_end_vol,
                },
            )
            .unwrap();
        assert_eq!(engine.target.volume, 0x40);
        assert!(engine.poll_event().is_none());
        let Some(L2capAction::Send { data, .. }) = engine.poll_action() else {
            panic!("expected rejection");
        };
        assert_eq!(data[3], Ctype::Rejected.as_raw());
        assert_eq!(data[9], PDU_SET_ABSOLUTE_VOLUME);
        assert_eq!(data[13], AvrcpStatus::InvalidCommand.as_raw());
    }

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
}
