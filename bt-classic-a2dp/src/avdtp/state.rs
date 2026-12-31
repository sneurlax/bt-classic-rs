//! AVDTP signaling and stream state machines.
//!
//! One [`Session`] owns the AVDTP state for one ACL link. It accepts both
//! inbound and outbound signaling channels and creates the media transport
//! channel after a stream is opened. The session never touches the transport:
//! it emits [`L2capAction`] values and consumes core
//! [`Event`](bt_classic_core::Event) values.

use bt_core::{debug, info, warn};

use bt_classic_core::{
    ChannelDirection, ChannelId, ConnectionResult, ErtmParams, Event as CoreEvent, L2capAction,
    L2capChannelParams, L2capEvent, L2capMode, LinkEvent, PsmPolicy, SecurityRequirements,
    SecurityState, SegmentedParams,
};
use bt_core::collections::{Deque, Vec};
use bt_core::{ConnHandle, Duration, Instant, Status};

use crate::avdtp::sep::{
    Capabilities, LocalSep, MAX_CAPABILITY_LEN, MAX_LOCAL_SEPS, MAX_REMOTE_SEPS, RemoteSep,
    StreamState,
};
use crate::avdtp::signal::{
    self, AVDTP_PSM, Body, Header, MAX_SIGNAL_MESSAGE, MAX_SIGNAL_PACKET, MediaType, MessageType,
    PacketType, ProtocolError, RejectBody, RejectDetail, SepInfo, SepType, SignalId, category,
};
use crate::error::Error;

/// Maximum number of queued actions.
pub const MAX_ACTIONS: usize = 8;

/// Maximum number of queued application events.
pub const MAX_EVENTS: usize = 16;

/// Maximum number of signal messages waiting for the signaling channel.
const MAX_PENDING_SIGNALS: usize = 2;

/// Maximum number of pending outbound channel associations.
const MAX_PENDING_CHANNELS: usize = 4;

/// Maximum number of closing or abandoned channel associations kept until
/// L2CAP finishes tearing them down.
const MAX_CLOSING: usize = MAX_ACTIONS;

/// Scratch capacity for queued action payloads.
const ACTION_DATA_LEN: usize = MAX_SIGNAL_PACKET;

/// The minimum L2CAP MTU an A2DP implementation shall support.
///
/// A2DP §5.2.1 requires both the signaling and media transport channels to
/// support at least 335 bytes. Sessions configured below this bound are
/// rejected by [`SessionConfig::validate`].
pub const MIN_L2CAP_MTU: u16 = 335;

/// Session timing and stream configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SessionConfig {
    /// Security requirements for stream setup.
    pub security: SecurityRequirements,
    /// Local receive MTU advertised for the signaling channel.
    ///
    /// Must be between [`MIN_L2CAP_MTU`] and [`MAX_SIGNAL_MESSAGE`].
    pub signaling_mtu: u16,
    /// Local receive MTU advertised for the media transport channel.
    ///
    /// Must be at least [`MIN_L2CAP_MTU`].
    pub media_mtu: u16,
    /// Optional flush timeout for the media transport channel.
    ///
    /// `None` by default: some peers reject the configuration option
    /// outright, and ERTM does not use it.
    pub media_flush_timeout: Option<u16>,
    /// Preferred L2CAP mode for the media transport channel.
    ///
    /// Basic mode interoperates with stacks that do not support Enhanced
    /// Retransmission and is the default, matching BlueZ and BTstack. Set this
    /// to [`L2capMode::EnhancedRetransmission`] or [`L2capMode::Streaming`] to
    /// ask for a segmented mode with [`Self::media_segmented`]. The
    /// configuration procedure still follows a peer that requests another mode,
    /// and retreats to Basic when the peer rejects the preferred mode.
    pub media_mode: L2capMode,
    /// Segmentation parameters (MPS and FCS), used when [`Self::media_mode`] is
    /// a segmented mode.
    pub media_segmented: SegmentedParams,
    /// ERTM flow-control parameters, used when [`Self::media_mode`] is
    /// [`L2capMode::EnhancedRetransmission`].
    pub media_ertm: ErtmParams,
    /// Time to wait for a signaling response.
    pub response_timeout: Duration,
    /// Largest AVDTP signaling packet emitted before fragmentation.
    pub max_signal_packet: u16,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            security: SecurityRequirements::NONE,
            signaling_mtu: 672,
            media_mtu: 672,
            media_flush_timeout: None,
            media_mode: L2capMode::Basic,
            media_segmented: SegmentedParams::new(),
            media_ertm: ErtmParams::new(),
            response_timeout: Duration::from_secs(30),
            max_signal_packet: 672,
        }
    }
}

impl SessionConfig {
    /// Validates the configuration against the A2DP L2CAP MTU requirements.
    pub fn validate(&self) -> Result<(), Error> {
        if self.max_signal_packet < 4
            || usize::from(self.max_signal_packet) > MAX_SIGNAL_PACKET
            || usize::from(self.signaling_mtu) > MAX_SIGNAL_MESSAGE
            || self.signaling_mtu < MIN_L2CAP_MTU
            || self.media_mtu < MIN_L2CAP_MTU
            || self.response_timeout == Duration::ZERO
            || (self.media_mode.is_streaming()
                && !self
                    .media_flush_timeout
                    .is_some_and(|timeout| timeout != 0 && timeout != u16::MAX))
        {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }

    /// Returns the PSM policy for inbound AVDTP channels.
    ///
    /// The policy follows the session's security requirements, receive MTU,
    /// preferred media mode, ERTM parameters, and flush timeout. It accepts
    /// either L2CAP mode so a peer that requests Enhanced Retransmission is
    /// followed; the A2DP facades set the preferred mode with
    /// [`Self::media_mode`].
    #[must_use]
    pub const fn psm_policy(&self) -> PsmPolicy {
        let mtu = if self.media_mtu > self.signaling_mtu {
            self.media_mtu
        } else {
            self.signaling_mtu
        };
        let mut policy = PsmPolicy::manual(mtu).with_security(self.security);
        policy.mode = self.media_mode;
        policy.segmented = self.media_segmented;
        policy.ertm = self.media_ertm;
        policy.flush_timeout = self.media_flush_timeout;
        policy
    }
}

/// Counters describing recoverable AVDTP protocol events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Counters {
    /// Malformed or truncated signaling packets.
    pub malformed_packets: u32,
    /// Responses with a transaction label that does not match the request.
    pub wrong_transaction_labels: u32,
    /// Commands whose signal identifier is not supported.
    pub unsupported_signals: u32,
    /// Signaling transactions or fragmented messages that timed out.
    pub timeouts: u32,
    /// Inbound commands rejected by the state machine.
    pub rejected_commands: u32,
    /// Application events dropped because the queue was full.
    pub events_dropped: u32,
}

/// Application-visible AVDTP events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Event {
    /// The signaling channel completed configuration.
    SignalingConnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Whether this side opened the channel.
        ///
        /// The side that did sets up the stream. When both sides connect at the
        /// same moment, this can be `false` although
        /// [`Session::connect_signaling`] sent a request.
        outbound: bool,
    },
    /// The signaling channel closed.
    SignalingClosed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Closure reason.
        reason: Status,
    },
    /// One remote stream endpoint was discovered.
    EndpointDiscovered {
        /// Remote endpoint identifier.
        seid: u8,
        /// Media type.
        media_type: MediaType,
        /// Source or sink.
        tsep: SepType,
        /// Whether the peer reported the endpoint as in use.
        in_use: bool,
    },
    /// A Discover response was fully processed.
    DiscoveryComplete {
        /// Number of remote endpoints stored.
        count: u8,
        /// Whether the response contained more endpoints than the cache could
        /// hold and only the first `count` were stored.
        truncated: bool,
    },
    /// Capabilities for a remote endpoint were cached.
    CapabilitiesReceived {
        /// Remote endpoint identifier.
        seid: u8,
    },
    /// A stream configuration was established or updated.
    Configured {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// A stream was opened.
    Opened {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// A stream started.
    Started {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// A stream was suspended.
    Suspended {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// A stream was closed.
    Closed {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// A stream was aborted.
    Aborted {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// The media transport channel completed configuration.
    MediaConnected {
        /// Local channel identifier.
        cid: ChannelId,
        /// Peer receive MTU negotiated for the media transport channel.
        mtu: u16,
    },
    /// The media transport channel closed.
    MediaClosed {
        /// Local channel identifier.
        cid: ChannelId,
        /// Closure reason.
        reason: Status,
    },
    /// A complete media SDU was received.
    ///
    /// The session does not retain the payload; the application consumes it
    /// from the borrowed core L2CAP event (as `A2dpSink` does). `len` is the
    /// full SDU length.
    MediaData {
        /// Local channel identifier.
        cid: ChannelId,
        /// Payload length.
        len: u16,
    },
    /// The peer reported its audio delay.
    DelayReported {
        /// Reported delay in tenths of a millisecond.
        delay: u16,
    },
    /// The peer accepted a Delay Report sent by this sink.
    DelayReportAccepted {
        /// Accepted delay in tenths of a millisecond.
        delay: u16,
    },
    /// The link does not satisfy the configured security requirements.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// A signaling command was rejected by the peer.
    Rejected {
        /// Rejected signal.
        signal: SignalId,
        /// AVDTP error code.
        error: ProtocolError,
        /// First failing Service Category or ACP SEID reported by the peer,
        /// when the signal's Reject body carries one.
        detail: Option<RejectDetail>,
    },
    /// A signaling transaction timed out.
    Timeout {
        /// Signal that timed out.
        signal: SignalId,
    },
    /// A recoverable protocol error was observed.
    ProtocolError {
        /// Error detail.
        error: ProtocolError,
    },
    /// The ACL link was disconnected.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
}

/// A service-category-specific rejection returned by a capability validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CapabilityRejection {
    /// First failing service category, or `0` when none applies.
    pub category: u8,
    /// Error code returned to the initiator.
    pub error: ProtocolError,
}

impl CapabilityRejection {
    /// Creates a rejection for `category` with `error`.
    #[must_use]
    pub const fn new(category: u8, error: ProtocolError) -> Self {
        Self { category, error }
    }
}

/// Validates a requested configuration against a local endpoint.
///
/// The session calls this for inbound Set Configuration and Reconfigure
/// before it responds, and for outbound Reconfigure before it is sent. The
/// validator receives the local SEP's advertised capability bytes, the
/// requested capability list, and whether the request is a Reconfigure. It
/// returns a [`CapabilityRejection`] to send the matching Reject response.
pub type CapabilityValidator = fn(
    local_capabilities: &[u8],
    requested: &[u8],
    reconfigure: bool,
) -> Result<(), CapabilityRejection>;

/// A snapshot of the active stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamInfo<'a> {
    /// Local endpoint identifier.
    pub local_seid: u8,
    /// Remote endpoint identifier.
    pub remote_seid: u8,
    /// Current stream state.
    pub state: StreamState,
    /// Whether this side initiated the stream setup.
    pub initiator: bool,
    /// Media transport channel, once open.
    pub media_cid: Option<ChannelId>,
    /// Negotiated service capabilities.
    pub capabilities: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChannelRole {
    Signaling,
    Media,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingChannel {
    handle: ConnHandle,
    role: ChannelRole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingInbound {
    cid: ChannelId,
    role: ChannelRole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MediaState {
    None,
    Connecting,
    AwaitingInbound,
    Open,
}

#[derive(Clone, Copy)]
struct ActiveStream {
    local_seid: u8,
    remote_seid: u8,
    state: StreamState,
    initiator: bool,
    capabilities: Capabilities,
    media: MediaState,
    media_cid: Option<ChannelId>,
}

#[derive(Clone, Copy)]
enum TxContext {
    Discover,
    GetCapabilities {
        seid: u8,
    },
    GetAllCapabilities {
        seid: u8,
    },
    SetConfiguration {
        acp_seid: u8,
        int_seid: u8,
        capabilities: Capabilities,
    },
    GetConfiguration {
        seid: u8,
    },
    Reconfigure {
        seid: u8,
        capabilities: Capabilities,
    },
    Open {
        seid: u8,
    },
    Start {
        seid: u8,
    },
    Close {
        seid: u8,
        previous: StreamState,
    },
    Suspend {
        seid: u8,
    },
    Abort {
        seid: u8,
        previous: Option<StreamState>,
    },
    DelayReporting {
        delay: u16,
    },
}

#[derive(Clone, Copy)]
struct PendingTransaction {
    label: u8,
    signal: SignalId,
    deadline: Instant,
    context: TxContext,
}

#[derive(Clone, Copy)]
struct PendingSignal {
    label: u8,
    message_type: MessageType,
    signal: Option<SignalId>,
    /// Stream endpoint addressed by this message, when it carries one.
    seid: Option<u8>,
    body: [u8; MAX_SIGNAL_MESSAGE],
    body_len: usize,
    offset: usize,
    started: bool,
}

struct RxFragment {
    active: bool,
    transaction: u8,
    message_type: MessageType,
    signal: SignalId,
    /// Number of signal packets announced by the Start packet.
    packets: u8,
    /// Number of signal packets received so far.
    received: u8,
    data: Vec<u8, MAX_SIGNAL_MESSAGE>,
    deadline: Instant,
}

impl RxFragment {
    fn new() -> Self {
        Self {
            active: false,
            transaction: 0,
            message_type: MessageType::Command,
            signal: SignalId::Unknown(0),
            packets: 0,
            received: 0,
            data: Vec::new(),
            deadline: Instant::ZERO,
        }
    }

    fn reset(&mut self) {
        self.active = false;
        self.packets = 0;
        self.received = 0;
        self.data.clear();
    }
}

/// Returns the number of signal packets needed for a fragmented message.
fn fragmented_packet_count(body_len: usize, max: usize) -> Result<u8, Error> {
    let first = max.checked_sub(3).ok_or(Error::InvalidParameter)?;
    if body_len <= first {
        return Ok(1);
    }
    let per_packet = max - 1;
    let remaining = body_len - first;
    let packets = 1 + remaining.div_ceil(per_packet);
    u8::try_from(packets).map_err(|_| Error::InvalidParameter)
}

#[derive(Clone, Copy)]
struct ClosingChannel {
    handle: ConnHandle,
    cid: ChannelId,
}

#[derive(Clone, Copy)]
enum ActionMeta {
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
    Send {
        cid: ChannelId,
        offset: usize,
        len: usize,
    },
    Disconnect {
        cid: ChannelId,
    },
}

/// An AVDTP session for one ACL link.
///
/// # Channel association
///
/// AVDTP signaling and media transport share PSM `0x0019`. The first inbound
/// channel request on the link is accepted as the signaling channel; a later
/// request while a stream is Open is accepted as its media transport channel.
/// Outbound channels are associated with the role recorded when the
/// corresponding [`L2capAction::Connect`] was emitted. A channel that opens
/// without an expected role is disconnected, and the first SDU on a media
/// channel must carry RTP version 2. This rejects a signaling packet delivered
/// on the wrong channel while keeping the AVDTP layer codec-agnostic.
///
/// Only one outbound signaling transaction is outstanding at a time. Inbound
/// commands are answered independently.
pub struct Session {
    config: SessionConfig,
    now: Instant,
    handle: Option<ConnHandle>,
    local_seps: Vec<LocalSep, MAX_LOCAL_SEPS>,
    remote_seps: Vec<RemoteSep, MAX_REMOTE_SEPS>,
    signaling: Option<ChannelId>,
    signaling_connecting: bool,
    /// An open signaling channel that waits for the one the other side asked for
    /// at the same moment. See [`Session::handle_signaling_opened`].
    held_signaling: Option<ChannelId>,
    media: Option<ChannelId>,
    media_peer_mtu: Option<u16>,
    stream: Option<ActiveStream>,
    pending_outbound: Deque<PendingChannel, MAX_PENDING_CHANNELS>,
    pending_inbound: Vec<PendingInbound, MAX_PENDING_CHANNELS>,
    /// Channels this session asked core to disconnect. A new connection may
    /// start before they are gone, and their end is no failure of its channels.
    closing: Vec<ClosingChannel, MAX_CLOSING>,
    /// Outbound connect requests already polled to core and later discarded.
    /// Their late open or close events are absorbed instead of attaching to or
    /// failing a subsequent outbound connect on the same link.
    abandoned_outbound: Vec<ConnHandle, MAX_CLOSING>,
    pending_transaction: Option<PendingTransaction>,
    rx_fragment: RxFragment,
    tx_queue: Deque<PendingSignal, MAX_PENDING_SIGNALS>,
    tx_in_flight: bool,
    actions: Deque<ActionMeta, MAX_ACTIONS>,
    action_data: [u8; ACTION_DATA_LEN],
    action_data_len: usize,
    pending_sends: usize,
    events: Deque<Event, MAX_EVENTS>,
    security: SecurityState,
    /// The ACL link `security` belongs to. It is kept separately from `handle`
    /// because the security state can arrive before the session binds a channel.
    security_handle: Option<ConnHandle>,
    counters: Counters,
    next_label: u8,
    last_delay: u16,
    media_validated: bool,
    capability_validator: Option<CapabilityValidator>,
}

mod actions;
mod api;
mod ingress;
mod signaling;
mod stream;
mod tx;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::avdtp::signal::category;
    use bt_classic_core::L2capModeMask;

    const AUDIO_CAPS: &[u8] = &[category::MEDIA_TRANSPORT, 0];

    #[test]
    fn psm_policy_follows_the_session_configuration() {
        let config = SessionConfig {
            signaling_mtu: 400,
            media_mtu: 672,
            media_mode: L2capMode::EnhancedRetransmission,
            media_flush_timeout: Some(100),
            media_ertm: ErtmParams::new(),
            ..SessionConfig::default()
        };
        let policy = config.psm_policy();
        assert_eq!(policy.mtu, 672);
        assert_eq!(policy.mode, L2capMode::EnhancedRetransmission);
        assert_eq!(policy.accept_modes, L2capModeMask::ALL);
        assert_eq!(policy.flush_timeout, Some(100));
        assert_eq!(policy.segmented, SegmentedParams::new());
        assert_eq!(policy.ertm, ErtmParams::new());
    }

    #[test]
    fn default_media_transport_is_basic_without_optional_options() {
        let session = Session::new(SessionConfig::default()).unwrap();
        let params = session.media_params();
        assert_eq!(params.mode, L2capMode::Basic);
        assert_eq!(params.flush_timeout, None);
    }

    #[test]
    fn invalid_config_is_rejected() {
        let config = SessionConfig {
            max_signal_packet: 3,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(config), Err(Error::InvalidParameter)));
        let config = SessionConfig {
            response_timeout: Duration::ZERO,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(config), Err(Error::InvalidParameter)));
        let config = SessionConfig {
            signaling_mtu: (MAX_SIGNAL_MESSAGE + 1) as u16,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(config), Err(Error::InvalidParameter)));
        let config = SessionConfig {
            signaling_mtu: MIN_L2CAP_MTU - 1,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(config), Err(Error::InvalidParameter)));
        let config = SessionConfig {
            media_mtu: MIN_L2CAP_MTU - 1,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(config), Err(Error::InvalidParameter)));
        let config = SessionConfig {
            signaling_mtu: MIN_L2CAP_MTU,
            media_mtu: MIN_L2CAP_MTU,
            ..SessionConfig::default()
        };
        assert!(Session::new(config).is_ok());
    }

    #[test]
    fn audio_seids_are_allocated_lowest_first() {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        assert_eq!(
            session.add_audio_sep(SepType::Source, AUDIO_CAPS).unwrap(),
            1
        );
        assert_eq!(session.add_audio_sep(SepType::Sink, AUDIO_CAPS).unwrap(), 2);
        session
            .add_local_sep(4, SepType::Source, MediaType::Audio, AUDIO_CAPS)
            .unwrap();
        assert_eq!(session.allocate_seid(), Some(3));
    }

    #[test]
    fn fragment_count_matches_the_emitted_packets() {
        assert_eq!(fragmented_packet_count(5, 8), Ok(1));
        assert_eq!(fragmented_packet_count(10, 8), Ok(2));
        assert_eq!(fragmented_packet_count(13, 8), Ok(3));
        assert_eq!(fragmented_packet_count(20, 8), Ok(4));
    }

    #[test]
    fn session_state_is_bounded() {
        // Capability lists and signaling messages are sized for one full
        // default L2CAP MTU (672 bytes); the static session stays bounded.
        let size = core::mem::size_of::<Session>();
        assert!(size <= 16384, "Session is {size} bytes");
    }

    #[test]
    fn an_inbound_signaling_channel_reports_the_peer_as_initiator() {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelRequest {
                    handle,
                    cid,
                    psm: AVDTP_PSM,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Accept { .. })
        ));

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: bt_classic_core::ChannelDirection::Inbound,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_event(),
            Some(Event::SignalingConnected { .. })
        ));

        // The peer opened the channel, so a racing local connect must not
        // claim the initiator role or queue a second channel.
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(false));
        assert!(session.poll_action().is_none());
    }

    #[test]
    fn a_refused_peer_leaves_the_session_to_the_next_one() {
        use bt_classic_core::EncryptionEnabled;

        let mut session = Session::new(SessionConfig {
            security: SecurityRequirements::encrypted(),
            ..SessionConfig::default()
        })
        .unwrap();
        let handle = ConnHandle::new(1).unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::EncryptionChanged {
                    handle,
                    status: Status::SUCCESS,
                    encryption: EncryptionEnabled::OnAesCcm,
                    key_size: Some(16),
                    security: SecurityState {
                        encryption: EncryptionEnabled::OnAesCcm,
                        key_size: 16,
                        ..SecurityState::NONE
                    },
                },
            )
            .unwrap();

        for (handle, raw) in [(ConnHandle::new(2).unwrap(), 0x40), (handle, 0x41)] {
            session
                .handle_core_event(
                    Instant::ZERO,
                    &CoreEvent::L2capChannelRequest {
                        handle,
                        cid: ChannelId::new(raw).unwrap(),
                        psm: AVDTP_PSM,
                    },
                )
                .unwrap();
        }
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Reject {
                result: ConnectionResult::SecurityBlock,
                ..
            })
        ));
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Accept { cid, .. }) if cid.raw() == 0x41
        ));
    }

    #[test]
    fn a_peer_that_refuses_signaling_leaves_the_session_to_the_next_one() {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        let busy = ConnHandle::new(1).unwrap();
        assert_eq!(session.connect_signaling(Instant::ZERO, busy), Ok(true));
        while session.poll_action().is_some() {}
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelClosed {
                    handle: busy,
                    cid: ChannelId::new(0x40).unwrap(),
                    psm: AVDTP_PSM,
                    direction: bt_classic_core::ChannelDirection::Outbound,
                    reason: Status::MEMORY_CAPACITY_EXCEEDED,
                },
            )
            .unwrap();

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelRequest {
                    handle: ConnHandle::new(2).unwrap(),
                    cid: ChannelId::new(0x41).unwrap(),
                    psm: AVDTP_PSM,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Accept { .. })
        ));
    }

    #[test]
    fn security_state_is_filtered_by_handle_and_reset() {
        use bt_classic_core::EncryptionEnabled;

        let config = SessionConfig {
            security: SecurityRequirements::encrypted(),
            ..SessionConfig::default()
        };
        let mut session = Session::new(config).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        let other = ConnHandle::new(2).unwrap();
        let encrypted = SecurityState {
            authenticated: true,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: 16,
            ..SecurityState::NONE
        };

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::EncryptionChanged {
                    handle: other,
                    status: Status::SUCCESS,
                    encryption: EncryptionEnabled::OnAesCcm,
                    key_size: Some(16),
                    security: encrypted,
                },
            )
            .unwrap();
        assert_eq!(
            session.connect_signaling(Instant::ZERO, handle),
            Err(Error::InsufficientSecurity)
        );

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::EncryptionChanged {
                    handle,
                    status: Status::SUCCESS,
                    encryption: EncryptionEnabled::OnAesCcm,
                    key_size: Some(16),
                    security: encrypted,
                },
            )
            .unwrap();
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));

        session.disconnect().unwrap();
        while session.poll_action().is_some() {}
        assert_eq!(
            session.connect_signaling(Instant::ZERO, handle),
            Err(Error::InsufficientSecurity)
        );
    }

    #[test]
    fn a_signaling_channel_given_up_before_it_opens_leaves_room_for_the_next() {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        for raw in [0x40, 0x41] {
            let cid = ChannelId::new(raw).unwrap();
            session
                .handle_core_event(
                    Instant::ZERO,
                    &CoreEvent::L2capChannelRequest {
                        handle,
                        cid,
                        psm: AVDTP_PSM,
                    },
                )
                .unwrap();
            assert!(matches!(
                session.poll_action(),
                Some(L2capAction::Accept { cid: accepted, .. }) if accepted == cid
            ));
            session
                .handle_core_event(
                    Instant::ZERO,
                    &CoreEvent::L2capChannelClosed {
                        handle,
                        cid,
                        psm: AVDTP_PSM,
                        direction: bt_classic_core::ChannelDirection::Inbound,
                        reason: Status::SUCCESS,
                    },
                )
                .unwrap();
            assert!(matches!(
                session.poll_event(),
                Some(Event::SignalingClosed { handle: closed, .. }) if closed == handle
            ));
        }
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
    }

    /// Both sides ask for the signaling channel at the same moment. Whatever
    /// becomes of the two requests, and in whatever order, one open channel is
    /// used and a second one is closed.
    #[test]
    fn crossed_signaling_requests_leave_one_channel() {
        use bt_classic_core::ChannelDirection::{Inbound, Outbound};

        let handle = ConnHandle::new(1).unwrap();
        let own = ChannelId::new(0x40).unwrap();
        let peers = ChannelId::new(0x41).unwrap();
        for case in 0..16 {
            let [source, own_first, own_opens, peers_opens] =
                [1, 2, 4, 8].map(|bit| case & bit != 0);
            let mut session = Session::new(SessionConfig::default()).unwrap();
            let tsep = if source {
                SepType::Source
            } else {
                SepType::Sink
            };
            session.add_audio_sep(tsep, AUDIO_CAPS).unwrap();
            assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
            let request = CoreEvent::L2capChannelRequest {
                handle,
                cid: peers,
                psm: AVDTP_PSM,
            };
            session.handle_core_event(Instant::ZERO, &request).unwrap();

            let mut outcomes = [(own, Outbound, own_opens), (peers, Inbound, peers_opens)];
            if !own_first {
                outcomes.reverse();
            }
            for (cid, direction, opens) in outcomes {
                let psm = AVDTP_PSM;
                let outcome = if opens {
                    CoreEvent::L2capChannelOpened {
                        handle,
                        cid,
                        psm,
                        mtu: 672,
                        direction,
                    }
                } else {
                    CoreEvent::L2capChannelClosed {
                        handle,
                        cid,
                        psm,
                        direction,
                        reason: Status::REJECTED_DUE_TO_LIMITED_RESOURCES,
                    }
                };
                session.handle_core_event(Instant::ZERO, &outcome).unwrap();
            }

            // Both ends close the same one: the source's channel stays.
            let (used, extra) = match (own_opens, peers_opens) {
                (true, true) if source => (Some(own), Some(peers)),
                (true, true) => (Some(peers), Some(own)),
                (true, false) => (Some(own), None),
                (false, true) => (Some(peers), None),
                (false, false) => (None, None),
            };
            assert_eq!(session.signaling_cid(), used, "case {case}");
            let event = session.poll_event();
            match (used, event) {
                (Some(cid), Some(Event::SignalingConnected { outbound, .. })) => {
                    assert_eq!(outbound, cid == own, "case {case}");
                }
                (None, Some(Event::SignalingClosed { .. })) => {}
                _ => panic!("case {case}: {event:?}"),
            }
            assert_eq!(session.poll_event(), None, "case {case}");
            let mut closed = None;
            while let Some(action) = session.poll_action() {
                match action {
                    L2capAction::Disconnect { cid } => assert_eq!(closed.replace(cid), None),
                    L2capAction::Reject { .. } => panic!("case {case}: {action:?}"),
                    _ => {}
                }
            }
            assert_eq!(closed, extra, "case {case}");
            if used.is_none() {
                assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
            }
        }
    }

    /// The peer uses its channel although our request is still unanswered.
    #[test]
    fn a_command_on_the_second_signaling_channel_settles_the_choice() {
        let handle = ConnHandle::new(1).unwrap();
        let [own, peers] = [0x40, 0x41].map(|raw| ChannelId::new(raw).unwrap());
        let psm = AVDTP_PSM;
        let mut session = Session::new(SessionConfig::default()).unwrap();
        session.add_audio_sep(SepType::Source, AUDIO_CAPS).unwrap();
        session.connect_signaling(Instant::ZERO, handle).unwrap();
        let opened = |cid, direction| CoreEvent::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu: 672,
            direction,
        };
        for event in [
            CoreEvent::L2capChannelRequest {
                handle,
                cid: peers,
                psm,
            },
            opened(peers, bt_classic_core::ChannelDirection::Inbound),
        ] {
            session.handle_core_event(Instant::ZERO, &event).unwrap();
        }
        assert_eq!(session.signaling_cid(), None);
        while session.poll_action().is_some() {}

        // AVDTP_DISCOVER command, transaction label 1.
        let command = CoreEvent::L2capData {
            handle,
            cid: peers,
            data: &[0x10, 0x01],
        };
        session.handle_core_event(Instant::ZERO, &command).unwrap();
        assert_eq!(session.signaling_cid(), Some(peers));
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Send { cid, .. }) if cid == peers
        ));

        let late = opened(own, bt_classic_core::ChannelDirection::Outbound);
        session.handle_core_event(Instant::ZERO, &late).unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Disconnect { cid }) if cid == own
        ));
        assert_eq!(session.signaling_cid(), Some(peers));
    }

    #[test]
    fn signaling_close_clears_pending_channels_and_detaches_the_link() {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelRequest {
                    handle,
                    cid,
                    psm: AVDTP_PSM,
                },
            )
            .unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: bt_classic_core::ChannelDirection::Inbound,
                },
            )
            .unwrap();
        while session.poll_action().is_some() {}
        while session.poll_event().is_some() {}
        let _ = session.pending_outbound.push_back(PendingChannel {
            handle,
            role: ChannelRole::Media,
        });
        let _ = session.pending_inbound.push(PendingInbound {
            cid: ChannelId::new(0x41).unwrap(),
            role: ChannelRole::Media,
        });

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelClosed {
                    handle,
                    cid,
                    psm: AVDTP_PSM,
                    direction: bt_classic_core::ChannelDirection::Inbound,
                    reason: Status::SUCCESS,
                },
            )
            .unwrap();
        assert!(session.signaling_cid().is_none());
        assert!(session.pending_outbound.is_empty());
        assert!(session.pending_inbound.is_empty());
        assert!(session.handle.is_none());
        assert!(matches!(
            session.poll_event(),
            Some(Event::SignalingClosed { handle: closed, .. }) if closed == handle
        ));
    }

    fn connected_session() -> (Session, ConnHandle, ChannelId) {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: bt_classic_core::ChannelDirection::Outbound,
                },
            )
            .unwrap();
        (session, handle, cid)
    }

    #[test]
    fn a_second_disconnect_still_closes_the_channel() {
        let (mut session, _, cid) = connected_session();
        session.disconnect().unwrap();
        session.disconnect().unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Disconnect { cid: closed }) if closed == cid
        ));
        assert!(session.poll_action().is_none());
    }

    #[test]
    fn the_end_of_an_old_channel_does_not_fail_a_new_connection() {
        let (mut session, handle, cid) = connected_session();
        let closed = CoreEvent::L2capChannelClosed {
            handle,
            cid,
            psm: AVDTP_PSM,
            direction: bt_classic_core::ChannelDirection::Outbound,
            reason: Status::SUCCESS,
        };
        session.disconnect().unwrap();
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
        while session.poll_event().is_some() {}

        session.handle_core_event(Instant::ZERO, &closed).unwrap();
        assert!(session.poll_event().is_none());

        // The core may give out the channel ID again.
        session.handle_core_event(Instant::ZERO, &closed).unwrap();
        assert!(matches!(
            session.poll_event(),
            Some(Event::SignalingClosed { .. })
        ));
    }

    #[test]
    fn stale_inbound_channel_after_disconnect_does_not_steal_outbound_connect() {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        let old_inbound = ChannelId::new(0x40).unwrap();
        let new_outbound = ChannelId::new(0x41).unwrap();

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelRequest {
                    handle,
                    cid: old_inbound,
                    psm: AVDTP_PSM,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Accept { cid, .. }) if cid == old_inbound
        ));

        session.disconnect().unwrap();
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Connect { .. })
        ));

        // The old accepted inbound channel finishes configuring: it must be
        // disconnected rather than stealing the pending outbound connect.
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid: old_inbound,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Inbound,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Disconnect { cid }) if cid == old_inbound
        ));
        assert!(session.poll_event().is_none());

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid: new_outbound,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        assert_eq!(session.signaling_cid(), Some(new_outbound));
        assert!(matches!(
            session.poll_event(),
            Some(Event::SignalingConnected { .. })
        ));
    }

    #[test]
    fn signaling_close_media_teardown_does_not_fail_immediate_reconnect() {
        let (mut session, handle, sig1) = connected_session();
        while session.poll_action().is_some() {}
        while session.poll_event().is_some() {}
        let media1 = ChannelId::new(0x41).unwrap();
        session.media = Some(media1);

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelClosed {
                    handle,
                    cid: sig1,
                    psm: AVDTP_PSM,
                    direction: ChannelDirection::Outbound,
                    reason: Status::SUCCESS,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Disconnect { cid }) if cid == media1
        ));
        assert!(matches!(
            session.poll_event(),
            Some(Event::SignalingClosed { .. })
        ));

        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
        while session.poll_action().is_some() {}

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelClosed {
                    handle,
                    cid: media1,
                    psm: AVDTP_PSM,
                    direction: ChannelDirection::Outbound,
                    reason: Status::SUCCESS,
                },
            )
            .unwrap();
        assert!(session.poll_event().is_none());
    }

    #[test]
    fn rapid_disconnects_and_abandoned_outbound_do_not_fail_latest_connect() {
        let (mut session, handle, sig1) = connected_session();
        let media1 = ChannelId::new(0x41).unwrap();
        let sig2 = ChannelId::new(0x42).unwrap();
        let sig3 = ChannelId::new(0x43).unwrap();
        let sig4 = ChannelId::new(0x44).unwrap();
        session.media = Some(media1);

        session.disconnect().unwrap();
        while session.poll_action().is_some() {}
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
        while session.poll_action().is_some() {}
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid: sig2,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        while session.poll_event().is_some() {}

        // Second disconnect before sig1/media1 finish closing, followed by an
        // in-flight outbound connect that is also abandoned via disconnect().
        session.disconnect().unwrap();
        while session.poll_action().is_some() {}
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Connect { .. })
        ));
        session.disconnect().unwrap();
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Connect { .. })
        ));

        for cid in [sig1, media1, sig2, sig3] {
            session
                .handle_core_event(
                    Instant::ZERO,
                    &CoreEvent::L2capChannelClosed {
                        handle,
                        cid,
                        psm: AVDTP_PSM,
                        direction: ChannelDirection::Outbound,
                        reason: Status::SUCCESS,
                    },
                )
                .unwrap();
            assert!(session.poll_event().is_none());
        }

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid: sig4,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        assert_eq!(session.signaling_cid(), Some(sig4));
    }

    #[test]
    fn unrelated_acl_disconnect_after_disconnect_preserves_closing_channels() {
        let (mut session, h1, sig1) = connected_session();
        while session.poll_action().is_some() {}
        while session.poll_event().is_some() {}
        let h2 = ConnHandle::new(2).unwrap();
        session.disconnect().unwrap();

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::Disconnected {
                    handle: h2,
                    addr: bt_core::BdAddr::NULL,
                    reason: Status::SUCCESS,
                },
            )
            .unwrap();
        assert!(session.poll_event().is_none());
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Disconnect { cid }) if cid == sig1
        ));

        assert_eq!(session.connect_signaling(Instant::ZERO, h1), Ok(true));
        while session.poll_action().is_some() {}
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelClosed {
                    handle: h1,
                    cid: sig1,
                    psm: AVDTP_PSM,
                    direction: ChannelDirection::Outbound,
                    reason: Status::SUCCESS,
                },
            )
            .unwrap();
        assert!(session.poll_event().is_none());
    }

    #[test]
    fn failed_security_on_connect_signaling_does_not_bind_another_peer_out() {
        use bt_classic_core::EncryptionEnabled;
        let mut session = Session::new(SessionConfig {
            security: SecurityRequirements::encrypted(),
            ..SessionConfig::default()
        })
        .unwrap();
        let h1 = ConnHandle::new(1).unwrap();
        let h2 = ConnHandle::new(2).unwrap();
        let cid = ChannelId::new(0x40).unwrap();

        assert_eq!(
            session.connect_signaling(Instant::ZERO, h1),
            Err(Error::InsufficientSecurity)
        );
        assert!(session.handle().is_none());

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::EncryptionChanged {
                    handle: h2,
                    status: Status::SUCCESS,
                    encryption: EncryptionEnabled::OnAesCcm,
                    key_size: Some(16),
                    security: SecurityState {
                        authenticated: true,
                        encryption: EncryptionEnabled::OnAesCcm,
                        key_size: 16,
                        ..SecurityState::NONE
                    },
                },
            )
            .unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelRequest {
                    handle: h2,
                    cid,
                    psm: AVDTP_PSM,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Accept { cid: accepted, .. }) if accepted == cid
        ));
    }

    #[test]
    fn losing_inbound_signaling_on_crossed_connect_does_not_steal_media_role() {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        let local_seid = session.add_audio_sep(SepType::Source, AUDIO_CAPS).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        let own_sig = ChannelId::new(0x40).unwrap();
        let peer_sig = ChannelId::new(0x41).unwrap();
        let media = ChannelId::new(0x42).unwrap();

        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelRequest {
                    handle,
                    cid: peer_sig,
                    psm: AVDTP_PSM,
                },
            )
            .unwrap();
        while session.poll_action().is_some() {}

        // Source's own outbound signaling wins; peer's inbound 0x41 is still configuring.
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid: own_sig,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        assert_eq!(
            session.poll_event(),
            Some(Event::SignalingConnected {
                handle,
                outbound: true
            })
        );

        // Source starts opening its outbound media channel.
        session.stream = Some(ActiveStream {
            local_seid,
            remote_seid: 2,
            initiator: true,
            state: StreamState::Open,
            capabilities: Capabilities::new_configuration(AUDIO_CAPS).unwrap(),
            media: MediaState::None,
            media_cid: None,
        });
        session.open_media_outbound().unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Connect { .. })
        ));

        // The losing inbound signaling channel opens: it must be disconnected,
        // not mistaken for the pending outbound media channel.
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid: peer_sig,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Inbound,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Disconnect { cid }) if cid == peer_sig
        ));
        assert!(session.media_cid().is_none());

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid: media,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        assert_eq!(session.media_cid(), Some(media));
    }

    #[test]
    fn losing_outbound_signaling_on_sink_crossed_connect_does_not_fail_next_outbound() {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        let _local_seid = session.add_audio_sep(SepType::Sink, AUDIO_CAPS).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        let own_sig = ChannelId::new(0x40).unwrap();
        let peer_sig = ChannelId::new(0x41).unwrap();
        let next_sig = ChannelId::new(0x42).unwrap();

        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelRequest {
                    handle,
                    cid: peer_sig,
                    psm: AVDTP_PSM,
                },
            )
            .unwrap();
        while session.poll_action().is_some() {}

        // Sink's outbound opens first (held), then Source's inbound opens and wins.
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid: own_sig,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid: peer_sig,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Inbound,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Disconnect { cid }) if cid == own_sig
        ));
        assert_eq!(
            session.poll_event(),
            Some(Event::SignalingConnected {
                handle,
                outbound: false
            })
        );

        // App disconnects and starts a fresh outbound connect before own_sig finishes closing.
        session.disconnect().unwrap();
        while session.poll_action().is_some() {}
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));
        while session.poll_action().is_some() {}

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelClosed {
                    handle,
                    cid: own_sig,
                    psm: AVDTP_PSM,
                    direction: ChannelDirection::Outbound,
                    reason: Status::SUCCESS,
                },
            )
            .unwrap();
        assert!(session.poll_event().is_none());

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid: next_sig,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        assert_eq!(session.signaling_cid(), Some(next_sig));
    }
}
