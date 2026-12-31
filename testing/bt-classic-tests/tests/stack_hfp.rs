//! Two-stack HFP tests: SLC establishment, indicators, call lifecycle, codec
//! negotiation, SCO/eSCO audio, mSBC, security gating, and teardown.

mod support;

use bt_classic_core::{
    Attribute, CodingFormat, EncryptionEnabled, EscoParams, Event, HostConfig, L2capAction,
    Listening, PacketStatusFlag, PendingActions, PsmPolicy, RetransmissionEffort, ScoLinkType,
    ScoParams, SdpConfig, SecurityRequirements, SecurityState, ServiceRecord, ServiceSet, Value,
    VoiceSetting, drive, sdp_services_from_records,
};
use bt_classic_hfp::ServerChannel;
use bt_classic_hfp::{
    AudioCodec, CallState, DefaultHfpHandsFree, HfpAction, HfpAudioGateway, HfpConfig, HfpEvent,
    HfpFacade, HfpHandsFree, Indicators, PhoneNumber, hfp_hands_free_record,
    sdp::SUPPORTED_FEATURES,
};
use bt_classic_rfcomm::{
    frame,
    sdp::{l2cap_protocol, rfcomm_protocol, server_channel_from_record},
};
use bt_classic_tests::support::{
    hfp as shared_hfp, pcm as shared_pcm,
    pending::{PendingL2cap, PendingSco},
    record::{CoreRecord, drain_core},
};
use bt_core::{ConnHandle, Duration, Instant, Role, Status, hci::codes::op, well_known};
use support::fake_controller::FakeController;
use support::stack::{PEER_A, PEER_B, Pair, initialized_with, service_sco_commands};

const RFCOMM_PSM: u16 = 0x0003;
const SERVER_CHANNEL: u8 = 3;
/// The Hands-Free unit's own RFCOMM server channel, used when the Audio
/// Gateway initiates the SLC.
const HF_SERVER_CHANNEL: u8 = 7;

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}
const CVSD_HF_FEATURES: u16 = 0x0077;
const CVSD_AG_FEATURES: u16 = 0x01eb;
const WIDEBAND_AG_FEATURES: u16 = 0x0beb;
const WIDEBAND_HF_FEATURES: u16 = 0x02f7;

static AG_RECORDS: [ServiceRecord; 1] = [bt_classic_hfp::hfp_audio_gateway_record!(
    SERVER_CHANNEL,
    CVSD_AG_FEATURES,
    0x0105
)];
static AG_DATABASE: ServiceSet = sdp_services_from_records![AG_RECORDS[0]];
static WIDEBAND_AG_RECORDS: [ServiceRecord; 1] = [bt_classic_hfp::hfp_audio_gateway_record!(
    SERVER_CHANNEL,
    WIDEBAND_AG_FEATURES,
    0x0106
)];
static WIDEBAND_AG_DATABASE: ServiceSet = sdp_services_from_records![WIDEBAND_AG_RECORDS[0]];
static HFP_096_AG_RECORDS: [ServiceRecord; 1] = [bt_classic_hfp::hfp_audio_gateway_record!(
    SERVER_CHANNEL,
    CVSD_AG_FEATURES,
    0x0096
)];
static HFP_096_AG_DATABASE: ServiceSet = sdp_services_from_records![HFP_096_AG_RECORDS[0]];
static HF_RECORDS: [ServiceRecord; 1] = [hfp_hands_free_record!(
    HF_SERVER_CHANNEL,
    CVSD_HF_FEATURES,
    0x0105
)];
static HF_DATABASE: ServiceSet = sdp_services_from_records![HF_RECORDS[0]];

// Bumble's Audio Gateway record puts the Audio Gateway service UUID in
// `BluetoothProfileDescriptorList`, so a lookup of the Hands-Free profile UUID
// finds no version. The record is otherwise valid and must still drive the
// feature exchange.
const BUMBLE_AG_HANDLE: u32 = bt_classic_hfp::sdp::AUDIO_GATEWAY_HANDLE;
static BUMBLE_AG_L2CAP: [Value<'static>; 2] = l2cap_protocol();
static BUMBLE_AG_RFCOMM: [Value<'static>; 2] =
    rfcomm_protocol(ServerChannel::new(SERVER_CHANNEL).unwrap());
static BUMBLE_AG_PROTOCOLS: [Value<'static>; 2] = [
    Value::Sequence(&BUMBLE_AG_L2CAP),
    Value::Sequence(&BUMBLE_AG_RFCOMM),
];
static BUMBLE_AG_CLASSES: [Value<'static>; 1] = [Value::Uuid(well_known::HANDS_FREE_AUDIO_GATEWAY)];
static BUMBLE_AG_PROFILE: [Value<'static>; 2] = [
    Value::Uuid(well_known::HANDS_FREE_AUDIO_GATEWAY),
    Value::Uint16(0x0108),
];
static BUMBLE_AG_PROFILES: [Value<'static>; 1] = [Value::Sequence(&BUMBLE_AG_PROFILE)];
static BUMBLE_AG_ATTRIBUTES: [Attribute; 5] = [
    Attribute {
        id: bt_classic_core::sdp::SERVICE_RECORD_HANDLE,
        value: Value::Uint(BUMBLE_AG_HANDLE as u64),
    },
    Attribute {
        id: bt_classic_core::sdp::SERVICE_CLASS_ID_LIST,
        value: Value::Sequence(&BUMBLE_AG_CLASSES),
    },
    Attribute {
        id: bt_classic_core::sdp::PROTOCOL_DESCRIPTOR_LIST,
        value: Value::Sequence(&BUMBLE_AG_PROTOCOLS),
    },
    Attribute {
        id: bt_classic_core::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
        value: Value::Sequence(&BUMBLE_AG_PROFILES),
    },
    Attribute {
        id: SUPPORTED_FEATURES,
        value: Value::Uint16(CVSD_AG_FEATURES),
    },
];
static BUMBLE_AG_RECORD: ServiceRecord =
    ServiceRecord::new(BUMBLE_AG_HANDLE, &BUMBLE_AG_ATTRIBUTES);
static BUMBLE_AG_RECORDS: [ServiceRecord; 1] = [BUMBLE_AG_RECORD];
static BUMBLE_AG_DATABASE: ServiceSet = sdp_services_from_records![BUMBLE_AG_RECORDS[0]];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AtOrigin {
    AudioGateway,
    HandsFree,
}

struct Harness {
    pair: Pair,
    agent: HfpAudioGateway<'static>,
    hands_free: HfpHandsFree<'static>,
    agent_events: Vec<HfpEvent>,
    hands_free_events: Vec<HfpEvent>,
    pending_a: PendingL2cap,
    pending_b: PendingL2cap,
    sco_a: PendingSco,
    sco_b: PendingSco,
    at_trace: Vec<(AtOrigin, Vec<u8>)>,
    sco_handle: ConnHandle,
    hands_free_audio: bool,
    /// Drop Hands-Free commands containing this pattern before the Audio
    /// Gateway facade sees them, emulating a gateway that never answers.
    suppress_agent_input: Option<Vec<u8>>,
}

impl Harness {
    fn new() -> Self {
        Self::with_configs(
            HfpConfig::audio_gateway(channel(SERVER_CHANNEL)),
            HfpConfig::hands_free(),
            AG_DATABASE,
        )
    }

    fn wideband() -> Self {
        Self::with_configs(
            HfpConfig::audio_gateway(channel(SERVER_CHANNEL)).with_wideband(true),
            HfpConfig::hands_free().with_wideband(true),
            WIDEBAND_AG_DATABASE,
        )
    }

    /// An Audio Gateway that advertises HFP 0.96 in SDP.
    fn with_old_gateway() -> Self {
        Self::with_configs(
            HfpConfig::audio_gateway(channel(SERVER_CHANNEL)),
            HfpConfig::hands_free(),
            HFP_096_AG_DATABASE,
        )
    }

    fn with_configs(
        agent_config: HfpConfig,
        hands_free_config: HfpConfig,
        database: ServiceSet,
    ) -> Self {
        let mut agent_stack = HostConfig::default();
        agent_stack.sdp.services = database;

        let mut pair = Pair::with_configs(1024, agent_stack, HostConfig::default());
        pair.a
            .register_psm(
                bt_classic_core::Psm::new(RFCOMM_PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .unwrap();
        pair.b
            .register_psm(
                bt_classic_core::Psm::new(RFCOMM_PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .unwrap();

        let handle = pair.handle;
        let now = pair.now;
        let mut agent = HfpAudioGateway::new(agent_config, shared_pcm::pcm_i16()).unwrap();
        let mut hands_free = HfpHandsFree::new(hands_free_config, shared_pcm::pcm_i16()).unwrap();

        agent
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: PEER_A,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        hands_free
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: PEER_B,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        agent.listen(now).unwrap();
        hands_free.connect(now, PEER_B).unwrap();

        Self::assemble(pair, agent, hands_free)
    }

    /// An Audio Gateway that initiates the SLC to a listening Hands-Free unit.
    fn ag_initiated() -> Self {
        let mut agent_stack = HostConfig::default();
        agent_stack.sdp.services = AG_DATABASE;
        let mut hands_free_stack = HostConfig::default();
        hands_free_stack.sdp.services = HF_DATABASE;

        let mut pair = Pair::with_configs(1024, agent_stack, hands_free_stack);
        pair.a
            .register_psm(
                bt_classic_core::Psm::new(RFCOMM_PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .unwrap();
        pair.b
            .register_psm(
                bt_classic_core::Psm::new(RFCOMM_PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .unwrap();

        let handle = pair.handle;
        let now = pair.now;
        let mut agent = HfpAudioGateway::new(
            HfpConfig::audio_gateway(channel(SERVER_CHANNEL)),
            shared_pcm::pcm_i16(),
        )
        .unwrap();
        let mut hands_free = HfpHandsFree::new(
            HfpConfig {
                server_channel: channel(HF_SERVER_CHANNEL),
                ..HfpConfig::hands_free()
            },
            shared_pcm::pcm_i16(),
        )
        .unwrap();

        agent
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: PEER_A,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        hands_free
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: PEER_B,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        agent.listen(now).unwrap();
        hands_free.listen(now).unwrap();
        agent.connect(now, PEER_A).unwrap();

        Self::assemble(pair, agent, hands_free)
    }

    fn assemble(
        pair: Pair,
        agent: HfpAudioGateway<'static>,
        hands_free: HfpHandsFree<'static>,
    ) -> Self {
        let mut harness = Self {
            pair,
            agent,
            hands_free,
            agent_events: Vec::new(),
            hands_free_events: Vec::new(),
            pending_a: PendingL2cap::default(),
            pending_b: PendingL2cap::default(),
            sco_a: PendingSco::new(true),
            sco_b: PendingSco::new(true),
            at_trace: Vec::new(),
            sco_handle: ConnHandle::new(2).unwrap(),
            hands_free_audio: false,
            suppress_agent_input: None,
        };
        harness.drain_initial_events();
        harness
    }

    fn drain_initial_events(&mut self) {
        while self.agent.poll_event().is_some() {}
        while self.hands_free.poll_event().is_some() {}
    }

    fn forward(&mut self) {
        let now = self.pair.now;
        for event in drain_core(&mut self.pair.a) {
            if let CoreRecord::Data { data, .. } = &event {
                // Data delivered to the Audio Gateway was sent by the Hands-Free
                // unit.
                self.record_at(AtOrigin::HandsFree, data);
                if self
                    .suppress_agent_input
                    .as_ref()
                    .is_some_and(|pattern| data.windows(pattern.len()).any(|w| w == pattern))
                {
                    continue;
                }
            }
            if let Some(input) = shared_hfp::input(&event)
                && self.agent.handle_core_event(now, &input).is_err()
            {
                // Errors are reported through the event queue.
            }
        }
        for event in drain_core(&mut self.pair.b) {
            if let CoreRecord::Data { data, .. } = &event {
                // Data delivered to the Hands-Free unit was sent by the Audio
                // Gateway.
                self.record_at(AtOrigin::AudioGateway, data);
            }
            if let Some(input) = shared_hfp::input(&event)
                && self.hands_free.handle_core_event(now, &input).is_err()
            {}
        }

        // The simulated link does not carry SCO packets between the two
        // stacks, so mirror the audio link state on the hands-free side.
        let link_type = if self.agent.codec() == AudioCodec::Msbc {
            ScoLinkType::Esco
        } else {
            ScoLinkType::Sco
        };
        if self.agent.is_audio_active() && !self.hands_free_audio {
            self.hands_free_audio = true;
            self.hands_free
                .handle_core_event(
                    now,
                    &Event::ScoConnected {
                        handle: self.sco_handle,
                        acl_handle: self.pair.handle,
                        addr: PEER_B,
                        link_type,
                    },
                )
                .unwrap();
        } else if !self.agent.is_audio_active() && self.hands_free_audio {
            self.hands_free_audio = false;
            self.hands_free
                .handle_core_event(
                    now,
                    &Event::ScoDisconnected {
                        handle: self.sco_handle,
                        reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                    },
                )
                .unwrap();
        }
    }

    fn apply_actions(&mut self) {
        let now = self.pair.now;

        self.pending_a
            .retry(&mut self.pair.a, now)
            .expect("retry Audio Gateway actions");
        self.pending_b
            .retry(&mut self.pair.b, now)
            .expect("retry Hands-Free actions");
        self.sco_a.retry(&mut self.pair.a).expect("retry agent SCO");
        self.sco_b
            .retry(&mut self.pair.b)
            .expect("retry hands-free SCO");

        while let Some(action) = self.agent.poll_action() {
            shared_hfp::apply_action(
                &mut self.pair.a,
                now,
                action,
                &mut self.pending_a,
                &mut self.sco_a,
            )
            .expect("apply Audio Gateway action");
        }
        while let Some(action) = self.hands_free.poll_action() {
            shared_hfp::apply_action(
                &mut self.pair.b,
                now,
                action,
                &mut self.pending_b,
                &mut self.sco_b,
            )
            .expect("apply Hands-Free action");
        }

        while let Some(data) = self.sco_a.captured.pop_front() {
            self.hands_free
                .handle_core_event(
                    now,
                    &Event::ScoData {
                        handle: self.sco_handle,
                        packet_status: PacketStatusFlag::CorrectlyReceived,
                        data: &data,
                    },
                )
                .unwrap();
        }
        while let Some(data) = self.sco_b.captured.pop_front() {
            self.agent
                .handle_core_event(
                    now,
                    &Event::ScoData {
                        handle: self.sco_handle,
                        packet_status: PacketStatusFlag::CorrectlyReceived,
                        data: &data,
                    },
                )
                .unwrap();
        }
    }

    fn service_hci(&mut self) {
        self.service_hci_side(true);
        self.service_hci_side(false);
    }

    fn service_hci_side(&mut self, agent_side: bool) {
        let now = self.pair.now;
        let (stack, controller, peer) = if agent_side {
            (&mut self.pair.a, &mut self.pair.ca, PEER_A)
        } else {
            (&mut self.pair.b, &mut self.pair.cb, PEER_B)
        };
        service_sco_commands(
            stack,
            controller,
            now,
            peer,
            self.sco_handle,
            ScoLinkType::Esco,
        );
        // The runner drains the controller's synchronous queue; here the
        // payloads are mirrored to the peer by `PendingSco`, so take them out
        // of the stack without delivering them again. Report each completion so
        // the host's advertised synchronous buffer credits are replenished;
        // without that the conformant credit gate stops the link after the
        // controller's buffer count.
        let mut buffer = [0u8; 1024];
        while let Some(handle) = stack.poll_sco(&mut buffer).map(|tx| tx.header.handle) {
            controller.completed_packets(stack, now, handle, 1);
        }
    }

    /// Records the AT lines carried by an RFCOMM data channel.
    fn record_at(&mut self, origin: AtOrigin, data: &[u8]) {
        let mut rest = data;
        while let Ok((frame, used)) = frame::parse(rest) {
            if frame.frame_type.is_uih() && frame::is_data_dlci(frame.dlci) {
                for line in frame.info.split(|byte| *byte == b'\r' || *byte == b'\n') {
                    if !line.is_empty() {
                        self.at_trace.push((origin, line.to_vec()));
                    }
                }
            }
            rest = &rest[used..];
        }
    }

    fn at_position(&self, origin: AtOrigin, line: &[u8]) -> Option<usize> {
        self.at_trace
            .iter()
            .position(|(from, bytes)| *from == origin && bytes.as_slice() == line)
    }

    fn at_lines(&self, origin: AtOrigin) -> impl Iterator<Item = &[u8]> + '_ {
        self.at_trace
            .iter()
            .filter(move |(from, _)| *from == origin)
            .map(|(_, line)| line.as_slice())
    }

    fn collect_events(&mut self) {
        while let Some(event) = self.agent.poll_event() {
            self.agent_events.push(event);
        }
        while let Some(event) = self.hands_free.poll_event() {
            self.hands_free_events.push(event);
        }
    }

    fn drive(&mut self) {
        let mut idle = 0;
        for _ in 0..512 {
            let before_a = self.agent_events.len();
            let before_b = self.hands_free_events.len();
            self.forward();
            self.apply_actions();
            self.service_hci();
            self.pair.pump();
            self.forward();
            let now = self.pair.now;
            self.agent.handle_timeout(now);
            self.hands_free.handle_timeout(now);
            self.collect_events();

            let progressed = self.agent_events.len() != before_a
                || self.hands_free_events.len() != before_b
                || !self.pending_a.is_empty()
                || !self.pending_b.is_empty()
                || !self.sco_a.is_empty()
                || !self.sco_b.is_empty();
            if progressed {
                idle = 0;
            } else {
                idle += 1;
                if idle >= 3 {
                    return;
                }
            }
        }
        panic!("HFP simulation did not settle");
    }

    fn advance(&mut self, duration: Duration) {
        self.pair.now = self.pair.now.wrapping_add(duration);
    }

    fn wait_for_slc(&mut self) {
        for _ in 0..64 {
            self.drive();
            if self.agent.is_connected() && self.hands_free.is_connected() {
                return;
            }
            self.advance(Duration::from_millis(5));
        }
        panic!(
            "HFP SLC did not open: agent {:?} hands-free {:?} events {:?} {:?}",
            self.agent.state(),
            self.hands_free.state(),
            self.agent_events,
            self.hands_free_events
        );
    }

    /// Runs both sides with the library's own queue for the gateway's actions.
    /// The gateway's controller answers audio commands only if `answers` is set.
    fn drive_with(&mut self, pending: &mut PendingActions, answers: bool) {
        for _ in 0..16 {
            drive(&mut self.agent, &mut self.pair.a, self.pair.now, pending).unwrap();
            self.apply_actions();
            if answers {
                self.service_hci();
            }
            self.pair.pump();
            self.forward();
            self.collect_events();
        }
    }

    /// Drives the session until `line` appears in the AT trace.
    fn drive_until_line(&mut self, origin: AtOrigin, line: &[u8]) {
        for _ in 0..64 {
            self.drive();
            if self.at_position(origin, line).is_some() {
                return;
            }
            self.advance(Duration::from_millis(5));
        }
        panic!("AT line {line:?} was not observed: {:?}", self.at_trace);
    }

    /// Sends one raw AT line from the Audio Gateway to the Hands-Free unit.
    fn inject_at_from_agent(&mut self, line: &[u8]) {
        let cid = self
            .pair
            .a
            .l2cap_channels()
            .find(|channel| channel.psm == RFCOMM_PSM)
            .map(|channel| channel.local_cid)
            .expect("the Audio Gateway RFCOMM channel must be open");
        let dlci = self
            .agent
            .dlci()
            .expect("the Audio Gateway DLC must be open");
        let mut buffer = [0u8; 64];
        let len = frame::encode(
            &mut buffer,
            dlci,
            false,
            frame::control(frame::FrameType::Uih, false),
            None,
            line,
        )
        .expect("the injected AT line must fit one frame");
        self.pair
            .a
            .l2cap_send(cid, &buffer[..len])
            .expect("inject the AT line");
    }

    /// Sends one raw AT line from the Hands-Free unit to the Audio Gateway.
    fn inject_at_from_hands_free(&mut self, line: &[u8]) {
        let cid = self
            .pair
            .b
            .l2cap_channels()
            .find(|channel| channel.psm == RFCOMM_PSM)
            .map(|channel| channel.local_cid)
            .expect("the Hands-Free RFCOMM channel must be open");
        let dlci = self
            .hands_free
            .dlci()
            .expect("the Hands-Free DLC must be open");
        let mut buffer = [0u8; 64];
        let len = frame::encode(
            &mut buffer,
            dlci,
            true,
            frame::control(frame::FrameType::Uih, false),
            None,
            line,
        )
        .expect("the injected AT line must fit one frame");
        self.pair
            .b
            .l2cap_send(cid, &buffer[..len])
            .expect("inject the AT line");
    }

    fn wait_for_audio(&mut self) {
        for _ in 0..64 {
            self.drive();
            if self.agent.is_audio_active() && self.hands_free.is_audio_active() {
                return;
            }
            self.advance(Duration::from_millis(5));
        }
        panic!(
            "HFP audio did not start: agent {:?} hands-free {:?} events {:?} {:?}",
            self.agent.state(),
            self.hands_free.state(),
            self.agent_events,
            self.hands_free_events
        );
    }

    fn transfer_samples(&mut self, expected: usize) -> Vec<i16> {
        let mut received = Vec::new();
        let mut buffer = [0i16; 256];
        for _ in 0..64 {
            self.advance(Duration::from_millis(10));
            self.drive();
            loop {
                let read = self.hands_free.read_pcm_i16(&mut buffer);
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            if received.len() >= expected {
                received.truncate(expected);
                break;
            }
        }
        received
    }
}

#[test]
fn hands_free_and_gateway_run_the_full_cvsd_flow() {
    let mut harness = Harness::new();
    harness.wait_for_slc();

    assert!(Listening::is_listening(&harness.agent));
    assert!(harness.agent.is_connected());
    assert!(harness.hands_free.is_connected());
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::ServiceLevelConnection { .. }))
    );
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::ServiceLevelConnection { .. }))
    );

    // Feature exchange must have populated both feature masks.
    assert_ne!(harness.hands_free.peer_features(), 0);
    assert_eq!(harness.hands_free.peer_features() as u16, CVSD_AG_FEATURES);
    assert_eq!(harness.agent.peer_features() as u16, 0x0077);

    // The Audio Gateway publishes indicators.
    harness.agent.set_service(harness.pair.now, 1).unwrap();
    harness.agent.set_signal(harness.pair.now, 4).unwrap();
    harness.agent.set_battery(harness.pair.now, 3).unwrap();
    harness.drive();
    let indicators = harness.hands_free.indicators();
    assert_eq!(indicators.service, 1);
    assert_eq!(indicators.signal, 4);
    assert_eq!(indicators.battery, 3);
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Indicators { .. }))
    );

    // Volume control works in both directions.
    harness.agent.set_speaker_gain(harness.pair.now, 6).unwrap();
    harness.drive();
    assert_eq!(harness.hands_free.peer_gains().0, 6);
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Volume { speaker: 6, .. }))
    );
    harness
        .hands_free
        .set_microphone_gain(harness.pair.now, 11)
        .unwrap();
    harness.drive();
    assert_eq!(harness.agent.peer_gains().1, 11);
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Volume { microphone: 11, .. }))
    );

    // An incoming call is announced with +CIEV, +CLIP, and RING.
    let number = PhoneNumber::from_bytes(b"+331234").unwrap();
    harness
        .agent
        .incoming_call(harness.pair.now, Some(number))
        .unwrap();
    harness.drive();
    assert_eq!(harness.hands_free.call_state(), CallState::Incoming);
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Ring { .. }))
    );
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Clip { number: seen, .. } if *seen == number))
    );

    // The Hands-Free unit answers.
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.agent.call_state(), CallState::Active);
    assert_eq!(harness.hands_free.call_state(), CallState::Active);
    assert_eq!(harness.agent.codec(), AudioCodec::Cvsd);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Cvsd);
    assert!(harness.agent_events.iter().any(|event| matches!(
        event,
        HfpEvent::AudioConnected {
            codec: AudioCodec::Cvsd,
            ..
        }
    )));
    assert!(harness.hands_free_events.iter().any(|event| matches!(
        event,
        HfpEvent::AudioConnected {
            codec: AudioCodec::Cvsd,
            ..
        }
    )));

    // One narrowband packet travels in each direction.
    let samples: Vec<i8> = (0..30).map(|index| (index as i8).wrapping_mul(3)).collect();
    assert_eq!(harness.agent.write_pcm(&samples).unwrap(), samples.len());
    let mut received = [0i8; 60];
    let mut read = 0;
    for _ in 0..8 {
        harness.advance(Duration::from_millis(10));
        harness.drive();
        read = harness.hands_free.read_pcm(&mut received);
        if read == samples.len() {
            break;
        }
    }
    assert_eq!(&received[..read], &samples[..]);

    let samples: Vec<i8> = (0..30)
        .map(|index| 100i8.wrapping_sub(index as i8))
        .collect();
    assert_eq!(
        harness.hands_free.write_pcm(&samples).unwrap(),
        samples.len()
    );
    let mut received = [0i8; 60];
    let mut read = 0;
    for _ in 0..8 {
        harness.advance(Duration::from_millis(10));
        harness.drive();
        read = harness.agent.read_pcm(&mut received);
        if read == samples.len() {
            break;
        }
    }
    assert_eq!(&received[..read], &samples[..]);

    // Hanging up tears down SCO and returns both sides to idle.
    harness.hands_free.hang_up(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(harness.agent.call_state(), CallState::Idle);
    assert!(!harness.agent.is_audio_active());
    assert!(!harness.hands_free.is_audio_active());
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::AudioDisconnected { .. }))
    );
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::AudioDisconnected { .. }))
    );

    // Closing the session tears down RFCOMM.
    harness.agent.disconnect(harness.pair.now).unwrap();
    harness.drive();
    assert!(!harness.agent.is_connected());
    assert!(!harness.hands_free.is_connected());
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Disconnected { .. }))
    );
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Disconnected { .. }))
    );

    assert_eq!(harness.agent.protocol_errors(), 0);
    assert_eq!(harness.hands_free.protocol_errors(), 0);
}

#[test]
fn audio_gateway_can_initiate_the_slc() {
    let mut harness = Harness::ag_initiated();
    harness.wait_for_slc();

    assert!(harness.agent.is_connected());
    assert!(harness.hands_free.is_connected());
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::ServiceLevelConnection { .. }))
    );
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::ServiceLevelConnection { .. }))
    );

    // The Hands-Free unit still drives the feature exchange over the DLC the
    // Audio Gateway opened.
    assert!(
        harness
            .at_position(AtOrigin::HandsFree, b"AT+BRSF=119")
            .is_some(),
        "the Hands-Free unit must run the SLC exchange: {:?}",
        harness.at_trace
    );
    assert_eq!(harness.hands_free.peer_features() as u16, CVSD_AG_FEATURES);
    assert_eq!(harness.agent.peer_features() as u16, CVSD_HF_FEATURES);

    // The Audio Gateway still owns call control on the resulting session.
    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    assert_eq!(harness.hands_free.call_state(), CallState::Incoming);
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.agent.call_state(), CallState::Active);
}

#[test]
fn wideband_codec_negotiation_uses_msbc() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    assert_eq!(
        harness.hands_free.peer_features() as u16,
        WIDEBAND_AG_FEATURES
    );
    assert_eq!(harness.agent.peer_features() as u16, WIDEBAND_HF_FEATURES);

    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();

    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
    assert!(harness.agent_events.iter().any(|event| matches!(
        event,
        HfpEvent::AudioConnected {
            codec: AudioCodec::Msbc,
            ..
        }
    )));
    assert!(harness.hands_free_events.iter().any(|event| matches!(
        event,
        HfpEvent::AudioConnected {
            codec: AudioCodec::Msbc,
            ..
        }
    )));

    // Feed two mSBC frames through the encoder and decoder.
    let samples: Vec<i16> = (0..240)
        .map(|index| ((index as i16) * 40).wrapping_sub(4000))
        .collect();
    assert_eq!(
        harness.agent.write_pcm_i16(&samples).unwrap(),
        samples.len()
    );
    let received = harness.transfer_samples(240);
    assert_eq!(received.len(), 240);
    assert!(
        received.iter().any(|sample| *sample != 0),
        "the mSBC decoder produced silence"
    );

    // The reverse direction exercises the Hands-Free unit's encoder.
    let samples: Vec<i16> = (0..240)
        .map(|index| 3000i16.wrapping_sub((index as i16) * 25))
        .collect();
    assert_eq!(
        harness.hands_free.write_pcm_i16(&samples).unwrap(),
        samples.len()
    );
    let mut received = Vec::new();
    let mut buffer = [0i16; 256];
    for _ in 0..64 {
        harness.advance(Duration::from_millis(10));
        harness.drive();
        loop {
            let read = harness.agent.read_pcm_i16(&mut buffer);
            if read == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..read]);
        }
        if received.len() >= 240 {
            break;
        }
    }
    assert_eq!(received.len(), 240);
    assert!(received.iter().any(|sample| *sample != 0));

    harness.agent.disconnect(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(harness.agent.protocol_errors(), 0);
    assert_eq!(harness.hands_free.protocol_errors(), 0);
}

#[test]
fn wideband_pcm_round_trip_keeps_the_tone() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);

    // Feed a tone at the mSBC rate. The Hands-Free unit must decode the same
    // pitch from the H2-framed stream: a `+BCS` exchange whose link carries
    // noise would show up here as broadband energy instead. The period divides
    // one 120-sample packet, so repeating the block keeps the tone continuous.
    let rate = AudioCodec::Msbc.sample_rate() as f32;
    let tone_hz = 5.0 * rate / 120.0;
    let step = core::f32::consts::TAU * tone_hz / rate;
    let mut phase = 0.0f32;
    let mut tone = [0i16; 120];
    for sample in &mut tone {
        *sample = (phase.sin() * 8_000.0) as i16;
        phase += step;
    }

    let mut received = Vec::new();
    let mut buffer = [0i16; 256];
    for _ in 0..40 {
        let _ = harness.agent.write_pcm_i16(&tone);
        harness.advance(Duration::from_millis(10));
        harness.drive();
        loop {
            let read = harness.hands_free.read_pcm_i16(&mut buffer);
            if read == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..read]);
        }
        if received.len() >= 480 {
            break;
        }
    }
    assert!(received.len() >= 480, "decoded {} samples", received.len());

    // Skip the codec's start-up frames, then estimate the pitch from the zero
    // crossings of a 240-sample window (15 ms, about 10 periods).
    let window = &received[240..480];
    let crossings = window
        .windows(2)
        .filter(|pair| (pair[0] >= 0) != (pair[1] >= 0))
        .count();
    let hertz = crossings as f32 * rate / (2.0 * window.len() as f32);
    assert!(
        (hertz - tone_hz).abs() < 120.0,
        "the decoded tone is {hertz:.0} Hz, expected about {tone_hz:.0} Hz"
    );
}

#[test]
fn enhanced_setup_rejection_falls_back_to_the_legacy_command() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    // A controller that advertises `Enhanced Setup Synchronous Connection` can
    // still reject its codec parameters; the Audio Gateway must retry with the
    // legacy command instead of failing the call.
    harness.pair.ca.set_status(
        op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION,
        Status::INVALID_HCI_COMMAND_PARAMETERS.raw(),
    );

    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();

    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
    assert!(
        !harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Error(_))),
        "the fallback must not surface the enhanced-setup rejection"
    );
}

#[test]
fn wideband_codec_negotiation_follows_the_hfp_message_directions() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    // Both sides advertise their codec lists with AT+BAC: the Hands-Free unit
    // right after the feature exchange, and the Audio Gateway once the SLC is
    // up (HFP 1.6 section 4.11.1, which is what BlueZ, BTstack, and Zephyr do).
    let brsf = harness
        .at_position(AtOrigin::HandsFree, b"AT+BRSF=759")
        .expect("the Hands-Free unit must report its features");
    let bac = harness
        .at_position(AtOrigin::HandsFree, b"AT+BAC=1,2")
        .expect("the Hands-Free unit must advertise CVSD and mSBC with AT+BAC");
    let cind = harness
        .at_position(AtOrigin::HandsFree, b"AT+CIND=?")
        .expect("the Hands-Free unit must query the indicators");
    assert!(brsf < bac, "AT+BAC must follow AT+BRSF");
    assert!(bac < cind, "AT+BAC must precede AT+CIND=?");

    let ag_bac = harness
        .at_position(AtOrigin::AudioGateway, b"AT+BAC=1,2")
        .expect("the Audio Gateway must advertise its codecs with AT+BAC");
    let ag_cmer = harness
        .at_position(AtOrigin::AudioGateway, b"+CIND: 1,0,0,0,5,0,5")
        .expect("the Audio Gateway must report its indicators");
    assert!(
        ag_bac > ag_cmer,
        "the Audio Gateway advertises its codecs after the SLC is up"
    );

    // The Audio Gateway never sends Hands-Free commands. It selects a codec
    // with the `+BCS` unsolicited result instead of AT+BCC/AT+BCS.
    assert!(
        harness
            .at_lines(AtOrigin::AudioGateway)
            .all(|line| { line != &b"AT+BCC"[..] && !line.starts_with(b"AT+BCS=") }),
        "the Audio Gateway sent a Hands-Free command: {:?}",
        harness.at_lines(AtOrigin::AudioGateway).collect::<Vec<_>>()
    );
    assert!(
        harness
            .at_lines(AtOrigin::HandsFree)
            .all(|line| !line.starts_with(b"+BCS:")),
        "the Hands-Free unit sent an Audio Gateway result"
    );

    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();

    // The Audio Gateway offers mSBC with `+BCS`, and the Hands-Free unit
    // confirms with `AT+BCS`.
    let offer = harness
        .at_position(AtOrigin::AudioGateway, b"+BCS: 2")
        .expect("the Audio Gateway must offer mSBC with +BCS");
    let confirmation = harness
        .at_position(AtOrigin::HandsFree, b"AT+BCS=2")
        .expect("the Hands-Free unit must confirm the codec with AT+BCS");
    assert!(offer < confirmation, "+BCS must precede AT+BCS");
    assert!(
        ag_bac < offer,
        "the Audio Gateway must advertise its codecs before offering one"
    );

    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
}

#[test]
fn hands_free_requests_audio_with_bcc() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    harness.hands_free.start_audio(harness.pair.now).unwrap();
    harness.wait_for_audio();

    // The Audio Gateway answers the Hands-Free unit's AT+BCC with OK and then
    // offers its codec using `+BCS`; the Hands-Free unit confirms with AT+BCS.
    let request = harness
        .at_position(AtOrigin::HandsFree, b"AT+BCC")
        .expect("the Hands-Free unit must request codec setup with AT+BCC");
    let offer = harness
        .at_position(AtOrigin::AudioGateway, b"+BCS: 2")
        .expect("the Audio Gateway must offer mSBC with +BCS");
    let confirmation = harness
        .at_position(AtOrigin::HandsFree, b"AT+BCS=2")
        .expect("the Hands-Free unit must confirm the codec with AT+BCS");
    assert!(request < offer, "AT+BCC must precede +BCS");
    assert!(offer < confirmation, "+BCS must precede AT+BCS");

    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
}

#[test]
fn hands_free_can_ask_again_after_a_refused_bcc() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    // The gateway answers the first request with ERROR.
    harness.hands_free.start_audio(harness.pair.now).unwrap();
    while harness.hands_free.poll_action().is_some() {}
    harness.inject_at_from_agent(b"\r\nERROR\r\n");
    harness.drive();
    assert!(!harness.hands_free.is_audio_active());

    harness.hands_free.start_audio(harness.pair.now).unwrap();
    harness.wait_for_audio();
}

#[test]
fn a_setup_the_stack_refuses_is_reported_and_can_be_retried() {
    let mut config = HfpConfig::audio_gateway(channel(SERVER_CHANNEL));
    config.sco_cvsd = ScoParams::cvsd();
    let mut harness = Harness::with_configs(config, HfpConfig::hands_free(), AG_DATABASE);
    harness.wait_for_slc();

    // An AES-CCM link carries no SCO packet types.
    let (now, handle) = (harness.pair.now, harness.pair.handle);
    harness.pair.ca.encryption_change_v2(
        &mut harness.pair.a,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    let mut pending = PendingActions::new();
    for _ in 0..2 {
        harness.agent.start_audio(now).unwrap();
        drive(&mut harness.agent, &mut harness.pair.a, now, &mut pending).unwrap();
        let refused = HfpEvent::Error(bt_core::Error::InsufficientSecurity.into());
        let mut events = core::iter::from_fn(|| harness.agent.poll_event());
        assert!(events.any(|event| event == refused));
    }
}

#[test]
fn failed_wideband_setup_falls_back_to_cvsd() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    harness.pair.ca.set_status(
        op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION,
        Status::UNSUPPORTED_FEATURE.raw(),
    );
    for _ in 0..2 {
        harness.at_trace.clear();
        harness.agent.start_audio(harness.pair.now).unwrap();
        harness.wait_for_audio();

        // The gateway offers CVSD once the mSBC link has failed.
        let offers: Vec<_> = harness
            .at_lines(AtOrigin::AudioGateway)
            .filter(|line| line.starts_with(b"+BCS"))
            .collect();
        assert_eq!(offers, [b"+BCS: 2", b"+BCS: 1"]);
        assert_eq!(harness.agent.codec(), AudioCodec::Cvsd);
        assert_eq!(harness.hands_free.codec(), AudioCodec::Cvsd);
        harness.agent.hang_up(harness.pair.now).unwrap();
        harness.drive();
    }
}

#[test]
fn a_call_that_ended_during_the_setup_gets_no_fallback() {
    // The second status is the one that makes the gateway try the legacy command.
    for status in [
        Status::UNSUPPORTED_FEATURE,
        Status::INVALID_HCI_COMMAND_PARAMETERS,
    ] {
        let mut harness = Harness::wideband();
        harness.wait_for_slc();
        harness
            .pair
            .ca
            .set_status(op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION, status.raw());
        let now = harness.pair.now;
        harness
            .agent
            .set_call_state(now, CallState::Active)
            .unwrap();
        harness.drive_with(&mut PendingActions::new(), false);

        // The setup command is out, and its failure has not arrived yet.
        harness.agent.hang_up(now).unwrap();
        harness.drive();
        assert_eq!(
            harness.at_position(AtOrigin::AudioGateway, b"+BCS: 1"),
            None,
            "{:?}",
            harness.at_trace
        );
        assert!(!harness.agent.is_audio_active(), "{status:?}");
    }
}

/// The call ends and starts again before the controller has answered the first
/// setup. The restarted call reuses the setup and, when that first setup fails,
/// starts a fresh wideband setup instead of downgrading to CVSD.
#[test]
fn a_restarted_call_ignores_the_failure_of_the_first_setup() {
    // The failure arrives before or after an extra service pass, and the fresh
    // setup comes up either right away or after another pass.
    for (extra_pass, slow) in [(false, false), (true, false), (true, true)] {
        let mut harness = Harness::wideband();
        harness.wait_for_slc();
        let now = harness.pair.now;
        let mut pending = PendingActions::new();
        harness.agent.start_audio(now).unwrap();
        harness.drive_with(&mut pending, false);
        harness.agent.hang_up(now).unwrap();
        harness.agent.start_audio(now).unwrap();
        if extra_pass {
            harness.drive_with(&mut pending, false);
        }

        let setup = op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION;
        let failure = Status::CONNECTION_ACCEPT_TIMEOUT_EXCEEDED;
        harness.pair.ca.set_status(setup, failure.raw());
        harness.service_hci();
        harness.pair.ca.set_status(setup, Status::SUCCESS.raw());
        if slow {
            harness.drive_with(&mut pending, false);
        }
        harness.drive_with(&mut pending, true);
        let case = format!("extra_pass {extra_pass}, slow {slow}");
        assert!(harness.agent.is_audio_active(), "{case}");
        assert_eq!(harness.agent.codec(), AudioCodec::Msbc, "{case}");
        assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc, "{case}");

        // Nothing is left that would hold up the end of the call.
        harness.agent.hang_up(now).unwrap();
        harness.drive_with(&mut pending, true);
        assert!(pending.is_empty(), "{case} {pending:?}");
    }
}

/// A stale failure arriving while the gateway waits for `AT+BCS` does not
/// abort or downgrade the codec offer in flight.
#[test]
fn a_stale_failure_while_codec_offer_waits_is_ignored() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    let now = harness.pair.now;
    harness.agent_events.clear();

    harness.agent.start_audio(now).unwrap();
    let stale = Event::ScoConnectionFailed {
        addr: PEER_A,
        status: Status::CONNECTION_ACCEPT_TIMEOUT_EXCEEDED,
    };
    harness.agent.handle_core_event(now, &stale).unwrap();
    harness.drive();

    assert!(harness.agent.is_audio_active());
    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
    assert_eq!(
        harness.at_position(AtOrigin::AudioGateway, b"+BCS: 1"),
        None
    );
    assert!(
        !harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Error(_))),
        "{:?}",
        harness.agent_events
    );
}

#[test]
fn a_hands_free_unit_offers_no_codec_after_a_failed_link() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    harness.agent.start_audio(harness.pair.now).unwrap();
    harness.drive_with(&mut PendingActions::new(), false);
    let status = Status::CONNECTION_ACCEPT_TIMEOUT_EXCEEDED;
    let failure = Event::ScoConnectionFailed {
        addr: PEER_B,
        status,
    };
    harness
        .hands_free
        .handle_core_event(harness.pair.now, &failure)
        .unwrap();
    harness.drive_with(&mut PendingActions::new(), false);
    assert_eq!(
        harness.at_position(AtOrigin::HandsFree, b"+BCS: 1"),
        None,
        "{:?}",
        harness.at_trace
    );
    let error = HfpEvent::Error(bt_classic_hfp::Error::Status(status));
    assert!(harness.hands_free_events.contains(&error));
}

#[test]
fn accept_failure_does_not_make_the_hands_free_unit_start_a_setup() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    let now = harness.pair.now;
    // Complete one wideband call so `selected_codec` is mSBC, then drop audio.
    harness.agent.start_audio(now).unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
    harness.agent.hang_up(now).unwrap();
    harness.drive();
    harness.hands_free_events.clear();

    // Now the hands-free unit accepts a new eSCO request, and that accept fails
    // with Invalid HCI Command Parameters. The acceptor must not start an
    // outbound setup of its own.
    let request = Event::ScoConnectionRequest {
        addr: PEER_B,
        link_type: ScoLinkType::Esco,
    };
    harness.hands_free.handle_core_event(now, &request).unwrap();
    assert!(matches!(
        harness.hands_free.poll_action(),
        Some(HfpAction::AcceptSco { .. })
    ));

    let status = Status::INVALID_HCI_COMMAND_PARAMETERS;
    let failure = Event::ScoConnectionFailed {
        addr: PEER_B,
        status,
    };
    harness.hands_free.handle_core_event(now, &failure).unwrap();
    assert!(
        !matches!(
            harness.hands_free.poll_action(),
            Some(HfpAction::SetupSco { .. })
        ),
        "acceptor must not initiate a fallback setup"
    );
    let mut events = Vec::new();
    while let Some(event) = harness.hands_free.poll_event() {
        events.push(event);
    }
    let error = HfpEvent::Error(bt_classic_hfp::Error::Status(status));
    assert!(events.contains(&error), "{events:?}");
}

#[test]
fn accepted_request_failure_ends_audio_while_codec_offer_waits() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    let now = harness.pair.now;
    while harness.agent.poll_event().is_some() {}

    // Audio Gateway sends `+BCS: 2` and waits for `AT+BCS=2`.
    harness.agent.start_audio(now).unwrap();
    assert!(harness.agent.poll_action().is_some());

    // An incoming eSCO request arrives while the codec offer is unanswered.
    let request = Event::ScoConnectionRequest {
        addr: PEER_A,
        link_type: ScoLinkType::Esco,
    };
    harness.agent.handle_core_event(now, &request).unwrap();
    assert!(matches!(
        harness.agent.poll_action(),
        Some(HfpAction::AcceptSco { .. })
    ));

    let status = Status::CONNECTION_ACCEPT_TIMEOUT_EXCEEDED;
    let failure = Event::ScoConnectionFailed {
        addr: PEER_A,
        status,
    };
    harness.agent.handle_core_event(now, &failure).unwrap();
    let mut events = Vec::new();
    while let Some(event) = harness.agent.poll_event() {
        events.push(event);
    }
    let error = HfpEvent::Error(bt_classic_hfp::Error::Status(status));
    assert!(events.contains(&error), "{events:?}");

    // Audio can be requested again after the failure.
    harness.agent.start_audio(now).unwrap();
    assert!(harness.agent.poll_action().is_some());
}

#[test]
fn incoming_request_timeout_before_drive_ends_pending_audio() {
    let mut harness = Harness::new();
    harness.wait_for_slc();
    let now = harness.pair.now;
    harness.pair.a.set_sco_acceptance(true);
    while harness.agent.poll_event().is_some() {}

    // Incoming eSCO request is reported to the facade, which queues AcceptSco.
    harness.pair.ca.connection_request(
        &mut harness.pair.a,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        0x02,
    );
    while let Some(event) = harness.pair.a.poll_event() {
        harness.agent.handle_core_event(now, &event).unwrap();
    }

    // The accept timeout expires before `drive()` polls AcceptSco.
    let later = now.wrapping_add(Duration::from_secs(10));
    harness.pair.a.handle_timeout(later);
    let mut pending = PendingActions::new();
    drive(&mut harness.agent, &mut harness.pair.a, later, &mut pending).unwrap();
    assert!(pending.is_empty());

    // Delivering the host's timeout failure must clear `sco_pending`.
    while let Some(event) = harness.pair.a.poll_event() {
        harness.agent.handle_core_event(later, &event).unwrap();
    }
    let expected = HfpEvent::Error(bt_classic_hfp::Error::Status(
        Status::CONNECTION_ACCEPT_TIMEOUT_EXCEEDED,
    ));
    let mut events = core::iter::from_fn(|| harness.agent.poll_event());
    assert!(events.any(|event| event == expected));

    // A later audio request must still go out.
    harness.agent.start_audio(later).unwrap();
    assert!(matches!(
        harness.agent.poll_action(),
        Some(HfpAction::SetupSco { .. })
    ));
}

#[test]
fn incoming_esco_request_replaces_queued_setup_before_drive() {
    let mut config = HfpConfig::audio_gateway(channel(SERVER_CHANNEL));
    config.sco_cvsd = ScoParams::cvsd();
    let mut harness = Harness::with_configs(config, HfpConfig::hands_free(), AG_DATABASE);
    harness.wait_for_slc();
    let (now, handle) = (harness.pair.now, harness.pair.handle);
    harness.pair.a.set_sco_acceptance(true);

    // AES-CCM rejects basic SCO setups but allows eSCO accepts.
    harness.pair.ca.encryption_change_v2(
        &mut harness.pair.a,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    harness.agent.start_audio(now).unwrap();
    harness.pair.ca.connection_request(
        &mut harness.pair.a,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        0x02,
    );
    while let Some(event) = harness.pair.a.poll_event() {
        harness.agent.handle_core_event(now, &event).unwrap();
    }

    // Driving sends the accept without letting the replaced SCO setup clear
    // `sco_pending` via `action_refused`.
    let mut pending = PendingActions::new();
    drive(&mut harness.agent, &mut harness.pair.a, now, &mut pending).unwrap();
    harness.agent.disconnect(now).unwrap();
    let connected = Event::ScoConnected {
        handle: harness.sco_handle,
        acl_handle: handle,
        addr: PEER_A,
        link_type: ScoLinkType::Esco,
    };
    harness.agent.handle_core_event(now, &connected).unwrap();
    assert!(!harness.agent.is_audio_active());
    let mut disconnected = false;
    while let Some(action) = harness.agent.poll_action() {
        if matches!(action, HfpAction::DisconnectSco { handle: sco } if sco == harness.sco_handle) {
            disconnected = true;
        }
    }
    assert!(disconnected);
}

#[test]
fn a_failed_link_is_cancelled_when_the_at_channel_is_gone() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    harness.agent.start_audio(harness.pair.now).unwrap();
    harness.drive_with(&mut PendingActions::new(), false);
    harness.hands_free.disconnect(harness.pair.now).unwrap();
    harness.drive_with(&mut PendingActions::new(), false);
    assert!(!harness.agent.is_connected());

    let status = Status::UNSUPPORTED_FEATURE;
    harness
        .pair
        .ca
        .set_status(op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION, status.raw());
    harness.drive_with(&mut PendingActions::new(), true);
    assert_eq!(
        harness.at_position(AtOrigin::AudioGateway, b"+BCS: 1"),
        None
    );
    assert!(!harness.agent.is_audio_active());
}

#[test]
fn narrowband_peer_falls_back_to_cvsd() {
    let mut harness = Harness::with_configs(
        HfpConfig::audio_gateway(channel(SERVER_CHANNEL)).with_wideband(true),
        HfpConfig::hands_free(),
        WIDEBAND_AG_DATABASE,
    );
    harness.wait_for_slc();

    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();

    assert_eq!(harness.agent.codec(), AudioCodec::Cvsd);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Cvsd);
}

#[test]
fn hands_free_dials_a_number() {
    let mut harness = Harness::new();
    harness.wait_for_slc();

    let number = PhoneNumber::from_bytes(b"0123456789").unwrap();
    harness.hands_free.dial(harness.pair.now, number).unwrap();
    harness.drive();

    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Dial { number: seen, .. } if *seen == number))
    );
    assert_eq!(harness.agent.call_state(), CallState::Dialing);

    harness
        .agent
        .set_call_state(harness.pair.now, CallState::Active)
        .unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.agent.call_state(), CallState::Active);

    // Hold and release exercise AT+CHLD.
    harness.hands_free.hold(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(harness.agent.call_state(), CallState::Held);
    assert!(!harness.agent.is_audio_active());
    harness.hands_free.release(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(harness.agent.call_state(), CallState::Idle);
}

#[test]
fn security_is_required_before_discovery() {
    let mut config = HfpConfig::hands_free();
    config.security = Some(SecurityRequirements::encrypted());
    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(config, shared_pcm::pcm_i16()).unwrap();
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);

    hands_free.connect(now, PEER_B).unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();

    assert!(matches!(
        hands_free.poll_event(),
        Some(HfpEvent::SecurityRequired { .. })
    ));
    assert!(hands_free.poll_action().is_none());

    let mut state = SecurityState::NONE;
    state.authenticated = true;
    state.encryption = EncryptionEnabled::OnAesCcm;
    state.key_size = 16;
    hands_free
        .handle_core_event(
            now,
            &Event::AuthenticationComplete {
                handle: Some(handle),
                addr: PEER_B,
                status: Status::SUCCESS,
                security: state,
            },
        )
        .unwrap();

    assert!(matches!(
        hands_free.poll_action(),
        Some(HfpAction::L2cap(L2capAction::SdpConnect { .. }))
    ));
}

#[test]
fn hfp_records_are_valid_for_the_stack() {
    use bt_classic_core::{sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST, sdp::Value};
    use bt_classic_hfp::sdp::{HFP_PROFILE, HFP_VERSION_CVSD, HFP_VERSION_WIDEBAND};

    static RECORDS: [ServiceRecord; 2] = *bt_classic_hfp::hfp_records!(
        SERVER_CHANNEL,
        0x0077,
        WIDEBAND_AG_FEATURES,
        HFP_VERSION_WIDEBAND
    );
    static DATABASE: ServiceSet = sdp_services_from_records![RECORDS[0], RECORDS[1]];

    let hands_free = &RECORDS[0];
    let gateway = &RECORDS[1];
    assert!(
        hands_free
            .service_class_ids()
            .any(|uuid| uuid.matches(well_known::HANDS_FREE))
    );
    assert!(
        gateway
            .service_class_ids()
            .any(|uuid| uuid.matches(well_known::HANDS_FREE_AUDIO_GATEWAY))
    );
    assert_eq!(
        server_channel_from_record(hands_free),
        Some(ServerChannel::new(SERVER_CHANNEL).unwrap())
    );
    assert_eq!(
        server_channel_from_record(gateway),
        Some(ServerChannel::new(SERVER_CHANNEL).unwrap())
    );
    assert_eq!(
        hands_free.attribute(SUPPORTED_FEATURES).unwrap().value,
        Value::Uint16(0x0077)
    );
    assert_eq!(
        gateway.attribute(SUPPORTED_FEATURES).unwrap().value,
        Value::Uint16(WIDEBAND_AG_FEATURES)
    );

    for record in [hands_free, gateway] {
        let attribute = record
            .attribute(BLUETOOTH_PROFILE_DESCRIPTOR_LIST)
            .expect("profile descriptor list");
        let Value::Sequence(profiles) = attribute.value else {
            panic!("profile descriptor list is not a sequence");
        };
        let Value::Sequence(fields) = profiles[0] else {
            panic!("profile descriptor is not a sequence");
        };
        assert!(matches!(fields[0], Value::Uuid(uuid) if uuid.matches(HFP_PROFILE)));
        assert_eq!(fields[1], Value::Uint16(HFP_VERSION_WIDEBAND));
    }

    // The narrowband record advertises 1.5.
    static NARROWBAND: [ServiceRecord; 1] = [hfp_hands_free_record!(
        SERVER_CHANNEL,
        0x0077,
        HFP_VERSION_CVSD
    )];
    let attribute = NARROWBAND[0]
        .attribute(BLUETOOTH_PROFILE_DESCRIPTOR_LIST)
        .unwrap();
    let Value::Sequence(profiles) = attribute.value else {
        panic!("profile descriptor list is not a sequence");
    };
    let Value::Sequence(fields) = profiles[0] else {
        panic!("profile descriptor is not a sequence");
    };
    assert_eq!(fields[1], Value::Uint16(HFP_VERSION_CVSD));

    let config = HostConfig {
        sdp: SdpConfig {
            services: DATABASE,
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    let controller = FakeController::default();
    let stack = initialized_with(&controller, config, Instant::ZERO);
    assert_eq!(stack.sdp_config_error(), None);
}

#[test]
fn incoming_sco_request_is_accepted_or_rejected_by_policy() {
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);

    let mut config = HfpConfig::hands_free();
    config.sco_cvsd.voice_setting = VoiceSetting::new(0x0040);
    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(config, shared_pcm::pcm_i16()).unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::ScoConnectionRequest {
                addr: PEER_B,
                link_type: ScoLinkType::Sco,
            },
        )
        .unwrap();
    // The configured parameters ask for eSCO and cannot answer this request.
    let expected = ScoParams {
        voice_setting: config.sco_cvsd.voice_setting,
        ..ScoParams::cvsd()
    };
    assert!(matches!(
        hands_free.poll_action(),
        Some(HfpAction::AcceptSco { handle: acl, params }) if acl == handle && params == expected
    ));

    let mut config = HfpConfig::hands_free();
    config.accept_sco = false;
    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(config, shared_pcm::pcm_i16()).unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::ScoConnectionRequest {
                addr: PEER_B,
                link_type: ScoLinkType::Sco,
            },
        )
        .unwrap();
    assert!(matches!(
        hands_free.poll_action(),
        Some(HfpAction::RejectSco { handle: acl, .. }) if acl == handle
    ));
}

#[test]
fn incoming_esco_request_accepts_with_cvsd_esco_parameters() {
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);

    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(HfpConfig::hands_free(), shared_pcm::pcm_i16()).unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    // A peer Audio Gateway may request eSCO even for narrowband CVSD. The
    // accept must then carry an eSCO block, not the basic SCO HV3 packet type.
    hands_free
        .handle_core_event(
            now,
            &Event::ScoConnectionRequest {
                addr: PEER_B,
                link_type: ScoLinkType::Esco,
            },
        )
        .unwrap();
    let Some(HfpAction::AcceptSco { params, .. }) = hands_free.poll_action() else {
        panic!("expected an accept action");
    };
    assert_eq!(params.link_type, ScoLinkType::Esco);
    let esco = params.esco.expect("the CVSD accept needs eSCO parameters");
    assert_eq!(esco.transmit_coding_format, CodingFormat::CVSD);
    assert_eq!(esco.receive_coding_format, CodingFormat::CVSD);
    assert_ne!(
        params.packet_type & ScoParams::packet_type_mask(ScoLinkType::Esco),
        0,
        "the accept must select an eSCO packet type"
    );
    // Anything narrower could turn down settings that the gateway may use.
    assert_eq!(esco.max_latency, 0xffff);
    assert_eq!(esco.retransmission_effort, RetransmissionEffort::DontCare);
}

#[test]
fn cvsd_payloads_have_the_sample_size_of_the_voice_setting() {
    let handle = ConnHandle::new(1).unwrap();
    let sco = ConnHandle::new(2).unwrap();
    let now = Instant::from_micros(0);
    // The voice setting, two samples on the wire, and the same samples read back.
    for (voice_setting, wire, read) in [
        (
            VoiceSetting::CVSD,
            &[0x34, 0x12, 0x00, 0x80][..],
            [0x1234, -0x8000],
        ),
        (
            VoiceSetting::new(0x0040),
            &[0x12, 0x80][..],
            [0x1200, -0x8000],
        ),
    ] {
        let mut config = HfpConfig::hands_free();
        config.sco_cvsd.voice_setting = voice_setting;
        config.sco_packet_len = wire.len() as u16;
        let mut hands_free = HfpHandsFree::<60, 16>::new(config, shared_pcm::pcm_i16()).unwrap();
        let connected = Event::Connected {
            handle,
            addr: PEER_B,
            role: Role::Central,
            encryption: Default::default(),
        };
        let requested = Event::ScoConnectionRequest {
            addr: PEER_B,
            link_type: ScoLinkType::Sco,
        };
        hands_free.handle_core_event(now, &connected).unwrap();
        hands_free.handle_core_event(now, &requested).unwrap();
        assert!(matches!(
            hands_free.poll_action(),
            Some(HfpAction::AcceptSco { params, .. }) if params.voice_setting == voice_setting
        ));
        let audio = Event::ScoConnected {
            handle: sco,
            acl_handle: handle,
            addr: PEER_B,
            link_type: ScoLinkType::Sco,
        };
        hands_free.handle_core_event(now, &audio).unwrap();

        hands_free.write_pcm_i16(&[0x1234, -0x8000]).unwrap();
        assert!(matches!(
            hands_free.poll_action(),
            Some(HfpAction::SendSco { data, .. }) if data == wire
        ));
        // Two samples last 250 us, whatever their size.
        let next = now.wrapping_add(Duration::from_micros(250));
        assert_eq!(hands_free.next_deadline(), Some(next));

        let received = Event::ScoData {
            handle: sco,
            packet_status: PacketStatusFlag::CorrectlyReceived,
            data: wire,
        };
        hands_free.handle_core_event(now, &received).unwrap();
        let mut pcm = [0i16; 4];
        assert_eq!(hands_free.read_pcm_i16(&mut pcm), 2);
        assert_eq!(pcm[..2], read);
    }

    let config = HfpConfig::hands_free();
    let too_small = HfpHandsFree::<1, 16>::new(config, shared_pcm::pcm_i16());
    assert_eq!(
        too_small.err(),
        Some(bt_classic_hfp::Error::InvalidParameter)
    );
}

#[test]
fn transmit_underrun_is_reported_once() {
    let handle = ConnHandle::new(1).unwrap();
    let sco = ConnHandle::new(2).unwrap();
    let now = Instant::from_micros(0);
    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(HfpConfig::hands_free(), shared_pcm::pcm_i16()).unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::ScoConnected {
                handle: sco,
                acl_handle: handle,
                addr: PEER_B,
                link_type: ScoLinkType::Sco,
            },
        )
        .unwrap();
    while hands_free.poll_event().is_some() {}

    assert!(hands_free.poll_action().is_none());
    assert!(matches!(
        hands_free.poll_event(),
        Some(HfpEvent::PcmUnderrun { .. })
    ));

    let deadline = hands_free.next_deadline().unwrap();
    hands_free.handle_timeout(deadline);
    assert!(hands_free.poll_action().is_none());
    assert!(hands_free.poll_event().is_none());
}

/// The controller may take no audio for a while, for example because it does not
/// report completed packets. That costs packets, not the call, and the others
/// stay in order.
#[test]
fn a_controller_that_takes_no_audio_does_not_end_the_call() {
    let mut harness = Harness::new();
    harness.wait_for_slc();
    harness.agent.start_audio(harness.pair.now).unwrap();
    harness.wait_for_audio();
    let mut pending = PendingActions::new();
    let mut buffer = [0; 256];
    let mut sent = Vec::new();
    for pass in 0..80_i8 {
        let now = harness.agent.next_deadline().unwrap();
        // From here on the controller is done with one packet before every pass.
        if pass >= 20 {
            let controller = &harness.pair.ca;
            controller.completed_packets(&mut harness.pair.a, now, harness.sco_handle, 1);
        }
        if pass < 60 {
            harness.agent.write_pcm(&[pass; 30]).unwrap();
        }
        harness.agent.handle_timeout(now);
        drive(&mut harness.agent, &mut harness.pair.a, now, &mut pending).unwrap();
        if let Some(packet) = harness.pair.a.poll_sco(&mut buffer) {
            sent.extend(packet.data.last());
        }
    }
    assert!(sent.is_sorted(), "{sent:?}");
    assert_eq!(sent.last(), Some(&59));
    assert_eq!(sent.len() + pending.sco.dropped_sends() as usize, 60);
}

#[test]
fn a_late_service_pass_does_not_move_the_audio_schedule() {
    let handle = ConnHandle::new(1).unwrap();
    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(HfpConfig::hands_free(), shared_pcm::pcm_i16()).unwrap();
    for event in [
        Event::Connected {
            handle,
            addr: PEER_B,
            role: Role::Central,
            encryption: Default::default(),
        },
        Event::ScoConnected {
            handle: ConnHandle::new(2).unwrap(),
            acl_handle: handle,
            addr: PEER_B,
            link_type: ScoLinkType::Sco,
        },
    ] {
        hands_free.handle_core_event(Instant::ZERO, &event).unwrap();
    }
    hands_free.write_pcm(&[0; 600]).unwrap();

    // Returns the number of packets sent and the time of the next one.
    let mut pass_at = |micros| {
        hands_free.handle_timeout(Instant::from_micros(micros));
        let sent = (0..10)
            .filter(|_| hands_free.poll_action().is_some())
            .count();
        (sent, hands_free.next_deadline().unwrap().as_micros())
    };
    let (sent, interval) = pass_at(0);
    assert_eq!(sent, 1);
    assert_eq!(pass_at(interval + 1_000), (1, 2 * interval));
    assert_eq!(pass_at(5 * interval), (4, 6 * interval));
    // The schedule starts again when the pass comes even later.
    assert_eq!(pass_at(9 * interval + 1), (1, 10 * interval + 1));
}

#[test]
fn pcm_overrun_is_reported() {
    let mut config = HfpConfig::hands_free();
    config.security = None;
    let mut hands_free = HfpHandsFree::<60, 16>::new(config, shared_pcm::pcm_i16_sized(8)).unwrap();
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);
    hands_free
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::ScoConnected {
                handle: ConnHandle::new(2).unwrap(),
                acl_handle: handle,
                addr: PEER_B,
                link_type: ScoLinkType::Sco,
            },
        )
        .unwrap();

    assert_eq!(hands_free.write_pcm(&[1, 2, 3, 4, 5]).unwrap(), 5);
    assert_eq!(hands_free.write_pcm(&[6, 7, 8, 9]).unwrap(), 3);
    let mut events = Vec::new();
    while let Some(event) = hands_free.poll_event() {
        events.push(event);
    }
    assert!(
        events
            .iter()
            .any(|event| matches!(event, HfpEvent::PcmOverrun { frames: 1, .. }))
    );
}

#[test]
fn default_indicators_match_the_ag_layout() {
    assert_eq!(Indicators::DEFAULT.service, 1);
    assert_eq!(Indicators::DEFAULT.call, 0);
    assert_eq!(Indicators::DEFAULT.call_setup, 0);
    assert_eq!(Indicators::DEFAULT.call_held, 0);
    assert_eq!(Indicators::DEFAULT.signal, 5);
    assert_eq!(Indicators::DEFAULT.roam, 0);
    assert_eq!(Indicators::DEFAULT.battery, 5);
    assert_eq!(
        CallState::from_indicators(CallState::Incoming.apply(Indicators::DEFAULT)),
        CallState::Incoming
    );
    assert_eq!(
        CallState::from_indicators(CallState::ActiveAndHeld.apply(Indicators::DEFAULT)),
        CallState::ActiveAndHeld
    );
}

#[test]
fn a_gateway_advertising_hfp_096_skips_the_feature_exchange() {
    let mut harness = Harness::with_old_gateway();
    harness.wait_for_slc();

    assert!(harness.agent.is_connected());
    assert!(harness.hands_free.is_connected());
    assert!(
        !harness
            .at_lines(AtOrigin::HandsFree)
            .any(|line| line.starts_with(b"AT+BRSF")),
        "an HFP 0.96 gateway must not receive AT+BRSF: {:?}",
        harness.at_trace
    );
    assert!(
        harness
            .at_lines(AtOrigin::HandsFree)
            .any(|line| line == &b"AT+CIND=?"[..]),
        "the SLC must continue with the indicator setup: {:?}",
        harness.at_trace
    );
    assert_eq!(
        harness.hands_free.peer_features() as u16,
        CVSD_AG_FEATURES & 0x1f,
        "the SDP features replace the unsupported feature exchange"
    );
}

#[test]
fn a_gateway_that_rejects_the_feature_exchange_still_completes_the_slc() {
    let mut harness = Harness::new();
    harness.suppress_agent_input = Some(b"AT+BRSF".to_vec());
    harness.drive_until_line(AtOrigin::HandsFree, b"AT+BRSF=119");

    // The gateway never answers, so send the rejection it should have sent.
    harness.inject_at_from_agent(b"\r\nERROR\r\n");
    harness.wait_for_slc();

    assert!(harness.agent.is_connected());
    assert!(harness.hands_free.is_connected());
    assert!(
        harness
            .at_lines(AtOrigin::HandsFree)
            .any(|line| line == &b"AT+CIND=?"[..]),
        "the SLC must continue with the indicator setup: {:?}",
        harness.at_trace
    );
    assert_eq!(harness.hands_free.protocol_errors(), 0);
}

#[test]
fn a_gateway_with_an_ag_uuid_profile_descriptor_still_exchanges_features() {
    // Bumble's Audio Gateway record describes the profile with the AG service
    // UUID, so the Hands-Free version lookup finds nothing. This must not be
    // mistaken for an HFP 0.96 gateway.
    let mut harness = Harness::with_configs(
        HfpConfig::audio_gateway(channel(SERVER_CHANNEL)),
        HfpConfig::hands_free(),
        BUMBLE_AG_DATABASE,
    );
    harness.wait_for_slc();

    assert!(
        harness
            .at_lines(AtOrigin::HandsFree)
            .any(|line| line.starts_with(b"AT+BRSF")),
        "a missing profile version must not skip AT+BRSF: {:?}",
        harness.at_trace
    );
    assert_eq!(
        harness.hands_free.peer_features() as u16,
        CVSD_AG_FEATURES,
        "the feature exchange must supply the AG features"
    );
}

#[test]
fn gateway_accepts_call_waiting_with_a_service_class() {
    let mut harness = Harness::new();
    harness.wait_for_slc();

    // Some units append the 3GPP service class after the HFP parameter.
    harness.inject_at_from_hands_free(b"AT+CCWA=1,1\r");
    harness.drive();

    assert!(
        harness
            .at_lines(AtOrigin::AudioGateway)
            .any(|line| line == &b"OK"[..]),
        "the gateway must accept the command: {:?}",
        harness.at_trace
    );
    assert_eq!(harness.agent.protocol_errors(), 0);
}

#[test]
fn an_unsupported_codec_offer_makes_the_hands_free_re_advertise() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    let before = harness
        .at_lines(AtOrigin::HandsFree)
        .filter(|line| *line == &b"AT+BAC=1,2"[..])
        .count();
    assert_eq!(before, 1, "the SLC advertises the codec list once");

    // A codec this implementation does not know must be rejected by
    // re-advertising the supported list, not by silently ignoring it.
    harness.inject_at_from_agent(b"\r\n+BCS: 3\r\n");
    harness.drive();

    let after = harness
        .at_lines(AtOrigin::HandsFree)
        .filter(|line| *line == &b"AT+BAC=1,2"[..])
        .count();
    assert_eq!(
        after, 2,
        "the Hands-Free unit must re-advertise its codecs: {:?}",
        harness.at_trace
    );
}

/// Takes every queued action and counts the synchronous setups and disconnects.
fn sco_requests(agent: &mut HfpAudioGateway<'_>) -> (usize, usize) {
    let mut requests = (0, 0);
    while let Some(action) = agent.poll_action() {
        match action {
            HfpAction::SetupSco { .. } => requests.0 += 1,
            HfpAction::DisconnectSco { .. } => requests.1 += 1,
            _ => {}
        }
    }
    requests
}

#[test]
fn hanging_up_during_the_setup_closes_the_link() {
    let mut harness = Harness::new();
    harness.wait_for_slc();
    let now = harness.pair.now;
    let link_up = Event::ScoConnected {
        handle: harness.sco_handle,
        acl_handle: harness.pair.handle,
        addr: PEER_A,
        link_type: ScoLinkType::Sco,
    };

    // The controller reports the link after the call has ended.
    harness
        .agent
        .set_call_state(now, CallState::Active)
        .unwrap();
    assert_eq!(sco_requests(&mut harness.agent), (1, 0));
    harness.agent.hang_up(now).unwrap();
    harness.agent.handle_core_event(now, &link_up).unwrap();
    assert!(!harness.agent.is_audio_active());
    assert_eq!(sco_requests(&mut harness.agent), (0, 1));

    // A call answered in the meantime uses the link that is coming up.
    harness
        .agent
        .set_call_state(now, CallState::Active)
        .unwrap();
    harness.agent.hang_up(now).unwrap();
    harness
        .agent
        .set_call_state(now, CallState::Active)
        .unwrap();
    assert_eq!(sco_requests(&mut harness.agent), (1, 0));
    harness.agent.handle_core_event(now, &link_up).unwrap();
    assert!(harness.agent.is_audio_active());
}

#[test]
fn narrowband_hands_free_opens_the_audio_itself() {
    let mut harness = Harness::new();
    harness.wait_for_slc();

    harness.hands_free.start_audio(harness.pair.now).unwrap();
    harness.drive();
    assert!(harness.hands_free.is_audio_active());
    assert_eq!(harness.hands_free.codec(), AudioCodec::Cvsd);
}

/// The hands-free unit does not hear of everything that goes wrong at the gateway,
/// so it can ask for audio again at any time.
fn assert_asks_for_audio_again(harness: &mut Harness) {
    assert!(!harness.hands_free.is_audio_active());
    harness.at_trace.clear();
    harness.hands_free.start_audio(harness.pair.now).unwrap();
    harness.drive();
    let request = harness.at_position(AtOrigin::HandsFree, b"AT+BCC");
    assert!(request.is_some());
}

/// The gateway hangs up between its codec offer and the answer.
#[test]
fn hands_free_asks_again_after_a_hang_up() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    let now = harness.pair.now;
    harness.hands_free.start_audio(now).unwrap();
    for _ in 0..64 {
        harness.apply_actions();
        let offer = harness.at_position(AtOrigin::AudioGateway, b"+BCS: 2");
        if offer.is_some() {
            break;
        }
        harness.pair.pump();
        harness.forward();
    }
    harness.agent.hang_up(now).unwrap();
    harness.drive();
    assert_asks_for_audio_again(&mut harness);
}

/// Every synchronous link fails in the controller of the gateway.
#[test]
fn hands_free_asks_again_after_a_failed_link() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    for opcode in [
        op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION,
        op::SETUP_SYNCHRONOUS_CONNECTION,
    ] {
        let status = Status::UNSUPPORTED_FEATURE.raw();
        harness.pair.ca.set_status(opcode, status);
    }
    harness.hands_free.start_audio(harness.pair.now).unwrap();
    harness.drive();
    assert_asks_for_audio_again(&mut harness);
}

/// The gateway refuses, and another command was sent before its answer.
#[test]
fn hands_free_asks_again_after_a_refusal() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    let now = harness.pair.now;
    harness.hands_free.start_audio(now).unwrap();
    harness.hands_free.set_speaker_gain(now, 9).unwrap();
    while harness.hands_free.poll_action().is_some() {}
    harness.inject_at_from_agent(b"\r\nERROR\r\n\r\nOK\r\n");
    harness.drive();
    assert_asks_for_audio_again(&mut harness);
}

#[test]
fn repeated_hands_free_audio_request_while_setup_waits_does_not_block_hang_up() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    let now = harness.pair.now;
    let mut pending = PendingActions::new();

    // Hands-Free asks for audio; the gateway sends `+BCS: 2`, receives
    // `AT+BCS=2`, and submits the synchronous setup while the controller has
    // not answered yet.
    harness.hands_free.start_audio(now).unwrap();
    harness.drive_with(&mut pending, false);
    assert!(pending.is_empty());

    // Hands-Free asks again before the synchronous request arrives. The
    // gateway must answer `OK` without queuing a second setup behind the first.
    harness.at_trace.clear();
    harness.hands_free.start_audio(now).unwrap();
    harness.drive_with(&mut pending, false);
    assert!(pending.is_empty(), "{pending:?}");
    assert_eq!(
        harness.at_position(AtOrigin::AudioGateway, b"+BCS: 2"),
        None
    );
    assert!(harness.at_position(AtOrigin::AudioGateway, b"OK").is_some());

    // Complete the pending setup, then hang up cleanly.
    harness.drive_with(&mut pending, true);
    assert!(harness.agent.is_audio_active());
    assert!(harness.hands_free.is_audio_active());

    harness.agent.hang_up(now).unwrap();
    harness.drive_with(&mut pending, true);
    assert!(pending.is_empty(), "{pending:?}");
    assert_eq!(harness.pair.a.sco_connections().count(), 0);
}

#[test]
fn bcc_while_audio_is_active_answers_error_and_keeps_audio() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    let now = harness.pair.now;
    let mut pending = PendingActions::new();

    harness.agent.start_audio(now).unwrap();
    harness.drive_with(&mut pending, true);
    assert!(harness.agent.is_audio_active());
    assert!(harness.agent.next_deadline().is_some());

    harness.at_trace.clear();
    harness.inject_at_from_hands_free(b"AT+BCC\r");
    harness.drive_with(&mut pending, true);
    assert!(pending.is_empty(), "{pending:?}");
    assert!(
        harness
            .at_position(AtOrigin::AudioGateway, b"ERROR")
            .is_some()
    );
    assert_eq!(
        harness.at_position(AtOrigin::AudioGateway, b"+BCS: 2"),
        None
    );
    assert!(harness.agent.is_audio_active());
    assert!(harness.agent.next_deadline().is_some());

    harness.agent.hang_up(now).unwrap();
    harness.drive_with(&mut pending, true);
    assert!(pending.is_empty(), "{pending:?}");
    assert_eq!(harness.pair.a.sco_connections().count(), 0);
}

/// The request of the gateway is answered although a setup of this side waits.
#[test]
fn both_sides_can_open_the_narrowband_audio_at_once() {
    for setup_was_polled in [false, true] {
        let mut harness = Harness::new();
        harness.wait_for_slc();
        let now = harness.pair.now;
        let cod = bt_core::ClassOfDevice::UNSPECIFIED;
        let pair = &mut harness.pair;
        pair.b.set_sco_acceptance(true);
        pair.cb
            .connection_request(&mut pair.b, now, PEER_B, cod, 0x00);

        // The host knows of the request, the application does not yet.
        let mut pending = PendingActions::new();
        harness.hands_free.start_audio(now).unwrap();
        if setup_was_polled {
            drive(&mut harness.hands_free, &mut pair.b, now, &mut pending).unwrap();
        }
        for event in drain_core(&mut pair.b) {
            let event = shared_hfp::input(&event).unwrap();
            harness.hands_free.handle_core_event(now, &event).unwrap();
        }
        drive(&mut harness.hands_free, &mut pair.b, now, &mut pending).unwrap();
        let commands: Vec<_> = pair.cb.poll_commands(&mut pair.b);
        let opcodes: Vec<_> = commands.iter().map(|command| command.opcode).collect();
        assert_eq!(opcodes, [op::ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST]);
        assert!(pending.is_empty());
    }
}

/// Takes every queued action and returns the parameters of the setups.
fn requested_links(agent: &mut HfpAudioGateway<'_>) -> Vec<ScoParams> {
    let mut links = Vec::new();
    while let Some(action) = agent.poll_action() {
        if let HfpAction::SetupSco { params, .. } = action {
            links.push(params);
        }
    }
    links
}

#[test]
fn a_failed_narrowband_setup_goes_on_to_sco() {
    let mut harness = Harness::new();
    harness.wait_for_slc();
    let now = harness.pair.now;
    let status = Status::UNSUPPORTED_REMOTE_FEATURE;
    let failed = Event::ScoConnectionFailed {
        addr: PEER_A,
        status,
    };
    let failure = HfpEvent::Error(bt_classic_hfp::Error::Status(status));

    // A second call starts over.
    for _ in 0..2 {
        harness.agent.start_audio(now).unwrap();
        let mut expected = Some(ScoParams::cvsd_basic_esco());
        while let Some(params) = expected {
            assert_eq!(requested_links(&mut harness.agent), [params]);
            let mut events = core::iter::from_fn(|| harness.agent.poll_event());
            assert!(!events.any(|event| event == failure));
            harness.agent.handle_core_event(now, &failed).unwrap();
            expected = params.cvsd_fallback();
        }
        // Only the last failure reaches the application.
        assert_eq!(requested_links(&mut harness.agent), []);
        let mut events = core::iter::from_fn(|| harness.agent.poll_event());
        assert!(events.any(|event| event == failure));
    }
}

#[test]
fn a_rejected_enhanced_cvsd_setup_stays_with_cvsd() {
    let mut config = HfpConfig::audio_gateway(channel(SERVER_CHANNEL));
    config.sco_cvsd = ScoParams::cvsd_esco(EscoParams::cvsd(
        8_000,
        60,
        12,
        RetransmissionEffort::OptimizeLinkQuality,
    ));
    let mut harness = Harness::with_configs(config, HfpConfig::hands_free(), AG_DATABASE);
    harness.wait_for_slc();
    let now = harness.pair.now;

    harness.agent.start_audio(now).unwrap();
    assert_eq!(requested_links(&mut harness.agent), [config.sco_cvsd]);
    let failed = Event::ScoConnectionFailed {
        addr: PEER_A,
        status: Status::INVALID_HCI_COMMAND_PARAMETERS,
    };
    harness.agent.handle_core_event(now, &failed).unwrap();
    // The legacy command asks for the same link.
    assert_eq!(
        requested_links(&mut harness.agent),
        [ScoParams::cvsd_basic_esco()]
    );
}

#[test]
fn narrowband_audio_works_on_an_aes_ccm_link() {
    for from_gateway in [true, false] {
        let mut harness = Harness::new();
        harness.wait_for_slc();
        let (now, handle) = (harness.pair.now, harness.pair.handle);
        let cipher = EncryptionEnabled::OnAesCcm;
        let pair = &mut harness.pair;
        pair.ca
            .encryption_change_v2(&mut pair.a, now, Status::SUCCESS, handle, cipher, 16);
        pair.cb
            .encryption_change_v2(&mut pair.b, now, Status::SUCCESS, handle, cipher, 16);

        if from_gateway {
            harness.agent.start_audio(now).unwrap();
            harness.wait_for_audio();
        } else {
            harness.hands_free.start_audio(now).unwrap();
            harness.drive();
            assert!(harness.hands_free.is_audio_active());
        }
    }
}

#[test]
fn failed_wideband_setup_falls_back_to_cvsd_esco_on_an_aes_ccm_link() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    let (now, handle) = (harness.pair.now, harness.pair.handle);
    let cipher = EncryptionEnabled::OnAesCcm;
    harness.pair.ca.encryption_change_v2(
        &mut harness.pair.a,
        now,
        Status::SUCCESS,
        handle,
        cipher,
        16,
    );
    harness.pair.cb.encryption_change_v2(
        &mut harness.pair.b,
        now,
        Status::SUCCESS,
        handle,
        cipher,
        16,
    );
    harness.pair.ca.set_status(
        op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION,
        Status::UNSUPPORTED_FEATURE.raw(),
    );

    harness.agent.start_audio(now).unwrap();
    harness.wait_for_audio();

    let offers: Vec<_> = harness
        .at_lines(AtOrigin::AudioGateway)
        .filter(|line| line.starts_with(b"+BCS"))
        .collect();
    assert_eq!(offers, [b"+BCS: 2", b"+BCS: 1"]);
    assert_eq!(harness.agent.codec(), AudioCodec::Cvsd);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Cvsd);
    assert!(harness.agent.is_audio_active());
    assert!(harness.hands_free.is_audio_active());
}

#[test]
fn incoming_esco_request_keeps_eight_bit_sample_size_and_relaxes_msbc_latency() {
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);

    // 8-bit CVSD voice setting must stay 8-bit when accepting eSCO.
    let mut config = HfpConfig::hands_free();
    config.sco_cvsd.voice_setting = VoiceSetting::new(0x0040);
    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(config, shared_pcm::pcm_i16()).unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    hands_free
        .handle_core_event(
            now,
            &Event::ScoConnectionRequest {
                addr: PEER_B,
                link_type: ScoLinkType::Esco,
            },
        )
        .unwrap();
    let Some(HfpAction::AcceptSco { params, .. }) = hands_free.poll_action() else {
        panic!("expected an accept action");
    };
    assert_eq!(params.validate(), Ok(()));
    assert_eq!(params.pcm_sample_octets(), 1);
    let esco = params.esco.expect("CVSD accept carries an eSCO block");
    assert_eq!(esco.max_latency, 0xffff);
    assert_eq!(esco.retransmission_effort, RetransmissionEffort::DontCare);

    // Wideband mSBC accept also leaves latency and retransmissions to the initiator.
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    harness.agent.start_audio(now).unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
    harness.agent.hang_up(now).unwrap();
    harness.drive();

    harness
        .hands_free
        .handle_core_event(
            now,
            &Event::ScoConnectionRequest {
                addr: PEER_B,
                link_type: ScoLinkType::Esco,
            },
        )
        .unwrap();
    let Some(HfpAction::AcceptSco { params, .. }) = harness.hands_free.poll_action() else {
        panic!("expected an mSBC accept action");
    };
    assert_eq!(params.validate(), Ok(()));
    let esco = params.esco.expect("mSBC accept carries an eSCO block");
    assert_eq!(esco.max_latency, 0xffff);
    assert_eq!(esco.retransmission_effort, RetransmissionEffort::DontCare);
}

#[test]
fn a_rejected_enhanced_cvsd_setup_ignores_unused_outer_fields() {
    let mut config = HfpConfig::audio_gateway(channel(SERVER_CHANNEL));
    config.sco_cvsd = ScoParams::cvsd_esco(EscoParams::cvsd(
        8_000,
        60,
        12,
        RetransmissionEffort::OptimizeLinkQuality,
    ));
    config.sco_cvsd.max_latency = 0;
    config.sco_cvsd.voice_setting = VoiceSetting::new(0x0300);
    assert_eq!(config.sco_cvsd.validate(), Ok(()));

    let mut harness = Harness::with_configs(config, HfpConfig::hands_free(), AG_DATABASE);
    harness.wait_for_slc();
    let now = harness.pair.now;

    harness.agent.start_audio(now).unwrap();
    assert_eq!(requested_links(&mut harness.agent), [config.sco_cvsd]);
    let failed = Event::ScoConnectionFailed {
        addr: PEER_A,
        status: Status::INVALID_HCI_COMMAND_PARAMETERS,
    };
    harness.agent.handle_core_event(now, &failed).unwrap();
    let fallback = requested_links(&mut harness.agent);
    assert_eq!(fallback, [ScoParams::cvsd_basic_esco()]);
    assert_eq!(fallback[0].validate(), Ok(()));
}
