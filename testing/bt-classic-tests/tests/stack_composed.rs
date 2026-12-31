//! Composed-facade tests for `bt_classic::stack`.

#[cfg(feature = "map")]
use bt_classic::stack::MAP_NOTIFICATION_OWNER;
use bt_classic::stack::{
    A2DP_OWNER, AUDIO_OWNER, AVRCP_OWNER, ComposedStack, Config, DefaultComposedStack, HFP_OWNER,
    HSP_OWNER, HfpRoleConfig, HspRoleConfig, Media, RFCOMM_OWNER, SPP_OWNER,
};
#[cfg(feature = "sink")]
use bt_classic::stack::{A2dpRoleConfig, AvrcpRoleConfig};
#[cfg(any(feature = "pbap", feature = "map"))]
use bt_classic::stack::{OBEX_OWNER, ObexServerConfig};
#[cfg(feature = "sink")]
use bt_classic_a2dp::SinkConfig;
#[cfg(feature = "sink")]
use bt_classic_avrcp::AvrcpConfig;
use bt_classic_core::{
    AttributeRange, ChannelDirection, ChannelId, ConnectionResult, EncryptionEnabled, HostOps,
    L2capAction, L2capChannelParams, OwnerId, PendingActions, PsmPolicy, RoutedEvent, ScoParams,
    SecurityRequirements, SecurityState,
};
use bt_classic_core::{pcm::PcmBuffers, pcm::PcmRing};
#[cfg(feature = "sink")]
use bt_classic_hfp::HfpRole;
use bt_classic_hfp::{HfpConfig, HfpState};
#[cfg(feature = "sink")]
use bt_classic_hsp::HspRole;
use bt_classic_hsp::{HspConfig, HspState};
use bt_classic_rfcomm::{MccType, Pn, ServerChannel, frame, mcc};
use bt_core::{ConnHandle, Error, HostRejectReason, Role, Status, Uuid};

const HFP_CHANNEL: u8 = 3;
const HSP_CHANNEL: u8 = 4;
const SPP_CHANNEL: u8 = 5;
const FIRST: bt_core::BdAddr = bt_core::BdAddr::new([1; 6]);

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}

fn handle() -> ConnHandle {
    ConnHandle::new(1).unwrap()
}

fn cid() -> ChannelId {
    ChannelId::new(0x40).unwrap()
}

/// A recording `HostOps` double.
///
/// It claims every channel for the manager that first accepts or connects it,
/// so the core's owner checks behave as they do on a real stack.
struct FakeStack {
    psm_owners: [Option<(u16, OwnerId)>; 8],
    registered: usize,
    channel_owner: Option<OwnerId>,
    /// No channel accepts an SDU while this is set.
    busy: bool,
    sent: Vec<Vec<u8>>,
    sends: usize,
    connects: usize,
    accepts: usize,
    rejects: usize,
    disconnects: usize,
    sco_accepts: usize,
    sco_disconnects: Vec<ConnHandle>,
    sdp_connect_owners: Vec<OwnerId>,
    sdp_disconnect_owners: Vec<OwnerId>,
    sdp_search_owners: Vec<OwnerId>,
    sdp_continue_owners: Vec<OwnerId>,
}

impl FakeStack {
    fn new() -> Self {
        Self {
            psm_owners: [None; 8],
            registered: 0,
            // An inbound channel starts unowned so an owner may claim it.
            channel_owner: Some(OwnerId::UNOWNED),
            busy: false,
            sent: Vec::new(),
            sends: 0,
            connects: 0,
            accepts: 0,
            rejects: 0,
            disconnects: 0,
            sco_accepts: 0,
            sco_disconnects: Vec::new(),
            sdp_connect_owners: Vec::new(),
            sdp_disconnect_owners: Vec::new(),
            sdp_search_owners: Vec::new(),
            sdp_continue_owners: Vec::new(),
        }
    }

    fn owner_of(&self, psm: u16) -> Option<OwnerId> {
        self.psm_owners
            .iter()
            .flatten()
            .find(|(candidate, _)| *candidate == psm)
            .map(|(_, owner)| *owner)
    }
}

impl HostOps for FakeStack {
    fn register_psm(
        &mut self,
        _psm: bt_classic_core::Psm,
        _policy: PsmPolicy,
    ) -> Result<(), Error> {
        self.registered += 1;
        Ok(())
    }

    fn register_psm_for(
        &mut self,
        psm: bt_classic_core::Psm,
        owner: OwnerId,
        _policy: PsmPolicy,
    ) -> Result<(), Error> {
        self.registered += 1;
        if let Some(slot) = self.psm_owners.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some((psm.get(), owner));
        }
        Ok(())
    }

    fn psm_owner(&self, psm: bt_classic_core::Psm) -> Option<OwnerId> {
        self.owner_of(psm.get())
    }

    fn set_psm_owner(&mut self, psm: bt_classic_core::Psm, owner: OwnerId) -> Result<(), Error> {
        if let Some(slot) = self.psm_owners.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some((psm.get(), owner));
        }
        Ok(())
    }

    fn sdp_connect(&mut self, _now: bt_core::Instant, _handle: ConnHandle) -> Result<(), Error> {
        Ok(())
    }

    fn sdp_disconnect(&mut self, _handle: ConnHandle) -> Result<(), Error> {
        Ok(())
    }

    fn sdp_search_attributes(
        &mut self,
        _handle: ConnHandle,
        _pattern: &[Uuid],
        _attributes: &[AttributeRange],
        _max_bytes: u16,
    ) -> Result<(), Error> {
        Ok(())
    }

    fn sdp_continue(&mut self, _handle: ConnHandle) -> Result<(), Error> {
        Ok(())
    }

    fn sdp_connect_for(
        &mut self,
        _now: bt_core::Instant,
        _handle: ConnHandle,
        owner: OwnerId,
    ) -> Result<(), Error> {
        self.sdp_connect_owners.push(owner);
        Ok(())
    }

    fn sdp_disconnect_for(&mut self, _handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        self.sdp_disconnect_owners.push(owner);
        Ok(())
    }

    fn sdp_search_attributes_for(
        &mut self,
        _handle: ConnHandle,
        _pattern: &[Uuid],
        _attributes: &[AttributeRange],
        _max_bytes: u16,
        owner: OwnerId,
    ) -> Result<(), Error> {
        self.sdp_search_owners.push(owner);
        Ok(())
    }

    fn sdp_continue_for(&mut self, _handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        self.sdp_continue_owners.push(owner);
        Ok(())
    }

    fn l2cap_owner(&self, _cid: ChannelId) -> Option<OwnerId> {
        self.channel_owner
    }

    fn l2cap_set_owner(&mut self, _cid: ChannelId, owner: OwnerId) -> Result<(), Error> {
        self.channel_owner = Some(owner);
        Ok(())
    }

    fn l2cap_connect_with_params(
        &mut self,
        _now: bt_core::Instant,
        _handle: ConnHandle,
        _psm: bt_classic_core::Psm,
        _params: L2capChannelParams,
    ) -> Result<ChannelId, Error> {
        self.connects += 1;
        Ok(cid())
    }

    fn l2cap_accept_with_params(
        &mut self,
        _cid: ChannelId,
        _params: L2capChannelParams,
    ) -> Result<(), Error> {
        self.accepts += 1;
        Ok(())
    }

    fn l2cap_reject(&mut self, _cid: ChannelId, _result: ConnectionResult) -> Result<(), Error> {
        self.rejects += 1;
        Ok(())
    }

    fn l2cap_send(&mut self, _cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        if self.busy {
            return Err(Error::WouldBlock);
        }
        self.sent.push(data.to_vec());
        self.sends += 1;
        Ok(())
    }

    fn l2cap_disconnect(&mut self, _cid: ChannelId) -> Result<(), Error> {
        self.disconnects += 1;
        Ok(())
    }

    fn sco_send(&mut self, _handle: ConnHandle, _data: &[u8]) -> Result<(), Error> {
        Ok(())
    }

    fn setup_sco(
        &mut self,
        _now: bt_core::Instant,
        _handle: ConnHandle,
        _params: ScoParams,
    ) -> Result<(), Error> {
        Ok(())
    }

    fn accept_sco(
        &mut self,
        _now: bt_core::Instant,
        _handle: ConnHandle,
        _params: ScoParams,
    ) -> Result<(), Error> {
        self.sco_accepts += 1;
        Ok(())
    }

    fn reject_sco(&mut self, _handle: ConnHandle, _reason: HostRejectReason) -> Result<(), Error> {
        Ok(())
    }

    fn disconnect_sco(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.sco_disconnects.push(handle);
        Ok(())
    }
}

struct Fixture {
    stack: ComposedStack<'static>,
    fake: FakeStack,
}

fn fixture() -> Fixture {
    let mut fixture = fixture_unlistened();
    fixture.stack.listen(bt_core::Instant::ZERO).unwrap();
    fixture
}

fn fixture_unlistened() -> Fixture {
    fixture_unlistened_with(|_| {})
}

fn fixture_unlistened_with(configure: impl FnOnce(&mut Config)) -> Fixture {
    // Leak the PCM storage so the stack can borrow it for the test's lifetime.
    let a2dp = std::boxed::Box::leak(std::boxed::Box::new([0i16; 512]));
    let hfp_tx = std::boxed::Box::leak(std::boxed::Box::new([0i16; 256]));
    let hfp_rx = std::boxed::Box::leak(std::boxed::Box::new([0i16; 256]));
    let hsp_tx = std::boxed::Box::leak(std::boxed::Box::new([0u8; 256]));
    let hsp_rx = std::boxed::Box::leak(std::boxed::Box::new([0u8; 256]));

    let mut config = Config::default();
    config.hfp = Some(HfpRoleConfig::AudioGateway(HfpConfig::audio_gateway(
        channel(HFP_CHANNEL),
    )));
    config.hsp = Some(HspRoleConfig::AudioGateway(HspConfig::audio_gateway(
        channel(HSP_CHANNEL),
    )));
    config.spp = Some(bt_classic_spp::SppConfig::server(channel(SPP_CHANNEL)));
    configure(&mut config);
    let media = Media::new()
        .with_a2dp(PcmRing::new(a2dp))
        .with_hfp(PcmBuffers::new(hfp_tx, hfp_rx))
        .with_hsp(PcmBuffers::new(hsp_tx, hsp_rx));

    let stack = ComposedStack::new(config, media).unwrap();
    let mut fake = FakeStack::new();
    stack.register(&mut fake).unwrap();
    Fixture { stack, fake }
}

fn control_frame(dlci: u8, command: bool, control: u8) -> std::vec::Vec<u8> {
    let mut buffer = [0u8; 8];
    let len = frame::encode(&mut buffer, dlci, command, control, None, &[]).unwrap();
    buffer[..len].to_vec()
}

fn pn_frame(dlci: u8) -> std::vec::Vec<u8> {
    let pn = Pn {
        dlci,
        flow_control: 0,
        priority: 0,
        ack_timer: 0,
        max_frame_size: 127,
        max_retransmissions: 0,
        credits: 0,
    };
    let mut value = [0u8; Pn::LEN];
    pn.encode(&mut value);
    let mut info = [0u8; 16];
    let len = mcc::encode_info(&mut info, MccType::Pn, true, &value).unwrap();
    let mut buffer = [0u8; 32];
    let frame_len = frame::encode(
        &mut buffer,
        0,
        true,
        frame::control(frame::FrameType::Uih, false),
        None,
        &info[..len],
    )
    .unwrap();
    buffer[..frame_len].to_vec()
}

fn data_frame(dlci: u8, data: &[u8]) -> std::vec::Vec<u8> {
    let mut buffer = [0u8; 128];
    let len = frame::encode(
        &mut buffer,
        dlci,
        true,
        frame::control(frame::FrameType::Uih, false),
        None,
        data,
    )
    .unwrap();
    buffer[..len].to_vec()
}

fn open_dlc(fixture: &mut Fixture, dlci: u8) {
    let now = bt_core::Instant::ZERO;
    let pn = pn_frame(dlci);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let sabm = control_frame(dlci, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
}

fn connected_event() -> bt_classic_core::Event<'static> {
    bt_classic_core::Event::Connected {
        handle: handle(),
        addr: FIRST,
        role: Role::Central,
        encryption: Default::default(),
    }
}

fn l2cap_data(data: &[u8]) -> bt_classic_core::Event<'_> {
    bt_classic_core::Event::L2capData {
        handle: handle(),
        cid: cid(),
        data,
    }
}

fn open_inbound_mux(fixture: &mut Fixture) {
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelRequest {
                    handle: handle(),
                    cid: cid(),
                    psm: bt_classic_rfcomm::PSM,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelOpened {
                    handle: handle(),
                    cid: cid(),
                    psm: bt_classic_rfcomm::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Inbound,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();

    let sabm = control_frame(0, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
}

#[test]
fn register_assigns_one_owner_per_profile() {
    let fixture = fixture();
    assert!(fixture.fake.registered >= 2);
    assert_eq!(
        fixture.fake.owner_of(bt_classic_rfcomm::PSM),
        Some(RFCOMM_OWNER)
    );
    assert_eq!(fixture.fake.owner_of(0x0019), Some(A2DP_OWNER));
    assert_eq!(fixture.fake.owner_of(0x0017), Some(AVRCP_OWNER));
    assert_eq!(fixture.fake.owner_of(0x0100), None);
    assert_ne!(A2DP_OWNER, AVRCP_OWNER);
    assert_ne!(A2DP_OWNER, RFCOMM_OWNER);
    assert_ne!(SPP_OWNER, AUDIO_OWNER);
    assert_ne!(HFP_OWNER, HSP_OWNER);
    assert_eq!(HFP_OWNER, AUDIO_OWNER);
}

#[test]
fn listen_registers_every_server_channel_once_the_link_is_up() {
    let mut fixture = fixture();
    fixture
        .stack
        .handle_event(
            bt_core::Instant::ZERO,
            RoutedEvent::new(connected_event(), None),
        )
        .unwrap();
    assert!(fixture.stack.is_listening_on(channel(HFP_CHANNEL)));
    assert!(fixture.stack.is_listening_on(channel(HSP_CHANNEL)));
    assert!(fixture.stack.is_listening_on(channel(SPP_CHANNEL)));
    assert!(!fixture.stack.is_listening_on(channel(9)));
}

#[cfg(feature = "pbap")]
#[test]
fn pbap_server_registers_its_psm_and_server_channel() {
    let mut fixture = fixture_unlistened_with(|config| {
        config.obex_server = Some(ObexServerConfig::Pbap(bt_classic_pbap::PbapConfig {
            security: Some(bt_classic_core::SecurityRequirements::NONE),
            rfcomm_server_channel: channel(6),
            ..bt_classic_pbap::PbapConfig::DEFAULT
        }));
    });

    assert!(fixture.stack.uses_rfcomm());
    assert_eq!(
        fixture.fake.owner_of(bt_classic_pbap::PSM),
        Some(OBEX_OWNER)
    );
    assert!(fixture.stack.pbap().is_some());

    let now = bt_core::Instant::ZERO;
    fixture.stack.listen(now).unwrap();
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.is_listening_on(channel(6)));
}

#[cfg(feature = "map")]
#[test]
fn map_servers_register_their_psms_and_server_channels() {
    let map_config = bt_classic_map::MapConfig {
        security: Some(bt_classic_core::SecurityRequirements::NONE),
        mas_rfcomm_server_channel: channel(7),
        mns_rfcomm_server_channel: channel(8),
        ..bt_classic_map::MapConfig::DEFAULT
    };
    let mut fixture = fixture_unlistened_with(|config| {
        config.obex_server = Some(ObexServerConfig::Map(map_config));
        config.map_notification = Some(map_config);
    });

    assert_eq!(fixture.fake.owner_of(bt_classic_map::PSM), Some(OBEX_OWNER));
    assert_eq!(
        fixture.fake.owner_of(bt_classic_map::MNS_PSM),
        Some(MAP_NOTIFICATION_OWNER)
    );
    assert!(fixture.stack.map().is_some());
    assert!(fixture.stack.map_notification().is_some());

    let now = bt_core::Instant::ZERO;
    fixture.stack.listen(now).unwrap();
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.is_listening_on(channel(7)));
    assert!(fixture.stack.is_listening_on(channel(8)));
}

#[cfg(feature = "sink")]
#[test]
fn config_selects_sink_roles() {
    let mut fixture = fixture_unlistened_with(|config| {
        config.a2dp = Some(A2dpRoleConfig::Sink(SinkConfig::default()));
        config.avrcp = Some(AvrcpRoleConfig::Controller(AvrcpConfig::default()));
        config.hfp = Some(HfpRoleConfig::HandsFree(HfpConfig::hands_free()));
        let mut hsp = HspConfig::headset();
        hsp.server_channel = channel(HSP_CHANNEL);
        config.hsp = Some(HspRoleConfig::Headset(hsp));
        config.spp = None;
    });

    assert!(fixture.stack.a2dp_sink().is_some());
    assert!(fixture.stack.a2dp_source().is_none());
    assert!(fixture.stack.avrcp_controller().is_some());
    assert!(fixture.stack.avrcp_target().is_none());
    assert_eq!(fixture.stack.hfp().unwrap().role(), HfpRole::HandsFree);
    assert_eq!(fixture.stack.hsp().unwrap().role(), HspRole::Headset);

    let now = bt_core::Instant::ZERO;
    fixture.stack.listen(now).unwrap();
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    assert!(fixture.stack.is_listening_on(channel(HFP_CHANNEL)));
    assert!(fixture.stack.is_listening_on(channel(HSP_CHANNEL)));
}

#[test]
fn config_selects_audio_profiles_at_listen() {
    let mut fixture = fixture_unlistened_with(|config| {
        config.hsp = None;
    });
    let now = bt_core::Instant::ZERO;
    fixture.stack.listen(now).unwrap();
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    assert!(fixture.stack.is_listening_on(channel(HFP_CHANNEL)));
    assert!(!fixture.stack.is_listening_on(channel(HSP_CHANNEL)));
    // Non-audio RFCOMM profiles still listen.
    assert!(fixture.stack.is_listening_on(channel(SPP_CHANNEL)));
    assert!(fixture.stack.hfp().is_some());
    assert!(fixture.stack.hsp().is_none());
}

#[test]
fn a_foreign_action_on_an_owned_channel_is_rejected() {
    let mut fake = FakeStack::new();
    fake.l2cap_set_owner(cid(), A2DP_OWNER).unwrap();
    let mut pending = PendingActions::new();
    let result = L2capAction::Disconnect { cid: cid() }.apply_for(
        AVRCP_OWNER,
        &mut fake,
        bt_core::Instant::ZERO,
        &mut pending,
    );
    assert_eq!(result, Err(Error::NotOwner));
    assert_eq!(fake.disconnects, 0);
}

#[test]
fn rfcomm_routes_each_inbound_dlc_to_the_owning_profile() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);

    // DLCI 6 is server channel 3: the HFP Audio Gateway.
    let pn = pn_frame(6);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let sabm = control_frame(6, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    assert_eq!(fixture.stack.hfp().unwrap().dlci(), Some(6));
    // The SPP facade must not answer another profile's DLC.
    assert!(!fixture.stack.spp().unwrap().is_connected());

    // DLCI 8 is server channel 4: the HSP Audio Gateway.
    let pn = pn_frame(8);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    let sabm = control_frame(8, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.stack.hsp().unwrap().dlci(), Some(8));

    // DLCI 10 is server channel 5: SPP.
    let pn = pn_frame(10);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let sabm = control_frame(10, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.spp().unwrap().is_connected());
    // HFP still owns only its own DLC.
    assert_eq!(fixture.stack.hfp().unwrap().dlci(), Some(6));
}

#[test]
fn the_serial_port_reports_when_it_can_send_again() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);
    open_dlc(&mut fixture, 10);
    while fixture.stack.spp().unwrap().poll_event().is_some() {}

    // The port takes a part, the application waits for WriteReady with the rest.
    let payload = [0x5a; 8192];
    let accepted = fixture.stack.spp().unwrap().send(&payload).unwrap();
    assert!(accepted > 0 && accepted < payload.len());
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.spp().unwrap().poll_event().is_none());

    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capTxReady { cid: cid() },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    assert!(matches!(
        fixture.stack.spp().unwrap().poll_event(),
        Some(bt_classic_spp::SppEvent::WriteReady { dlci: 10, .. })
    ));
    assert!(
        fixture
            .stack
            .spp()
            .unwrap()
            .send(&payload[accepted..])
            .unwrap()
            > 0
    );
}

#[test]
fn a_busy_channel_loses_no_rfcomm_frame() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);
    open_dlc(&mut fixture, SPP_CHANNEL << 1);
    fixture.fake.sent.clear();

    // More frames than the retry queue holds become ready while L2CAP is busy.
    fixture.fake.busy = true;
    let payload: Vec<u8> = (0..1000u16).map(|index| (index / 7) as u8).collect();
    let accepted = fixture.stack.spp().unwrap().send(&payload).unwrap();
    assert!(accepted >= 5 * 127, "accepted {accepted}");
    for _ in 0..3 {
        fixture.stack.service(now, &mut fixture.fake).unwrap();
    }
    fixture.fake.busy = false;
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    let mut received = Vec::new();
    for sdu in &fixture.fake.sent {
        received.extend_from_slice(frame::parse(sdu).unwrap().0.info);
    }
    assert_eq!(received, payload[..accepted]);
}

#[test]
fn a_profile_connects_on_the_multiplexer_that_the_peer_started() {
    const PEER_CHANNEL: u8 = 9;
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);
    open_dlc(&mut fixture, HFP_CHANNEL << 1);
    fixture.fake.sent.clear();

    fixture
        .stack
        .spp()
        .unwrap()
        .connect_channel(now, FIRST, channel(PEER_CHANNEL))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    let (frame, _) = frame::parse(&fixture.fake.sent[0]).unwrap();
    let command = mcc::Mcc::parse(frame.info).unwrap();
    let pn = Pn::parse(command.value).unwrap();
    // Direction bit 1: the multiplexer responder opens this channel.
    assert_eq!(pn.dlci, (PEER_CHANNEL << 1) | 1);
}

#[test]
fn a_refused_connection_reaches_the_profile_that_asked() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    fixture
        .stack
        .spp()
        .unwrap()
        .connect_channel(now, FIRST, channel(9))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.fake.connects, 1);

    let reason = Status::REJECTED_DUE_TO_SECURITY_REASONS;
    let refused = bt_classic_core::Event::L2capChannelClosed {
        handle: handle(),
        cid: cid(),
        psm: bt_classic_rfcomm::PSM,
        direction: ChannelDirection::Outbound,
        reason,
    };
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(refused, Some(RFCOMM_OWNER)))
        .unwrap();

    let mut spp = fixture.stack.spp().unwrap();
    assert_eq!(spp.state(), bt_classic_spp::SppState::Listening);
    assert!(
        std::iter::from_fn(|| spp.poll_event().map(|event| matches!(
            event,
            bt_classic_spp::SppEvent::Disconnected { reason: got, .. } if got == reason
        )))
        .any(|reported| reported)
    );
    assert!(
        !std::iter::from_fn(|| fixture.stack.hfp().and_then(|hfp| hfp.poll_event()))
            .any(|event| matches!(event, bt_classic_hfp::HfpEvent::Disconnected { .. }))
    );
}

#[test]
fn hfp_and_hsp_share_one_rfcomm_session() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);

    open_dlc(&mut fixture, 6);
    open_dlc(&mut fixture, 8);

    assert_eq!(fixture.stack.hfp().unwrap().dlci(), Some(6));
    assert_eq!(fixture.stack.hsp().unwrap().dlci(), Some(8));

    // HSP data on DLCI 8 reaches only the HSP engine. `AT+CKPD` makes the HSP
    // Audio Gateway emit a button event and queue one `OK`.
    let before = fixture.fake.sends;
    let frame = data_frame(8, b"AT+CKPD=200\r");
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(l2cap_data(&frame), Some(RFCOMM_OWNER)),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    let hsp_events: std::vec::Vec<_> =
        std::iter::from_fn(|| fixture.stack.hsp().and_then(|hsp| hsp.poll_event())).collect();
    assert!(
        hsp_events
            .iter()
            .any(|event| matches!(event, bt_classic_hsp::HspEvent::ButtonPressed { .. }))
    );
    assert_eq!(
        fixture.fake.sends,
        before + 1,
        "only the HSP engine answered the HSP command"
    );

    // HFP data on DLCI 6 reaches only the HFP engine. The Audio Gateway answers
    // `AT+BRSF` without producing an HSP button event.
    let before = fixture.fake.sends;
    let frame = data_frame(6, b"AT+BRSF=0\r");
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(l2cap_data(&frame), Some(RFCOMM_OWNER)),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(
        fixture.fake.sends > before,
        "the HFP engine answered the HFP command"
    );
    assert!(
        !std::iter::from_fn(|| fixture.stack.hsp().and_then(|hsp| hsp.poll_event()))
            .any(|event| matches!(event, bt_classic_hsp::HspEvent::ButtonPressed { .. }))
    );

    // The first opened audio profile owns the single SCO link. A broadcast SCO
    // request must reach only HFP, not both engines.
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::ScoConnectionRequest {
                    addr: FIRST,
                    link_type: bt_classic_core::ScoLinkType::Sco,
                },
                None,
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.fake.sco_accepts, 1);

    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::ScoConnected {
                    handle: ConnHandle::new(2).unwrap(),
                    acl_handle: handle(),
                    addr: FIRST,
                    link_type: bt_classic_core::ScoLinkType::Sco,
                },
                None,
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.hfp().unwrap().is_audio_active());
    assert!(!fixture.stack.hsp().unwrap().is_audio_active());
}

#[test]
fn audio_profiles_tag_their_sdp_transactions_with_distinct_owners() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();

    fixture.stack.hfp().unwrap().connect(now, FIRST).unwrap();
    fixture.stack.hsp().unwrap().connect(now, FIRST).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    assert_eq!(
        fixture.fake.sdp_connect_owners,
        std::vec![HFP_OWNER, HSP_OWNER],
        "each audio profile starts its own SDP transaction"
    );
}

#[test]
fn link_teardown_resets_every_rfcomm_profile() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);

    let pn = pn_frame(10);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    let sabm = control_frame(10, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.spp().unwrap().is_connected());

    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::Disconnected {
                    handle: handle(),
                    addr: FIRST,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                },
                None,
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    assert!(!fixture.stack.spp().unwrap().is_connected());
    assert_eq!(
        (
            fixture.stack.hfp().unwrap().dlci(),
            fixture.stack.hsp().unwrap().dlci()
        ),
        (None, None)
    );
    assert_eq!(fixture.stack.rfcomm_handle(), None);
}

#[test]
fn disconnect_rfcomm_tears_down_every_rfcomm_profile() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    open_inbound_mux(&mut fixture);

    let pn = pn_frame(10);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&pn), Some(RFCOMM_OWNER)))
        .unwrap();
    let sabm = control_frame(10, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&sabm), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.spp().unwrap().is_connected());

    fixture.stack.disconnect_rfcomm(now).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    assert!(!fixture.stack.spp().unwrap().is_connected());
    assert_eq!(
        (
            fixture.stack.hfp().unwrap().dlci(),
            fixture.stack.hsp().unwrap().dlci()
        ),
        (None, None)
    );

    // A second teardown on an already-closing session is a no-op.
    fixture.stack.disconnect_rfcomm(now).unwrap();
}

#[test]
fn custom_const_capacities_and_default_alias_construct() {
    type Small = ComposedStack<'static, 4, 512, 512, 8, 60, 8, 8>;
    let stack: Small = ComposedStack::new(Config::empty(), Media::new()).unwrap();
    assert!(!stack.uses_rfcomm());

    let _: DefaultComposedStack<'static> =
        ComposedStack::new(Config::empty(), Media::new()).unwrap();
}

#[test]
fn deadlines_aggregate_the_session_and_profiles() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    assert_eq!(fixture.stack.next_deadline(), None);

    // Start an outbound SPP DLC. RFCOMM opens its multiplexer and arms the
    // SABM response timer, so the session contributes a deadline.
    fixture
        .stack
        .spp()
        .unwrap()
        .connect_channel(now, FIRST, channel(1))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelOpened {
                    handle: handle(),
                    cid: cid(),
                    psm: bt_classic_rfcomm::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();

    let session_deadline = fixture.stack.next_deadline();
    assert!(
        session_deadline.is_some(),
        "an in-flight multiplexer procedure has a deadline"
    );

    // Every profile's own deadline is also considered; none of the idle
    // profiles has one yet, so the aggregate is the session deadline.
    let aggregate = fixture.stack.next_deadline();
    assert_eq!(aggregate, session_deadline);
}

#[test]
fn avrcp_events_do_not_touch_the_a2dp_source() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();

    // An AVRCP-owned channel closes; A2DP never sees it.
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelClosed {
                    handle: handle(),
                    cid: ChannelId::new(0x41).unwrap(),
                    psm: 0x0017,
                    direction: bt_classic_core::ChannelDirection::Outbound,
                    reason: Status::SUCCESS,
                },
                Some(AVRCP_OWNER),
            ),
        )
        .unwrap();

    assert!(fixture.stack.a2dp_source().is_some());
    // The A2DP source is still constructed and idle after an AVRCP-only event.
    assert_eq!(
        fixture.stack.a2dp_source().unwrap().state(),
        bt_classic_a2dp::SourceState::Idle
    );
}

#[test]
fn sibling_refused_connect_preserves_listening_and_discovering_profiles() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    // HFP starts SDP discovery; HSP is listening; SPP's RFCOMM L2CAP is refused.
    fixture.stack.hfp().unwrap().connect(now, FIRST).unwrap();
    fixture
        .stack
        .spp()
        .unwrap()
        .connect_channel(now, FIRST, channel(9))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(
        fixture.stack.hfp().unwrap().state(),
        bt_classic_hfp::HfpState::Discovering
    );
    assert_eq!(
        fixture.stack.hsp().unwrap().state(),
        bt_classic_hsp::HspState::Listening
    );

    // Peer refuses SPP's L2CAP channel -> Closed { dlci: 0 } broadcast.
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelClosed {
                    handle: handle(),
                    cid: ChannelId::new(0x41).unwrap(),
                    psm: bt_classic_rfcomm::PSM,
                    direction: ChannelDirection::Outbound,
                    reason: Status::CONNECTION_TIMEOUT,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    assert_eq!(
        fixture.stack.hfp().unwrap().state(),
        bt_classic_hfp::HfpState::Discovering
    );
    assert_eq!(
        fixture.stack.hsp().unwrap().state(),
        bt_classic_hsp::HspState::Listening
    );

    // Calling disconnect_rfcomm() does not disturb HFP Discovering and keeps HSP Listening.
    fixture.stack.disconnect_rfcomm(now).unwrap();
    assert_eq!(
        fixture.stack.hfp().unwrap().state(),
        bt_classic_hfp::HfpState::Discovering
    );
    assert_eq!(
        fixture.stack.hsp().unwrap().state(),
        bt_classic_hsp::HspState::Listening
    );
}

#[test]
fn rejecting_inbound_dlc_does_not_abort_outbound_connect_on_same_channel() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    // Connect SPP outbound to peer's channel 6 (outbound DLCI 12); channel 6 is
    // not owned locally, so an inbound SABM on channel 6 (DLCI 13) is rejected.
    fixture
        .stack
        .spp()
        .unwrap()
        .connect_channel(now, FIRST, channel(6))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelOpened {
                    handle: handle(),
                    cid: cid(),
                    psm: bt_classic_rfcomm::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let ua0 = control_frame(0, true, frame::control(frame::FrameType::Ua, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&ua0), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    // Peer sends inbound SABM for unowned channel 6 (DLCI 13 = (6 << 1) | 1);
    // the stack rejects it and broadcasts Closed { dlci: 13 }.
    let sabm13 = control_frame(13, false, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(l2cap_data(&sabm13), Some(RFCOMM_OWNER)),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    // Outbound connect on DLCI 12 must still be active and complete on UA(12).
    assert_eq!(
        fixture.stack.spp().unwrap().state(),
        bt_classic_spp::SppState::Connecting
    );
    let mut pn_val = [0u8; Pn::LEN];
    Pn {
        dlci: 12,
        flow_control: 0,
        priority: 0,
        ack_timer: 0,
        max_frame_size: 127,
        max_retransmissions: 0,
        credits: 0,
    }
    .encode(&mut pn_val);
    let mut info = [0u8; 16];
    let info_len = mcc::encode_info(&mut info, MccType::Pn, false, &pn_val).unwrap();
    let mut buf = [0u8; 32];
    let pn_len = frame::encode(
        &mut buf,
        0,
        false,
        frame::control(frame::FrameType::Uih, false),
        None,
        &info[..info_len],
    )
    .unwrap();
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(l2cap_data(&buf[..pn_len]), Some(RFCOMM_OWNER)),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let ua12 = control_frame(12, true, frame::control(frame::FrameType::Ua, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&ua12), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.spp().unwrap().is_connected());
}

/// A second device, on another link than [`connected_event`].
const SECOND: bt_core::BdAddr = bt_core::BdAddr::new([2; 6]);

fn second_handle() -> ConnHandle {
    ConnHandle::new(2).unwrap()
}

fn second_connected_event() -> bt_classic_core::Event<'static> {
    bt_classic_core::Event::Connected {
        handle: second_handle(),
        addr: SECOND,
        role: Role::Central,
        encryption: Default::default(),
    }
}

fn close_dlc(fixture: &mut Fixture, dlci: u8) {
    let now = bt_core::Instant::ZERO;
    let disc = control_frame(dlci, true, frame::control(frame::FrameType::Disc, true));
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(l2cap_data(&disc), Some(RFCOMM_OWNER)))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
}

/// Passes on an event that belongs to no profile, then runs a service pass.
fn pass_event(fixture: &mut Fixture, event: bt_classic_core::Event<'_>) {
    let now = bt_core::Instant::ZERO;
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(event, None))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
}

/// A stack that serves the first of two links, with or without voice profiles.
fn two_link_fixture(voice: bool, security: Option<SecurityRequirements>) -> Fixture {
    let mut fixture = fixture_unlistened_with(|config| {
        if !voice {
            (config.hfp, config.hsp) = (None, None);
        }
        let spp = bt_classic_spp::SppConfig::server(channel(SPP_CHANNEL));
        config.spp = Some(spp.with_security(security));
    });
    fixture.stack.listen(bt_core::Instant::ZERO).unwrap();
    pass_event(&mut fixture, connected_event());
    pass_event(&mut fixture, second_connected_event());
    fixture
}

/// Returns whether HFP, HSP and SPP have reported an error.
fn reported_errors(fixture: &mut Fixture) -> [bool; 3] {
    use {bt_classic_hfp::HfpEvent, bt_classic_hsp::HspEvent, bt_classic_spp::SppEvent};
    const LOOP_BOUND: usize = 10_000;
    let mut reported = [false; 3];
    for _ in 0..LOOP_BOUND {
        let Some(event) = fixture.stack.hfp().unwrap().poll_event() else {
            break;
        };
        reported[0] |= matches!(event, HfpEvent::Error(_));
    }
    for _ in 0..LOOP_BOUND {
        let Some(event) = fixture.stack.hsp().unwrap().poll_event() else {
            break;
        };
        reported[1] |= matches!(event, HspEvent::Error(_));
    }
    let mut spp = fixture.stack.spp().unwrap();
    for _ in 0..LOOP_BOUND {
        let Some(event) = spp.poll_event() else {
            break;
        };
        reported[2] |= matches!(event, SppEvent::Error(_));
    }
    reported
}

/// The profiles share one session, which follows one link. A profile does not
/// take it away from the others.
#[test]
fn a_connect_to_another_device_leaves_the_other_servers_alone() {
    let mut fixture = two_link_fixture(true, None);
    let now = bt_core::Instant::ZERO;
    let mut spp = fixture.stack.spp().unwrap();
    assert!(spp.connect_channel(now, SECOND, channel(9)).is_err());
    fixture.stack.hfp().unwrap().connect(now, SECOND).unwrap();
    fixture.stack.hsp().unwrap().connect(now, SECOND).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    assert_eq!(reported_errors(&mut fixture), [true, true, false]);
    assert_eq!(fixture.stack.rfcomm_handle(), Some(handle()));
    for raw in [HFP_CHANNEL, HSP_CHANNEL, SPP_CHANNEL] {
        assert!(fixture.stack.is_listening_on(channel(raw)));
    }
    assert_eq!(fixture.fake.connects, 0);
}

/// The link of the other device can come up after the request, too.
#[test]
fn a_waiting_connect_that_cannot_start_is_reported() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    pass_event(&mut fixture, connected_event());
    fixture.stack.hfp().unwrap().connect(now, SECOND).unwrap();
    fixture.stack.hsp().unwrap().connect(now, SECOND).unwrap();
    fixture.stack.spp().unwrap().connect(now, SECOND).unwrap();
    assert_eq!(reported_errors(&mut fixture), [false; 3]);

    pass_event(&mut fixture, second_connected_event());
    assert_eq!(reported_errors(&mut fixture), [true; 3]);
    assert_eq!(fixture.stack.rfcomm_handle(), Some(handle()));
}

#[test]
fn the_only_server_moves_to_the_device_that_it_connects_to() {
    let mut fixture = two_link_fixture(false, None);
    let now = bt_core::Instant::ZERO;
    // The peer uses the serial port, and the application ends that.
    open_inbound_mux(&mut fixture);
    open_dlc(&mut fixture, SPP_CHANNEL << 1);
    let mut spp = fixture.stack.spp().unwrap();
    assert!(spp.is_connected());
    spp.disconnect(now).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    // The session still closes the multiplexer on the first link.
    let mut spp = fixture.stack.spp().unwrap();
    spp.connect_channel(now, SECOND, channel(9)).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.fake.connects, 0);
    let closed = control_frame(0, true, frame::control(frame::FrameType::Ua, true));
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(l2cap_data(&closed), Some(RFCOMM_OWNER)),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.fake.connects, 1);
    assert_eq!(fixture.stack.rfcomm_handle(), Some(second_handle()));
    assert!(fixture.stack.is_listening_on(channel(SPP_CHANNEL)));
}

#[test]
fn the_end_of_an_attempt_says_nothing_about_the_next_device() {
    let mut fixture = two_link_fixture(false, None);
    let now = bt_core::Instant::ZERO;
    let mut spp = fixture.stack.spp().unwrap();
    spp.connect_channel(now, FIRST, channel(9)).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let mut spp = fixture.stack.spp().unwrap();
    spp.disconnect(now).unwrap();
    spp.connect_channel(now, SECOND, channel(9)).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.fake.connects, 2);

    let mut spp = fixture.stack.spp().unwrap();
    assert_eq!(spp.state(), bt_classic_spp::SppState::Connecting);
    for _ in 0..10_000 {
        let Some(event) = spp.poll_event() else {
            break;
        };
        assert!(!matches!(
            event,
            bt_classic_spp::SppEvent::Disconnected { .. }
        ));
    }
}

#[test]
fn a_profile_knows_the_security_of_a_link_that_it_did_not_follow() {
    let required = SecurityRequirements {
        authentication: true,
        encryption: true,
        ..SecurityRequirements::NONE
    };
    let mut fixture = two_link_fixture(false, Some(required));
    let now = bt_core::Instant::ZERO;
    pass_event(
        &mut fixture,
        bt_classic_core::Event::EncryptionChanged {
            handle: second_handle(),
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
    );
    let mut spp = fixture.stack.spp().unwrap();
    spp.connect_channel(now, SECOND, channel(9)).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.fake.connects, 1);
}

#[test]
fn a_request_waits_while_another_device_uses_the_session() {
    let mut fixture = fixture();
    let now = bt_core::Instant::ZERO;
    pass_event(&mut fixture, connected_event());
    fixture.stack.hfp().unwrap().connect(now, SECOND).unwrap();
    fixture.stack.hsp().unwrap().connect(now, SECOND).unwrap();
    fixture.stack.spp().unwrap().connect(now, SECOND).unwrap();

    // Another device opens the multiplexer for a service that is not here, and
    // closes it again.
    open_inbound_mux(&mut fixture);
    close_dlc(&mut fixture, 0);
    let stack = &mut fixture.stack;
    assert_eq!(stack.hfp().unwrap().state(), HfpState::WaitingForLink);
    assert_eq!(stack.hsp().unwrap().state(), HspState::WaitingForLink);
    assert_eq!(
        stack.spp().unwrap().state(),
        bt_classic_spp::SppState::WaitingForLink
    );
}

/// Disconnecting another ACL link must not wipe the shared RFCOMM DLCI table
/// of the link that is in use.
#[test]
fn other_link_disconnect_preserves_active_dlc() {
    let mut fixture = fixture_unlistened();
    let now = bt_core::Instant::ZERO;
    pass_event(&mut fixture, connected_event());
    pass_event(&mut fixture, second_connected_event());

    // SPP moves the shared session to SECOND and opens a channel there.
    fixture
        .stack
        .spp()
        .unwrap()
        .connect_channel(now, SECOND, channel(9))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelOpened {
                    handle: second_handle(),
                    cid: cid(),
                    psm: bt_classic_rfcomm::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let ua0 = control_frame(0, true, frame::control(frame::FrameType::Ua, true));
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capData {
                    handle: second_handle(),
                    cid: cid(),
                    data: &ua0,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let mut pn_val = [0u8; 8];
    Pn {
        dlci: 18,
        flow_control: 0,
        priority: 0,
        ack_timer: 0,
        max_frame_size: 127,
        max_retransmissions: 0,
        credits: 0,
    }
    .encode(&mut pn_val);
    let mut info = [0u8; 16];
    let info_len = mcc::encode_info(&mut info, MccType::Pn, false, &pn_val).unwrap();
    let mut buf = [0u8; 32];
    let pn_len = frame::encode(
        &mut buf,
        0,
        false,
        frame::control(frame::FrameType::Uih, false),
        None,
        &info[..info_len],
    )
    .unwrap();
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capData {
                    handle: second_handle(),
                    cid: cid(),
                    data: &buf[..pn_len],
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let ua18 = control_frame(18, true, frame::control(frame::FrameType::Ua, true));
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capData {
                    handle: second_handle(),
                    cid: cid(),
                    data: &ua18,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert!(fixture.stack.spp().unwrap().is_connected());

    // FIRST disconnects; SECOND's DLC routing must stay intact.
    pass_event(
        &mut fixture,
        bt_classic_core::Event::Disconnected {
            handle: handle(),
            addr: FIRST,
            reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
        },
    );
    let mut data_frame = [0u8; 32];
    let data_len = frame::encode(
        &mut data_frame,
        18,
        false,
        frame::control(frame::FrameType::Uih, false),
        None,
        b"ping",
    )
    .unwrap();
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capData {
                    handle: second_handle(),
                    cid: cid(),
                    data: &data_frame[..data_len],
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    let mut got = Vec::new();
    let mut spp = fixture.stack.spp().unwrap();
    for _ in 0..10_000 {
        let Some(event) = spp.poll_event() else {
            break;
        };
        if let bt_classic_spp::SppEvent::Data { data, .. } = event {
            got.extend_from_slice(data);
        }
    }
    assert_eq!(got, b"ping");
}

/// If another profile takes the shared RFCOMM session onto another link before
/// a profile's SDP search completes, the profile reports `Error` instead of
/// silently returning to `Idle`.
#[test]
fn search_ending_after_another_profile_took_session_reports_error() {
    let mut fixture = fixture_unlistened();
    let now = bt_core::Instant::ZERO;
    pass_event(&mut fixture, connected_event());
    pass_event(&mut fixture, second_connected_event());

    // SPP and HSP start SDP searches on FIRST while HFP moves the shared
    // session to SECOND.
    fixture.stack.spp().unwrap().connect(now, FIRST).unwrap();
    fixture.stack.hsp().unwrap().connect(now, FIRST).unwrap();
    fixture.stack.hfp().unwrap().connect(now, SECOND).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    // Complete HFP's SDP search on SECOND with channel 6 so RFCOMM opens on SECOND.
    // Raw SDP attribute list: ServiceClassIdList (0x0001) + ProtocolDescriptorList (0x0004).
    let record_bytes = |uuid: u16| -> [u8; 25] {
        let [hi, lo] = uuid.to_be_bytes();
        [
            0x09, 0x00, 0x01, 0x35, 0x03, 0x19, hi, lo, 0x09, 0x00, 0x04, 0x35, 0x0c, 0x35, 0x03,
            0x19, 0x01, 0x00, 0x35, 0x05, 0x19, 0x00, 0x03, 0x08, 0x06,
        ]
    };
    let hfp_record = record_bytes(0x111e);
    let hsp_record = record_bytes(0x1108);
    let spp_record = record_bytes(0x1101);
    let sdp_open = |h: ConnHandle, raw_cid: u16| bt_classic_core::Event::L2capChannelOpened {
        handle: h,
        cid: ChannelId::new(raw_cid).unwrap(),
        psm: bt_classic_core::sdp::SDP_PSM,
        mtu: 672,
        direction: ChannelDirection::Outbound,
    };
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(sdp_open(second_handle(), 0x50), Some(HFP_OWNER)),
        )
        .unwrap();
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::SdpServiceRecord {
                    handle: second_handle(),
                    record_handle: 1,
                    attributes: bt_classic_core::AttributeList::new(&hfp_record),
                },
                Some(HFP_OWNER),
            ),
        )
        .unwrap();
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::SdpComplete {
                    handle: second_handle(),
                    total_records: 1,
                },
                Some(HFP_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.stack.rfcomm_handle(), Some(second_handle()));

    // Now HSP and SPP finish their SDP searches on FIRST while RFCOMM is in
    // WaitL2cap on SECOND. Both handle_event calls must return Ok and emit Error.
    for (owner, raw_cid, record) in [
        (HSP_OWNER, 0x51, &hsp_record),
        (SPP_OWNER, 0x52, &spp_record),
    ] {
        fixture
            .stack
            .handle_event(
                now,
                RoutedEvent::new(sdp_open(handle(), raw_cid), Some(owner)),
            )
            .unwrap();
        fixture
            .stack
            .handle_event(
                now,
                RoutedEvent::new(
                    bt_classic_core::Event::SdpServiceRecord {
                        handle: handle(),
                        record_handle: 2,
                        attributes: bt_classic_core::AttributeList::new(record),
                    },
                    Some(owner),
                ),
            )
            .unwrap();
        fixture
            .stack
            .handle_event(
                now,
                RoutedEvent::new(
                    bt_classic_core::Event::SdpComplete {
                        handle: handle(),
                        total_records: 1,
                    },
                    Some(owner),
                ),
            )
            .unwrap();
    }
    assert_eq!(reported_errors(&mut fixture), [false, true, true]);
    assert_eq!(fixture.stack.hsp().unwrap().state(), HspState::Idle);
    assert_eq!(
        fixture.stack.spp().unwrap().state(),
        bt_classic_spp::SppState::Idle
    );
}

#[test]
fn hfp_connect_and_security_wait_for_a_closing_mux_on_another_link() {
    let now = bt_core::Instant::ZERO;
    let security = SecurityRequirements {
        authentication: true,
        encryption: true,
        ..SecurityRequirements::NONE
    };
    let mut fixture = fixture_unlistened_with(|config| {
        config.hsp = None;
        config.hfp = Some(bt_classic_stack::HfpRoleConfig::AudioGateway(
            bt_classic_hfp::HfpConfig {
                security: Some(security),
                ..bt_classic_hfp::HfpConfig::audio_gateway(channel(HFP_CHANNEL))
            },
        ));
    });
    // Both links come up; HFP follows FIRST while SPP takes the mux to SECOND.
    pass_event(&mut fixture, connected_event());
    pass_event(&mut fixture, second_connected_event());

    // SPP connects to SECOND, opens an RFCOMM mux, and closes its DLC leaving
    // an unused open multiplexer on SECOND.
    fixture
        .stack
        .spp()
        .unwrap()
        .connect_channel(now, SECOND, channel(6))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let cid2 = ChannelId::new(0x41).unwrap();
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelOpened {
                    handle: second_handle(),
                    cid: cid2,
                    psm: bt_classic_rfcomm::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let ua0 = control_frame(0, true, frame::control(frame::FrameType::Ua, true));
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capData {
                    handle: second_handle(),
                    cid: cid2,
                    data: &ua0,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    // Peer rejects the DLC with DM(12) so the mux on SECOND stays Open and unused.
    let dm12 = control_frame(12, true, frame::control(frame::FrameType::Dm, true));
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capData {
                    handle: second_handle(),
                    cid: cid2,
                    data: &dm12,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    let assert_no_hfp_error = |fixture: &mut Fixture| {
        for _ in 0..10_000 {
            let Some(event) = fixture.stack.hfp().unwrap().poll_event() else {
                break;
            };
            assert!(
                !matches!(event, bt_classic_hfp::HfpEvent::Error(_)),
                "unexpected HFP error: {event:?}"
            );
        }
    };

    // HFP asks for FIRST while SECOND holds the unused open mux: service()
    // starts closing SECOND's mux (WouldBlock) instead of skipping move_to.
    fixture.stack.hfp().unwrap().connect(now, FIRST).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(
        fixture.stack.hfp().unwrap().state(),
        HfpState::WaitingForLink
    );
    assert_no_hfp_error(&mut fixture);

    // FIRST finishes authentication and encryption while SECOND's mux is still
    // closing: on_security must not fail with Error::Rfcomm(WouldBlock).
    pass_event(
        &mut fixture,
        bt_classic_core::Event::EncryptionChanged {
            handle: handle(),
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
    );
    assert_no_hfp_error(&mut fixture);

    // Now SECOND finishes closing its mux; HFP moves to FIRST and starts SDP.
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelClosed {
                    handle: second_handle(),
                    cid: cid2,
                    psm: bt_classic_rfcomm::PSM,
                    direction: ChannelDirection::Outbound,
                    reason: Status::SUCCESS,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.stack.rfcomm_handle(), Some(handle()));
    assert_eq!(fixture.stack.hfp().unwrap().state(), HfpState::Discovering);
    assert_no_hfp_error(&mut fixture);
}

#[cfg(feature = "pbap")]
#[test]
fn obex_rfcomm_listener_blocks_move_and_tolerates_stale_listen() {
    let now = bt_core::Instant::ZERO;

    // Case A: Dual-bearer PBAP (security = None) and SPP both listen on FIRST.
    // Even before service() runs, PBAP's RFCOMM Listen is registered on the
    // shared session, so SPP cannot steal the session to SECOND.
    let mut fixture = fixture_unlistened_with(|config| {
        config.hfp = None;
        config.hsp = None;
        config.spp = Some(bt_classic_spp::SppConfig::server(channel(SPP_CHANNEL)));
        config.obex_server = Some(ObexServerConfig::Pbap(bt_classic_pbap::PbapConfig {
            security: None,
            ..bt_classic_pbap::PbapConfig::DEFAULT
        }));
    });
    fixture.stack.listen(now).unwrap();
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(connected_event(), None))
        .unwrap();
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(second_connected_event(), None))
        .unwrap();
    assert_eq!(
        fixture.stack.spp().unwrap().connect(now, SECOND),
        Err(bt_classic_spp::Error::Rfcomm(
            bt_classic_rfcomm::Error::UnexpectedState
        ))
    );
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    // Case B: PBAP requires security on FIRST while SPP has none. SPP moves
    // the shared session to SECOND; when FIRST later becomes secure and PBAP
    // queues a stale Listen for FIRST, handle_event and service() must not fail.
    let security = SecurityRequirements {
        authentication: true,
        encryption: true,
        ..SecurityRequirements::NONE
    };
    let mut fixture = fixture_unlistened_with(|config| {
        config.hfp = None;
        config.hsp = None;
        config.spp = Some(bt_classic_spp::SppConfig::server(channel(SPP_CHANNEL)));
        config.obex_server = Some(ObexServerConfig::Pbap(bt_classic_pbap::PbapConfig {
            security: Some(security),
            ..bt_classic_pbap::PbapConfig::DEFAULT
        }));
    });
    fixture.stack.listen(now).unwrap();
    pass_event(&mut fixture, connected_event());
    pass_event(&mut fixture, second_connected_event());
    fixture
        .stack
        .spp()
        .unwrap()
        .connect_channel(now, SECOND, channel(6))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.stack.rfcomm_handle(), Some(second_handle()));

    pass_event(
        &mut fixture,
        bt_classic_core::Event::EncryptionChanged {
            handle: handle(),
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
    );
    assert_eq!(fixture.stack.rfcomm_handle(), Some(second_handle()));

    // Case C: Stale PBAP Listen on FIRST must not steal the shared session
    // during SPP's SDP discovery on SECOND or tear down an unused open mux on
    // SECOND.
    let mut fixture = fixture_unlistened_with(|config| {
        config.hfp = None;
        config.hsp = None;
        config.spp = Some(bt_classic_spp::SppConfig::server(channel(SPP_CHANNEL)));
        config.obex_server = Some(ObexServerConfig::Pbap(bt_classic_pbap::PbapConfig {
            security: Some(security),
            ..bt_classic_pbap::PbapConfig::DEFAULT
        }));
    });
    fixture.stack.pbap().unwrap().listen(now).unwrap();
    pass_event(&mut fixture, connected_event());
    pass_event(&mut fixture, second_connected_event());
    fixture.stack.spp().unwrap().connect(now, SECOND).unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.stack.rfcomm_handle(), Some(second_handle()));
    assert_eq!(
        fixture.stack.spp().unwrap().state(),
        bt_classic_spp::SppState::Discovering
    );
    pass_event(
        &mut fixture,
        bt_classic_core::Event::EncryptionChanged {
            handle: handle(),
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
    );
    assert_eq!(fixture.stack.rfcomm_handle(), Some(second_handle()));
    assert_eq!(
        fixture.stack.spp().unwrap().state(),
        bt_classic_spp::SppState::Discovering
    );

    // Unused open mux on SECOND while FIRST completes security: stale Listen
    // must leave SECOND's open mux intact for an immediate connect_channel.
    let mut fixture = fixture_unlistened_with(|config| {
        config.hfp = None;
        config.hsp = None;
        config.spp = Some(bt_classic_spp::SppConfig::server(channel(SPP_CHANNEL)));
        config.obex_server = Some(ObexServerConfig::Pbap(bt_classic_pbap::PbapConfig {
            security: Some(security),
            ..bt_classic_pbap::PbapConfig::DEFAULT
        }));
    });
    fixture.stack.pbap().unwrap().listen(now).unwrap();
    pass_event(&mut fixture, connected_event());
    pass_event(&mut fixture, second_connected_event());
    fixture
        .stack
        .spp()
        .unwrap()
        .connect_channel(now, SECOND, channel(6))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let cid2 = ChannelId::new(0x42).unwrap();
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelOpened {
                    handle: second_handle(),
                    cid: cid2,
                    psm: bt_classic_rfcomm::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let ua0 = control_frame(0, true, frame::control(frame::FrameType::Ua, true));
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capData {
                    handle: second_handle(),
                    cid: cid2,
                    data: &ua0,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    let dm12 = control_frame(12, true, frame::control(frame::FrameType::Dm, true));
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capData {
                    handle: second_handle(),
                    cid: cid2,
                    data: &dm12,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();

    pass_event(
        &mut fixture,
        bt_classic_core::Event::EncryptionChanged {
            handle: handle(),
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
    );
    assert_eq!(fixture.stack.rfcomm_handle(), Some(second_handle()));
    assert_eq!(
        fixture
            .stack
            .spp()
            .unwrap()
            .connect_channel(now, SECOND, channel(6)),
        Ok(())
    );
}

#[test]
fn composed_stack_routes_late_sco_for_abandoned_hfp_link_when_active_audio_is_none() {
    let now = bt_core::Instant::ZERO;
    let mut fixture = two_link_fixture(true, None);
    // Open an inbound RFCOMM multiplexer and HFP DLC on FIRST so active_audio
    // becomes Some(Slot::Hfp).
    fixture.fake.channel_owner = Some(RFCOMM_OWNER);
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(
                bt_classic_core::Event::L2capChannelOpened {
                    handle: handle(),
                    cid: cid(),
                    psm: bt_classic_rfcomm::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Inbound,
                },
                Some(RFCOMM_OWNER),
            ),
        )
        .unwrap();
    let sabm0 = control_frame(0, true, frame::control(frame::FrameType::Sabm, true));
    fixture
        .stack
        .handle_event(
            now,
            RoutedEvent::new(l2cap_data(&sabm0), Some(RFCOMM_OWNER)),
        )
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    open_dlc(&mut fixture, (HFP_CHANNEL << 1) | 1);

    // Peer requests SCO on FIRST; service() polls AcceptSco (setting sco_cmd_sent).
    let sco_req = bt_classic_core::Event::ScoConnectionRequest {
        addr: FIRST,
        link_type: bt_classic_core::ScoLinkType::Esco,
    };
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(sco_req.clone(), None))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.fake.sco_accepts, 1);

    // Close HFP's DLC on FIRST: active_audio becomes None and HFP records FIRST
    // in abandoned_sco.
    close_dlc(&mut fixture, (HFP_CHANNEL << 1) | 1);

    // Late ScoConnected arrives for FIRST while active_audio is None:
    // ComposedStack must still route it to HFP via tracks_sco_event so HFP
    // emits DisconnectSco instead of leaking the voice link.
    let sco_handle = ConnHandle::new(0x105).unwrap();
    let late_sco = bt_classic_core::Event::ScoConnected {
        handle: sco_handle,
        acl_handle: handle(),
        addr: FIRST,
        link_type: bt_classic_core::ScoLinkType::Esco,
    };
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(late_sco, None))
        .unwrap();
    fixture.fake.sco_disconnects.clear();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(
        fixture.fake.sco_disconnects,
        vec![sco_handle],
        "expected DisconnectSco for abandoned HFP voice link"
    );

    // Same-link dual-audio case: HFP abandons an in-flight SCO on FIRST and
    // closes its DLC, then HSP opens its DLC on the same link FIRST
    // (active_audio = Some(Slot::Hsp)). The late ScoConnected on FIRST must go
    // only to HFP (which disconnects it), not to HSP.
    open_dlc(&mut fixture, (HFP_CHANNEL << 1) | 1);
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(sco_req.clone(), None))
        .unwrap();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(fixture.fake.sco_accepts, 2);
    close_dlc(&mut fixture, (HFP_CHANNEL << 1) | 1);
    open_dlc(&mut fixture, (HSP_CHANNEL << 1) | 1);
    for _ in 0..10_000 {
        if fixture.stack.hsp().unwrap().poll_event().is_none() {
            break;
        }
    }

    let sco_handle2 = ConnHandle::new(0x106).unwrap();
    let late_sco2 = bt_classic_core::Event::ScoConnected {
        handle: sco_handle2,
        acl_handle: handle(),
        addr: FIRST,
        link_type: bt_classic_core::ScoLinkType::Esco,
    };
    fixture
        .stack
        .handle_event(now, RoutedEvent::new(late_sco2, None))
        .unwrap();
    fixture.fake.sco_disconnects.clear();
    fixture.stack.service(now, &mut fixture.fake).unwrap();
    assert_eq!(
        fixture.fake.sco_disconnects,
        vec![sco_handle2],
        "expected HFP to disconnect late abandoned SCO on shared link"
    );
    for _ in 0..10_000 {
        let Some(event) = fixture.stack.hsp().unwrap().poll_event() else {
            break;
        };
        assert!(
            !matches!(event, bt_classic_hsp::HspEvent::AudioConnected { .. }),
            "HSP must not adopt HFP's abandoned SCO: {event:?}"
        );
    }
}
