//! `connect` takes the address of a device. The RFCOMM profiles use only the
//! ACL link of that device, whichever other devices come and go.

mod support;

use bt_classic_core::{
    ActionSource, DefaultHost, EncryptionEnabled, Event, HostConfig, ListeningProfile, OwnerId,
    PendingActions, SdpConfig, SecurityRequirements, ServiceRecord, ServiceSet, drive,
    sdp_services_from_records,
};
use bt_classic_hfp::{
    DefaultHfpAudioGateway, DefaultHfpHandsFree, HfpConfig, HfpEvent, HfpFacade,
    hfp_audio_gateway_record, hfp_hands_free_record,
};
use bt_classic_hsp::{
    DefaultHspAudioGateway, DefaultHspHeadset, HspConfig, HspEvent, HspFacade,
    hsp_audio_gateway_record, hsp_headset_record,
};
use bt_classic_rfcomm::{PSM, ServerChannel};
use bt_classic_spp::{DefaultSpp, SppConfig, SppEvent, spp_record};
use bt_classic_tests::support::pcm::{pcm_i16, pcm_u8};
use bt_core::{BdAddr, ConnHandle, Duration, Instant, Role, Status};
use support::{
    fake_controller::FakeController,
    stack::{establish_link, initialized_with},
};

const SERVER_CHANNEL: u8 = 3;
const CONNECTION_REQUEST: u8 = 0x02;

const LOCAL: BdAddr = BdAddr::new([9; 6]);
/// The two peers: the device that the application names, and another one.
const NAMED: usize = 0;
const OTHER: usize = 1;
const ADDRS: [BdAddr; 2] = [BdAddr::new([1; 6]), BdAddr::new([2; 6])];

fn handle(peer: usize) -> ConnHandle {
    ConnHandle::new(peer as u16 + 1).unwrap()
}

static SPP_RECORDS: [ServiceRecord; 1] = [spp_record!(SERVER_CHANNEL)];
static SPP_SERVICES: ServiceSet = sdp_services_from_records![SPP_RECORDS[0]];
static HFP_AG_RECORDS: [ServiceRecord; 1] =
    [hfp_audio_gateway_record!(SERVER_CHANNEL, 0x01eb, 0x0105)];
static HFP_AG_SERVICES: ServiceSet = sdp_services_from_records![HFP_AG_RECORDS[0]];
static HFP_HF_RECORDS: [ServiceRecord; 1] =
    [hfp_hands_free_record!(SERVER_CHANNEL, 0x0077, 0x0105)];
static HFP_HF_SERVICES: ServiceSet = sdp_services_from_records![HFP_HF_RECORDS[0]];
static HSP_AG_RECORDS: [ServiceRecord; 1] = [hsp_audio_gateway_record!(SERVER_CHANNEL)];
static HSP_AG_SERVICES: ServiceSet = sdp_services_from_records![HSP_AG_RECORDS[0]];
static HSP_HS_RECORDS: [ServiceRecord; 1] = [hsp_headset_record!(SERVER_CHANNEL)];
static HSP_HS_SERVICES: ServiceSet = sdp_services_from_records![HSP_HS_RECORDS[0]];

/// A facade of one of the profiles that take a device address.
trait Client: ListeningProfile + ActionSource {
    const NAME: &'static str;
    const SERVICES: &'static ServiceSet;

    fn create(security: Option<SecurityRequirements>) -> Self;
    fn start(&mut self, now: Instant, addr: BdAddr) -> bool;
    fn stop(&mut self, now: Instant);
    fn is_up(&self) -> bool;
    /// The handles of the reported [`Event::SecurityRequired`] events, and
    /// whether an error was reported.
    fn drain(&mut self) -> (Vec<ConnHandle>, bool);
}

macro_rules! client {
    ($facade:ty, $name:literal, $services:expr, $event:ident, $create:expr) => {
        impl Client for $facade {
            const NAME: &'static str = $name;
            const SERVICES: &'static ServiceSet = &$services;

            fn create(security: Option<SecurityRequirements>) -> Self {
                #[allow(clippy::redundant_closure_call)]
                $create(ServerChannel::new(SERVER_CHANNEL).unwrap(), security)
            }

            fn start(&mut self, now: Instant, addr: BdAddr) -> bool {
                self.connect(now, addr).is_ok()
            }

            fn stop(&mut self, now: Instant) {
                self.disconnect(now).unwrap();
            }

            fn is_up(&self) -> bool {
                self.is_connected()
            }

            fn drain(&mut self) -> (Vec<ConnHandle>, bool) {
                let (mut required, mut error) = (Vec::new(), false);
                while let Some(event) = self.poll_event() {
                    match event {
                        $event::SecurityRequired { handle, .. } => required.push(handle),
                        $event::Error(_) => error = true,
                        _ => {}
                    }
                }
                (required, error)
            }
        }
    };
}

client!(
    DefaultSpp,
    "SPP",
    SPP_SERVICES,
    SppEvent,
    |channel, security| {
        DefaultSpp::new(SppConfig::server(channel).with_security(security)).unwrap()
    }
);
client!(
    DefaultHfpAudioGateway<'static>,
    "HFP gateway",
    HFP_AG_SERVICES,
    HfpEvent,
    |channel, security| {
        let mut config = HfpConfig::audio_gateway(channel);
        config.security = security;
        DefaultHfpAudioGateway::new(config, pcm_i16()).unwrap()
    }
);
client!(
    DefaultHfpHandsFree<'static>,
    "HFP hands-free",
    HFP_HF_SERVICES,
    HfpEvent,
    |channel, security| {
        let mut config = HfpConfig::hands_free();
        config.server_channel = channel;
        config.security = security;
        DefaultHfpHandsFree::new(config, pcm_i16()).unwrap()
    }
);
client!(
    DefaultHspAudioGateway<'static>,
    "HSP gateway",
    HSP_AG_SERVICES,
    HspEvent,
    |channel, security| {
        let mut config = HspConfig::audio_gateway(channel);
        config.security = security;
        DefaultHspAudioGateway::new(config, pcm_u8()).unwrap()
    }
);
client!(
    DefaultHspHeadset<'static>,
    "HSP headset",
    HSP_HS_SERVICES,
    HspEvent,
    |channel, security| {
        let mut config = HspConfig::headset();
        config.server_channel = channel;
        config.security = security;
        DefaultHspHeadset::new(config, pcm_u8()).unwrap()
    }
);

/// Runs a generic check for each pair of a facade and the facade of its peer.
macro_rules! for_each_client {
    ($check:ident $(, $argument:expr)*) => {
        $check::<DefaultSpp, DefaultSpp>($($argument),*);
        $check::<DefaultHfpAudioGateway<'static>, DefaultHfpHandsFree<'static>>($($argument),*);
        $check::<DefaultHfpHandsFree<'static>, DefaultHfpAudioGateway<'static>>($($argument),*);
        $check::<DefaultHspAudioGateway<'static>, DefaultHspHeadset<'static>>($($argument),*);
        $check::<DefaultHspHeadset<'static>, DefaultHspAudioGateway<'static>>($($argument),*);
    };
}

struct Node<F> {
    host: Box<DefaultHost>,
    controller: FakeController,
    facade: Box<F>,
    pending: PendingActions,
}

impl<F: Client> Node<F> {
    fn new(security: Option<SecurityRequirements>) -> Self {
        let controller = FakeController::default();
        let config = HostConfig {
            sdp: SdpConfig {
                services: *F::SERVICES,
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        };
        let mut host = Box::new(initialized_with(&controller, config, Instant::ZERO));
        let facade = Box::new(F::create(security));
        assert!(facade.register(&mut *host, OwnerId::UNOWNED).is_ok());
        Self {
            host,
            controller,
            facade,
            pending: PendingActions::new(),
        }
    }

    fn service(&mut self, now: Instant) {
        while let Some(event) = self.host.poll_event() {
            let _ = self.facade.handle_core_event(now, &event);
        }
        self.facade.handle_timeout(now);
        assert!(drive(&mut *self.facade, &mut *self.host, now, &mut self.pending).is_ok());
    }

    fn link_up(&mut self, now: Instant, handle: ConnHandle, addr: BdAddr) {
        establish_link(&mut self.host, &self.controller, now, handle, addr);
        // `establish_link` consumes the events of the host.
        let connected = Event::Connected {
            handle,
            addr,
            role: Role::Central,
            encryption: EncryptionEnabled::Off,
        };
        assert!(self.facade.handle_core_event(now, &connected).is_ok());
    }

    fn link_down(&mut self, now: Instant, handle: ConnHandle) {
        let reason = Status::REMOTE_USER_TERMINATED_CONNECTION;
        self.controller.disconnection_complete(
            &mut self.host,
            now,
            Status::SUCCESS,
            handle,
            reason,
        );
        self.service(now);
    }
}

/// The device under test with two peers that listen.
struct Net<F, P> {
    now: Instant,
    local: Node<F>,
    peers: [Node<P>; 2],
    /// The L2CAP channels that the local device asked each peer for.
    asked: [usize; 2],
}

impl<F: Client, P: Client> Net<F, P> {
    fn new(security: Option<SecurityRequirements>) -> Self {
        let mut net = Self {
            now: Instant::ZERO,
            local: Node::new(security),
            peers: [Node::new(None), Node::new(None)],
            asked: [0; 2],
        };
        for peer in &mut net.peers {
            assert!(peer.facade.listen(Instant::ZERO).is_ok());
        }
        net
    }

    fn listen(&mut self) {
        assert!(self.local.facade.listen(self.now).is_ok());
    }

    fn link_up(&mut self, peer: usize) {
        let now = self.now;
        self.local.link_up(now, handle(peer), ADDRS[peer]);
        self.peers[peer].link_up(now, handle(peer), LOCAL);
        self.settle();
    }

    fn link_down(&mut self, peer: usize) {
        self.local.link_down(self.now, handle(peer));
        self.peers[peer].link_down(self.now, handle(peer));
        self.settle();
    }

    fn secure(&mut self, peer: usize) {
        let (node, now) = (&mut self.local, self.now);
        let (host, controller) = (&mut *node.host, &node.controller);
        controller.authentication_complete(host, now, Status::SUCCESS, handle(peer));
        let encryption = EncryptionEnabled::OnAesCcm;
        controller.encryption_change_v2(host, now, Status::SUCCESS, handle(peer), encryption, 16);
        self.settle();
    }

    fn step(&mut self) {
        let now = self.now;
        let mut buffer = [0u8; 1024];
        self.local.service(now);
        while let Some(tx) = self.local.host.poll_acl(&mut buffer) {
            let (link, pb, data) = (tx.handle, tx.pb, tx.data.to_vec());
            let peer = usize::from(link.raw()) - 1;
            if data[2..5] == [1, 0, CONNECTION_REQUEST] {
                self.asked[peer] += 1;
            }
            let local = &mut self.local;
            local
                .controller
                .completed_packets(&mut local.host, now, link, 1);
            let host = &mut self.peers[peer].host;
            host.handle_acl_data(now, link, pb, &data).unwrap();
        }
        for peer in [NAMED, OTHER] {
            self.peers[peer].service(now);
            while let Some(tx) = self.peers[peer].host.poll_acl(&mut buffer) {
                let (link, pb, data) = (tx.handle, tx.pb, tx.data.to_vec());
                let node = &mut self.peers[peer];
                node.controller
                    .completed_packets(&mut node.host, now, link, 1);
                let host = &mut self.local.host;
                host.handle_acl_data(now, link, pb, &data).unwrap();
            }
        }
        self.now = now.wrapping_add(Duration::from_millis(5));
    }

    fn settle(&mut self) {
        for _ in 0..60 {
            self.step();
        }
    }

    fn connect(&mut self, peer: usize) -> bool {
        self.local.facade.start(self.now, ADDRS[peer])
    }

    /// The RFCOMM channels that the local device has with each peer.
    fn rfcomm_channels(&self) -> [usize; 2] {
        [NAMED, OTHER].map(|peer| {
            let channels = self.local.host.l2cap_channels();
            channels
                .filter(|channel| channel.handle == handle(peer) && channel.psm == PSM)
                .count()
        })
    }

    /// Returns whether the local profile and exactly this peer are connected.
    fn is_up_with(&self, peer: usize) -> bool {
        let up = [NAMED, OTHER].map(|peer| self.peers[peer].facade.is_up());
        self.local.facade.is_up() && up[peer] && !up[1 - peer]
    }
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Up(usize),
    Down(usize),
    Connect,
}

use Step::{Connect, Down, Up};

/// The order in which the two devices and the request can come.
const ORDERS: [&[Step]; 7] = [
    &[Up(NAMED), Connect],
    &[Up(OTHER), Up(NAMED), Connect],
    &[Up(NAMED), Up(OTHER), Connect],
    &[Up(OTHER), Connect, Up(NAMED)],
    &[Connect, Up(OTHER), Up(NAMED)],
    &[Connect, Up(OTHER), Down(OTHER), Up(NAMED)],
    &[Up(OTHER), Connect, Down(OTHER), Up(NAMED)],
];

fn reaches_the_named_device<F: Client, P: Client>(listening: bool) {
    for order in ORDERS {
        let mut net = Net::<F, P>::new(None);
        if listening {
            net.listen();
        }
        for step in order {
            match *step {
                Up(peer) => net.link_up(peer),
                Down(peer) => net.link_down(peer),
                Connect => {
                    assert!(net.connect(NAMED));
                    net.settle();
                }
            }
        }
        let context = format!("{}, listening {listening}: {order:?}", F::NAME);
        assert_eq!(net.asked[OTHER], 0, "asked the other device, {context}");
        assert!(net.is_up_with(NAMED), "not connected, {context}");
    }
}

#[test]
fn a_client_uses_only_the_link_of_the_named_device() {
    for_each_client!(reaches_the_named_device, false);
}

#[test]
fn a_server_uses_only_the_link_of_the_named_device() {
    for_each_client!(reaches_the_named_device, true);
}

/// A server that waits for one device still serves the others.
fn serves_the_device_that_comes_first<F: Client, P: Client>() {
    let mut net = Net::<F, P>::new(None);
    net.listen();
    assert!(net.connect(NAMED));
    net.link_up(OTHER);
    let now = net.now;
    assert!(net.peers[OTHER].facade.start(now, LOCAL));
    net.settle();
    assert!(net.is_up_with(OTHER), "{}: the server is down", F::NAME);

    // That ended the request, so the named device changes nothing.
    net.link_up(NAMED);
    assert_eq!(net.asked[NAMED], 0, "{}: asked the named device", F::NAME);
    assert!(net.is_up_with(OTHER), "{}: left the first device", F::NAME);
}

#[test]
fn the_first_device_that_opens_the_channel_ends_the_request() {
    for_each_client!(serves_the_device_that_comes_first);
}

/// Gives up a connection to one device after each number of steps, and connects
/// to the other one at once.
fn changes_the_device<F: Client, P: Client>(listening: bool) {
    let mut connected = 0;
    for steps in 0..40 {
        let mut net = Net::<F, P>::new(None);
        if listening {
            net.listen();
        }
        net.link_up(OTHER);
        net.link_up(NAMED);
        assert!(net.connect(OTHER));
        for _ in 0..steps {
            net.step();
        }
        connected += usize::from(net.local.facade.is_up());
        net.local.facade.stop(net.now);
        // A connection that was open is closed first.
        while !net.connect(NAMED) {
            net.step();
        }
        net.settle();
        let context = format!("{}, listening {listening}, {steps} steps", F::NAME);
        assert!(net.is_up_with(NAMED), "not connected, {context}");
        assert_eq!(net.rfcomm_channels(), [1, 0], "{context}");
    }
    assert!((1..40).contains(&connected), "{}: {connected}", F::NAME);
}

#[test]
fn a_client_can_change_the_device_at_any_point() {
    for_each_client!(changes_the_device, false);
}

#[test]
fn a_server_can_change_the_device_at_any_point() {
    for_each_client!(changes_the_device, true);
}

const REQUIRED: SecurityRequirements = SecurityRequirements {
    authentication: true,
    encryption: true,
    ..SecurityRequirements::NONE
};

/// The security of the named link counts, also when it changed long before the
/// request.
fn requires_security_of_the_named_link<F: Client, P: Client>() {
    for secured_before in [false, true] {
        let mut net = Net::<F, P>::new(Some(REQUIRED));
        net.link_up(OTHER);
        net.link_up(NAMED);
        net.secure(if secured_before { NAMED } else { OTHER });
        net.local.facade.drain();

        assert!(net.connect(NAMED));
        net.settle();
        let (events, error) = net.local.facade.drain();
        assert!(!error, "{}", F::NAME);
        if secured_before {
            assert_eq!(events, [], "{}", F::NAME);
        } else {
            assert_eq!(events, [handle(NAMED)], "{}", F::NAME);
            assert_eq!(net.asked, [0, 0], "{}: connected without it", F::NAME);
            net.secure(NAMED);
        }
        assert!(net.is_up_with(NAMED), "{}: {secured_before}", F::NAME);
    }
}

#[test]
fn the_named_link_has_to_be_secure() {
    for_each_client!(requires_security_of_the_named_link);
}

/// What happens on another link does not concern a client that waits.
fn ignores_the_other_device<F: Client, P: Client>() {
    let mut net = Net::<F, P>::new(Some(REQUIRED));
    assert!(net.connect(NAMED));
    net.link_up(OTHER);
    let addr = ADDRS[OTHER];
    for event in [
        Event::SecurityRequired {
            handle: handle(OTHER),
            addr,
            psm: PSM,
            requirements: REQUIRED,
        },
        Event::ScoConnectionFailed {
            addr,
            status: Status::CONNECTION_TIMEOUT,
        },
    ] {
        assert!(net.local.facade.handle_core_event(net.now, &event).is_ok());
    }
    assert_eq!(net.local.facade.drain(), (vec![], false), "{}", F::NAME);
}

#[test]
fn a_waiting_client_reports_nothing_about_other_devices() {
    for_each_client!(ignores_the_other_device);
}
