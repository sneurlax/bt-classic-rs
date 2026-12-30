//! `connect` takes the address of a device. The RFCOMM profiles use only the
//! ACL link of that device, whichever other devices come and go.

mod support;

use bt_classic_core::{
    ActionSource, Event, ListeningProfile, SecurityRequirements, ServiceRecord, ServiceSet,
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
use bt_core::{BdAddr, ConnHandle, Instant, Status};
use support::net::{LOCAL, Net, Node, PEERS, handle};

const SERVER_CHANNEL: u8 = 3;

/// The two peers: the device that the application names, and another one.
const NAMED: usize = 0;
const OTHER: usize = 1;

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

fn net<F: Client, P: Client>(security: Option<SecurityRequirements>) -> Net<F, P> {
    let peer = || {
        let mut facade = P::create(None);
        assert!(facade.listen(Instant::ZERO).is_ok());
        Node::new(*P::SERVICES, facade)
    };
    let local = Node::new(*F::SERVICES, F::create(security));
    Net::new(local, [peer(), peer()])
}

fn listen<F: Client, P: Client>(net: &mut Net<F, P>) {
    assert!(net.local.facade.listen(net.now).is_ok());
}

fn connect<F: Client, P: Client>(net: &mut Net<F, P>, peer: usize) -> bool {
    net.local.facade.start(net.now, PEERS[peer])
}

/// Returns whether the profile is up with this peer, and has no channel at all
/// with the other one.
fn is_up_with<F: Client, P: Client>(net: &Net<F, P>, peer: usize) -> bool {
    let mut channels = [0; 2];
    channels[peer] = 1;
    net.local.facade.is_up()
        && net.peers[peer].facade.is_up()
        && !net.peers[1 - peer].facade.is_up()
        && net.channels() == channels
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
        let mut net = net::<F, P>(None);
        if listening {
            listen(&mut net);
        }
        for step in order {
            match *step {
                Up(peer) => net.link_up(peer),
                Down(peer) => net.link_down(peer),
                Connect => {
                    assert!(connect(&mut net, NAMED));
                    net.settle();
                }
            }
        }
        let context = format!("{}, listening {listening}: {order:?}", F::NAME);
        assert_eq!(net.asked[OTHER], 0, "asked the other device, {context}");
        assert!(is_up_with(&net, NAMED), "not connected, {context}");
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
    let mut net = net::<F, P>(None);
    listen(&mut net);
    assert!(connect(&mut net, NAMED));
    net.link_up(OTHER);
    let now = net.now;
    assert!(net.peers[OTHER].facade.start(now, LOCAL));
    net.settle();
    assert!(is_up_with(&net, OTHER), "{}: the server is down", F::NAME);

    // That ended the request, so the named device changes nothing.
    net.link_up(NAMED);
    assert_eq!(net.asked[NAMED], 0, "{}: asked the named device", F::NAME);
    assert!(
        is_up_with(&net, OTHER),
        "{}: left the first device",
        F::NAME
    );
}

#[test]
fn the_first_device_that_opens_the_channel_ends_the_request() {
    for_each_client!(serves_the_device_that_comes_first);
}

/// Gives up the connection and connects to this peer.
fn change_to<F: Client, P: Client>(net: &mut Net<F, P>, peer: usize) {
    net.local.facade.stop(net.now);
    // A connection that was open is closed first.
    while !connect(net, peer) {
        net.step();
    }
}

/// Gives up a connection to one device after each number of steps, and connects
/// to the other one at once.
fn changes_the_device<F: Client, P: Client>(listening: bool) {
    let mut connected = 0;
    for steps in 0..40 {
        let mut net = net::<F, P>(None);
        if listening {
            listen(&mut net);
        }
        net.link_up(OTHER);
        net.link_up(NAMED);
        assert!(connect(&mut net, OTHER));
        for _ in 0..steps {
            net.step();
        }
        connected += usize::from(net.local.facade.is_up());
        change_to(&mut net, NAMED);
        net.settle();
        let context = format!("{}, listening {listening}, {steps} steps", F::NAME);
        assert!(is_up_with(&net, NAMED), "not connected, {context}");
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

/// Turns to the other device and back before the first one has answered.
fn comes_back_to_the_device<F: Client, P: Client>(listening: bool) {
    for (first, second) in (0..256).map(|index| (index % 16, index / 16)) {
        let mut net = net::<F, P>(None);
        if listening {
            listen(&mut net);
        }
        net.link_up(OTHER);
        net.link_up(NAMED);
        assert!(connect(&mut net, NAMED));
        for (steps, next) in [(first, OTHER), (second, NAMED)] {
            for _ in 0..steps {
                net.step();
            }
            change_to(&mut net, next);
        }
        net.settle();
        let context = format!("{}, listening {listening}, {first}, {second}", F::NAME);
        assert!(is_up_with(&net, NAMED), "not connected, {context}");
    }
}

#[test]
fn a_client_can_come_back_at_any_point() {
    for_each_client!(comes_back_to_the_device, false);
}

#[test]
fn a_server_can_come_back_at_any_point() {
    for_each_client!(comes_back_to_the_device, true);
}

const REQUIRED: SecurityRequirements = SecurityRequirements {
    authentication: true,
    encryption: true,
    ..SecurityRequirements::NONE
};

/// The security of the named link counts, also when it changed long before the
/// request.
fn requires_security_of_the_named_link<F: Client, P: Client>() {
    for secured in [None, Some(OTHER), Some(NAMED)] {
        let mut net = net::<F, P>(Some(REQUIRED));
        net.link_up(OTHER);
        net.link_up(NAMED);
        if let Some(peer) = secured {
            net.secure(peer);
        }
        net.local.facade.drain();

        assert!(connect(&mut net, NAMED));
        net.settle();
        let (events, error) = net.local.facade.drain();
        assert!(!error, "{}", F::NAME);
        if secured == Some(NAMED) {
            assert_eq!(events, [], "{}", F::NAME);
        } else {
            assert_eq!(events, [handle(NAMED)], "{}", F::NAME);
            assert_eq!(net.asked, [0, 0], "{}: connected without it", F::NAME);
            net.secure(NAMED);
        }
        assert!(is_up_with(&net, NAMED), "{}: {secured:?}", F::NAME);
    }
}

#[test]
fn the_named_link_has_to_be_secure() {
    for_each_client!(requires_security_of_the_named_link);
}

/// What happens on another link does not concern a client that waits.
fn ignores_the_other_device<F: Client, P: Client>() {
    let mut net = net::<F, P>(Some(REQUIRED));
    assert!(connect(&mut net, NAMED));
    net.link_up(OTHER);
    let addr = PEERS[OTHER];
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
