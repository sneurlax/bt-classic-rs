//! `connect` takes the address of a device. The RFCOMM profiles use only the
//! ACL link of that device, whichever other devices come and go.

mod support;

use bt_classic_core::{
    ActionSource, EncryptionEnabled, Event, L2capAction, ListeningProfile, ScoLinkType,
    SecurityRequirements, ServiceRecord, ServiceSet, sdp_services_from_records,
};
use bt_classic_hfp::{
    DefaultHfpAudioGateway, DefaultHfpHandsFree, HfpConfig, HfpEvent, HfpFacade, PhoneNumber,
    hfp_audio_gateway_record, hfp_hands_free_record,
};
use bt_classic_hsp::{
    DefaultHspAudioGateway, DefaultHspHeadset, HspConfig, HspEvent, HspFacade,
    hsp_audio_gateway_record, hsp_headset_record,
};
use bt_classic_rfcomm::{PSM, ServerChannel};
use bt_classic_spp::{DefaultSpp, SppConfig, SppEvent, spp_record};
use bt_classic_tests::support::pcm::{pcm_i16, pcm_u8};
use bt_core::{BdAddr, ConnHandle, Instant, Role, Status};
use support::net::{LOCAL, Net, Node, PEERS, handle};

const SERVER_CHANNEL: u8 = 3;
const LOOP_BOUND: usize = 10_000;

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
    /// The handles of reported `Disconnected` events.
    fn drain_disconnected(&mut self) -> Vec<ConnHandle>;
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
                for _ in 0..LOOP_BOUND {
                    let Some(event) = self.poll_event() else {
                        break;
                    };
                    match event {
                        $event::SecurityRequired { handle, .. } => required.push(handle),
                        $event::Error(_) => error = true,
                        _ => {}
                    }
                }
                (required, error)
            }

            fn drain_disconnected(&mut self) -> Vec<ConnHandle> {
                let mut closed = Vec::new();
                for _ in 0..LOOP_BOUND {
                    let Some(event) = self.poll_event() else {
                        break;
                    };
                    if let $event::Disconnected { handle, .. } = event {
                        closed.push(handle);
                    }
                }
                closed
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
        let config = HfpConfig {
            security,
            ..HfpConfig::audio_gateway(channel)
        };
        DefaultHfpAudioGateway::new(config, pcm_i16()).unwrap()
    }
);
client!(
    DefaultHfpHandsFree<'static>,
    "HFP hands-free",
    HFP_HF_SERVICES,
    HfpEvent,
    |channel, security| {
        let config = HfpConfig {
            server_channel: channel,
            security,
            ..HfpConfig::hands_free()
        };
        DefaultHfpHandsFree::new(config, pcm_i16()).unwrap()
    }
);
client!(
    DefaultHspAudioGateway<'static>,
    "HSP gateway",
    HSP_AG_SERVICES,
    HspEvent,
    |channel, security| {
        let config = HspConfig {
            security,
            ..HspConfig::audio_gateway(channel)
        };
        DefaultHspAudioGateway::new(config, pcm_u8()).unwrap()
    }
);
client!(
    DefaultHspHeadset<'static>,
    "HSP headset",
    HSP_HS_SERVICES,
    HspEvent,
    |channel, security| {
        let config = HspConfig {
            server_channel: channel,
            security,
            ..HspConfig::headset()
        };
        DefaultHspHeadset::new(config, pcm_u8()).unwrap()
    }
);

/// A client that also has a voice link.
trait Voice: Client {
    fn has_audio(&self) -> bool;
    /// The handles of the reported `AudioDisconnected` events.
    fn ended_audio(&mut self) -> Vec<ConnHandle>;
}

macro_rules! voice {
    ($($facade:ty => $event:ident),*) => {
        $(impl Voice for $facade {
            fn has_audio(&self) -> bool {
                self.is_audio_active()
            }

            fn ended_audio(&mut self) -> Vec<ConnHandle> {
                let mut handles = Vec::new();
                for _ in 0..LOOP_BOUND {
                    let Some(event) = self.poll_event() else {
                        break;
                    };
                    if let $event::AudioDisconnected { handle } = event {
                        handles.push(handle);
                    }
                }
                handles
            }
        })*
    };
}

voice!(
    DefaultHfpAudioGateway<'static> => HfpEvent,
    DefaultHfpHandsFree<'static> => HfpEvent,
    DefaultHspAudioGateway<'static> => HspEvent,
    DefaultHspHeadset<'static> => HspEvent
);

/// Runs a generic check for each pair of a facade and the facade of its peer.
macro_rules! for_each_client {
    ($check:ident $(, $argument:expr)*) => {
        $check::<DefaultSpp, DefaultSpp>($($argument),*);
        for_each_voice_client!($check $(, $argument)*);
    };
}

macro_rules! for_each_voice_client {
    ($check:ident $(, $argument:expr)*) => {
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

/// The link of the named device comes up while another one is opening a channel.
/// One of the two is served, and a request that cannot start is reported.
fn reports_a_request_that_cannot_start<F: Client, P: Client>() {
    let mut reported = 0;
    for steps in 0..40 {
        let mut net = net::<F, P>(None);
        listen(&mut net);
        assert!(connect(&mut net, NAMED));
        net.link_up(OTHER);
        let now = net.now;
        assert!(net.peers[OTHER].facade.start(now, LOCAL));
        for _ in 0..steps {
            net.step();
        }
        net.link_up(NAMED);
        let served = [NAMED, OTHER].map(|peer| net.peers[peer].facade.is_up());
        let context = format!("{}, {steps} steps: {served:?}", F::NAME);
        assert!(net.local.facade.is_up(), "{context}");
        assert_ne!(served[NAMED], served[OTHER], "{context}");
        let (_, error) = net.local.facade.drain();
        assert!(!(error && served[NAMED]), "{context}");
        reported += usize::from(error);
    }
    assert!(reported > 0, "{}: nothing reported", F::NAME);
}

#[test]
fn a_waiting_request_that_cannot_start_is_reported() {
    for_each_client!(reports_a_request_that_cannot_start);
}

/// Gives up the connection and connects to this peer.
fn change_to<F: Client, P: Client>(net: &mut Net<F, P>, peer: usize) {
    net.local.facade.stop(net.now);
    // A connection that was open is closed first.
    for _ in 0..LOOP_BOUND {
        if connect(net, peer) {
            return;
        }
        net.step();
    }
    panic!("connect did not start after disconnect");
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

/// Cancels a connection to each device while it is being opened, and comes back.
/// The named device closes its first channel only then.
#[test]
fn a_client_can_come_back_to_a_slow_device() {
    let channel = ServerChannel::new(SERVER_CHANNEL).unwrap();
    for (first, second) in (0..36).map(|index| (index % 6, index / 6)) {
        let mut net = net::<DefaultSpp, DefaultSpp>(None);
        net.link_up(NAMED);
        net.link_up(OTHER);
        for (peer, steps) in [(NAMED, first), (OTHER, second), (NAMED, 60)] {
            let (now, spp) = (net.now, &mut net.local.facade);
            spp.disconnect(now).unwrap();
            spp.connect_channel(now, PEERS[peer], channel).unwrap();
            for _ in 0..steps {
                net.step();
            }
            net.silent[NAMED] = true;
        }
        net.silent[NAMED] = false;
        net.settle();
        assert!(is_up_with(&net, NAMED), "{first} and {second} steps");
    }
}

/// `close` ends the serial port and leaves the multiplexer open.
#[test]
fn a_closed_serial_port_can_change_the_device() {
    for peer_closes in [false, true] {
        let mut net = net::<DefaultSpp, DefaultSpp>(None);
        listen(&mut net);
        net.link_up(OTHER);
        net.link_up(NAMED);
        assert!(connect(&mut net, OTHER));
        net.settle();
        assert!(is_up_with(&net, OTHER));
        let closing = match peer_closes {
            true => &mut net.peers[OTHER],
            false => &mut net.local,
        };
        closing.facade.close(net.now).unwrap();
        net.settle();

        assert!(connect(&mut net, NAMED), "peer closes: {peer_closes}");
        net.settle();
        assert!(is_up_with(&net, NAMED), "peer closes: {peer_closes}");
    }
}

/// The voice link of the other device came up while the request was waiting.
fn reports_the_end_of_the_audio<F: Voice, P: Client>() {
    let mut facade = F::create(None);
    let connected = |peer: usize| Event::Connected {
        handle: handle(peer),
        addr: PEERS[peer],
        role: Role::Central,
        encryption: EncryptionEnabled::Off,
    };
    let audio = Event::ScoConnected {
        handle: ConnHandle::new(9).unwrap(),
        acl_handle: handle(OTHER),
        addr: PEERS[OTHER],
        link_type: ScoLinkType::Esco,
    };
    let now = Instant::ZERO;
    assert!(facade.handle_core_event(now, &connected(OTHER)).is_ok());
    assert!(facade.start(now, PEERS[NAMED]));
    assert!(facade.handle_core_event(now, &audio).is_ok());
    assert!(facade.has_audio(), "{}", F::NAME);

    assert!(facade.handle_core_event(now, &connected(NAMED)).is_ok());
    assert!(!facade.has_audio(), "{}: still has audio", F::NAME);
    assert_eq!(facade.ended_audio(), [handle(OTHER)], "{}", F::NAME);
}

#[test]
fn a_client_that_moves_reports_the_end_of_the_audio() {
    for_each_voice_client!(reports_the_end_of_the_audio);
}

/// The voice link of the other device is up when the named device comes, or it
/// fails after that.
fn gives_the_audio_to_the_named_device<F: Voice, P: Client>(up: bool) {
    let mut net = net::<F, P>(None);
    listen(&mut net);
    net.link_up(OTHER);
    assert!(connect(&mut net, NAMED));
    assert!(net.request_audio(OTHER), "{}", F::NAME);
    if up {
        net.complete_audio(OTHER, Status::SUCCESS);
    }

    net.link_up(NAMED);
    assert!(is_up_with(&net, NAMED), "{}", F::NAME);
    assert_eq!(net.ends_audio(), up, "{}: closes the voice link", F::NAME);
    if !up {
        net.complete_audio(OTHER, Status::CONNECTION_TIMEOUT);
    }
    assert!(net.request_audio(NAMED), "{}: refused the audio", F::NAME);
}

#[test]
fn the_named_device_can_have_audio_after_another_one() {
    for_each_voice_client!(gives_the_audio_to_the_named_device, true);
}

#[test]
fn the_named_device_can_have_audio_after_a_failed_request() {
    for_each_voice_client!(gives_the_audio_to_the_named_device, false);
}

/// An in-flight SCO accept on the old device completes after the profile has
/// moved to the named device: the late voice link is disconnected instead of
/// leaking, and the named device can still open audio.
fn closes_late_audio_from_old_device<F: Voice, P: Client>() {
    let mut net = net::<F, P>(None);
    listen(&mut net);
    net.link_up(OTHER);
    assert!(connect(&mut net, NAMED));
    assert!(net.request_audio(OTHER), "{}", F::NAME);

    net.link_up(NAMED);
    assert!(is_up_with(&net, NAMED), "{}", F::NAME);
    assert!(!net.ends_audio(), "{}", F::NAME);

    net.complete_audio(OTHER, Status::SUCCESS);
    assert!(
        net.ends_audio(),
        "{}: late SCO link from old device was not closed",
        F::NAME
    );
    assert!(!net.local.facade.has_audio(), "{}", F::NAME);
    assert!(net.request_audio(NAMED), "{}: refused the audio", F::NAME);
}

#[test]
fn the_named_device_can_have_audio_after_a_late_connected_request() {
    for_each_voice_client!(closes_late_audio_from_old_device);
}

/// An unpolled SCO accept queued for the old device is converted to a reject on
/// move (instead of accepting the old handle) and does not poison returning to
/// that device later.
fn rejects_unpolled_audio_accept_on_move<F: Voice, P: Client>() {
    let mut net = net::<F, P>(None);
    listen(&mut net);
    net.link_up(OTHER);
    assert!(connect(&mut net, NAMED));
    // Deliver a real SCO request for OTHER to host and facade without polling
    // actions yet.
    net.deliver_audio_request(OTHER);
    // Move to NAMED before polling: the queued AcceptSco for OTHER must turn
    // into RejectSco (no AcceptSco sent and no abandoned_sco recorded).
    let connected_named = Event::Connected {
        handle: handle(NAMED),
        addr: PEERS[NAMED],
        role: Role::Central,
        encryption: EncryptionEnabled::Off,
    };
    assert!(
        net.local
            .facade
            .handle_core_event(net.now, &connected_named)
            .is_ok()
    );
    net.step();
    assert!(
        net.rejects_audio(),
        "{}: unpolled incoming SCO was not rejected on move",
        F::NAME
    );
    assert!(
        !net.local.facade.has_audio(),
        "{}: unexpectedly active audio",
        F::NAME
    );
    // Move back to OTHER: because no HCI setup/accept was ever sent, a new
    // legitimate SCO on OTHER is NOT disconnected as an abandoned link.
    net.complete_audio(OTHER, Status::REJECTED_DUE_TO_LIMITED_RESOURCES);
    change_to(&mut net, OTHER);
    net.settle();
    assert!(
        is_up_with(&net, OTHER),
        "{}: did not return to OTHER",
        F::NAME
    );
    let voice_event = Event::ScoConnected {
        handle: ConnHandle::new(0x102).unwrap(),
        acl_handle: handle(OTHER),
        addr: PEERS[OTHER],
        link_type: ScoLinkType::Esco,
    };
    assert!(
        net.local
            .facade
            .handle_core_event(net.now, &voice_event)
            .is_ok()
    );
    net.step();
    assert!(
        net.local.facade.has_audio(),
        "{}: legitimate SCO on return was dropped",
        F::NAME
    );
    assert!(
        !net.ends_audio(),
        "{}: unexpected disconnect on return",
        F::NAME
    );
}

#[test]
fn unpolled_audio_accept_is_dropped_on_move() {
    for_each_voice_client!(rejects_unpolled_audio_accept_on_move);
}

/// Switching devices via `disconnect()` + `connect(NAMED)` while a SCO accept
/// is already in flight on `OTHER` still records the abandoned SCO and closes
/// the late `ScoConnected` event.
fn disconnect_then_connect_closes_late_audio<F: Voice, P: Client>() {
    let mut net = net::<F, P>(None);
    listen(&mut net);
    net.link_up(OTHER);
    net.link_up(NAMED);
    assert!(net.request_audio(OTHER), "{}", F::NAME);

    // Standard peer-switch sequence: disconnect first, then connect to NAMED.
    change_to(&mut net, NAMED);
    net.settle();
    assert!(is_up_with(&net, NAMED), "{}", F::NAME);
    assert!(!net.ends_audio(), "{}", F::NAME);

    net.complete_audio(OTHER, Status::SUCCESS);
    assert!(
        net.ends_audio(),
        "{}: late SCO after disconnect()+connect() was not closed",
        F::NAME
    );
    assert!(!net.local.facade.has_audio(), "{}", F::NAME);
    assert!(
        net.request_audio(NAMED),
        "{}: refused audio on NAMED",
        F::NAME
    );
}

#[test]
fn disconnect_then_connect_closes_late_audio_from_old_device() {
    for_each_voice_client!(disconnect_then_connect_closes_late_audio);
}

/// Moving across two peers with in-flight SCO requests retains both abandoned
/// entries, and peer volume gains reset on a move.
#[test]
fn overlapping_abandoned_sco_and_peer_gains_reset_on_move() {
    let mut net = net::<DefaultHfpHandsFree, DefaultHfpAudioGateway>(None);
    net.link_up(OTHER);
    net.link_up(NAMED);
    change_to(&mut net, OTHER);
    net.settle();
    let now = net.now;
    net.peers[OTHER].facade.set_speaker_gain(now, 3).unwrap();
    net.peers[OTHER].facade.set_microphone_gain(now, 4).unwrap();
    net.settle();
    assert_eq!(net.local.facade.peer_gains(), (3, 4));

    // In-flight SCO on OTHER, then move to NAMED with in-flight SCO on NAMED,
    // then disconnect back to idle: both late ScoConnected events must close.
    assert!(net.request_audio(OTHER));
    change_to(&mut net, NAMED);
    net.settle();
    assert_eq!(
        net.local.facade.peer_gains(),
        (
            HfpConfig::hands_free().speaker_gain,
            HfpConfig::hands_free().microphone_gain
        )
    );
    assert!(net.request_audio(NAMED));
    net.local.facade.stop(net.now);
    net.step();

    net.complete_audio(OTHER, Status::SUCCESS);
    assert!(net.ends_audio(), "first abandoned SCO was not closed");
    net.complete_audio(NAMED, Status::SUCCESS);
    assert!(net.ends_audio(), "second abandoned SCO was not closed");
}

/// A hands-free unit asks every gateway for the number of a caller.
#[test]
fn the_next_gateway_reports_the_number_of_a_caller() {
    let mut net = net::<DefaultHfpHandsFree, DefaultHfpAudioGateway>(None);
    net.link_up(OTHER);
    net.link_up(NAMED);
    for peer in [OTHER, NAMED] {
        change_to(&mut net, peer);
        net.settle();
        let now = net.now;
        let number = PhoneNumber::from_bytes(b"5551234").unwrap();
        let gateway = &mut net.peers[peer].facade;
        gateway.incoming_call(now, Some(number)).unwrap();
        net.settle();
        let mut reported = false;
        for _ in 0..LOOP_BOUND {
            let Some(event) = net.local.facade.poll_event() else {
                break;
            };
            if matches!(event, HfpEvent::Clip { .. }) {
                reported = true;
            }
        }
        assert!(reported, "gateway {peer}");
    }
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

/// Losing the target ACL link during discovery or security setup reports
/// `Disconnected` instead of silently returning to `Idle` or `Listening`.
fn reports_link_loss_before_rfcomm<F: Client, P: Client>() {
    for listening in [false, true] {
        // Case 1: target link drops in Discovering before the SDP channel opens.
        {
            let mut net = net::<F, P>(None);
            if listening {
                listen(&mut net);
            }
            net.link_up(NAMED);
            assert!(connect(&mut net, NAMED), "{}: connect failed", F::NAME);
            let dropped = Event::Disconnected {
                handle: handle(NAMED),
                addr: PEERS[NAMED],
                reason: Status::CONNECTION_TIMEOUT,
            };
            assert!(
                net.local
                    .facade
                    .handle_core_event(net.now, &dropped)
                    .is_ok(),
                "{}",
                F::NAME
            );
            assert_eq!(
                net.local.facade.drain_disconnected(),
                [handle(NAMED)],
                "{}: listening={listening} during discovery",
                F::NAME
            );
            assert!(!net.local.facade.is_up(), "{}", F::NAME);
        }

        // Case 2: target link drops in WaitingForSecurity for an outgoing connect.
        {
            let mut net = net::<F, P>(Some(REQUIRED));
            if listening {
                listen(&mut net);
            }
            net.link_up(NAMED);
            assert!(connect(&mut net, NAMED), "{}: connect failed", F::NAME);
            net.settle();
            let (required, error) = net.local.facade.drain();
            assert_eq!(required, [handle(NAMED)], "{}", F::NAME);
            assert!(!error, "{}", F::NAME);
            net.link_down(NAMED);
            assert_eq!(
                net.local.facade.drain_disconnected(),
                [handle(NAMED)],
                "{}: listening={listening} during security",
                F::NAME
            );
            assert!(!net.local.facade.is_up(), "{}", F::NAME);
        }
    }
}

#[test]
fn a_link_lost_before_rfcomm_reports_disconnected() {
    for_each_client!(reports_link_loss_before_rfcomm);
}

/// An inbound RFCOMM channel opening and closing while an SDP search is active
/// must abort that search so a subsequent move to another device succeeds.
fn inbound_open_during_discovery_allows_move<F: Client, P: Client>() {
    let mut net = net::<F, P>(None);
    listen(&mut net);
    net.link_up(OTHER);
    net.link_up(NAMED);

    // Silence OTHER's SDP answers so local stays in Discovering while OTHER
    // opens and then closes an inbound RFCOMM channel.
    net.silent[OTHER] = true;
    assert!(connect(&mut net, OTHER), "{}: connect OTHER", F::NAME);
    net.step();
    net.silent[OTHER] = false;
    let now = net.now;
    assert!(net.peers[OTHER].facade.start(now, LOCAL), "{}", F::NAME);
    net.settle();
    assert!(is_up_with(&net, OTHER), "{}: inbound did not open", F::NAME);

    // Peer closes its inbound session; local returns to Listening.
    net.peers[OTHER].facade.stop(net.now);
    net.settle();
    assert!(!net.local.facade.is_up(), "{}: still up", F::NAME);

    // Moving to NAMED must start a fresh discovery cleanly (no UnexpectedState).
    assert!(connect(&mut net, NAMED), "{}: connect NAMED", F::NAME);
    net.settle();
    assert!(is_up_with(&net, NAMED), "{}: did not reach NAMED", F::NAME);
}

#[test]
fn an_inbound_channel_during_discovery_does_not_wedge_a_move() {
    for_each_client!(inbound_open_during_discovery_allows_move);
}

/// Eight or more links are up and `connect` waits for the next device,
/// including when the first link holds an unused open multiplexer that must
/// close before moving to a link beyond the `Links` table capacity.
#[test]
fn connect_waits_for_the_ninth_device() {
    let up = |raw: u16| Event::Connected {
        handle: ConnHandle::new(raw).unwrap(),
        addr: BdAddr::new([raw as u8; 6]),
        role: Role::Central,
        encryption: EncryptionEnabled::Off,
    };
    let channel = ServerChannel::new(5).unwrap();
    for links in [7u16, 8, 9, 16] {
        let mut spp = DefaultSpp::new(SppConfig::server(channel)).unwrap();
        for raw in 1..=links {
            spp.handle_core_event(Instant::ZERO, &up(raw)).unwrap();
        }
        let next = links + 1;
        let expected = ConnHandle::new(next).unwrap();
        spp.connect_channel(Instant::ZERO, BdAddr::new([next as u8; 6]), channel)
            .unwrap();
        assert!(
            spp.poll_action().is_none(),
            "links={links}: started on wrong link"
        );
        spp.handle_core_event(Instant::ZERO, &up(next)).unwrap();
        let mut opened_expected = false;
        for _ in 0..LOOP_BOUND {
            let Some(action) = spp.poll_action() else {
                break;
            };
            if let L2capAction::Connect { handle, .. } = action {
                assert_eq!(handle, expected, "links={links}: connected on wrong handle");
                opened_expected = true;
            }
        }
        assert!(opened_expected, "links={links}: request never started");
    }

    // Overflow `Links` (16 links up, 17th arrives) while link 1 holds an unused
    // open multiplexer: `move_to(17)` returns WouldBlock to close link 1's mux
    // first, and `target_link` lets `flush` start on link 17 once link 1 closes.
    let mut spp = DefaultSpp::new(SppConfig::server(channel)).unwrap();
    for raw in 1..=16u16 {
        spp.handle_core_event(Instant::ZERO, &up(raw)).unwrap();
    }
    let first = ConnHandle::new(1).unwrap();
    let cid1 = bt_classic_core::ChannelId::new(0x40).unwrap();
    spp.listen(Instant::ZERO).unwrap();
    spp.handle_core_event(
        Instant::ZERO,
        &Event::L2capChannelOpened {
            handle: first,
            cid: cid1,
            psm: PSM,
            mtu: 672,
            direction: bt_classic_core::ChannelDirection::Inbound,
        },
    )
    .unwrap();
    spp.handle_core_event(
        Instant::ZERO,
        &Event::L2capData {
            handle: first,
            cid: cid1,
            data: &[0x03, 0x3f, 0x01, 0x1c],
        },
    )
    .unwrap();
    for _ in 0..LOOP_BOUND {
        if spp.poll_action().is_none() {
            break;
        }
    }

    let next = 17u16;
    let expected = ConnHandle::new(next).unwrap();
    spp.connect_channel(Instant::ZERO, BdAddr::new([next as u8; 6]), channel)
        .unwrap();
    spp.handle_core_event(Instant::ZERO, &up(next)).unwrap();
    // Moving initiated DISC(0) on link 1 (WouldBlock); now close link 1's L2CAP.
    for _ in 0..LOOP_BOUND {
        if spp.poll_action().is_none() {
            break;
        }
    }
    spp.handle_core_event(
        Instant::ZERO,
        &Event::L2capChannelClosed {
            handle: first,
            cid: cid1,
            psm: PSM,
            direction: bt_classic_core::ChannelDirection::Inbound,
            reason: Status::SUCCESS,
        },
    )
    .unwrap();
    let mut opened_expected = false;
    for _ in 0..LOOP_BOUND {
        let Some(action) = spp.poll_action() else {
            break;
        };
        if let L2capAction::Connect { handle, .. } = action {
            assert_eq!(handle, expected, "17th link connected on wrong handle");
            opened_expected = true;
        }
    }
    assert!(opened_expected, "17th link stalled after WouldBlock");
}
