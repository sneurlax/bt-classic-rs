//! A composed stack that opens channels of several profiles at the same time.

mod support;

use bt_classic::stack::{ComposedStack, Config, HfpRoleConfig, Media};
use bt_classic_core::{
    Event, HostConfig, OwnerId, RoutedEvent, SdpConfig, ServiceRecord, ServiceSet, pcm::PcmBuffers,
    sdp_services_from_records,
};
use bt_classic_hfp::{HfpConfig, hfp_hands_free_record};
use bt_classic_rfcomm::{RfcommConfig, RfcommSession, ServerChannel};
use bt_classic_spp::{SppConfig, spp_record};
use bt_classic_tests::support::{pending::PendingL2cap, rfcomm::apply_action};
use bt_core::{Duration, Role};
use support::stack::{PEER_A, Pair};

const HANDS_FREE_CHANNEL: u8 = 7;
const SERIAL_CHANNEL: u8 = 3;
static HANDS_FREE: ServiceRecord = hfp_hands_free_record!(HANDS_FREE_CHANNEL, 0, 0x0105);
static SERIAL: ServiceRecord = spp_record!(SERIAL_CHANNEL);
static SERVICES: ServiceSet = sdp_services_from_records![HANDS_FREE, SERIAL];

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}

/// Connects HFP and, `delay_ms` later, SPP to one accessory. Returns the DLCI
/// each profile ended up with.
fn connect_both(delay_ms: usize) -> (Option<u8>, Option<u8>) {
    let accessory = HostConfig {
        sdp: SdpConfig {
            services: SERVICES,
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    let mut pair = Pair::with_configs(1024, HostConfig::default(), accessory);
    let (mut tx, mut rx) = ([0i16; 64], [0i16; 64]);
    let mut config = Config::empty();
    config.hfp = Some(HfpRoleConfig::AudioGateway(HfpConfig::audio_gateway(
        channel(5),
    )));
    config.spp = Some(SppConfig::default());
    let media = Media::new().with_hfp(PcmBuffers::new(&mut tx, &mut rx));
    let mut phone: ComposedStack<'_> = ComposedStack::new(config, media).unwrap();
    phone.register(&mut pair.a).unwrap();

    let mut peer: RfcommSession = RfcommSession::new(RfcommConfig {
        auto_accept: true,
        ..RfcommConfig::default()
    })
    .unwrap();
    let mut pending = PendingL2cap::default();
    peer.register_psms(&mut pair.b, OwnerId::UNOWNED).unwrap();
    for raw in [HANDS_FREE_CHANNEL, SERIAL_CHANNEL] {
        peer.listen(pair.now, pair.handle, channel(raw)).unwrap();
    }

    let connected = Event::Connected {
        handle: pair.handle,
        addr: PEER_A,
        role: Role::Central,
        encryption: Default::default(),
    };
    phone
        .handle_event(pair.now, RoutedEvent::new(connected, None))
        .unwrap();
    phone.hfp().unwrap().connect(pair.now, PEER_A).unwrap();
    for step in 0..200 {
        if step == delay_ms {
            phone.spp().unwrap().connect(pair.now, PEER_A).unwrap();
        }
        pair.now = pair.now.wrapping_add(Duration::from_millis(1));
        let now = pair.now;
        while let Some(routed) = pair.a.poll_routed_event() {
            phone.handle_event(now, routed).unwrap();
        }
        phone.service(now, &mut pair.a).unwrap();
        while let Some(event) = pair.b.poll_event() {
            peer.handle_core_event(now, &event).unwrap();
        }
        while peer.poll_event().is_some() {}
        pending.retry(&mut pair.b, now).unwrap();
        while let Some(action) = peer.poll_action() {
            apply_action(&mut pair.b, now, action, &mut pending).unwrap();
        }
        pair.pump();
    }
    (phone.hfp().unwrap().dlci(), phone.spp().unwrap().dlci())
}

/// The accessory never starts the service level connection, so HFP is still
/// connecting when the serial channel opens.
#[test]
fn each_profile_gets_the_channel_it_asked_for() {
    for delay_ms in [0, 5, 10, 50, 100] {
        assert_eq!(
            connect_both(delay_ms),
            (Some(HANDS_FREE_CHANNEL << 1), Some(SERIAL_CHANNEL << 1)),
            "SPP connects {delay_ms} ms after HFP"
        );
    }
}
