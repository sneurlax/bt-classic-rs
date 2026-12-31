//! A composed hands-free unit and a phone, each with its own host.
#![cfg(feature = "sink")]

mod support;

use bt_classic::stack::{ComposedStack, Config, HfpRoleConfig, Media};
use bt_classic_core::{
    EncryptionEnabled, Event, HostConfig, OwnerId, PendingActions, RoutedEvent, ServiceRecord,
    ServiceSet, drive, sdp_services_from_records,
};
use bt_classic_hfp::{
    HfpAudioGateway, HfpConfig, HfpFacade, HfpState, ServerChannel, hfp_hands_free_record,
};
use bt_classic_tests::support::pcm::pcm_i16;
use bt_core::{Instant, Role};
use support::stack::{PEER_A, PEER_B, Pair};

const SERVER_CHANNEL: u8 = 3;

static UNIT_RECORDS: [ServiceRecord; 1] = [hfp_hands_free_record!(SERVER_CHANNEL, 0x0077, 0x0105)];
static UNIT_SERVICES: ServiceSet = sdp_services_from_records![UNIT_RECORDS[0]];

/// The unit runs on host `a` of the pair, and the phone on host `b`.
struct Devices {
    pair: Pair,
    unit: ComposedStack<'static>,
    phone: HfpAudioGateway<'static>,
    pending: PendingActions,
}

impl Devices {
    fn new() -> Self {
        let channel = ServerChannel::new(SERVER_CHANNEL).unwrap();
        let mut hfp = HfpConfig::hands_free();
        hfp.server_channel = channel;
        let mut config = Config::empty();
        config.hfp = Some(HfpRoleConfig::HandsFree(hfp));
        let mut unit = ComposedStack::new(config, Media::new().with_hfp(pcm_i16())).unwrap();
        unit.listen(Instant::ZERO).unwrap();
        let mut phone = HfpAudioGateway::new(HfpConfig::audio_gateway(channel), pcm_i16()).unwrap();

        let mut unit_host = HostConfig::default();
        unit_host.sdp.services = UNIT_SERVICES;
        let mut pair = Pair::with_configs(1024, unit_host, HostConfig::default());
        unit.register(&mut pair.a).unwrap();
        phone.register_psms(&mut pair.b, OwnerId::UNOWNED).unwrap();

        // The pair has consumed the events of the new link.
        let connected = |addr| Event::Connected {
            handle: pair.handle,
            addr,
            role: Role::Central,
            encryption: EncryptionEnabled::Off,
        };
        unit.handle_event(pair.now, RoutedEvent::new(connected(PEER_A), None))
            .unwrap();
        phone
            .handle_core_event(pair.now, &connected(PEER_B))
            .unwrap();
        Self {
            pair,
            unit,
            phone,
            pending: PendingActions::new(),
        }
    }

    fn settle(&mut self) {
        let now = self.pair.now;
        let mut events = 0;
        for _ in 0..40 {
            while let Some(event) = self.pair.a.poll_routed_event() {
                events += 1;
                assert!(events < 10_000, "the unit's events do not end");
                self.unit.handle_event(now, event).unwrap();
            }
            self.unit.service(now, &mut self.pair.a).unwrap();
            while let Some(event) = self.pair.b.poll_event() {
                events += 1;
                assert!(events < 10_000, "the phone's events do not end");
                self.phone.handle_core_event(now, &event).unwrap();
            }
            drive(&mut self.phone, &mut self.pair.b, now, &mut self.pending).unwrap();
            self.pair.pump();
        }
    }
}

#[test]
fn a_phone_can_come_back_on_the_same_link() {
    let mut devices = Devices::new();
    let now = devices.pair.now;
    for _ in 0..3 {
        devices.phone.connect(now, PEER_B).unwrap();
        devices.settle();
        assert_eq!(devices.unit.hfp().unwrap().state(), HfpState::Connected);
        assert_eq!(devices.phone.state(), HfpState::Connected);

        devices.phone.disconnect(now).unwrap();
        devices.settle();
        assert_eq!(devices.unit.hfp().unwrap().dlci(), None);
    }
}
