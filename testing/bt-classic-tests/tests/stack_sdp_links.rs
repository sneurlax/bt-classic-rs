//! Service searches of a host that has links to two devices.
//!
//! The end of the link to one device must not touch a search on the other link,
//! or the channel that a stopped search left there.

mod support;

use bt_classic_a2dp::{A2dpSink, A2dpSource, SinkConfig, SourceConfig};
use bt_classic_avrcp::{AvrcpConfig, AvrcpController, AvrcpTarget};
use bt_classic_core::{
    ActionSource, CoreEventHandler, Event, HostOps, L2capAction, OwnerId, Profile, Registrar,
    ServiceRecord, ServiceSet, Timeline, sdp_services_from_records,
};
use bt_classic_map::{DefaultMapClient, DefaultMapNotificationClient, MapConfig};
use bt_classic_obex::{BipClientConfig, DefaultBipClient, ObexAction, ObexActionSource};
use bt_classic_pbap::{DefaultPbapClient, PbapConfig};
use bt_classic_tests::support::pcm::pcm_ring_i16;
use bt_core::Instant;
use support::net::{Net, Node, PEERS, handle};

const A: usize = 0;
const B: usize = 1;

static NO_SERVICES: ServiceSet = sdp_services_from_records![];
/// Not the service that anybody here looks for.
static RECORD: ServiceRecord = bt_classic_spp::spp_record!(5);
static SERVICES: ServiceSet = sdp_services_from_records![RECORD];

/// An OBEX client that uses no RFCOMM.
struct Obex<F>(F);

impl<F: CoreEventHandler> CoreEventHandler for Obex<F> {
    type Error = F::Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), F::Error> {
        self.0.handle_core_event(now, event)
    }
}

impl<F: Registrar> Registrar for Obex<F> {
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), F::Error> {
        self.0.register(stack, owner)
    }
}

impl<F: Timeline> Timeline for Obex<F> {
    fn handle_timeout(&mut self, now: Instant) {
        self.0.handle_timeout(now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.0.next_deadline()
    }
}

impl<F: ObexActionSource> ActionSource for Obex<F> {
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        match self.0.poll_obex_action()? {
            ObexAction::L2cap(action) => Some(action),
            ObexAction::Rfcomm(action) => panic!("no RFCOMM here: {action:?}"),
        }
    }
}

/// Runs `start` on the link to A and `then` while the SDP channel is opening.
/// After that the link to B ends.
///
/// Asserts that the SDP client of the link to A is free in the end.
fn lose_the_other_link<F: Profile + ActionSource>(
    facade: F,
    start: impl FnOnce(&mut F, Instant),
    then: impl FnOnce(&mut F, Instant),
) -> F {
    let peer = || {
        let target: AvrcpTarget = AvrcpTarget::new(AvrcpConfig::default()).unwrap();
        Node::new(SERVICES, target)
    };
    let mut net = Net::new(Node::new(NO_SERVICES, facade), [peer(), peer()]);
    net.link_up(A);
    net.link_up(B);

    start(&mut net.local.facade, net.now);
    net.step();
    assert_eq!(net.channels()[A], 1, "the SDP channel is opening");
    then(&mut net.local.facade, net.now);
    net.link_down(B);
    net.settle();

    assert_eq!(net.local.host.sdp_owner(handle(A)), None);
    assert_eq!(net.channels()[A], 0);
    *net.local.facade
}

#[test]
fn a_stopped_a2dp_source_closes_its_channel() {
    let source: bt_classic_a2dp::DefaultSource<'_> = A2dpSource::new(
        SourceConfig::default(),
        pcm_ring_i16(bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES),
    )
    .unwrap();
    lose_the_other_link(
        source,
        |source, now| source.connect(now, PEERS[A]).unwrap(),
        |source, now| source.disconnect(now).unwrap(),
    );
}

#[test]
fn a_stopped_a2dp_sink_closes_its_channel() {
    let sink = A2dpSink::new(
        SinkConfig::default(),
        pcm_ring_i16(bt_classic_a2dp::sink::DEFAULT_PCM_SAMPLES),
    )
    .unwrap();
    lose_the_other_link(
        sink,
        |sink, now| sink.connect(now, PEERS[A]).unwrap(),
        |sink, now| sink.disconnect(now).unwrap(),
    );
}

/// The controller has turned to B when that link ends.
#[test]
fn a_stopped_avrcp_controller_closes_its_channel() {
    let controller: AvrcpController = AvrcpController::new(AvrcpConfig::default()).unwrap();
    lose_the_other_link(
        controller,
        |controller, now| controller.connect(now, PEERS[A]).unwrap(),
        |controller, now| {
            controller.disconnect(now).unwrap();
            controller.connect_direct(now, handle(B)).unwrap();
        },
    );
}

#[test]
fn a_stopped_cover_art_client_closes_its_channel() {
    lose_the_other_link(
        DefaultBipClient::new(BipClientConfig::default()).unwrap(),
        |client, now| client.connect(now, handle(A)).unwrap(),
        |client, now| client.disconnect(now).unwrap(),
    );
}

#[test]
fn a_cover_art_search_goes_on() {
    let mut client = lose_the_other_link(
        DefaultBipClient::new(BipClientConfig::default()).unwrap(),
        |client, now| client.connect(now, handle(A)).unwrap(),
        |_, _| (),
    );
    assert!(client.poll_event().is_some(), "the outcome is reported");
}

#[test]
fn a_phone_book_search_goes_on() {
    let mut client = lose_the_other_link(
        Obex(DefaultPbapClient::new(PbapConfig::default()).unwrap()),
        |client, now| client.0.connect(now, handle(A)).unwrap(),
        |_, _| (),
    );
    assert!(client.0.poll_event().is_some(), "the outcome is reported");
}

#[test]
fn a_message_search_goes_on() {
    let mut client = lose_the_other_link(
        Obex(DefaultMapClient::new(MapConfig::default()).unwrap()),
        |client, now| client.0.connect(now, handle(A)).unwrap(),
        |_, _| (),
    );
    assert!(client.0.poll_event().is_some(), "the outcome is reported");
}

#[test]
fn a_message_notification_search_goes_on() {
    let mut client = lose_the_other_link(
        Obex(DefaultMapNotificationClient::new(MapConfig::default()).unwrap()),
        |client, now| client.0.connect(now, handle(A)).unwrap(),
        |_, _| (),
    );
    assert!(client.0.poll_event().is_some(), "the outcome is reported");
}
