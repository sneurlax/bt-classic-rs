//! Profiles share one core event stream.
//!
//! Every profile facade maps the same core events, so a channel that belongs to
//! one profile is also visible to the others. Facades must ignore events for
//! PSMs and CIDs they do not own instead of rejecting or disconnecting them.

mod support;

use bt_classic_a2dp::{A2dpSource, AVDTP_PSM, SourceConfig};
use bt_classic_avrcp::{
    AvrcpConfig, AvrcpController, AvrcpCoverArtConfig, AvrcpRole, BROWSING_PSM, CONTROL_PSM,
    DefaultAvrcpCoverArt,
};
use bt_classic_core::{
    ChannelDirection, ChannelId, ConnectionResult, EncryptionEnabled, Event, L2capAction,
    L2capChannelParams, PendingActions, SecurityState,
};
use bt_classic_hfp::{DefaultHfpHandsFree, HfpConfig, HfpFacade};
use bt_classic_hid::{
    CONTROL_PSM as HID_CONTROL_PSM, DefaultHidDevice, DefaultHidHost, HidDeviceConfig,
    HidHostConfig, INTERRUPT_PSM as HID_INTERRUPT_PSM,
};
use bt_classic_hsp::{DefaultHspHeadset, HspConfig, HspFacade};
use bt_classic_map::{DefaultMapClient, DefaultMapNotificationClient, MapConfig};
use bt_classic_obex::{BipClientConfig, DefaultBipClient};
use bt_classic_pbap::{DefaultPbapClient, PbapConfig};
use bt_classic_rfcomm::{DefaultRfcommSession, RfcommConfig, RfcommEvent, ServerChannel};
use bt_classic_spp::{DefaultSpp, SppConfig};
use bt_classic_tests::support::pcm as shared_pcm;
use bt_core::{BdAddr, ConnHandle, Instant, Role, Status};
use support::{fake_controller::FakeController, stack::initialized};

const MTU: u16 = 672;

fn source() -> A2dpSource<'static> {
    A2dpSource::new(
        SourceConfig::default(),
        bt_classic_tests::support::pcm::pcm_ring_i16(bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES),
    )
    .expect("A2DP source configuration")
}

fn controller() -> AvrcpController {
    AvrcpController::new(AvrcpConfig {
        browsing: false,
        ..AvrcpConfig::default()
    })
    .expect("AVRCP controller configuration")
}

fn feed_a2dp(source: &mut A2dpSource, now: Instant, event: &Event<'_>) {
    source.handle_core_event(now, event).unwrap();
}

fn feed_avrcp(controller: &mut AvrcpController, now: Instant, event: &Event<'_>) {
    controller.handle_core_event(now, event).unwrap();
}

fn handle() -> ConnHandle {
    ConnHandle::new(1).unwrap()
}

#[test]
fn a2dp_ignores_an_avrcp_channel_open() {
    // This used to queue a disconnect and tear the AVRCP control channel down.
    let now = Instant::from_micros(0);
    let handle = handle();
    let cid = ChannelId::new(0x0040).unwrap();
    let event = Event::L2capChannelOpened {
        handle,
        cid,
        psm: CONTROL_PSM,
        mtu: MTU,
        direction: ChannelDirection::Outbound,
    };

    let mut source = source();
    feed_a2dp(&mut source, now, &event);
    assert!(
        source.poll_action().is_none(),
        "A2DP must not disconnect a foreign channel"
    );
}

#[test]
fn a2dp_ignores_an_avrcp_channel_request() {
    let now = Instant::from_micros(0);
    let handle = handle();
    let cid = ChannelId::new(0x0040).unwrap();
    let event = Event::L2capChannelRequest {
        handle,
        cid,
        psm: CONTROL_PSM,
    };

    let mut source = source();
    feed_a2dp(&mut source, now, &event);
    assert!(
        source.poll_action().is_none(),
        "A2DP must not reject another profile's PSM"
    );

    // The owning controller rejects it because it only connects outbound.
    let mut controller = controller();
    feed_avrcp(&mut controller, now, &event);
    assert!(matches!(
        controller.poll_action(),
        Some(L2capAction::Reject { cid: rejected, .. }) if rejected == cid
    ));
}

#[test]
fn a2dp_ignores_data_on_a_foreign_channel() {
    let now = Instant::from_micros(0);
    let handle = handle();
    let cid = ChannelId::new(0x0040).unwrap();
    let event = Event::L2capData {
        handle,
        cid,
        data: &[0x01, 0x02, 0x03],
    };

    let mut source = source();
    feed_a2dp(&mut source, now, &event);
    assert!(
        source.poll_event().is_none(),
        "foreign data must not produce an A2DP protocol error"
    );
}

#[test]
fn avrcp_ignores_avdtp_channel_events() {
    let now = Instant::from_micros(0);
    let handle = handle();
    let cid = ChannelId::new(0x0041).unwrap();

    let mut controller = controller();
    let opened = Event::L2capChannelOpened {
        handle,
        cid,
        psm: AVDTP_PSM,
        mtu: MTU,
        direction: ChannelDirection::Outbound,
    };
    feed_avrcp(&mut controller, now, &opened);
    assert!(
        controller.poll_action().is_none(),
        "AVRCP must not act on an AVDTP channel"
    );
    assert!(
        controller.handle().is_none(),
        "AVRCP must not bind the link handle to a foreign channel"
    );

    let request = Event::L2capChannelRequest {
        handle,
        cid,
        psm: AVDTP_PSM,
    };
    feed_avrcp(&mut controller, now, &request);
    assert!(
        controller.poll_action().is_none(),
        "AVRCP must not reject the AVDTP PSM"
    );

    // The owning source accepts its own request.
    let mut source = source();
    feed_a2dp(&mut source, now, &request);
    assert!(matches!(
        source.poll_action(),
        Some(L2capAction::Accept { cid: accepted, .. }) if accepted == cid
    ));
}

#[test]
fn accept_and_reject_are_no_ops_after_the_channel_closed() {
    let now = Instant::from_micros(0);
    let fake = FakeController::default();
    let mut stack = initialized(&fake, now);
    let cid = ChannelId::new(0x00ff).unwrap();
    let mut pending = PendingActions::default();

    assert!(
        L2capAction::Reject {
            cid,
            result: ConnectionResult::NoResourcesAvailable,
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
    assert!(
        L2capAction::Accept {
            cid,
            params: L2capChannelParams::basic(MTU),
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
}

#[test]
fn shared_actions_treat_missing_links_and_channels_as_no_ops() {
    let now = Instant::from_micros(0);
    let fake = FakeController::default();
    let mut stack = initialized(&fake, now);
    let handle = ConnHandle::new(0x00ab).unwrap();
    let cid = ChannelId::new(0x00ff).unwrap();
    let mut pending = PendingActions::default();
    let params = L2capChannelParams::basic(MTU);

    assert!(
        L2capAction::SdpConnect { handle }
            .apply(&mut stack, now, &mut pending)
            .is_ok()
    );
    assert!(
        L2capAction::SdpDisconnect { handle }
            .apply(&mut stack, now, &mut pending)
            .is_ok()
    );
    assert!(
        L2capAction::Connect {
            handle,
            psm: 0x0019,
            params,
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
    assert!(
        L2capAction::Accept { cid, params }
            .apply(&mut stack, now, &mut pending)
            .is_ok()
    );
    assert!(
        L2capAction::Reject {
            cid,
            result: ConnectionResult::NoResourcesAvailable,
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
    assert!(
        L2capAction::Send { cid, data: &[0x01] }
            .apply(&mut stack, now, &mut pending)
            .is_ok()
    );
    assert!(
        L2capAction::Disconnect { cid }
            .apply(&mut stack, now, &mut pending)
            .is_ok()
    );

    // Search and continue have no deferred form and report the missing link.
    assert!(matches!(
        L2capAction::SdpSearch {
            handle,
            pattern: &[bt_core::Uuid::Uuid16(0x1101)],
            attributes: &[bt_classic_core::AttributeRange::single(0x0000)],
            max_bytes: MTU,
        }
        .apply(&mut stack, now, &mut pending),
        Err(bt_core::Error::NotFound)
    ));
    assert!(matches!(
        L2capAction::SdpContinue { handle }.apply(&mut stack, now, &mut pending),
        Err(bt_core::Error::NotFound)
    ));
    assert!(pending.is_empty());
}

/// One profile facade, normalised so the routing matrix can drive all of them.
enum Facade {
    A2dp(Box<A2dpSource<'static>>),
    Avrcp(Box<AvrcpController>),
    Obex(Box<DefaultBipClient>),
    Rfcomm(Box<DefaultRfcommSession>),
    Spp(Box<DefaultSpp>),
    Hfp(Box<DefaultHfpHandsFree<'static>>),
    Hsp(Box<DefaultHspHeadset<'static>>),
    HidHost(Box<DefaultHidHost>),
    HidDevice(Box<DefaultHidDevice>),
}

impl Facade {
    fn all() -> [Self; 9] {
        [
            Self::A2dp(Box::new(source())),
            Self::Avrcp(Box::new(controller())),
            Self::Obex(Box::new(
                DefaultBipClient::new(BipClientConfig::default())
                    .expect("OBEX client configuration"),
            )),
            Self::Rfcomm(Box::new(
                DefaultRfcommSession::new(RfcommConfig::default()).expect("RFCOMM configuration"),
            )),
            Self::Spp(Box::new(
                DefaultSpp::new(SppConfig::default()).expect("SPP configuration"),
            )),
            Self::Hfp(Box::new(
                DefaultHfpHandsFree::new(HfpConfig::default(), shared_pcm::pcm_i16())
                    .expect("HFP configuration"),
            )),
            Self::Hsp(Box::new(
                DefaultHspHeadset::new(HspConfig::default(), shared_pcm::pcm_u8())
                    .expect("HSP configuration"),
            )),
            Self::HidHost(Box::new(
                DefaultHidHost::new(HidHostConfig::default()).expect("HID host configuration"),
            )),
            Self::HidDevice(Box::new(
                DefaultHidDevice::new(HidDeviceConfig::default())
                    .expect("HID device configuration"),
            )),
        ]
    }

    /// Returns whether this facade registered `psm` (or handles it through a
    /// composed layer such as RFCOMM).
    fn owns(&self, psm: u16) -> bool {
        match self {
            Self::A2dp(_) => psm == AVDTP_PSM,
            Self::Avrcp(_) => psm == CONTROL_PSM || psm == BROWSING_PSM,
            Self::Obex(_) => psm == bt_classic_obex::PSM,
            Self::Rfcomm(_) | Self::Spp(_) | Self::Hfp(_) | Self::Hsp(_) => {
                psm == bt_classic_rfcomm::PSM
            }
            Self::HidHost(_) | Self::HidDevice(_) => {
                psm == HID_CONTROL_PSM || psm == HID_INTERRUPT_PSM
            }
        }
    }

    /// Feeds one core event and returns whether the facade emitted an action.
    fn feed(&mut self, now: Instant, event: &Event<'_>) -> bool {
        match self {
            Self::A2dp(profile) => {
                profile
                    .handle_core_event(now, event)
                    .expect("A2DP must accept the event");
                profile.poll_action().is_some()
            }
            Self::Avrcp(profile) => {
                profile
                    .handle_core_event(now, event)
                    .expect("AVRCP must accept the event");
                profile.poll_action().is_some()
            }
            Self::Obex(profile) => {
                profile
                    .handle_core_event(now, event)
                    .expect("OBEX must accept the event");
                profile.poll_action().is_some()
            }
            Self::Rfcomm(profile) => {
                profile
                    .handle_core_event(now, event)
                    .expect("RFCOMM must accept the event");
                profile.poll_action().is_some()
            }
            Self::Spp(profile) => {
                profile
                    .handle_core_event(now, event)
                    .expect("SPP must accept the event");
                profile.poll_action().is_some()
            }
            Self::Hfp(profile) => {
                profile
                    .handle_core_event(now, event)
                    .expect("HFP must accept the event");
                profile.poll_action().is_some()
            }
            Self::Hsp(profile) => {
                profile
                    .handle_core_event(now, event)
                    .expect("HSP must accept the event");
                profile.poll_action().is_some()
            }
            Self::HidHost(profile) => {
                profile
                    .handle_core_event(now, event)
                    .expect("HID host must accept the event");
                profile.poll_action().is_some()
            }
            Self::HidDevice(profile) => {
                profile
                    .handle_core_event(now, event)
                    .expect("HID device must accept the event");
                profile.poll_action().is_some()
            }
        }
    }
}

#[test]
fn every_facade_ignores_channels_it_does_not_own() {
    let now = Instant::from_micros(0);
    let handle = handle();
    let cid = ChannelId::new(0x0060).unwrap();
    let psms = [
        AVDTP_PSM,
        CONTROL_PSM,
        BROWSING_PSM,
        bt_classic_obex::PSM,
        bt_classic_rfcomm::PSM,
        HID_CONTROL_PSM,
        HID_INTERRUPT_PSM,
    ];

    for psm in psms {
        let events = [
            Event::L2capChannelRequest { handle, cid, psm },
            Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu: MTU,
                direction: ChannelDirection::Outbound,
            },
            Event::L2capData {
                handle,
                cid,
                data: &[0x01, 0x02, 0x03],
            },
        ];

        for event in events {
            let mut facades = Facade::all();
            for (index, facade) in facades.iter_mut().enumerate() {
                let emitted = facade.feed(now, &event);
                if !facade.owns(psm) {
                    assert!(
                        !emitted,
                        "facade {index} must ignore a foreign PSM {psm:#06x}",
                    );
                }
            }
        }
    }
}

/// Runs the block with a fresh client of every OBEX profile that can use RFCOMM.
macro_rules! for_each_rfcomm_obex_client {
    (|$client:ident| $body:block) => {{
        let map = MapConfig {
            security: None,
            ..MapConfig::DEFAULT
        };
        {
            let config = PbapConfig {
                security: None,
                ..PbapConfig::DEFAULT
            };
            let mut $client = DefaultPbapClient::new(config).unwrap();
            $body
        }
        {
            let mut $client = DefaultMapClient::new(map).unwrap();
            $body
        }
        {
            let mut $client = DefaultMapNotificationClient::new(map).unwrap();
            $body
        }
    }};
}

/// Runs the block with a fresh client of every OBEX profile.
macro_rules! for_each_obex_client {
    (|$client:ident| $body:block) => {{
        for_each_rfcomm_obex_client!(|$client| $body);
        {
            let config = BipClientConfig {
                obex: bt_classic_obex::ObexL2capConfig {
                    security: None,
                    ..bt_classic_obex::ObexL2capConfig::DEFAULT
                },
                ..BipClientConfig::default()
            };
            let mut $client = DefaultBipClient::new(config).unwrap();
            $body
        }
    }};
}

/// The next action of a client, as text because the action types differ.
macro_rules! next_action {
    ($client:ident) => {
        format!("{:?}", $client.poll_action())
    };
}

fn link_up(raw: u16) -> Event<'static> {
    Event::Connected {
        handle: ConnHandle::new(raw).unwrap(),
        addr: BdAddr::new([raw as u8; 6]),
        role: Role::Central,
        encryption: Default::default(),
    }
}

fn link_down(raw: u16) -> Event<'static> {
    Event::Disconnected {
        handle: ConnHandle::new(raw).unwrap(),
        addr: BdAddr::new([raw as u8; 6]),
        reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
    }
}

/// The client's channel on link 2.
fn obex_channel_opened() -> Event<'static> {
    Event::L2capChannelOpened {
        handle: ConnHandle::new(2).unwrap(),
        cid: ChannelId::new(0x0050).unwrap(),
        psm: bt_classic_obex::PSM,
        mtu: MTU,
        direction: ChannelDirection::Outbound,
    }
}

fn obex_channel_closed() -> Event<'static> {
    Event::L2capChannelClosed {
        handle: ConnHandle::new(2).unwrap(),
        cid: ChannelId::new(0x0050).unwrap(),
        psm: bt_classic_obex::PSM,
        direction: ChannelDirection::Outbound,
        reason: Status::SUCCESS,
    }
}

/// `CONNECT` answered with success, version 1.0 and 512 octet packets.
fn obex_accepted() -> Event<'static> {
    Event::L2capData {
        handle: ConnHandle::new(2).unwrap(),
        cid: ChannelId::new(0x0050).unwrap(),
        data: &[0xa0, 0, 12, 0x10, 0, 0x02, 0x00, 0xcb, 0, 0, 0, 1],
    }
}

/// An OBEX client follows the link it was asked to connect on. The first link
/// of the host and a later one both leave while its session is open.
#[test]
fn obex_clients_outlive_the_other_links() {
    let now = Instant::from_micros(0);
    for_each_obex_client!(|client| {
        for link in [1, 2, 3] {
            client.handle_core_event(now, &link_up(link)).unwrap();
        }
        client
            .connect_direct(now, ConnHandle::new(2).unwrap(), bt_classic_obex::PSM)
            .unwrap();
        for event in [obex_channel_opened(), obex_accepted()] {
            while client.poll_action().is_some() {}
            client.handle_core_event(now, &event).unwrap();
        }
        while client.poll_event().is_some() {}
        assert!(client.is_connected());

        for other in [1, 3] {
            client.handle_core_event(now, &link_down(other)).unwrap();
            assert!(client.is_connected(), "ended by link {other}");
            assert!(client.poll_event().is_none(), "link {other} was reported");
        }
        client.handle_core_event(now, &link_down(2)).unwrap();
        assert!(!client.is_connected());
    });
}

/// Whatever ends a connection the application asked for, the client says so
/// once and can connect again.
#[test]
fn obex_clients_report_every_end_of_a_connection() {
    let now = Instant::from_micros(0);
    let handle = ConnHandle::new(2).unwrap();
    let endings: [&[Event<'static>]; 5] = [
        // The peer has no server on the PSM.
        &[obex_channel_closed()],
        &[link_down(2)],
        // The peer closes the channel instead of answering `CONNECT`.
        &[obex_channel_opened(), obex_channel_closed()],
        &[obex_channel_opened(), link_down(2)],
        &[obex_channel_opened(), obex_accepted(), link_down(2)],
    ];
    for ending in endings {
        for_each_obex_client!(|client| {
            client.handle_core_event(now, &link_up(2)).unwrap();
            client
                .connect_direct(now, handle, bt_classic_obex::PSM)
                .unwrap();
            for event in ending {
                while client.poll_action().is_some() {}
                client.handle_core_event(now, event).unwrap();
            }
            let mut reports = 0;
            while let Some(event) = client.poll_event() {
                reports += usize::from(format!("{event:?}").starts_with("Disconnected"));
            }
            assert_eq!(reports, 1, "{ending:?}");

            client.handle_core_event(now, &link_up(2)).unwrap();
            client
                .connect_direct(now, handle, bt_classic_obex::PSM)
                .unwrap();
            assert!(client.poll_action().is_some());
        });
    }
}

/// The same over RFCOMM, where the peer can also close the whole multiplexer.
#[test]
fn obex_clients_report_every_end_of_an_rfcomm_connection() {
    let now = Instant::from_micros(0);
    let handle = ConnHandle::new(2).unwrap();
    let channel = ServerChannel::new(5).unwrap();
    let opened = RfcommEvent::ChannelOpened { handle, dlci: 10 };
    let closed = |dlci| RfcommEvent::Closed {
        handle,
        dlci,
        reason: Status::SUCCESS,
    };
    let endings: [&[RfcommEvent<'static>]; 4] = [
        &[closed(10)],
        &[closed(0)],
        &[opened, closed(10)],
        // The link goes down while the channel opens.
        &[],
    ];
    for ending in endings {
        for_each_rfcomm_obex_client!(|client| {
            client.handle_core_event(now, &link_up(2)).unwrap();
            client.connect_channel(now, handle, channel).unwrap();
            for event in ending {
                while client.poll_action().is_some() {
                    client.send_complete(Ok(()));
                }
                client.handle_rfcomm_event(now, event).unwrap();
            }
            if ending.is_empty() {
                client.handle_core_event(now, &link_down(2)).unwrap();
            }
            let mut reports = 0;
            while let Some(event) = client.poll_event() {
                reports += usize::from(format!("{event:?}").starts_with("Disconnected"));
            }
            assert_eq!(reports, 1, "{ending:?}");

            client.handle_core_event(now, &link_up(2)).unwrap();
            client.connect_channel(now, handle, channel).unwrap();
            assert!(client.poll_action().is_some());
        });
    }
}

/// The peer refuses the SDP channel, while the link still waits for security.
#[test]
fn obex_clients_report_a_failed_search() {
    let now = Instant::from_micros(0);
    let handle = ConnHandle::new(2).unwrap();
    let secure = Event::SecurityRequired {
        handle,
        addr: BdAddr::new([2; 6]),
        psm: bt_classic_obex::PSM,
        requirements: PbapConfig::DEFAULT.security.unwrap(),
    };
    let refused = Event::L2capChannelClosed {
        handle,
        cid: ChannelId::new(0x0040).unwrap(),
        psm: bt_classic_core::sdp::SDP_PSM,
        direction: ChannelDirection::Outbound,
        reason: Status::SUCCESS,
    };
    for_each_obex_client!(|client| {
        client.handle_core_event(now, &link_up(2)).unwrap();
        client.connect(now, handle).unwrap();
        while client.poll_action().is_some() {}
        client.handle_core_event(now, &secure).unwrap();
        client.handle_core_event(now, &refused).unwrap();
        let mut errors = 0;
        while let Some(event) = client.poll_event() {
            errors += usize::from(format!("{event:?}").starts_with("Error"));
        }
        assert_eq!(errors, 1);
        client.connect(now, handle).unwrap();
        assert!(client.poll_action().is_some());
    });
}

/// The user cancels while the client looks for the service, and while its
/// channel opens.
#[test]
fn obex_clients_stop_connecting_on_disconnect() {
    let now = Instant::from_micros(0);
    let handle = ConnHandle::new(2).unwrap();
    for_each_obex_client!(|client| {
        client.handle_core_event(now, &link_up(2)).unwrap();
        client.connect(now, handle).unwrap();
        while client.poll_action().is_some() {}
        client.disconnect(now).unwrap();
        // The search is given up, so another one can start, also on the next
        // link with the same handle.
        client.connect(now, handle).unwrap();
        client.disconnect(now).unwrap();
        while client.poll_action().is_some() {}
        client.handle_core_event(now, &link_down(2)).unwrap();
        client.handle_core_event(now, &link_up(2)).unwrap();
        client.connect(now, handle).unwrap();
        assert!(next_action!(client).contains("Connect"));
        client.disconnect(now).unwrap();
        while client.poll_action().is_some() {}

        // A request that has not left is taken back.
        let psm = bt_classic_obex::PSM;
        client.connect_direct(now, handle, psm).unwrap();
        client.disconnect(now).unwrap();
        assert!(client.poll_action().is_none());

        client.connect_direct(now, handle, psm).unwrap();
        while client.poll_action().is_some() {}
        client.disconnect(now).unwrap();
        client
            .handle_core_event(now, &obex_channel_opened())
            .unwrap();
        assert!(next_action!(client).contains("Disconnect {"));
        assert!(client.poll_action().is_none(), "`CONNECT` was sent");

        // The end of that channel says nothing about a new attempt.
        client.connect_direct(now, handle, psm).unwrap();
        assert!(next_action!(client).contains("Connect {"));
        client
            .handle_core_event(now, &obex_channel_closed())
            .unwrap();
        assert!(client.poll_event().is_none());
        client
            .handle_core_event(now, &obex_channel_opened())
            .unwrap();
        assert!(next_action!(client).contains("Send {"));
    });

    let channel = ServerChannel::new(5).unwrap();
    let opened = RfcommEvent::ChannelOpened { handle, dlci: 10 };
    for_each_rfcomm_obex_client!(|client| {
        client.handle_core_event(now, &link_up(2)).unwrap();
        client.connect_channel(now, handle, channel).unwrap();
        client.disconnect(now).unwrap();
        assert!(client.poll_action().is_none());

        client.connect_channel(now, handle, channel).unwrap();
        while client.poll_action().is_some() {}
        client.disconnect(now).unwrap();
        client.handle_rfcomm_event(now, &opened).unwrap();
        assert!(next_action!(client).contains("Disconnect {"));
        assert!(client.poll_action().is_none(), "`CONNECT` was sent");
    });
}

/// The host may refuse the request for a channel. The driver returns the error to
/// the application, which gives up and tries again later.
#[test]
fn obex_clients_can_connect_again_after_a_request_that_failed_locally() {
    let now = Instant::from_micros(0);
    let handle = ConnHandle::new(2).unwrap();
    let psm = bt_classic_obex::PSM;
    for_each_obex_client!(|client| {
        client.handle_core_event(now, &link_up(2)).unwrap();
        for _ in 0..20 {
            client.connect_direct(now, handle, psm).unwrap();
            assert!(next_action!(client).contains("Connect {"));
            client.disconnect(now).unwrap();
        }
        client.connect_direct(now, handle, psm).unwrap();
        while client.poll_action().is_some() {}
        // The peer refuses this one, which the application still has to hear.
        client
            .handle_core_event(now, &obex_channel_closed())
            .unwrap();
        let report = format!("{:?}", client.poll_event());
        assert!(report.contains("Disconnected"), "{report}");
    });

    let channel = ServerChannel::new(5).unwrap();
    for_each_rfcomm_obex_client!(|client| {
        client.handle_core_event(now, &link_up(2)).unwrap();
        for _ in 0..20 {
            client.connect_channel(now, handle, channel).unwrap();
            assert!(next_action!(client).contains("Connect {"));
            client.disconnect(now).unwrap();
        }
    });
}

/// The user cancels, and the client connects elsewhere before the peer has
/// accepted the first channel.
#[test]
fn obex_clients_close_a_late_channel_next_to_the_new_one() {
    let now = Instant::from_micros(0);
    let first = ConnHandle::new(2).unwrap();
    let second = ConnHandle::new(3).unwrap();
    let psm = bt_classic_obex::PSM;
    for_each_obex_client!(|client| {
        client.connect_direct(now, first, psm).unwrap();
        while client.poll_action().is_some() {}
        client.disconnect(now).unwrap();
        client.connect_direct(now, second, psm).unwrap();
        while client.poll_action().is_some() {}
        client
            .handle_core_event(now, &obex_channel_opened())
            .unwrap();
        assert!(next_action!(client).contains("Disconnect {"));
    });

    // The new attempt uses the other bearer.
    let channel = ServerChannel::new(5).unwrap();
    let opened = RfcommEvent::ChannelOpened {
        handle: first,
        dlci: 10,
    };
    for_each_rfcomm_obex_client!(|client| {
        client.connect_direct(now, first, psm).unwrap();
        while client.poll_action().is_some() {}
        client.disconnect(now).unwrap();
        client.connect_channel(now, first, channel).unwrap();
        while client.poll_action().is_some() {}
        client
            .handle_core_event(now, &obex_channel_opened())
            .unwrap();
        assert!(next_action!(client).contains("Disconnect {"));
        client.handle_rfcomm_event(now, &opened).unwrap();
        assert!(next_action!(client).contains("Send {"));
    });
    for_each_rfcomm_obex_client!(|client| {
        client.connect_channel(now, first, channel).unwrap();
        while client.poll_action().is_some() {}
        client.disconnect(now).unwrap();
        client.connect_direct(now, first, psm).unwrap();
        while client.poll_action().is_some() {}
        client.handle_rfcomm_event(now, &opened).unwrap();
        assert!(next_action!(client).contains("Disconnect {"));
        client
            .handle_core_event(now, &obex_channel_opened())
            .unwrap();
        assert!(next_action!(client).contains("Send {"));
    });
}

/// The security of the link reaches both bearers of a client. The one that is not
/// used does not keep the client from becoming idle.
#[test]
fn obex_clients_are_idle_after_a_session_on_a_secured_link() {
    let now = Instant::from_micros(0);
    let handle = ConnHandle::new(2).unwrap();
    let encryption = EncryptionEnabled::On;
    let secured = Event::EncryptionChanged {
        handle,
        status: Status::SUCCESS,
        encryption,
        key_size: Some(16),
        security: SecurityState {
            authenticated: true,
            encryption,
            key_size: 16,
            ..SecurityState::NONE
        },
    };
    macro_rules! check {
        ($client:expr) => {{
            let mut client = $client;
            client.handle_core_event(now, &link_up(2)).unwrap();
            client.handle_core_event(now, &secured).unwrap();
            client
                .connect_direct(now, handle, bt_classic_obex::PSM)
                .unwrap();
            for event in [
                obex_channel_opened(),
                obex_accepted(),
                obex_channel_closed(),
            ] {
                while client.poll_action().is_some() {}
                client.handle_core_event(now, &event).unwrap();
                while client.poll_event().is_some() {}
            }
            assert_eq!(format!("{:?}", client.state()), "Idle");
            assert_eq!(client.bearer(), None);
        }};
    }
    check!(DefaultPbapClient::new(PbapConfig::DEFAULT).unwrap());
    check!(DefaultMapClient::new(MapConfig::DEFAULT).unwrap());
}

/// A download fills the event queue of the client, so the end of its session is not
/// reported. The next session still starts without the old operation.
#[test]
fn map_client_pushes_a_message_after_its_queue_was_full() {
    let now = Instant::from_micros(0);
    let handle = ConnHandle::new(2).unwrap();
    let parameters = bt_classic_map::ApplicationParameters::new();
    let config = MapConfig {
        security: None,
        ..MapConfig::DEFAULT
    };
    let mut client = DefaultMapClient::new(config).unwrap();
    for push in [false, true] {
        client.handle_core_event(now, &link_up(2)).unwrap();
        client
            .connect_direct(now, handle, bt_classic_obex::PSM)
            .unwrap();
        for event in [obex_channel_opened(), obex_accepted()] {
            while client.poll_action().is_some() {}
            client.handle_core_event(now, &event).unwrap();
            while client.poll_event().is_some() {}
        }
        if push {
            client
                .push_message(now, b"telecom", &parameters, b"text", true)
                .unwrap();
            break;
        }
        client.get_message(now, b"1", &parameters).unwrap();
        while client.poll_action().is_some() {}
        // Continue, single-response mode on, one octet of body.
        let part = Event::L2capData {
            handle,
            cid: ChannelId::new(0x0050).unwrap(),
            data: &[0x90, 0, 9, 0x97, 1, 0x48, 0, 4, b'a'],
        };
        for _ in 0..4 {
            client.handle_core_event(now, &part).unwrap();
        }
        client.handle_core_event(now, &link_down(2)).unwrap();
        assert_ne!(client.events_dropped(), 0);
        while client.poll_event().is_some() {}
    }
}

/// Cover art comes from the device that plays the music. The host has links to
/// devices that connected before it and after it.
#[test]
fn cover_art_uses_the_link_it_is_given() {
    let now = Instant::from_micros(0);
    let config = AvrcpCoverArtConfig::DEFAULT;
    let mut cover = DefaultAvrcpCoverArt::new(AvrcpRole::Controller, config).unwrap();
    let player = ConnHandle::new(2).unwrap();
    for link in [1, 2, 3] {
        cover.handle_core_event(now, &link_up(link)).unwrap();
    }
    cover.connect(now, player, Some(0x1001)).unwrap();
    assert!(matches!(
        cover.poll_action(),
        Some(L2capAction::Connect { handle, psm: 0x1001, .. }) if handle == player
    ));
}
