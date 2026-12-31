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
use bt_classic_obex::{BipClientConfig, DefaultBipClient, ObexAction, RfcommObexAction};
use bt_classic_pbap::{
    ClientEvent, DefaultPbapClient, DefaultPbapRfcommServer, DefaultPbapServer, PbapConfig,
    ServerEvent,
};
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

/// An OBEX client follows the link it was asked to connect on. The first link
/// of the host and a later one both leave while its session is open.
#[test]
fn obex_clients_outlive_the_other_links() {
    let now = Instant::from_micros(0);
    let cid = ChannelId::new(0x0050).unwrap();
    let handle = |raw: u16| ConnHandle::new(raw).unwrap();
    let up = |raw: u16| Event::Connected {
        handle: handle(raw),
        addr: BdAddr::new([raw as u8; 6]),
        role: Role::Central,
        encryption: Default::default(),
    };
    let down = |raw: u16| Event::Disconnected {
        handle: handle(raw),
        addr: BdAddr::new([raw as u8; 6]),
        reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
    };
    // `CONNECT` answered with success, version 1.0 and 512 octet packets.
    let accepted = [0xa0, 0, 12, 0x10, 0, 0x02, 0x00, 0xcb, 0, 0, 0, 1];

    macro_rules! check {
        ($client:expr) => {{
            let mut client = $client;
            for link in [1, 2, 3] {
                client.handle_core_event(now, &up(link)).unwrap();
            }
            client
                .connect_direct(now, handle(2), bt_classic_obex::PSM)
                .unwrap();
            while client.poll_action().is_some() {}
            let opened = Event::L2capChannelOpened {
                handle: handle(2),
                cid,
                psm: bt_classic_obex::PSM,
                mtu: MTU,
                direction: ChannelDirection::Outbound,
            };
            client.handle_core_event(now, &opened).unwrap();
            while client.poll_action().is_some() {}
            let answer = Event::L2capData {
                handle: handle(2),
                cid,
                data: &accepted,
            };
            client.handle_core_event(now, &answer).unwrap();
            while client.poll_event().is_some() {}
            assert!(client.is_connected());

            for other in [1, 3] {
                client.handle_core_event(now, &down(other)).unwrap();
                assert!(client.is_connected(), "ended by link {other}");
                assert!(client.poll_event().is_none(), "link {other} was reported");
            }
            client.handle_core_event(now, &down(2)).unwrap();
            assert!(!client.is_connected());
        }};
    }

    check!(
        DefaultPbapClient::new(PbapConfig {
            security: None,
            ..PbapConfig::DEFAULT
        })
        .unwrap()
    );
    let map = MapConfig {
        security: None,
        ..MapConfig::DEFAULT
    };
    check!(DefaultMapClient::new(map).unwrap());
    check!(DefaultMapNotificationClient::new(map).unwrap());
    check!(
        DefaultBipClient::new(BipClientConfig {
            obex: bt_classic_obex::ObexL2capConfig {
                security: None,
                ..bt_classic_obex::ObexL2capConfig::DEFAULT
            },
            ..BipClientConfig::default()
        })
        .unwrap()
    );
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
        let connected = Event::Connected {
            handle: ConnHandle::new(link).unwrap(),
            addr: BdAddr::new([link as u8; 6]),
            role: Role::Central,
            encryption: Default::default(),
        };
        cover.handle_core_event(now, &connected).unwrap();
    }
    cover.connect(now, player, Some(0x1001)).unwrap();
    assert!(matches!(
        cover.poll_action(),
        Some(L2capAction::Connect { handle, psm: 0x1001, .. }) if handle == player
    ));
}

fn link_up(raw: u16) -> Event<'static> {
    Event::Connected {
        handle: ConnHandle::new(raw).unwrap(),
        addr: BdAddr::new([raw as u8; 6]),
        role: Role::Central,
        encryption: EncryptionEnabled::Off,
    }
}

fn link_secured(raw: u16) -> Event<'static> {
    Event::EncryptionChanged {
        handle: ConnHandle::new(raw).unwrap(),
        status: Status::SUCCESS,
        encryption: EncryptionEnabled::OnAesCcm,
        key_size: Some(16),
        security: SecurityState {
            authenticated: true,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: 16,
            ..SecurityState::NONE
        },
    }
}

fn connect_pbap(client: &mut DefaultPbapClient, over_rfcomm: bool, handle: ConnHandle) {
    let now = Instant::from_micros(0);
    if over_rfcomm {
        let channel = ServerChannel::new(5).unwrap();
        client.connect_channel(now, handle, channel)
    } else {
        client.connect_direct(now, handle, 0x1025)
    }
    .unwrap();
}

/// The security requirement is about the link that carries the session, also when
/// an OBEX client connects on another link than the first one, and when the
/// application makes the client after the links came up.
#[test]
fn an_obex_client_checks_the_link_it_connects_on() {
    let now = Instant::from_micros(0);
    let second = ConnHandle::new(2).unwrap();
    for (over_rfcomm, late) in [(false, false), (false, true), (true, false), (true, true)] {
        for secure in [None, Some(1), Some(2)] {
            let case = format!("over RFCOMM: {over_rfcomm}, late: {late}, secure link: {secure:?}");
            let mut client = DefaultPbapClient::new(PbapConfig::DEFAULT).unwrap();
            let links = [1, 2].into_iter().filter(|_| !late).map(link_up);
            for event in links.chain(secure.map(link_secured)) {
                client.handle_core_event(now, &event).unwrap();
            }
            connect_pbap(&mut client, over_rfcomm, second);

            let mut asked = false;
            while let Some(event) = client.poll_event() {
                asked |= matches!(
                    event,
                    ClientEvent::SecurityRequired { handle, .. } if handle == second
                );
            }
            let ready = secure == Some(2);
            assert_eq!(asked, !ready, "{case}");
            if !ready {
                assert!(client.poll_action().is_none(), "{case}");
                client.handle_core_event(now, &link_secured(2)).unwrap();
            }
            assert!(client.poll_action().is_some(), "{case}");
        }
    }
}

/// The core also asks for the security of a link when its device opens another
/// service. Neither a client nor an RFCOMM-only server takes that for its own
/// next link.
#[test]
fn an_obex_client_only_waits_for_the_security_of_its_own_link() {
    let now = Instant::from_micros(0);
    let first_ends = Event::Disconnected {
        handle: handle(),
        addr: BdAddr::new([1; 6]),
        reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
    };
    let second_wanted = Event::SecurityRequired {
        handle: ConnHandle::new(2).unwrap(),
        addr: BdAddr::new([2; 6]),
        psm: CONTROL_PSM,
        requirements: PbapConfig::DEFAULT.security.unwrap(),
    };
    let third = ConnHandle::new(3).unwrap();
    for over_rfcomm in [false, true] {
        let mut client = DefaultPbapClient::new(PbapConfig::DEFAULT).unwrap();
        for event in [&link_up(1), &link_up(2), &first_ends, &second_wanted] {
            client.handle_core_event(now, event).unwrap();
        }
        client.handle_core_event(now, &link_up(3)).unwrap();
        connect_pbap(&mut client, over_rfcomm, third);
        let mut asked = vec![];
        while let Some(event) = client.poll_event() {
            if let ClientEvent::SecurityRequired { handle, .. } = event {
                asked.push(handle);
            }
        }
        assert_eq!(asked, [third]);

        // On a secure link the client connects at once, and only once.
        let mut client = DefaultPbapClient::new(PbapConfig::DEFAULT).unwrap();
        for event in [&link_up(1), &link_secured(1)] {
            client.handle_core_event(now, event).unwrap();
        }
        connect_pbap(&mut client, over_rfcomm, handle());
        assert!(client.poll_action().is_some());
        for event in [&second_wanted, &link_secured(1)] {
            client.handle_core_event(now, event).unwrap();
        }
        assert!(client.poll_action().is_none(), "opens a second channel");
    }

    // An RFCOMM-only server also ignores a security request for another link
    // after its first link ended, and still asks for security for the third.
    let mut server = DefaultPbapRfcommServer::new(PbapConfig::DEFAULT).unwrap();
    server.listen(now).unwrap();
    for event in [&link_up(1), &link_up(2), &first_ends, &second_wanted] {
        server.handle_core_event(now, event).unwrap();
    }
    let mut asked_before = vec![];
    while let Some(event) = server.poll_event() {
        if let ServerEvent::SecurityRequired { handle, .. } = event {
            asked_before.push(handle);
        }
    }
    assert_eq!(asked_before, [handle()]);
    let request = RfcommEvent::Incoming {
        handle: third,
        dlci: 2,
        server_channel: PbapConfig::DEFAULT.rfcomm_server_channel,
    };
    server.handle_rfcomm_event(now, &request).unwrap();
    let mut asked = vec![];
    while let Some(event) = server.poll_event() {
        if let ServerEvent::SecurityRequired { handle, .. } = event {
            asked.push(handle);
        }
    }
    assert_eq!(asked, [third]);
}

/// A server that the application makes while the device is connected never sees
/// the link come up, and still accepts the device once the link is secure.
#[test]
fn an_obex_server_made_on_an_open_link_sees_its_security() {
    let now = Instant::from_micros(0);
    for over_rfcomm in [false, true] {
        let mut server = DefaultPbapServer::new(PbapConfig::DEFAULT).unwrap();
        server.listen(now).unwrap();
        for secure in [false, true] {
            if secure {
                server.handle_core_event(now, &link_secured(1)).unwrap();
            }
            let handle = handle();
            if over_rfcomm {
                let request = RfcommEvent::Incoming {
                    handle,
                    dlci: 2,
                    server_channel: PbapConfig::DEFAULT.rfcomm_server_channel,
                };
                server.handle_rfcomm_event(now, &request).unwrap();
            } else {
                let request = Event::L2capChannelRequest {
                    handle,
                    cid: ChannelId::new(0x40).unwrap(),
                    psm: bt_classic_pbap::PSM,
                };
                server.handle_core_event(now, &request).unwrap();
            }
            let mut accepted = false;
            while let Some(action) = server.poll_action() {
                accepted |= matches!(
                    action,
                    ObexAction::L2cap(L2capAction::Accept { .. })
                        | ObexAction::Rfcomm(RfcommObexAction::Accept { .. })
                );
            }
            assert_eq!(accepted, secure, "over RFCOMM: {over_rfcomm}");
        }
    }
}
