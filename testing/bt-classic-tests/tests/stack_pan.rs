//! Two-stack Personal Area Networking tests: SDP discovery, role validation,
//! the BNEP setup handshake, Ethernet frame exchange, filter enforcement, and
//! compressed-header resolution.

mod support;

use bt_classic_core::{
    ChannelDirection, ChannelId, EncryptionEnabled, Event, HostConfig, L2capAction, PendingActions,
    SdpConfig, ServiceSet, drive, sdp_services,
};
use bt_classic_pan::{
    EthernetFrame, FilterResponse, MacAddr, NET_PROTOCOL_ARP, NET_PROTOCOL_IPV4, NetTypeRange, Pan,
    PanConfig, PanEvent, PanRole, PanState, SetupResponse, bnep, sdp::NAP_SERVICE,
};
use bt_core::{BdAddr, ConnHandle, Instant, Role, Status};
use support::action_queue::ActionQueue;
use support::stack::{PEER_A, PEER_B, Pair};

type TestPan = Pan<2, 1691, 16, 16, 8, 8>;

const CLIENT_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
const SERVER_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
const THIRD_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);

#[derive(Clone, Debug, PartialEq, Eq)]
enum AppEvent {
    Connected(PanRole),
    Frame {
        destination: MacAddr,
        source: MacAddr,
        protocol: u16,
        payload: Vec<u8>,
    },
    FilterChanged,
    FilterResponse {
        multicast: bool,
        code: FilterResponse,
    },
    SetupFailed(SetupResponse),
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_pan::Error),
}

impl AppEvent {
    fn from_pan(event: PanEvent<'_>) -> Self {
        match event {
            PanEvent::Connected { peer_role, .. } => Self::Connected(peer_role),
            PanEvent::Frame { frame, .. } => Self::Frame {
                destination: frame.destination,
                source: frame.source,
                protocol: frame.protocol,
                payload: frame.payload.to_vec(),
            },
            PanEvent::FilterChanged { .. } => Self::FilterChanged,
            PanEvent::FilterResponse {
                multicast, code, ..
            } => Self::FilterResponse { multicast, code },
            PanEvent::SetupFailed { code, .. } => Self::SetupFailed(code),
            PanEvent::Disconnected { reason, .. } => Self::Disconnected(reason),
            PanEvent::SecurityRequired { .. } => Self::SecurityRequired,
            PanEvent::Error(error) => Self::Error(error),
        }
    }
}

struct Harness {
    pair: Pair,
    client: TestPan,
    server: TestPan,
    client_actions: ActionQueue,
    server_actions: ActionQueue,
    client_events: Vec<AppEvent>,
    server_events: Vec<AppEvent>,
    now: Instant,
}

impl Harness {
    fn new(server_record: ServiceSet) -> Self {
        let now = Instant::from_micros(0);
        let server_stack = HostConfig {
            sdp: SdpConfig {
                services: server_record,
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        };
        let mut pair = Pair::with_configs(1024, HostConfig::default(), server_stack);

        let client = TestPan::new(PanConfig {
            role: PanRole::Panu,
            peer_role: PanRole::Nap,
            security: Some(bt_classic_core::SecurityRequirements::NONE),
            ..PanConfig::default()
        })
        .unwrap();
        let server = TestPan::new(PanConfig {
            role: PanRole::Nap,
            security: Some(bt_classic_core::SecurityRequirements::NONE),
            ..PanConfig::default()
        })
        .unwrap();

        client
            .register_psms(&mut pair.a, bt_classic_core::OwnerId::UNOWNED)
            .unwrap();
        server
            .register_psms(&mut pair.b, bt_classic_core::OwnerId::UNOWNED)
            .unwrap();

        let mut harness = Self {
            pair,
            client,
            server,
            client_actions: ActionQueue::default(),
            server_actions: ActionQueue::default(),
            client_events: Vec::new(),
            server_events: Vec::new(),
            now,
        };
        harness.feed_ready();
        harness.feed_connected();
        harness
    }

    fn handle(&self) -> bt_core::ConnHandle {
        self.pair.handle
    }

    fn feed_ready(&mut self) {
        self.client
            .handle_core_event(
                self.now,
                &Event::Ready {
                    bd_addr: PEER_B,
                    acl_mtu: 1024,
                },
            )
            .unwrap();
        self.server
            .handle_core_event(
                self.now,
                &Event::Ready {
                    bd_addr: PEER_A,
                    acl_mtu: 1024,
                },
            )
            .unwrap();
    }

    fn feed_connected(&mut self) {
        self.client
            .handle_core_event(
                self.now,
                &Event::Connected {
                    handle: self.pair.handle,
                    addr: PEER_A,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        self.server
            .handle_core_event(
                self.now,
                &Event::Connected {
                    handle: self.pair.handle,
                    addr: PEER_B,
                    role: Role::Peripheral,
                    encryption: Default::default(),
                },
            )
            .unwrap();
    }

    fn connect(&mut self) {
        self.client.connect(self.now, self.pair.handle).unwrap();
        self.server.listen(self.now).unwrap();
        self.settle();
        assert!(
            self.client.is_connected(self.pair.handle),
            "client did not connect: {:?}",
            self.client_events
        );
        assert!(
            self.server.is_connected(self.pair.handle),
            "server did not connect: {:?}",
            self.server_events
        );
    }

    /// Drops the link and connects the same two devices again as `handle`.
    fn reconnect(&mut self, handle: ConnHandle) {
        self.pair.disconnect();
        self.settle();
        self.pair.reconnect(handle);
        self.feed_connected();
    }

    fn settle(&mut self) {
        for _ in 0..4096 {
            if !self.pass() {
                break;
            }
        }
    }

    fn pass(&mut self) -> bool {
        let mut progress = false;
        progress |= self.client_actions.flush(&mut self.pair.a, "client");
        progress |= self.service_client_actions();
        progress |= self.server_actions.flush(&mut self.pair.b, "server");
        progress |= self.service_server_actions();
        self.pair.pump();
        progress |= self.service_client_core();
        progress |= self.service_server_core();
        progress
    }

    fn connected(&self) -> [bool; 2] {
        [&self.client, &self.server].map(|pan| pan.is_connected(self.pair.handle))
    }

    fn service_client_actions(&mut self) -> bool {
        self.client_actions
            .retry_connects(&mut self.pair.a, self.now);
        let mut progress = false;
        while let Some(action) = self.client.poll_action() {
            self.client_actions
                .apply(&mut self.pair.a, self.now, action);
            progress = true;
        }
        progress
    }

    fn service_server_actions(&mut self) -> bool {
        self.server_actions
            .retry_connects(&mut self.pair.b, self.now);
        let mut progress = false;
        while let Some(action) = self.server.poll_action() {
            self.server_actions
                .apply(&mut self.pair.b, self.now, action);
            progress = true;
        }
        progress
    }

    fn service_client_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.a.poll_event() {
            progress = true;
            self.client
                .handle_core_event(self.now, &event)
                .unwrap_or_else(|error| panic!("client rejected event: {error:?}"));
        }
        while let Some(event) = self.client.poll_event() {
            progress = true;
            self.client_events.push(AppEvent::from_pan(event));
        }
        progress
    }

    fn service_server_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.b.poll_event() {
            progress = true;
            self.server
                .handle_core_event(self.now, &event)
                .unwrap_or_else(|error| panic!("server rejected event: {error:?}"));
        }
        while let Some(event) = self.server.poll_event() {
            progress = true;
            self.server_events.push(AppEvent::from_pan(event));
        }
        progress
    }

    fn client_send(&mut self, protocol: u16, payload: &[u8]) -> Result<(), bt_classic_pan::Error> {
        self.client.send(
            self.now,
            self.pair.handle,
            EthernetFrame {
                destination: SERVER_MAC,
                source: CLIENT_MAC,
                protocol,
                payload,
            },
        )?;
        self.settle();
        Ok(())
    }

    fn server_send(&mut self, protocol: u16, payload: &[u8]) -> Result<(), bt_classic_pan::Error> {
        self.server.send(
            self.now,
            self.pair.handle,
            EthernetFrame {
                destination: CLIENT_MAC,
                source: SERVER_MAC,
                protocol,
                payload,
            },
        )?;
        self.settle();
        Ok(())
    }

    fn last_frame(events: &[AppEvent]) -> Option<&AppEvent> {
        events
            .iter()
            .rev()
            .find(|event| matches!(event, AppEvent::Frame { .. }))
    }
}

#[test]
fn links_without_pan_do_not_use_up_the_link_table() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    // More links than PAN can track at once, none of them used for PAN.
    for raw in [2, 3, 4] {
        harness.reconnect(ConnHandle::new(raw).unwrap());
    }
    harness.connect();
    harness
        .client_send(NET_PROTOCOL_IPV4, &[0x45, 0x00])
        .unwrap();
    assert!(Harness::last_frame(&harness.server_events).is_some());
}

#[test]
fn panu_discovers_nap_and_exchanges_frames() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    harness.connect();

    assert!(
        harness
            .client_events
            .iter()
            .any(|event| matches!(event, AppEvent::Connected(PanRole::Nap)))
    );
    assert!(
        harness
            .server_events
            .iter()
            .any(|event| matches!(event, AppEvent::Connected(PanRole::Panu)))
    );
    assert_eq!(
        harness.client.peer_role(harness.handle()),
        Some(PanRole::Nap)
    );
    assert_eq!(
        harness.server.peer_role(harness.handle()),
        Some(PanRole::Panu)
    );
    assert_eq!(
        harness
            .client
            .record(harness.handle())
            .map(|info| info.role),
        Some(PanRole::Nap)
    );

    let client_payload = b"hello from the PAN user";
    harness
        .client_send(NET_PROTOCOL_IPV4, client_payload)
        .unwrap();
    let frame = Harness::last_frame(&harness.server_events).expect("server frame");
    match frame {
        AppEvent::Frame {
            destination,
            source,
            protocol,
            payload,
        } => {
            assert_eq!(*destination, SERVER_MAC);
            assert_eq!(*source, CLIENT_MAC);
            assert_eq!(*protocol, NET_PROTOCOL_IPV4);
            assert_eq!(payload.as_slice(), client_payload);
        }
        _ => unreachable!(),
    }

    let server_payload = b"hello from the NAP";
    harness
        .server_send(NET_PROTOCOL_IPV4, server_payload)
        .unwrap();
    let frame = Harness::last_frame(&harness.client_events).expect("client frame");
    match frame {
        AppEvent::Frame {
            destination,
            source,
            protocol,
            payload,
        } => {
            assert_eq!(*destination, CLIENT_MAC);
            assert_eq!(*source, SERVER_MAC);
            assert_eq!(*protocol, NET_PROTOCOL_IPV4);
            assert_eq!(payload.as_slice(), server_payload);
        }
        _ => unreachable!(),
    }
}

#[test]
fn disconnect_ends_the_setup_at_any_point() {
    for by_server in [false, true] {
        let mut reached = false;
        for passes in 0..64 {
            let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
            let (now, handle) = (harness.now, harness.handle());
            harness.server.listen(now).unwrap();
            harness.client.connect(now, handle).unwrap();
            for _ in 0..passes {
                harness.pass();
            }
            let complete = harness.connected() == [true; 2];

            if by_server {
                harness.server.disconnect(now, handle).unwrap();
            } else {
                harness.client.disconnect(now, handle).unwrap();
            }
            harness.settle();
            // The server keeps listening.
            if complete || !by_server || harness.connected() != [true; 2] {
                let context = format!("by the server: {by_server}, after {passes} passes");
                for (pan, stack) in [
                    (&harness.client, &harness.pair.a),
                    (&harness.server, &harness.pair.b),
                ] {
                    assert_ne!(pan.state(handle), Some(PanState::Connected), "{context}");
                    assert_eq!(stack.l2cap_channels().count(), 0, "{context}");
                }
                // The client hears of the end once, unless it is the one that ends
                // the setup.
                let ended = |event: &&_| matches!(event, AppEvent::Disconnected(_));
                let ended = harness.client_events.iter().filter(ended).count();
                assert_eq!(ended, usize::from(by_server || complete), "{context}");
            }
            if complete {
                reached = true;
                break;
            }
        }
        assert!(reached, "setup did not complete within 64 passes");
    }
}

#[test]
fn a_connect_right_after_disconnect_is_carried_out() {
    let mut reached = false;
    for passes in 0..64 {
        let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
        let (now, handle) = (harness.now, harness.handle());
        harness.server.listen(now).unwrap();
        harness.client.connect(now, handle).unwrap();
        for _ in 0..passes {
            harness.pass();
        }
        let complete = harness.connected() == [true; 2];

        harness.client.disconnect(now, handle).unwrap();
        harness.client.connect(now, handle).unwrap();
        harness.settle();
        assert_eq!(harness.connected(), [true; 2], "after {passes} passes");
        for stack in [&harness.pair.a, &harness.pair.b] {
            assert_eq!(stack.l2cap_channels().count(), 1, "after {passes} passes");
        }
        if complete {
            reached = true;
            break;
        }
    }
    assert!(reached, "setup did not complete within 64 passes");
}

#[test]
fn a_connect_timeout_ends_the_setup() {
    let mut reached = false;
    for passes in 0..64 {
        let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
        let handle = harness.handle();
        harness.server.listen(harness.now).unwrap();
        harness.client.connect(harness.now, handle).unwrap();
        for _ in 0..passes {
            harness.pass();
        }
        if harness.connected()[0] {
            reached = true;
            break;
        }

        harness.now = harness.client.next_deadline().unwrap();
        harness.client.handle_timeout(harness.now);
        harness.settle();
        assert!(!harness.connected()[0], "after {passes} passes");
        assert_eq!(
            harness.pair.a.l2cap_channels().count(),
            0,
            "after {passes} passes"
        );

        harness.client.connect(harness.now, handle).unwrap();
        harness.settle();
        assert_eq!(harness.connected(), [true; 2], "after {passes} passes");
    }
    assert!(reached, "setup did not complete within 64 passes");
}

/// The host stack can refuse a request, for example because its channel table is
/// full. Then no event answers it.
#[test]
fn a_request_that_failed_locally_does_not_block_the_next_connect() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    let (now, handle) = (harness.now, harness.handle());
    harness.server.listen(now).unwrap();
    // The client needs no search the second time.
    harness.client.connect(now, handle).unwrap();
    harness.settle();
    harness.client.disconnect(now, handle).unwrap();
    harness.settle();

    harness.client.connect(now, handle).unwrap();
    while harness.client.poll_action().is_some() {}
    harness.client.disconnect(now, handle).unwrap();
    harness.client.connect(now, handle).unwrap();
    harness.settle();
    assert_eq!(harness.connected(), [true; 2]);
}

#[test]
fn giving_up_again_and_again_leaves_no_channel_behind() {
    for passes in 0..8 {
        let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
        let (now, handle) = (harness.now, harness.handle());
        harness.server.listen(now).unwrap();
        for _ in 0..12 {
            harness.client.connect(now, handle).unwrap();
            for _ in 0..passes {
                harness.pass();
            }
            harness.client.disconnect(now, handle).unwrap();
        }
        harness.settle();
        for stack in [&harness.pair.a, &harness.pair.b] {
            assert_eq!(stack.l2cap_channels().count(), 0, "after {passes} passes");
        }
        harness.client.connect(now, handle).unwrap();
        harness.settle();
        assert_eq!(harness.connected(), [true; 2], "after {passes} passes");
    }
}

#[test]
fn a_refused_channel_is_reported() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    let (now, handle) = (harness.now, harness.handle());
    // The access point does not listen yet.
    harness.client.connect(now, handle).unwrap();
    harness.settle();
    assert_eq!(harness.client.state(handle), Some(PanState::Idle));
    assert_eq!(harness.client.next_deadline(), None);
    assert!(matches!(
        harness.client_events[..],
        [AppEvent::Disconnected(_)]
    ));

    harness.server.listen(now).unwrap();
    harness.client.connect(now, handle).unwrap();
    harness.settle();
    assert_eq!(harness.connected(), [true; 2]);
}

/// The peer was already connecting when `connect` was called, and gives up.
#[test]
fn a_connect_outlives_the_attempt_of_the_peer() {
    let now = Instant::from_micros(0);
    let handle = ConnHandle::new(1).unwrap();
    let cid = ChannelId::new(0x40).unwrap();
    let psm = bnep::PSM;
    let mut pan = TestPan::new(PanConfig {
        role: PanRole::Panu,
        peer_role: PanRole::Panu,
        security: Some(bt_classic_core::SecurityRequirements::NONE),
        ..PanConfig::default()
    })
    .unwrap();
    pan.listen(now).unwrap();
    let connected = Event::Connected {
        handle,
        addr: BdAddr::NULL,
        role: Role::Peripheral,
        encryption: EncryptionEnabled::Off,
    };
    pan.handle_core_event(now, &connected).unwrap();
    pan.handle_core_event(now, &Event::L2capChannelRequest { handle, cid, psm })
        .unwrap();
    assert!(matches!(
        pan.poll_action(),
        Some(L2capAction::Accept { .. })
    ));

    pan.connect(now, handle).unwrap();
    assert!(pan.poll_action().is_none());
    let closed = Event::L2capChannelClosed {
        handle,
        cid,
        psm,
        direction: ChannelDirection::Inbound,
        reason: Status::SUCCESS,
    };
    pan.handle_core_event(now, &closed).unwrap();
    assert!(matches!(
        pan.poll_action(),
        Some(L2capAction::SdpConnect { .. })
    ));
}

#[test]
fn pending_actions_leaves_no_phantom_sdp_after_restart() {
    let server = HostConfig {
        sdp: SdpConfig {
            services: sdp_services![NAP_SERVICE],
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    let mut pair = Pair::with_configs(1024, HostConfig::default(), server);
    let (now, handle) = (pair.now, pair.handle);
    let mut client = TestPan::new(PanConfig {
        role: PanRole::Panu,
        peer_role: PanRole::Nap,
        ..PanConfig::default()
    })
    .unwrap();
    let mut nap = TestPan::new(PanConfig {
        role: PanRole::Nap,
        ..PanConfig::default()
    })
    .unwrap();
    nap.register_psms(&mut pair.b, bt_classic_core::OwnerId::UNOWNED)
        .unwrap();
    nap.listen(now).unwrap();

    for (pan, role, addr) in [
        (&mut client, Role::Central, PEER_B),
        (&mut nap, Role::Peripheral, PEER_A),
    ] {
        pan.handle_core_event(
            now,
            &Event::Ready {
                bd_addr: addr,
                acl_mtu: 1024,
            },
        )
        .unwrap();
        pan.handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr,
                role,
                encryption: EncryptionEnabled::Off,
            },
        )
        .unwrap();
    }

    let mut client_pending = PendingActions::new();
    let mut server_pending = PendingActions::new();
    client.connect(now, handle).unwrap();
    drive(&mut client, &mut pair.a, now, &mut client_pending).unwrap();
    client.disconnect(now, handle).unwrap();
    client.connect(now, handle).unwrap();
    drive(&mut client, &mut pair.a, now, &mut client_pending).unwrap();

    for _ in 0..64 {
        drive(&mut client, &mut pair.a, now, &mut client_pending).unwrap();
        drive(&mut nap, &mut pair.b, now, &mut server_pending).unwrap();
        pair.pump();
        while let Some(event) = pair.a.poll_event() {
            client.handle_core_event(now, &event).unwrap();
        }
        while let Some(event) = pair.b.poll_event() {
            nap.handle_core_event(now, &event).unwrap();
        }
    }
    assert!(client.is_connected(handle));
    assert!(nap.is_connected(handle));
    assert!(client_pending.is_empty());
    assert_eq!(pair.a.sdp_owner(handle), None);
    assert_eq!(pair.a.l2cap_channels().count(), 1);
    assert_eq!(pair.b.l2cap_channels().count(), 1);
}

#[test]
fn crossed_panu_connect_settles_on_one_channel() {
    let panu_cfg = HostConfig {
        sdp: SdpConfig {
            services: sdp_services![bt_classic_pan::sdp::PANU_SERVICE],
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    let mut pair = Pair::with_configs(1024, panu_cfg.clone(), panu_cfg);
    let (now, handle) = (pair.now, pair.handle);
    let mut a = TestPan::new(PanConfig {
        role: PanRole::Panu,
        peer_role: PanRole::Panu,
        ..PanConfig::default()
    })
    .unwrap();
    let mut b = TestPan::new(PanConfig {
        role: PanRole::Panu,
        peer_role: PanRole::Panu,
        ..PanConfig::default()
    })
    .unwrap();
    a.register_psms(&mut pair.a, bt_classic_core::OwnerId::UNOWNED)
        .unwrap();
    b.register_psms(&mut pair.b, bt_classic_core::OwnerId::UNOWNED)
        .unwrap();
    a.listen(now).unwrap();
    b.listen(now).unwrap();
    for (pan, role, local, remote) in [
        (&mut a, Role::Central, PEER_A, PEER_B),
        (&mut b, Role::Peripheral, PEER_B, PEER_A),
    ] {
        pan.handle_core_event(
            now,
            &Event::Ready {
                bd_addr: local,
                acl_mtu: 1024,
            },
        )
        .unwrap();
        pan.handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: remote,
                role,
                encryption: EncryptionEnabled::Off,
            },
        )
        .unwrap();
    }

    let mut pending_a = PendingActions::new();
    let mut pending_b = PendingActions::new();
    a.connect(now, handle).unwrap();
    b.connect(now, handle).unwrap();
    for _ in 0..64 {
        drive(&mut a, &mut pair.a, now, &mut pending_a).unwrap();
        drive(&mut b, &mut pair.b, now, &mut pending_b).unwrap();
        pair.pump();
        while let Some(event) = pair.a.poll_event() {
            a.handle_core_event(now, &event).unwrap();
        }
        while let Some(event) = pair.b.poll_event() {
            b.handle_core_event(now, &event).unwrap();
        }
    }
    assert!(a.is_connected(handle));
    assert!(b.is_connected(handle));
    assert_eq!(pair.a.l2cap_channels().count(), 1);
    assert_eq!(pair.b.l2cap_channels().count(), 1);
}

#[test]
fn a_frame_larger_than_the_channel_is_refused() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    harness.connect();

    // The facade asks for 1691 octets, but the host carries 672.
    assert_eq!(harness.client.mtu(harness.handle()), Some(672));
    let largest = [0x5a; 672 - 15];
    harness.client_send(NET_PROTOCOL_IPV4, &largest).unwrap();
    assert!(matches!(
        Harness::last_frame(&harness.server_events),
        Some(AppEvent::Frame { payload, .. }) if *payload == largest
    ));
    assert_eq!(
        harness.client_send(NET_PROTOCOL_IPV4, &[0x5a; 672 - 14]),
        Err(bt_classic_pan::Error::NoResources)
    );
    // Oversized BNEP filter requests exceeding the channel MTU are refused too.
    let too_many_ranges = [NetTypeRange {
        start: NET_PROTOCOL_IPV4,
        end: NET_PROTOCOL_IPV4,
    }; 168];
    assert_eq!(
        harness
            .client
            .set_net_type_filter(harness.now, harness.handle(), &too_many_ranges),
        Err(bt_classic_pan::Error::NoResources)
    );
}

#[test]
fn peer_network_type_filters_are_enforced() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    harness.connect();
    harness.server_events.clear();
    harness.client_events.clear();

    let ranges = [NetTypeRange {
        start: NET_PROTOCOL_IPV4,
        end: NET_PROTOCOL_IPV4,
    }];
    harness
        .server
        .set_net_type_filter(harness.now, harness.handle(), &ranges)
        .unwrap();
    harness.settle();

    assert_eq!(
        harness.client.peer_net_type_filters(harness.handle()),
        Some(ranges.as_slice())
    );
    assert!(
        harness
            .client_events
            .iter()
            .any(|event| matches!(event, AppEvent::FilterChanged))
    );
    assert!(
        harness.server_events.iter().any(|event| matches!(
            event,
            AppEvent::FilterResponse {
                multicast: false,
                code: FilterResponse::Success
            }
        )),
        "server did not receive a filter response: {:?}",
        harness.server_events
    );

    assert_eq!(
        harness.client_send(NET_PROTOCOL_ARP, b"filtered"),
        Err(bt_classic_pan::Error::Filtered)
    );
    harness.client_send(NET_PROTOCOL_IPV4, b"allowed").unwrap();
    let AppEvent::Frame { payload, .. } =
        Harness::last_frame(&harness.server_events).expect("allowed frame")
    else {
        unreachable!()
    };
    assert_eq!(payload.as_slice(), b"allowed");
}

#[test]
fn compressed_frames_resolve_the_link_addresses() {
    let mut harness = Harness::new(sdp_services![NAP_SERVICE]);
    harness.connect();

    harness.server_send(NET_PROTOCOL_IPV4, b"general").unwrap();
    harness.client_events.clear();

    let channel = harness
        .server
        .channel_id(harness.handle())
        .expect("server channel");
    let mut packet = Vec::new();
    packet.push(0x03); // Compressed Ethernet, source address only.
    packet.extend_from_slice(THIRD_MAC.as_bytes());
    packet.extend_from_slice(&NET_PROTOCOL_IPV4.to_be_bytes());
    packet.extend_from_slice(b"compressed");
    harness.pair.b.l2cap_send(channel, &packet).unwrap();
    harness.pair.pump();
    harness.service_client_core();

    let AppEvent::Frame {
        destination,
        source,
        protocol,
        payload,
    } = Harness::last_frame(&harness.client_events).expect("compressed frame")
    else {
        unreachable!()
    };
    // The omitted destination is the client's local BD_ADDR, not an address
    // remembered from the previous frame.
    assert_eq!(*destination, mac(PEER_B));
    assert_eq!(*source, THIRD_MAC);
    assert_eq!(*protocol, NET_PROTOCOL_IPV4);
    assert_eq!(payload.as_slice(), b"compressed");
}

fn mac(addr: bt_core::BdAddr) -> MacAddr {
    let octets = addr.octets();
    MacAddr::new([
        octets[5], octets[4], octets[3], octets[2], octets[1], octets[0],
    ])
}

#[test]
fn an_acceptor_that_is_not_listening_rejects_the_channel() {
    let now = Instant::from_micros(0);
    let server_stack = HostConfig {
        sdp: SdpConfig {
            services: sdp_services![NAP_SERVICE],
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    let mut pair = Pair::with_configs(1024, HostConfig::default(), server_stack);

    let mut client = TestPan::new(PanConfig {
        role: PanRole::Panu,
        peer_role: PanRole::Nap,
        security: Some(bt_classic_core::SecurityRequirements::NONE),
        ..PanConfig::default()
    })
    .unwrap();
    let mut server = TestPan::new(PanConfig {
        role: PanRole::Nap,
        security: Some(bt_classic_core::SecurityRequirements::NONE),
        ..PanConfig::default()
    })
    .unwrap();
    client
        .register_psms(&mut pair.a, bt_classic_core::OwnerId::UNOWNED)
        .unwrap();
    server
        .register_psms(&mut pair.b, bt_classic_core::OwnerId::UNOWNED)
        .unwrap();
    client
        .handle_core_event(
            now,
            &Event::Connected {
                handle: pair.handle,
                addr: PEER_A,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    server
        .handle_core_event(
            now,
            &Event::Connected {
                handle: pair.handle,
                addr: PEER_B,
                role: Role::Peripheral,
                encryption: Default::default(),
            },
        )
        .unwrap();

    // Deliberately skip `server.listen`.
    client.connect(now, pair.handle).unwrap();

    let mut client_actions = ActionQueue::default();
    let mut server_actions = ActionQueue::default();
    for _ in 0..512 {
        while let Some(action) = client.poll_action() {
            client_actions.apply(&mut pair.a, now, action);
        }
        client_actions.flush(&mut pair.a, "client");
        while let Some(action) = server.poll_action() {
            server_actions.apply(&mut pair.b, now, action);
        }
        server_actions.flush(&mut pair.b, "server");
        pair.pump();
        while let Some(event) = pair.a.poll_event() {
            client.handle_core_event(now, &event).unwrap();
        }
        while let Some(event) = pair.b.poll_event() {
            server.handle_core_event(now, &event).unwrap();
        }
    }

    assert!(!server.is_connected(pair.handle));
    assert!(!client.is_connected(pair.handle));
}
