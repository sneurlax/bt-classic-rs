//! An AVRCP controller with ACL links to two targets. `connect` uses only the
//! link of the device that it names, whichever other devices come and go.

mod support;

use bt_classic_avrcp::{
    AvrcpConfig, AvrcpController, AvrcpEvent, AvrcpState, AvrcpTarget, avrcp_target_record,
};
use bt_classic_core::{
    ChannelDirection, ChannelId, EncryptionEnabled, Event, SecurityRequirements, ServiceRecord,
    ServiceSet, sdp_services_from_records,
};
use bt_core::{ConnHandle, Instant, Role, Status};
use support::net::{Net, Node, PEERS, handle};

const CONTROL_PSM: u16 = 0x0017;
const FEATURES: u16 = 0x0051;
/// The two targets: the one that the application names, and another one.
const NAMED: usize = 0;
const OTHER: usize = 1;

static NO_SERVICES: ServiceSet = sdp_services_from_records![];
static RECORDS: [ServiceRecord; 1] = [avrcp_target_record!(
    FEATURES,
    bt_classic_avrcp::sdp::AVRCP_VERSION_1_6
)];
static SERVICES: ServiceSet = sdp_services_from_records![RECORDS[0]];

const REQUIRED: SecurityRequirements = SecurityRequirements {
    authentication: true,
    encryption: true,
    ..SecurityRequirements::NONE
};

type AvrcpNet = Net<AvrcpController, AvrcpTarget>;

fn net(security: Option<SecurityRequirements>) -> AvrcpNet {
    let config = AvrcpConfig {
        security,
        ..AvrcpConfig::default()
    };
    let target = || {
        let mut target = AvrcpTarget::new(AvrcpConfig::default()).unwrap();
        target.listen(Instant::ZERO).unwrap();
        Node::new(SERVICES, target)
    };
    let controller = Node::new(NO_SERVICES, AvrcpController::new(config).unwrap());
    Net::new(controller, [target(), target()])
}

fn connect(net: &mut AvrcpNet, peer: usize) {
    net.local.facade.connect(net.now, PEERS[peer]).unwrap();
}

/// Returns whether both AVCTP channels are open with this target, and no
/// channel at all with the other one.
fn is_up_with(net: &AvrcpNet, peer: usize) -> bool {
    let mut channels = [0; 2];
    channels[peer] = 2;
    net.local.facade.state() == AvrcpState::Browsing
        && net.peers[peer].facade.is_connected()
        && !net.peers[1 - peer].facade.is_connected()
        && net.channels() == channels
}

/// Returns the links whose security the controller asked for. It must not have
/// reported an error.
fn security_required(net: &mut AvrcpNet) -> Vec<ConnHandle> {
    let mut links = Vec::new();
    while let Some(event) = net.local.facade.poll_event() {
        match event {
            AvrcpEvent::SecurityRequired { handle, .. } => links.push(handle),
            AvrcpEvent::Error(error) => panic!("{error:?}"),
            _ => {}
        }
    }
    links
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

#[test]
fn connect_uses_only_the_link_of_the_named_device() {
    for order in ORDERS {
        let mut net = net(None);
        for step in order {
            match *step {
                Up(peer) => net.link_up(peer),
                Down(peer) => net.link_down(peer),
                Connect => {
                    connect(&mut net, NAMED);
                    net.settle();
                }
            }
        }
        assert_eq!(net.asked[OTHER], 0, "{order:?}");
        assert!(is_up_with(&net, NAMED), "{order:?}");
    }
}

/// Gives up a connection to one target after each number of steps, and connects
/// to the other one at once.
#[test]
fn the_controller_can_change_the_device_at_any_point() {
    let mut connected = 0;
    for steps in 0..40 {
        let mut net = net(None);
        net.link_up(OTHER);
        net.link_up(NAMED);
        connect(&mut net, OTHER);
        for _ in 0..steps {
            net.step();
        }
        connected += usize::from(net.local.facade.state() == AvrcpState::Browsing);
        net.local.facade.disconnect(net.now).unwrap();
        connect(&mut net, NAMED);
        net.settle();
        let channels = net.channels();
        assert!(is_up_with(&net, NAMED), "{steps} steps: {channels:?}");
    }
    assert!((1..40).contains(&connected), "{connected}");
}

/// Turns to the other target and back before the first one has answered.
fn comes_back_to_the_target(connect: fn(&mut AvrcpNet, usize)) {
    for (first, second) in (0..400).map(|index| (index % 20, index / 20)) {
        let mut net = net(None);
        net.link_up(OTHER);
        net.link_up(NAMED);
        for (peer, steps) in [(NAMED, first), (OTHER, second)] {
            connect(&mut net, peer);
            for _ in 0..steps {
                net.step();
            }
            net.local.facade.disconnect(net.now).unwrap();
        }
        connect(&mut net, NAMED);
        net.settle();
        let channels = net.channels();
        assert!(is_up_with(&net, NAMED), "{first}, {second}: {channels:?}");
    }
}

#[test]
fn the_controller_can_come_back_at_any_point() {
    comes_back_to_the_target(connect);
}

#[test]
fn a_direct_connection_can_come_back_at_any_point() {
    comes_back_to_the_target(|net, peer| {
        let facade = &mut net.local.facade;
        facade.connect_direct(net.now, handle(peer)).unwrap();
    });
}

/// A direct connection does not wait for the end of the attempt before it.
#[test]
fn a_direct_connection_replaces_an_attempt_on_another_link() {
    for steps in 0.. {
        let mut net = net(None);
        net.link_up(OTHER);
        net.link_up(NAMED);
        connect(&mut net, OTHER);
        for _ in 0..steps {
            net.step();
        }
        if net.local.facade.is_connected() {
            assert!(steps > 5, "{steps}");
            break;
        }
        let facade = &mut net.local.facade;
        facade.connect_direct(net.now, handle(NAMED)).unwrap();
        net.settle();
        let channels = net.channels();
        assert!(is_up_with(&net, NAMED), "{steps} steps: {channels:?}");
        // The record of the other target is not this one's.
        assert_eq!(net.local.facade.peer_features(), 0, "{steps} steps");
    }
}

#[test]
fn a_request_that_was_taken_back_does_not_start() {
    let mut first = net(None);
    connect(&mut first, NAMED);
    first.local.facade.disconnect(first.now).unwrap();
    first.link_up(NAMED);
    assert_eq!(first.asked, [0, 0]);

    // A direct connection replaces the request too.
    let mut second = net(None);
    connect(&mut second, NAMED);
    second.link_up(OTHER);
    let facade = &mut second.local.facade;
    facade.connect_direct(second.now, handle(OTHER)).unwrap();
    second.link_up(NAMED);
    assert!(is_up_with(&second, OTHER));
}

/// The security of the named link counts, also when it changed long before the
/// request.
#[test]
fn the_named_link_has_to_be_secure() {
    for secured in [None, Some(OTHER), Some(NAMED)] {
        let mut net = net(Some(REQUIRED));
        net.link_up(OTHER);
        net.link_up(NAMED);
        if let Some(peer) = secured {
            net.secure(peer);
        }
        security_required(&mut net);

        connect(&mut net, NAMED);
        net.settle();
        if secured == Some(NAMED) {
            assert_eq!(security_required(&mut net), []);
        } else {
            assert_eq!(security_required(&mut net), [handle(NAMED)]);
            assert_eq!(net.asked, [0, 0], "connected without it");
            net.secure(NAMED);
        }
        assert!(is_up_with(&net, NAMED), "secured before: {secured:?}");
    }
}

/// What happens on another link does not concern a controller that waits.
#[test]
fn a_waiting_controller_reports_nothing_about_other_devices() {
    let mut net = net(Some(REQUIRED));
    connect(&mut net, NAMED);
    net.link_up(OTHER);
    let required = Event::SecurityRequired {
        handle: handle(OTHER),
        addr: PEERS[OTHER],
        psm: CONTROL_PSM,
        requirements: REQUIRED,
    };
    let facade = &mut net.local.facade;
    facade.handle_core_event(net.now, &required).unwrap();
    assert_eq!(security_required(&mut net), []);
    assert_eq!(net.local.facade.state(), AvrcpState::WaitingForLink);
}

#[test]
fn the_security_of_another_link_does_not_start_the_request() {
    let mut net = net(Some(REQUIRED));
    net.link_up(OTHER);
    connect(&mut net, NAMED);
    net.secure(OTHER);
    assert_eq!(net.asked, [0, 0]);
    assert_eq!(net.local.facade.state(), AvrcpState::WaitingForLink);
}

/// Another facade on this host can have a controller of its own.
#[test]
fn a_channel_that_the_controller_did_not_ask_for_stays_open() {
    let now = Instant::ZERO;
    let handle = handle(OTHER);
    let psm = CONTROL_PSM;
    let direction = ChannelDirection::Outbound;
    let connected = Event::Connected {
        handle,
        addr: PEERS[OTHER],
        role: Role::Central,
        encryption: EncryptionEnabled::Off,
    };
    let refused = Event::L2capChannelClosed {
        handle,
        cid: ChannelId::new(0x70).unwrap(),
        psm,
        direction,
        reason: Status::REJECTED_DUE_TO_LIMITED_RESOURCES,
    };
    let link_lost = Event::Disconnected {
        handle,
        addr: PEERS[OTHER],
        reason: Status::CONNECTION_TIMEOUT,
    };
    let opened = Event::L2capChannelOpened {
        handle,
        cid: ChannelId::new(0x71).unwrap(),
        psm,
        mtu: 672,
        direction,
    };
    // How the controller's own request on that link ended before.
    for answers in [&[refused][..], &[link_lost, connected.clone()][..]] {
        let mut controller = <AvrcpController>::new(AvrcpConfig::default()).unwrap();
        controller.handle_core_event(now, &connected).unwrap();
        controller.connect_direct(now, handle).unwrap();
        while controller.poll_action().is_some() {}
        for answer in answers {
            controller.handle_core_event(now, answer).unwrap();
        }
        let named = support::net::handle(NAMED);
        controller.connect_direct(now, named).unwrap();
        while controller.poll_action().is_some() {}

        controller.handle_core_event(now, &opened).unwrap();
        let action = controller.poll_action();
        assert!(action.is_none(), "{action:?} after {answers:?}");
    }
}

#[test]
fn a_direct_connection_forgets_the_record_of_another_target() {
    let mut net = net(None);
    net.link_up(OTHER);
    net.link_up(NAMED);
    connect(&mut net, OTHER);
    net.settle();
    assert_eq!(net.local.facade.peer_features(), u32::from(FEATURES));
    net.local.facade.disconnect(net.now).unwrap();
    net.settle();

    let facade = &mut net.local.facade;
    facade.connect_direct(net.now, handle(NAMED)).unwrap();
    assert_eq!(facade.peer_features(), 0);
    assert_eq!(facade.peer_version(), 0);
    net.settle();
    assert!(is_up_with(&net, NAMED));

    // The end of the link belongs to the new target.
    net.link_down(NAMED);
    let mut ended = Vec::new();
    while let Some(event) = net.local.facade.poll_event() {
        if let AvrcpEvent::Disconnected { handle, reason } = event {
            ended.push((handle, reason));
        }
    }
    let local = Status::CONNECTION_TERMINATED_BY_LOCAL_HOST;
    let remote = Status::REMOTE_USER_TERMINATED_CONNECTION;
    assert_eq!(ended, [(handle(OTHER), local), (handle(NAMED), remote)]);
}
