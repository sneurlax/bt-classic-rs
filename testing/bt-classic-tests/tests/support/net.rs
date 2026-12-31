//! One host with ACL links to two peers. Every host runs one profile facade.
#![allow(dead_code)]

use bt_classic_core::{
    ActionSource, DefaultHost, EncryptionEnabled, Event, HostConfig, OwnerId, PendingActions,
    Profile, ScoLinkType, SdpConfig, ServiceSet, drive,
};
use bt_core::{BdAddr, ClassOfDevice, ConnHandle, Duration, Instant, Role, Status, hci::codes::op};

use super::{
    fake_controller::FakeController,
    stack::{establish_link, initialized_with},
};

/// The address of the device under test.
pub const LOCAL: BdAddr = BdAddr::new([9; 6]);
/// The addresses of its peers.
pub const PEERS: [BdAddr; 2] = [BdAddr::new([1; 6]), BdAddr::new([2; 6])];

const CONNECTION_REQUEST: u8 = 0x02;
/// The handle that the local controller gives to a voice link.
const VOICE: u16 = 0x101;

/// The handle that both ends use for the link to a peer.
pub fn handle(peer: usize) -> ConnHandle {
    ConnHandle::new(peer as u16 + 1).unwrap()
}

/// A host with its controller and a profile facade.
pub struct Node<F> {
    pub host: Box<DefaultHost>,
    pub facade: Box<F>,
    controller: FakeController,
    pending: PendingActions,
}

impl<F: Profile + ActionSource> Node<F> {
    pub fn new(services: ServiceSet, facade: F) -> Self {
        let controller = FakeController::default();
        let config = HostConfig {
            sdp: SdpConfig {
                services,
                ..SdpConfig::default()
            },
            accept_incoming_sco: true,
            ..HostConfig::default()
        };
        let mut host = Box::new(initialized_with(&controller, config, Instant::ZERO));
        assert!(facade.register(&mut *host, OwnerId::UNOWNED).is_ok());
        Self {
            host,
            facade: Box::new(facade),
            controller,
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
        // `establish_link` consumes the events of the host.
        self.service(now);
        establish_link(&mut self.host, &self.controller, now, handle, addr);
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

    fn secure(&mut self, now: Instant, handle: ConnHandle) {
        let (host, controller) = (&mut *self.host, &self.controller);
        controller.authentication_complete(host, now, Status::SUCCESS, handle);
        let encryption = EncryptionEnabled::OnAesCcm;
        controller.encryption_change_v2(host, now, Status::SUCCESS, handle, encryption, 16);
    }
}

/// The device under test and its two peers.
pub struct Net<F, P> {
    pub now: Instant,
    pub local: Node<F>,
    pub peers: [Node<P>; 2],
    /// How many L2CAP channels the local device asked each peer for.
    pub asked: [usize; 2],
    /// The peers that do not answer for now.
    pub silent: [bool; 2],
}

impl<F: Profile + ActionSource, P: Profile + ActionSource> Net<F, P> {
    pub fn new(local: Node<F>, peers: [Node<P>; 2]) -> Self {
        Self {
            now: Instant::ZERO,
            local,
            peers,
            asked: [0; 2],
            silent: [false; 2],
        }
    }

    pub fn link_up(&mut self, peer: usize) {
        let now = self.now;
        self.local.link_up(now, handle(peer), PEERS[peer]);
        self.peers[peer].link_up(now, handle(peer), LOCAL);
        self.settle();
    }

    pub fn link_down(&mut self, peer: usize) {
        self.local.link_down(self.now, handle(peer));
        self.peers[peer].link_down(self.now, handle(peer));
        self.settle();
    }

    /// Authenticates and encrypts the link to `peer`.
    pub fn secure(&mut self, peer: usize) {
        self.local.secure(self.now, handle(peer));
        self.peers[peer].secure(self.now, handle(peer));
        self.settle();
    }

    /// The peer asks for a voice link. Returns whether the local device accepts.
    pub fn request_audio(&mut self, peer: usize) -> bool {
        let (now, local) = (self.now, &mut self.local);
        local.controller.connection_request(
            &mut local.host,
            now,
            PEERS[peer],
            ClassOfDevice::UNSPECIFIED,
            ScoLinkType::Esco.to_hci(),
        );
        local.service(now);
        self.sent(op::ENHANCED_ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST)
    }

    /// Delivers a peer's incoming voice link request to the local host and
    /// facade without polling the facade's actions yet.
    pub fn deliver_audio_request(&mut self, peer: usize) {
        let (now, local) = (self.now, &mut self.local);
        local.controller.connection_request(
            &mut local.host,
            now,
            PEERS[peer],
            ClassOfDevice::UNSPECIFIED,
            ScoLinkType::Esco.to_hci(),
        );
        while let Some(event) = local.host.poll_event() {
            let _ = local.facade.handle_core_event(now, &event);
        }
    }

    /// The local controller reports the result of the voice link with `peer`.
    pub fn complete_audio(&mut self, peer: usize, status: Status) {
        let (now, local) = (self.now, &mut self.local);
        local.controller.synchronous_connection_complete(
            &mut local.host,
            now,
            status,
            ConnHandle::new(VOICE).unwrap(),
            PEERS[peer],
            ScoLinkType::Esco.to_hci(),
            0x0c,
            0x04,
            60,
            60,
            0x02,
        );
        local.service(now);
    }

    /// Returns whether the local host has closed the voice link.
    pub fn ends_audio(&mut self) -> bool {
        self.sent(op::DISCONNECT)
    }

    /// Returns whether the local host has rejected an incoming voice request.
    pub fn rejects_audio(&mut self) -> bool {
        self.sent(op::REJECT_SYNCHRONOUS_CONNECTION_REQUEST)
    }

    /// Accepts the waiting commands. Returns whether this one is among them.
    fn sent(&mut self, opcode: u16) -> bool {
        let Node {
            host, controller, ..
        } = &mut self.local;
        let commands = controller.poll_commands(host);
        for command in &commands {
            controller.command_status(host, self.now, command.opcode, Status::SUCCESS);
        }
        commands.iter().any(|command| command.opcode == opcode)
    }

    /// Runs one service pass on every host and delivers the packets.
    pub fn step(&mut self) {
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
        for (peer, silent) in self.peers.iter_mut().zip(self.silent) {
            if silent {
                continue;
            }
            peer.service(now);
            while let Some(tx) = peer.host.poll_acl(&mut buffer) {
                let (link, pb, data) = (tx.handle, tx.pb, tx.data.to_vec());
                peer.controller
                    .completed_packets(&mut peer.host, now, link, 1);
                let host = &mut self.local.host;
                host.handle_acl_data(now, link, pb, &data).unwrap();
            }
        }
        self.now = now.wrapping_add(Duration::from_millis(5));
    }

    pub fn settle(&mut self) {
        for _ in 0..60 {
            self.step();
        }
    }

    /// Counts the L2CAP channels that the local device has with each peer.
    pub fn channels(&self) -> [usize; 2] {
        [0, 1].map(|peer| {
            let channels = self.local.host.l2cap_channels();
            channels
                .filter(|channel| channel.handle == handle(peer))
                .count()
        })
    }
}
