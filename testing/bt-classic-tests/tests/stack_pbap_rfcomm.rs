//! Two-stack PBAP over RFCOMM integration tests.
//!
//! Each side shares one `RfcommSession` between the PBAP facade and the
//! application, which is the composition model real applications use when SPP
//! and PBAP coexist on one ACL link. The PSE record advertises RFCOMM only so
//! the client must select that bearer from SDP.

mod support;

use bt_classic_core::{
    Event as CoreEvent, HostConfig, PsmPolicy, SdpConfig, SecurityRequirements, ServiceRecord,
    ServiceSet, sdp_services_from_records,
};
use bt_classic_obex::{ObexAction, ObexConfig, ObexOperation, ResponseCode, RfcommObexAction};
use bt_classic_pbap::{
    ApplicationParameters, ClientEvent, DefaultPbapClient, DefaultPbapRfcommServer, ObjectType,
    PbapConfig, PbapRequest, Phonebook, Repository, ServerEvent, SupportedFeatures,
    pbap_pse_record,
};
use bt_classic_rfcomm::{
    PSM as RFCOMM_PSM, RfcommConfig, RfcommEvent, RfcommSession, ServerChannel,
};
use bt_classic_tests::support::{pending::PendingL2cap, rfcomm as shared_rfcomm};
use bt_core::{Instant, Role};
use support::action_queue::ActionQueue;
use support::stack::{PEER_A, PEER_B, Pair};

type TestClient = DefaultPbapClient;
type TestServer = DefaultPbapRfcommServer;
type Session = RfcommSession<8, 1024, 1024, 16>;

const SERVER_CHANNEL: u8 = 3;

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}
const PHONEBOOK_SIZE: u16 = 1;
const PHONEBOOK: &[u8] = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Alice\r\nTEL:12345\r\nEND:VCARD\r\n";

static PSE_RECORDS: &[ServiceRecord] = &[pbap_pse_record! {
    bearer: rfcomm(SERVER_CHANNEL),
    features: SupportedFeatures::ALL,
}];
static PSE_DATABASE: ServiceSet = sdp_services_from_records![PSE_RECORDS[0]];

struct Harness {
    pair: Pair,
    client: TestClient,
    server: TestServer,
    client_rfcomm: Session,
    server_rfcomm: Session,
    client_actions: ActionQueue,
    server_actions: ActionQueue,
    client_pending: PendingL2cap,
    server_pending: PendingL2cap,
    now: Instant,
    /// The test answers the request for the phone book.
    manual: bool,
    client_phonebook: Vec<u8>,
    client_requests: Vec<PbapRequest>,
    connected: bool,
    disconnected: bool,
}

impl Harness {
    fn new() -> Self {
        let now = Instant::from_micros(0);
        let server_stack = HostConfig {
            sdp: SdpConfig {
                services: PSE_DATABASE,
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        };
        let mut pair = Pair::with_configs(1024, HostConfig::default(), server_stack);
        pair.a
            .register_psm(
                bt_classic_core::Psm::new(RFCOMM_PSM).unwrap(),
                PsmPolicy::manual(1024),
            )
            .unwrap();
        pair.b
            .register_psm(
                bt_classic_core::Psm::new(RFCOMM_PSM).unwrap(),
                PsmPolicy::manual(1024),
            )
            .unwrap();

        let mut config = PbapConfig {
            obex: ObexConfig {
                max_packet: 512,
                ..ObexConfig::default()
            },
            security: Some(SecurityRequirements::NONE),
            rfcomm_server_channel: channel(SERVER_CHANNEL),
            ..PbapConfig::DEFAULT
        };
        config.preference = bt_classic_obex::sdp::BearerPreference::RfcommOnly;
        let client = TestClient::new(config).unwrap();
        let server = TestServer::new(config).unwrap();

        let rfcomm_config = RfcommConfig {
            auto_accept: true,
            ..RfcommConfig::default()
        };

        Self {
            pair,
            client,
            server,
            client_rfcomm: Session::new(rfcomm_config).unwrap(),
            server_rfcomm: Session::new(rfcomm_config).unwrap(),
            client_actions: ActionQueue::default(),
            server_actions: ActionQueue::default(),
            client_pending: PendingL2cap::default(),
            server_pending: PendingL2cap::default(),
            now,
            manual: false,
            client_phonebook: Vec::new(),
            client_requests: Vec::new(),
            connected: false,
            disconnected: false,
        }
    }

    fn start(&mut self) {
        self.client
            .handle_core_event(
                self.now,
                &CoreEvent::Connected {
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
                &CoreEvent::Connected {
                    handle: self.pair.handle,
                    addr: PEER_B,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        self.client_rfcomm
            .handle_core_event(
                self.now,
                &CoreEvent::Connected {
                    handle: self.pair.handle,
                    addr: PEER_A,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        self.server_rfcomm
            .handle_core_event(
                self.now,
                &CoreEvent::Connected {
                    handle: self.pair.handle,
                    addr: PEER_B,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        self.server.listen(self.now).unwrap();
        self.client.connect(self.now, self.pair.handle).unwrap();
        self.settle();
    }

    fn settle(&mut self) {
        for _ in 0..8192 {
            let mut progress = false;
            progress |= self.service_client_pbap();
            progress |= self.service_server_pbap();
            progress |= self.flush_rfcomm_actions();
            self.pair.pump();
            progress |= self.service_client_core();
            progress |= self.service_server_core();
            if !progress {
                break;
            }
        }
    }

    fn flush_rfcomm_actions(&mut self) -> bool {
        let mut progress = false;
        self.client_pending
            .retry(&mut self.pair.a, self.now)
            .unwrap();
        while let Some(action) = self.client_rfcomm.poll_action() {
            shared_rfcomm::apply_action(
                &mut self.pair.a,
                self.now,
                action,
                &mut self.client_pending,
            )
            .unwrap();
            progress = true;
        }
        self.server_pending
            .retry(&mut self.pair.b, self.now)
            .unwrap();
        while let Some(action) = self.server_rfcomm.poll_action() {
            shared_rfcomm::apply_action(
                &mut self.pair.b,
                self.now,
                action,
                &mut self.server_pending,
            )
            .unwrap();
            progress = true;
        }
        progress
    }

    fn service_client_pbap(&mut self) -> bool {
        let Self {
            client,
            client_rfcomm,
            client_actions,
            pair,
            now,
            ..
        } = self;
        let mut progress = false;
        while let Some(action) = client.poll_action() {
            progress = true;
            match action {
                ObexAction::L2cap(action) => {
                    client_actions.apply(&mut pair.a, *now, action);
                }
                ObexAction::Rfcomm(RfcommObexAction::Send { dlci, data }) => {
                    let result = client_rfcomm.send(dlci, data);
                    let blocked = result == Err(bt_classic_rfcomm::Error::WouldBlock);
                    client.send_complete(result);
                    if blocked {
                        break;
                    }
                }
                ObexAction::Rfcomm(action) => {
                    action.apply(client_rfcomm, *now).unwrap();
                }
            }
        }
        progress
    }

    fn service_server_pbap(&mut self) -> bool {
        let Self {
            server,
            server_rfcomm,
            server_actions,
            pair,
            now,
            ..
        } = self;
        let mut progress = false;
        while let Some(action) = server.poll_action() {
            progress = true;
            match action {
                ObexAction::L2cap(action) => {
                    server_actions.apply(&mut pair.b, *now, action);
                }
                ObexAction::Rfcomm(RfcommObexAction::Send { dlci, data }) => {
                    let result = server_rfcomm.send(dlci, data);
                    let blocked = result == Err(bt_classic_rfcomm::Error::WouldBlock);
                    server.send_complete(result);
                    if blocked {
                        break;
                    }
                }
                ObexAction::Rfcomm(action) => {
                    action.apply(server_rfcomm, *now).unwrap();
                }
            }
        }
        progress
    }

    fn service_client_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.a.poll_event() {
            progress = true;
            self.client.handle_core_event(self.now, &event).unwrap();
            self.client_rfcomm
                .handle_core_event(self.now, &event)
                .unwrap();
        }
        while let Some(event) = self.client_rfcomm.poll_event() {
            progress = true;
            self.client.handle_rfcomm_event(self.now, &event).unwrap();
        }
        while let Some(event) = self.client.poll_event() {
            progress = true;
            match event {
                ClientEvent::Connected { .. } => self.connected = true,
                ClientEvent::Data { data, .. } => self.client_phonebook.extend_from_slice(data),
                ClientEvent::Complete { response, .. } => {
                    if !response.is_success() {
                        panic!("PBAP transfer failed: {response:?}");
                    }
                }
                ClientEvent::Disconnected { .. } => self.disconnected = true,
                ClientEvent::Error(error) => panic!("PBAP client error: {error:?}"),
                ClientEvent::Response { .. } | ClientEvent::SecurityRequired { .. } => {}
            }
        }
        progress
    }

    fn service_server_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.b.poll_event() {
            progress = true;
            self.server.handle_core_event(self.now, &event).unwrap();
            self.server_rfcomm
                .handle_core_event(self.now, &event)
                .unwrap();
        }
        while let Some(event) = self.server_rfcomm.poll_event() {
            progress = true;
            self.server.handle_rfcomm_event(self.now, &event).unwrap();
        }
        let mut pending = Vec::new();
        while let Some(event) = self.server.poll_event() {
            progress = true;
            match event {
                ServerEvent::Request { request, .. } => {
                    self.client_requests.push(request);
                    pending.push(request);
                }
                ServerEvent::Disconnected { .. } => self.disconnected = true,
                ServerEvent::Error(error) => panic!("PBAP server error: {error:?}"),
                _ => {}
            }
        }
        for request in pending {
            self.answer_request(request);
        }
        progress
    }

    fn answer_request(&mut self, request: PbapRequest) {
        match request.operation {
            ObexOperation::Get { .. } => {}
            ObexOperation::SetPath { .. } | ObexOperation::Abort => {
                self.server
                    .respond_error(self.now, ResponseCode::Success)
                    .unwrap();
                return;
            }
            _ => {
                self.server
                    .respond_error(self.now, ResponseCode::NotImplemented)
                    .unwrap();
                return;
            }
        }
        if request.is_size_request() {
            self.server
                .respond_size(self.now, ObjectType::Phonebook, PHONEBOOK_SIZE)
                .unwrap();
        } else if !self.manual {
            self.server
                .respond_phonebook(
                    self.now,
                    ResponseCode::Success,
                    PHONEBOOK.len() as u32,
                    PHONEBOOK,
                    true,
                )
                .unwrap();
        }
    }
}

#[test]
fn pbap_pulls_over_rfcomm_with_a_shared_session() {
    let mut harness = Harness::new();
    harness.start();

    assert!(harness.connected);
    assert!(harness.client.is_connected());
    assert!(harness.server.is_connected());
    assert_eq!(
        harness.client.bearer(),
        Some(bt_classic_obex::sdp::Bearer::Rfcomm {
            server_channel: channel(SERVER_CHANNEL),
        })
    );
    assert!(harness.client.dlci().is_some());
    assert!(harness.server.dlci().is_some());

    harness
        .client
        .get_phonebook_size(harness.now, b"/telecom/pb.vcf")
        .unwrap();
    harness.settle();

    let path = {
        let mut path = [0u8; bt_classic_pbap::MAX_PATH];
        Phonebook::Phonebook
            .path(Repository::Telecom, &mut path)
            .unwrap()
            .to_vec()
    };
    let parameters = ApplicationParameters::new();
    harness
        .client
        .pull_phonebook(harness.now, &path, &parameters)
        .unwrap();
    harness.settle();

    assert_eq!(harness.client_phonebook, PHONEBOOK);
    assert!(
        harness
            .client_requests
            .iter()
            .any(|request| matches!(request.operation, ObexOperation::Get { .. }))
    );

    harness.client.disconnect(harness.now).unwrap();
    harness.settle();
    assert!(harness.disconnected);
}

/// Like the test in `stack_pbap.rs`, for a client. Only the client is made late,
/// the shared RFCOMM session has seen the link come up.
#[test]
fn a_client_made_on_an_open_link_connects_once_it_is_secure() {
    let mut harness = Harness::new();
    let config = PbapConfig {
        rfcomm_server_channel: channel(SERVER_CHANNEL),
        preference: bt_classic_obex::sdp::BearerPreference::RfcommOnly,
        ..PbapConfig::DEFAULT
    };
    harness.client = TestClient::new(config).unwrap();
    harness.server = TestServer::new(config).unwrap();
    let (now, handle) = (harness.now, harness.pair.handle);
    let connected = |addr| CoreEvent::Connected {
        handle,
        addr,
        role: Role::Central,
        encryption: Default::default(),
    };
    harness
        .client_rfcomm
        .handle_core_event(now, &connected(PEER_A))
        .unwrap();
    harness
        .server_rfcomm
        .handle_core_event(now, &connected(PEER_B))
        .unwrap();
    harness
        .server
        .handle_core_event(now, &connected(PEER_B))
        .unwrap();
    harness.server.listen(now).unwrap();
    harness.client.connect(now, handle).unwrap();
    harness.settle();
    assert!(!harness.connected);

    harness.pair.secure();
    harness.settle();
    assert!(harness.client.is_connected());
    assert!(harness.server.is_connected());
}

/// In single-response mode the parts follow each other without a request in
/// between, so an RFCOMM event may hold the end of one packet and the beginning
/// of the next.
#[test]
fn a_long_phone_book_arrives_in_single_response_mode() {
    let mut harness = Harness::new();
    harness.manual = true;
    harness.start();
    harness
        .client
        .pull_phonebook(
            harness.now,
            b"/telecom/pb.vcf",
            &ApplicationParameters::new(),
        )
        .unwrap();
    harness.settle();

    let phonebook: Vec<u8> = (0..20_000).map(|index| (index % 251) as u8).collect();
    let mut left = phonebook.len();
    for part in phonebook.chunks(450) {
        left -= part.len();
        let code = if left == 0 {
            ResponseCode::Success
        } else {
            ResponseCode::Continue
        };
        let send = |harness: &mut Harness| {
            let length = phonebook.len() as u32;
            harness
                .server
                .respond_phonebook(harness.now, code, length, part, left == 0)
        };
        if send(&mut harness).is_err() {
            // The queue is full.
            harness.settle();
            send(&mut harness).unwrap();
        }
    }
    harness.settle();

    assert_eq!(harness.client_requests.len(), 1);
    assert!(harness.client_phonebook == phonebook);
}

#[test]
fn rfcomm_server_leaves_a_foreign_server_channel_alone() {
    let mut harness = Harness::new();
    harness.start();
    assert!(harness.server.is_connected());

    // A second DLC on a different server channel belongs to the profile that
    // listens on it. The PBAP adapter neither takes it as its session nor
    // refuses it.
    let handle = harness.pair.handle;
    let foreign = bt_classic_rfcomm::frame::dlci_for(4, false);
    harness
        .server
        .handle_rfcomm_event(
            harness.now,
            &RfcommEvent::Incoming {
                handle,
                dlci: foreign,
                server_channel: channel(4),
            },
        )
        .unwrap();
    assert!(harness.server.poll_action().is_none());
    assert!(harness.server.is_connected());
}
