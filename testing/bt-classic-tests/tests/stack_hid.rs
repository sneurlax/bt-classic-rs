//! Two-stack HIDP host/device integration tests.
//!
//! The host discovers the device's HID service over SDP, opens the control and
//! interrupt channels, and exchanges boot-protocol and report-protocol traffic.
//! The tests cover input/output/feature reports, GET/SET report, protocol and
//! idle requests, report IDs, malformed messages, virtual-cable unplug,
//! security gating, and teardown.

mod support;

use bt_classic_core::{
    DefaultHost, EncryptionEnabled, Event, HostConfig, L2capAction, SdpConfig,
    SecurityRequirements, SecurityState, ServiceRecord, ServiceSet, sdp_services,
    sdp_services_from_records,
};
use bt_classic_hid::sdp::{KEYBOARD_SERVICE, MOUSE_SERVICE};
use bt_classic_hid::{
    CONTROL_PSM, HandshakeStatus, HidChannels, HidDevice, HidDeviceConfig, HidEvent, HidHost,
    HidHostConfig, HidReportRequest, HidState, INTERRUPT_PSM, KEYBOARD_RECORD, MOUSE_RECORD,
    Protocol, ReportType,
};
use bt_core::{ConnHandle, Instant, Role, Status, hci::codes::op};
use support::action_queue::ActionQueue;
use support::fake_controller::FakeController;
use support::stack::{PEER_A, PEER_B, Pair};

type TestHost = HidHost<2, 160, 160, 24, 24, 12>;
type TestDevice = HidDevice<160, 24, 24, 12>;

const KEYBOARD_REPORT: &[u8] = &[0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];
const MOUSE_REPORT: &[u8] = &[0x01, 0x00, 0x00];

const REPORT_ID_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, 0x09, 0x30, 0x85, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0,
];

static REPORT_ID_RECORD: &[ServiceRecord] = &[bt_classic_hid::hid_device_record! {
    handle: 0x0007_0010,
    name: b"Report ID Device",
    descriptor: REPORT_ID_DESCRIPTOR,
    subclass: 0,
    country_code: 0,
    virtual_cable: true,
    reconnect_initiate: false,
    remote_wake: false,
    normally_connectable: false,
    boot_device: false,
}];

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostApp {
    Connected(HidChannels),
    InputReport(ReportType, u8, Vec<u8>),
    OutputReport(u8, Vec<u8>),
    FeatureReport(u8, Vec<u8>),
    Handshake(HandshakeStatus),
    ProtocolChanged(Protocol),
    IdleChanged(u8),
    VirtualCableUnplug,
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_hid::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DeviceApp {
    Connected(HidChannels),
    InputReport(ReportType, u8, Vec<u8>),
    OutputReport(u8, Vec<u8>),
    FeatureReport(u8, Vec<u8>),
    ReportRequest(HidReportRequest),
    Handshake(HandshakeStatus),
    ProtocolChanged(Protocol),
    IdleChanged(u8),
    VirtualCableUnplug,
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_hid::Error),
}

struct Harness {
    pair: Pair,
    host: TestHost,
    device: TestDevice,
    host_actions: ActionQueue,
    device_actions: ActionQueue,
    host_events: Vec<HostApp>,
    device_events: Vec<DeviceApp>,
    report_reply: Vec<u8>,
    /// Input report 1, which the device sends as soon as it is connected.
    first_report: Option<Vec<u8>>,
    now: Instant,
}

impl Harness {
    fn new(record: ServiceSet, device_protocol: Protocol, report_ids: bool) -> Self {
        Self::with_configs(
            record,
            HidHostConfig {
                security: Some(SecurityRequirements::NONE),
                ..HidHostConfig::default()
            },
            HidDeviceConfig {
                security: Some(SecurityRequirements::NONE),
                protocol: device_protocol,
                report_ids,
                ..HidDeviceConfig::default()
            },
        )
    }

    fn with_configs(
        record: ServiceSet,
        host_config: HidHostConfig,
        device_config: HidDeviceConfig,
    ) -> Self {
        let now = Instant::from_micros(0);
        let device_stack = HostConfig {
            sdp: SdpConfig {
                services: record,
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        };
        let mut pair = Pair::with_configs(1024, HostConfig::default(), device_stack);

        let host = TestHost::new(host_config).unwrap();
        let device = TestDevice::new(device_config).unwrap();

        host.register_psms(&mut pair.a, bt_classic_core::OwnerId::UNOWNED)
            .unwrap();
        device
            .register_psms(&mut pair.b, bt_classic_core::OwnerId::UNOWNED)
            .unwrap();

        Self {
            pair,
            host,
            device,
            host_actions: ActionQueue::default(),
            device_actions: ActionQueue::default(),
            host_events: Vec::new(),
            device_events: Vec::new(),
            report_reply: KEYBOARD_REPORT.to_vec(),
            first_report: None,
            now,
        }
    }

    fn handle(&self) -> ConnHandle {
        self.pair.handle
    }

    fn start(&mut self) {
        self.connect_inputs();
        self.host.connect(self.now, self.pair.handle).unwrap();
        self.settle();
    }

    fn start_from_device(&mut self) {
        self.connect_inputs();
        self.device.connect(self.now, self.pair.handle).unwrap();
        self.host.connect(self.now, self.pair.handle).unwrap();
        self.settle();
    }

    /// Drops the link and connects the same two devices again as `handle`.
    fn reconnect(&mut self, handle: ConnHandle) {
        self.pair.disconnect();
        self.settle();
        self.host_events.clear();
        self.device_events.clear();
        self.pair.reconnect(handle);
    }

    fn connect_inputs(&mut self) {
        self.host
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
        self.device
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

    fn settle(&mut self) {
        for _ in 0..4096 {
            if !self.pass() {
                break;
            }
        }
    }

    fn pass(&mut self) -> bool {
        let mut progress = false;
        progress |= self.flush_host();
        progress |= self.service_host_actions();
        progress |= self.flush_device();
        progress |= self.service_device_actions();
        self.pair.pump();
        progress |= self.service_host_core();
        progress |= self.service_device_core();
        progress
    }

    fn connect_from(&mut self, device: bool) {
        if device {
            self.device.connect(self.now, self.pair.handle).unwrap();
        } else {
            self.host.connect(self.now, self.pair.handle).unwrap();
        }
    }

    fn disconnect_from(&mut self, device: bool) {
        if device {
            self.device.disconnect(self.now).unwrap();
        } else {
            let _ = self.host.disconnect(self.now, self.pair.handle);
        }
    }

    /// Returns whether both channels are open on the host and on the device.
    fn channels_open(&self) -> [bool; 2] {
        [
            self.host.channels(self.pair.handle).is_some(),
            self.device.channels().is_some(),
        ]
    }

    fn flush_host(&mut self) -> bool {
        self.host_actions.flush(&mut self.pair.a, "host")
    }

    fn flush_device(&mut self) -> bool {
        self.device_actions.flush(&mut self.pair.b, "device")
    }

    fn service_host_actions(&mut self) -> bool {
        self.host_actions.retry_connects(&mut self.pair.a, self.now);
        let mut progress = false;
        while let Some(action) = self.host.poll_action() {
            self.host_actions.apply(&mut self.pair.a, self.now, action);
            progress = true;
        }
        progress
    }

    fn service_device_actions(&mut self) -> bool {
        self.device_actions
            .retry_connects(&mut self.pair.b, self.now);
        let mut progress = false;
        while let Some(action) = self.device.poll_action() {
            self.device_actions
                .apply(&mut self.pair.b, self.now, action);
            progress = true;
        }
        progress
    }

    fn service_host_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.a.poll_event() {
            progress = true;
            self.host
                .handle_core_event(self.now, &event)
                .unwrap_or_else(|error| panic!("host profile rejected event: {error:?}"));
        }
        while let Some(event) = self.host.poll_event() {
            progress = true;
            let record = match event {
                HidEvent::Connected { channels, .. } => HostApp::Connected(channels),
                HidEvent::InputReport {
                    report_type,
                    report_id,
                    data,
                    ..
                } => HostApp::InputReport(report_type, report_id, data.to_vec()),
                HidEvent::OutputReport {
                    report_id, data, ..
                } => HostApp::OutputReport(report_id, data.to_vec()),
                HidEvent::FeatureReport {
                    report_id, data, ..
                } => HostApp::FeatureReport(report_id, data.to_vec()),
                HidEvent::ReportRequest { .. } => continue,
                HidEvent::Handshake { status, .. } => HostApp::Handshake(status),
                HidEvent::ProtocolChanged { protocol, .. } => HostApp::ProtocolChanged(protocol),
                HidEvent::IdleChanged { idle, .. } => HostApp::IdleChanged(idle),
                HidEvent::VirtualCableUnplug { .. } => HostApp::VirtualCableUnplug,
                HidEvent::Disconnected { reason, .. } => HostApp::Disconnected(reason),
                HidEvent::SecurityRequired { .. } => HostApp::SecurityRequired,
                HidEvent::Error(error) => HostApp::Error(error),
            };
            self.host_events.push(record);
        }
        progress
    }

    fn service_device_core(&mut self) -> bool {
        let mut progress = false;
        while let Some(event) = self.pair.b.poll_event() {
            progress = true;
            self.device
                .handle_core_event(self.now, &event)
                .unwrap_or_else(|error| panic!("device profile rejected event: {error:?}"));
        }

        let mut records = Vec::new();
        let mut requests = Vec::new();
        while let Some(event) = self.device.poll_event() {
            progress = true;
            let record = match event {
                HidEvent::Connected { channels, .. } => DeviceApp::Connected(channels),
                HidEvent::InputReport {
                    report_type,
                    report_id,
                    data,
                    ..
                } => DeviceApp::InputReport(report_type, report_id, data.to_vec()),
                HidEvent::OutputReport {
                    report_id, data, ..
                } => DeviceApp::OutputReport(report_id, data.to_vec()),
                HidEvent::FeatureReport {
                    report_id, data, ..
                } => DeviceApp::FeatureReport(report_id, data.to_vec()),
                HidEvent::ReportRequest { request, .. } => {
                    requests.push(request);
                    DeviceApp::ReportRequest(request)
                }
                HidEvent::Handshake { status, .. } => DeviceApp::Handshake(status),
                HidEvent::ProtocolChanged { protocol, .. } => DeviceApp::ProtocolChanged(protocol),
                HidEvent::IdleChanged { idle, .. } => DeviceApp::IdleChanged(idle),
                HidEvent::VirtualCableUnplug { .. } => DeviceApp::VirtualCableUnplug,
                HidEvent::Disconnected { reason, .. } => DeviceApp::Disconnected(reason),
                HidEvent::SecurityRequired { .. } => DeviceApp::SecurityRequired,
                HidEvent::Error(error) => DeviceApp::Error(error),
            };
            records.push(record);
        }
        for request in requests {
            let reply = self.report_reply.clone();
            self.device
                .respond_report(self.now, request.report_type, request.report_id, &reply)
                .unwrap();
        }
        let connected = |event: &DeviceApp| matches!(event, DeviceApp::Connected(_));
        if records.iter().any(connected)
            && let Some(report) = self.first_report.take()
        {
            self.device.send_input_report(self.now, 1, &report).unwrap();
        }
        self.device_events.extend(records);
        progress
    }

    fn host_has(&self, event: &HostApp) -> bool {
        self.host_events.contains(event)
    }

    fn device_has(&self, event: &DeviceApp) -> bool {
        self.device_events.contains(event)
    }
}

/// Authenticates and encrypts the link on one side. The key size comes last.
fn secure_link(stack: &mut DefaultHost, controller: &FakeController, handle: ConnHandle) {
    let now = Instant::from_micros(0);
    controller.authentication_complete(stack, now, Status::SUCCESS, handle);
    controller.encryption_change(stack, now, Status::SUCCESS, handle, EncryptionEnabled::OnE0);
    let commands = controller.poll_commands(stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::READ_ENCRYPTION_KEY_SIZE);
    controller.read_encryption_key_size_complete(stack, now, Status::SUCCESS, handle, 16);
}

#[test]
fn host_and_device_exchange_boot_and_report_protocol_traffic() {
    let mut harness = Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
    harness.start();

    let handle = harness.handle();
    let channels = harness.host.channels(handle).expect("host channels");
    assert_eq!(harness.device.channels(), Some(channels));
    assert!(harness.host_has(&HostApp::Connected(channels)));
    assert!(harness.device_has(&DeviceApp::Connected(channels)));
    assert_eq!(harness.host.state(handle), Some(HidState::Connected));
    assert_eq!(harness.device.state(), HidState::Connected);
    assert_eq!(harness.host.protocol(handle), Some(Protocol::Report));
    assert!(!harness.host.uses_report_ids(handle));
    assert_eq!(
        harness.host.report_descriptor(handle),
        Some(bt_classic_hid::descriptor::BOOT_KEYBOARD_DESCRIPTOR)
    );

    // Device-to-host input report.
    harness
        .device
        .send_input_report(harness.now, 0, KEYBOARD_REPORT)
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        0,
        KEYBOARD_REPORT.to_vec()
    )));

    // Host-to-device output report (keyboard LEDs).
    harness
        .host
        .set_report(harness.now, handle, ReportType::Output, 0, &[0x02])
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::OutputReport(0, vec![0x02])));
    assert!(harness.host_has(&HostApp::Handshake(HandshakeStatus::Success)));

    // Feature reports travel in both directions.
    harness
        .device
        .send_report(harness.now, ReportType::Feature, 0, &[0xaa])
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::FeatureReport(0, vec![0xaa])));

    harness
        .host
        .set_report(harness.now, handle, ReportType::Feature, 0, &[0xbb])
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::FeatureReport(0, vec![0xbb])));

    // GET_REPORT is surfaced to the application and answered with report data.
    harness
        .host
        .get_report(harness.now, handle, ReportType::Input, 0)
        .unwrap();
    harness.settle();
    assert!(
        harness.device_has(&DeviceApp::ReportRequest(HidReportRequest {
            report_type: ReportType::Input,
            report_id: 0,
        }))
    );
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        0,
        KEYBOARD_REPORT.to_vec()
    )));

    // Idle handling.
    harness.host.set_idle(harness.now, handle, 10).unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::IdleChanged(10)));
    assert_eq!(harness.device.idle(), 10);
    assert!(harness.host_has(&HostApp::Handshake(HandshakeStatus::Success)));

    harness.host.get_idle(harness.now, handle).unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::IdleChanged(10)));

    // Boot protocol.
    harness
        .host
        .set_protocol(harness.now, handle, Protocol::Boot)
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::ProtocolChanged(Protocol::Boot)));
    assert_eq!(harness.host.protocol(handle), Some(Protocol::Boot));
    assert_eq!(harness.device.protocol(), Protocol::Boot);

    harness
        .device
        .send_input_report(harness.now, 0, KEYBOARD_REPORT)
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        0,
        KEYBOARD_REPORT.to_vec()
    )));

    // Back to report protocol.
    harness
        .host
        .set_protocol(harness.now, handle, Protocol::Report)
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::ProtocolChanged(Protocol::Report)));
    assert_eq!(harness.host.protocol(handle), Some(Protocol::Report));

    // Virtual cable unplug.
    harness
        .host
        .virtual_cable_unplug(harness.now, handle)
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::VirtualCableUnplug));
}

#[test]
fn boot_mouse_reports_are_delivered() {
    let mut harness = Harness::new(sdp_services![MOUSE_SERVICE], Protocol::Boot, false);
    harness.start();

    let handle = harness.handle();
    assert_eq!(harness.host.protocol(handle), Some(Protocol::Boot));
    harness
        .device
        .send_input_report(harness.now, 0, MOUSE_REPORT)
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        0,
        MOUSE_REPORT.to_vec()
    )));
}

#[test]
fn report_protocol_uses_report_ids() {
    let mut harness = Harness::new(
        sdp_services_from_records![REPORT_ID_RECORD[0]],
        Protocol::Report,
        true,
    );
    harness.report_reply = vec![0xab, 0xcd];
    harness.start();

    let handle = harness.handle();
    assert!(harness.host.uses_report_ids(handle));

    harness
        .device
        .send_input_report(harness.now, 7, &[0x01])
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::InputReport(ReportType::Input, 7, vec![0x01])));

    harness
        .host
        .get_report(harness.now, handle, ReportType::Input, 7)
        .unwrap();
    harness.settle();
    assert!(
        harness.device_has(&DeviceApp::ReportRequest(HidReportRequest {
            report_type: ReportType::Input,
            report_id: 7,
        }))
    );
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        7,
        vec![0xab, 0xcd]
    )));

    harness
        .host
        .set_report(harness.now, handle, ReportType::Output, 3, &[0x22])
        .unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::OutputReport(3, vec![0x22])));
}

#[test]
fn malformed_and_unsupported_hidp_messages_are_contained() {
    let mut harness = Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
    harness.start();

    let device_control = harness.device.channels().expect("device channels").control;
    // GET_REPORT with the buffer-size flag but no two-octet size.
    harness
        .pair
        .b
        .l2cap_send(device_control, &[0x49, 0x01])
        .unwrap();
    harness.settle();
    assert!(harness.host.protocol_errors() >= 1);
    assert!(
        harness
            .host_events
            .contains(&HostApp::Error(bt_classic_hid::Error::Malformed))
    );

    // An unassigned transaction gets an unsupported handshake from the host.
    harness.pair.b.l2cap_send(device_control, &[0xf0]).unwrap();
    harness.settle();
    assert!(harness.device_has(&DeviceApp::Handshake(HandshakeStatus::UnsupportedRequest)));
}

#[test]
fn device_answers_malformed_control_requests_with_a_handshake() {
    let mut harness = Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
    harness.start();
    let host_control = harness.host.channels(harness.handle()).unwrap().control;

    for packet in [
        // GET_REPORT with the reserved "Other" report type.
        &[0x40u8][..],
        // GET_PROTOCOL with a non-zero reserved parameter.
        &[0x61][..],
        // SET_IDLE without its idle-rate octet.
        &[0x90][..],
    ] {
        harness.pair.a.l2cap_send(host_control, packet).unwrap();
        harness.settle();
        assert!(
            harness
                .host_events
                .contains(&HostApp::Handshake(HandshakeStatus::InvalidParameter)),
            "no handshake for {packet:02x?}"
        );
        harness.host_events.clear();
    }
}

#[test]
fn device_reports_a_missing_report_id() {
    // The descriptor declares report IDs, so a GET_REPORT without the ID octet
    // is an invalid report ID rather than a generic malformed request.
    let mut harness = Harness::new(
        sdp_services_from_records![REPORT_ID_RECORD[0]],
        Protocol::Report,
        true,
    );
    harness.start();
    let host_control = harness.host.channels(harness.handle()).unwrap().control;
    harness.pair.a.l2cap_send(host_control, &[0x41]).unwrap();
    harness.settle();
    assert!(
        harness
            .host_events
            .contains(&HostApp::Handshake(HandshakeStatus::InvalidReportId))
    );
}

#[test]
fn device_can_initiate_the_connection() {
    let mut harness = Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
    harness.start_from_device();

    let handle = harness.handle();
    assert!(harness.host.channels(handle).is_some());
    assert!(harness.device.channels().is_some());
    assert_eq!(harness.device.state(), HidState::Connected);

    harness
        .device
        .send_input_report(harness.now, 0, KEYBOARD_REPORT)
        .unwrap();
    harness.settle();
    assert!(harness.host_has(&HostApp::InputReport(
        ReportType::Input,
        0,
        KEYBOARD_REPORT.to_vec()
    )));
}

#[test]
fn disconnect_ends_the_setup_at_any_point() {
    for (device_connects, device_disconnects) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let mut reached = false;
        for passes in 0..64 {
            let mut harness =
                Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
            harness.connect_inputs();
            harness.connect_from(device_connects);
            for _ in 0..passes {
                harness.pass();
            }
            let complete = harness.channels_open() == [true; 2];

            harness.disconnect_from(device_disconnects);
            harness.settle();
            let open = harness.channels_open();
            // The side that was called keeps listening.
            if complete || device_connects == device_disconnects || open != [true; 2] {
                let context = format!(
                    "connected by the device: {device_connects}, \
                     disconnected by the device: {device_disconnects}, after {passes} passes"
                );
                assert_eq!(open, [false; 2], "{context}");
                assert_eq!(harness.device.state(), HidState::Idle, "{context}");
                for stack in [&harness.pair.a, &harness.pair.b] {
                    assert_eq!(stack.l2cap_channels().count(), 0, "{context}");
                }
                // The side that asked for the connection hears of its end once.
                if device_connects != device_disconnects {
                    let ended = if device_connects {
                        let ended = |event: &&_| matches!(event, DeviceApp::Disconnected(_));
                        harness.device_events.iter().filter(ended).count()
                    } else {
                        let ended = |event: &&_| matches!(event, HostApp::Disconnected(_));
                        harness.host_events.iter().filter(ended).count()
                    };
                    assert_eq!(ended, 1, "{context}");
                }
            }
            if complete {
                reached = true;
                break;
            }
        }
        assert!(reached, "setup did not complete within 64 passes");
    }
}

/// The host does not accept the device before the link is secure.
#[test]
fn a_refused_reconnect_is_reported() {
    let mut harness = Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
    let accepting = core::mem::replace(
        &mut harness.host,
        TestHost::new(HidHostConfig::default()).unwrap(),
    );
    harness.connect_inputs();
    harness.connect_from(true);
    harness.settle();
    assert_eq!(harness.device.state(), HidState::Idle);
    assert!(matches!(
        harness.device_events[..],
        [DeviceApp::Disconnected(_)]
    ));

    harness.host = accepting;
    harness.connect_from(true);
    harness.settle();
    assert_eq!(harness.device.state(), HidState::Connected);
}

#[test]
fn a_connect_right_after_disconnect_is_carried_out() {
    for device in [false, true] {
        let mut reached = false;
        for passes in 0..64 {
            let mut harness =
                Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
            harness.connect_inputs();
            harness.connect_from(device);
            for _ in 0..passes {
                harness.pass();
            }
            let complete = harness.channels_open() == [true; 2];

            harness.disconnect_from(device);
            harness.connect_from(device);
            harness.settle();
            let context = format!("by the device: {device}, after {passes} passes");
            assert_eq!(harness.channels_open(), [true; 2], "{context}");
            for stack in [&harness.pair.a, &harness.pair.b] {
                assert_eq!(stack.l2cap_channels().count(), 2, "{context}");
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
fn a_connect_timeout_ends_the_setup() {
    let mut reached = false;
    for passes in 0..64 {
        let mut harness = Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
        harness.connect_inputs();
        harness.connect_from(false);
        for _ in 0..passes {
            harness.pass();
        }
        if harness.channels_open()[0] {
            reached = true;
            break;
        }

        harness.now = harness.host.next_deadline().unwrap();
        harness.host.handle_timeout(harness.now);
        harness.settle();
        assert_eq!(harness.channels_open(), [false; 2], "after {passes} passes");
        assert_eq!(
            harness.pair.a.l2cap_channels().count(),
            0,
            "after {passes} passes"
        );

        harness.connect_from(false);
        harness.settle();
        assert_eq!(harness.channels_open(), [true; 2], "after {passes} passes");
    }
    assert!(reached, "setup did not complete within 64 passes");
}

#[test]
fn disconnect_tears_down_both_channels() {
    let mut harness = Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
    harness.start();

    let handle = harness.handle();
    harness.host.disconnect(harness.now, handle).unwrap();
    harness.settle();

    assert_eq!(harness.host.state(handle), Some(HidState::Idle));
    assert_eq!(harness.device.state(), HidState::Idle);
    assert!(harness.host.channels(handle).is_none());
    assert!(
        harness
            .host_events
            .iter()
            .any(|event| matches!(event, HostApp::Disconnected(_)))
    );
    assert!(
        harness
            .device_events
            .iter()
            .any(|event| matches!(event, DeviceApp::Disconnected(_)))
    );
}

#[test]
fn device_can_return_on_new_and_reused_handles() {
    let mut harness = Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
    harness.start();
    // More links than the host can track at once, then one handle twice.
    for raw in [2, 3, 4, 4] {
        harness.reconnect(ConnHandle::new(raw).unwrap());
        harness.start();
        harness
            .device
            .send_input_report(harness.now, 0, KEYBOARD_REPORT)
            .unwrap_or_else(|error| panic!("handle {raw}: {error:?}"));
        harness.settle();
        assert!(
            harness.host_has(&HostApp::InputReport(
                ReportType::Input,
                0,
                KEYBOARD_REPORT.to_vec()
            )),
            "handle {raw}: {:?}",
            harness.host_events
        );
    }
}

/// The host has to read the record again, because it may be another device.
#[test]
fn a_device_that_returns_by_itself_is_reported_after_connect() {
    let mut harness = Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
    harness.start();
    let handle = harness.handle();
    harness.reconnect(handle);
    harness.connect_inputs();
    harness.device.connect(harness.now, handle).unwrap();
    harness.settle();
    assert_eq!(harness.host.state(handle), Some(HidState::Connecting));
    assert!(harness.host_events.is_empty());

    harness.host.connect(harness.now, handle).unwrap();
    harness.settle();
    let channels = harness.host.channels(handle).expect("host channels");
    assert!(harness.host_has(&HostApp::Connected(channels)));
}

/// The host selects boot protocol, closes HID, and opens it again on the same link.
/// The device sends a report before the host can select boot protocol again.
#[test]
fn the_first_report_of_a_new_connection_is_in_report_protocol() {
    let mut harness = Harness::new(
        sdp_services_from_records![REPORT_ID_RECORD[0]],
        Protocol::Report,
        true,
    );
    harness.start();
    let handle = harness.handle();
    harness
        .host
        .set_protocol(harness.now, handle, Protocol::Boot)
        .unwrap();
    harness.settle();
    assert_eq!(harness.device.protocol(), Protocol::Boot);
    harness.host.disconnect(harness.now, handle).unwrap();
    harness.settle();

    harness.host_events.clear();
    harness.first_report = Some(vec![0xab, 0xcd]);
    harness.host.connect(harness.now, handle).unwrap();
    harness.settle();
    let report = HostApp::InputReport(ReportType::Input, 1, vec![0xab, 0xcd]);
    assert!(harness.host_has(&report), "{:?}", harness.host_events);
    assert_eq!(harness.host.protocol(handle), Some(Protocol::Boot));
    assert_eq!(harness.device.protocol(), Protocol::Boot);
}

#[test]
fn security_requirements_block_discovery() {
    let now = Instant::from_micros(0);
    let pair = Pair::new(1024);
    let mut host = TestHost::new(HidHostConfig {
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
            level: bt_classic_core::SecurityLevel::Level0,
        }),
        ..HidHostConfig::default()
    })
    .unwrap();

    host.handle_core_event(
        now,
        &Event::Connected {
            handle: pair.handle,
            addr: PEER_A,
            role: Role::Central,
            encryption: Default::default(),
        },
    )
    .unwrap();
    host.connect(now, pair.handle).unwrap();
    let mut required = false;
    while let Some(event) = host.poll_event() {
        if matches!(event, HidEvent::SecurityRequired { .. }) {
            required = true;
        }
    }
    assert!(required);
    assert_eq!(host.state(pair.handle), Some(HidState::WaitingForSecurity));

    host.handle_core_event(
        now,
        &Event::EncryptionChanged {
            handle: pair.handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::Off,
            key_size: None,
            security: SecurityState::NONE,
        },
    )
    .unwrap();
    assert_eq!(host.state(pair.handle), Some(HidState::WaitingForSecurity));

    host.handle_core_event(
        now,
        &Event::EncryptionChanged {
            handle: pair.handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: SecurityState {
                authenticated: true,
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: 16,
                ..SecurityState::NONE
            },
        },
    )
    .unwrap();
    assert_eq!(host.state(pair.handle), Some(HidState::Discovering));
    assert!(matches!(
        host.poll_action(),
        Some(L2capAction::SdpConnect { handle }) if handle == pair.handle
    ));
}

#[test]
fn device_accepts_a_channel_requested_before_the_key_size_is_known() {
    let mut harness = Harness::with_configs(
        sdp_services![KEYBOARD_SERVICE],
        HidHostConfig {
            security: Some(SecurityRequirements::NONE),
            ..HidHostConfig::default()
        },
        HidDeviceConfig::default(),
    );
    // The host opens its channels at once; the device's stack holds the request
    // because the link is not secure yet.
    harness.start();
    let handle = harness.handle();
    assert!(harness.host.channels(handle).is_none());

    secure_link(&mut harness.pair.b, &harness.pair.cb, handle);
    harness.settle();

    let channels = harness.host.channels(handle).expect("host channels");
    assert_eq!(harness.device.channels(), Some(channels));
    assert_eq!(harness.device.state(), HidState::Connected);
}

/// Applications call `connect` once `SecurityManager::is_ready` returns true.
#[test]
fn the_host_connects_on_a_link_that_is_already_secure() {
    let mut harness = Harness::with_configs(
        sdp_services![KEYBOARD_SERVICE],
        HidHostConfig::default(),
        HidDeviceConfig::default(),
    );
    let handle = harness.handle();
    harness.connect_inputs();
    secure_link(&mut harness.pair.a, &harness.pair.ca, handle);
    secure_link(&mut harness.pair.b, &harness.pair.cb, handle);
    harness.settle();

    harness.host.connect(harness.now, handle).unwrap();
    harness.settle();
    let channels = harness.host.channels(handle).expect("host channels");
    assert!(harness.host_has(&HostApp::Connected(channels)));
    assert_eq!(harness.device.channels(), Some(channels));
}

#[test]
fn psms_and_service_uuid_are_advertised() {
    assert_eq!(CONTROL_PSM, 0x0011);
    assert_eq!(INTERRUPT_PSM, 0x0013);
    assert_eq!(
        bt_classic_hid::HID_SERVICE_UUID,
        bt_core::well_known::HUMAN_INTERFACE_DEVICE
    );
    assert_eq!(
        KEYBOARD_RECORD[0].handle,
        bt_classic_hid::sdp::KEYBOARD_HANDLE
    );
    assert_eq!(MOUSE_RECORD[0].handle, bt_classic_hid::sdp::MOUSE_HANDLE);
}

/// The host stack can refuse a request, for example because its channel table is
/// full. Then no event answers it.
#[test]
fn a_request_that_failed_locally_does_not_block_the_next_connect() {
    for device in [false, true] {
        let mut harness = Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
        harness.connect_inputs();
        // The host needs no search the second time.
        harness.connect_from(device);
        harness.settle();
        harness.disconnect_from(device);
        harness.settle();

        harness.connect_from(device);
        if device {
            assert!(harness.device.poll_action().is_some());
        } else {
            while harness.host.poll_action().is_some() {}
        }
        harness.disconnect_from(device);
        harness.connect_from(device);
        harness.settle();
        assert_eq!(harness.channels_open(), [true; 2], "device: {device}");
    }
}

#[test]
fn giving_up_again_and_again_leaves_no_channel_behind() {
    for device in [false, true] {
        for passes in 0..8 {
            let mut harness =
                Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
            harness.connect_inputs();
            for _ in 0..12 {
                harness.connect_from(device);
                for _ in 0..passes {
                    harness.pass();
                }
                harness.disconnect_from(device);
            }
            harness.settle();
            let context = format!("by the device: {device}, after {passes} passes");
            assert_eq!(harness.channels_open(), [false; 2], "{context}");
            for stack in [&harness.pair.a, &harness.pair.b] {
                assert_eq!(stack.l2cap_channels().count(), 0, "{context}");
            }
            for next in [!device, device] {
                harness.connect_from(next);
                harness.settle();
                assert_eq!(harness.channels_open(), [true; 2], "{context}");
                harness.disconnect_from(next);
                harness.settle();
            }
        }
    }
}

/// A side that asks for the connection gets it or hears that it ended, also when
/// the other side was already connecting and gives up.
#[test]
fn every_connect_has_an_outcome() {
    for device in [false, true] {
        for passes in 0..8 {
            for later in 0..8 {
                let mut harness =
                    Harness::new(sdp_services![KEYBOARD_SERVICE], Protocol::Report, false);
                harness.connect_inputs();
                harness.connect_from(!device);
                for _ in 0..passes {
                    harness.pass();
                }
                let (now, handle) = (harness.now, harness.handle());
                let asked = if device {
                    harness.device.connect(now, handle).is_ok()
                } else {
                    harness.host.connect(now, handle).is_ok()
                };
                for _ in 0..later {
                    harness.pass();
                }
                harness.disconnect_from(!device);
                harness.settle();

                let open = harness.channels_open();
                let context = format!("by the device: {device}, after {passes} and {later} passes");
                assert_eq!(open[0], open[1], "{context}");
                let ended = if device {
                    let ended = |event: &_| matches!(event, DeviceApp::Disconnected(_));
                    harness.device_events.iter().any(ended)
                } else {
                    let ended = |event: &_| matches!(event, HostApp::Disconnected(_));
                    harness.host_events.iter().any(ended)
                };
                assert!(!asked || open[0] || ended, "{context}");
            }
        }
    }
}

#[test]
fn both_sides_can_connect_at_once() {
    for cached in [false, true] {
        for passes in 0..8 {
            for device_first in [false, true] {
                let mut harness = Harness::with_configs(
                    sdp_services![KEYBOARD_SERVICE],
                    HidHostConfig {
                        security: Some(SecurityRequirements::NONE),
                        protocol: Some(Protocol::Boot),
                        ..HidHostConfig::default()
                    },
                    HidDeviceConfig {
                        security: Some(SecurityRequirements::NONE),
                        ..HidDeviceConfig::default()
                    },
                );
                harness.connect_inputs();
                if cached {
                    harness.connect_from(false);
                    harness.settle();
                    harness.disconnect_from(false);
                    harness.settle();
                    harness.host_events.clear();
                    harness.device_events.clear();
                }
                harness.connect_from(device_first);
                for _ in 0..passes {
                    harness.pass();
                }
                let handle = harness.handle();
                let _ = harness.host.connect(harness.now, handle);
                let _ = harness.device.connect(harness.now, handle);
                harness.settle();
                let context = format!(
                    "record known: {cached}, device first: {device_first}, after {passes} passes, {:?} {:?}",
                    harness.host_events, harness.device_events
                );
                assert_eq!(harness.channels_open(), [true; 2], "{context}");
                assert_eq!(harness.device.protocol(), Protocol::Boot, "{context}");
                assert_eq!(
                    harness.host.protocol(handle),
                    Some(Protocol::Boot),
                    "{context}"
                );
                let host_channels = harness.host.channels(handle).unwrap();
                let device_channels = harness.device.channels().unwrap();
                assert!(
                    harness
                        .host_events
                        .contains(&HostApp::Connected(host_channels)),
                    "{context}"
                );
                assert!(
                    harness
                        .device_events
                        .contains(&DeviceApp::Connected(device_channels)),
                    "{context}"
                );
                harness
                    .device
                    .send_input_report(harness.now, 0, KEYBOARD_REPORT)
                    .unwrap();
                harness.settle();
                assert!(
                    harness.host_has(&HostApp::InputReport(
                        ReportType::Input,
                        0,
                        KEYBOARD_REPORT.to_vec()
                    )),
                    "{context}"
                );
                for stack in [&harness.pair.a, &harness.pair.b] {
                    assert_eq!(stack.l2cap_channels().count(), 2, "{context}");
                }
            }
        }
    }
}
