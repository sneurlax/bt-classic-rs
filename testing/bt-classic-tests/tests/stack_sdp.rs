mod support;

use bt_classic_core::{
    Attribute, AttributeRange, DefaultHost, ElementType, Event, HostConfig, L2capAction, OwnerId,
    PendingActions, SdpError, Service, ServiceRecord, ServiceSet, Value, sdp::SDP_PSM,
    sdp_services_from_records,
};
use bt_core::{Error, Instant, well_known};
use support::{fake_controller::FakeController, stack::Pair};

const RECORD_HANDLE: u32 = 0x0001_2345;

static SERVICE_CLASSES: &[Value<'static>] = &[Value::Uuid(well_known::SERIAL_PORT)];

static ATTRIBUTES: &[Attribute] = &[
    Attribute {
        id: 0x0001,
        value: Value::Sequence(SERVICE_CLASSES),
    },
    Attribute {
        id: 0x0100,
        value: Value::Text(b"hello"),
    },
    Attribute {
        id: 0x0101,
        value: Value::Text(b"world"),
    },
];

static RECORDS: &[ServiceRecord] = &[ServiceRecord {
    handle: RECORD_HANDLE,
    attributes: ATTRIBUTES,
}];

static RECORDS_TWO: &[ServiceRecord] = &[
    ServiceRecord {
        handle: 0x0006_0001,
        attributes: ATTRIBUTES,
    },
    ServiceRecord {
        handle: 0x0006_0002,
        attributes: ATTRIBUTES,
    },
];

const BULK_TEXT: &[u8] = b"0123456789abcdefghij";

static BULK_ATTRIBUTES: &[Attribute] = &[
    Attribute {
        id: 0x0001,
        value: Value::Sequence(SERVICE_CLASSES),
    },
    Attribute {
        id: 0x0100,
        value: Value::Text(BULK_TEXT),
    },
    Attribute {
        id: 0x0101,
        value: Value::Text(BULK_TEXT),
    },
    Attribute {
        id: 0x0102,
        value: Value::Text(BULK_TEXT),
    },
];

/// A record too large for one response at the requested byte count, so the
/// server splits its attribute list across continuation PDUs.
static BULK_RECORD: ServiceRecord = ServiceRecord {
    handle: 0x000b_0201,
    attributes: BULK_ATTRIBUTES,
};

/// An AVRCP target record whose AVCTP UUID is only in the protocol descriptor
/// list, which is how AVCTP peers search for the service.
static AVCTP_PROTOCOLS: &[Value<'static>] = &[
    Value::Sequence(&[Value::Uuid(well_known::L2CAP), Value::Uint(0x0017)]),
    Value::Sequence(&[Value::Uuid(well_known::AVCTP), Value::Uint(0x0103)]),
];

static AVCTP_ATTRIBUTES: &[Attribute] = &[
    Attribute {
        id: 0x0001,
        value: Value::Sequence(&[Value::Uuid(well_known::AVRCP_TARGET)]),
    },
    Attribute {
        id: 0x0004,
        value: Value::Sequence(AVCTP_PROTOCOLS),
    },
];

static AVCTP_RECORDS: &[ServiceRecord] = &[ServiceRecord {
    handle: 0x0004_0001,
    attributes: AVCTP_ATTRIBUTES,
}];

/// A `ServiceName` that does not fit the seven-byte response budget, so its
/// value must span continuation PDUs.
const OVERSIZED_NAME: &[u8] = b"oversized-service-name";
static OVERSIZED_ATTRIBUTES: &[Attribute] = &[
    Attribute {
        id: 0x0001,
        value: Value::Sequence(SERVICE_CLASSES),
    },
    Attribute {
        id: 0x0100,
        value: Value::Text(OVERSIZED_NAME),
    },
];
static OVERSIZED_RECORD: ServiceRecord = ServiceRecord {
    handle: 0x000b_0301,
    attributes: OVERSIZED_ATTRIBUTES,
};

const MANY_RECORD_COUNT: usize = 24;

const fn many_records() -> [ServiceRecord; MANY_RECORD_COUNT] {
    let mut records = [ServiceRecord::new(0, ATTRIBUTES); MANY_RECORD_COUNT];
    let mut index = 0;
    while index < MANY_RECORD_COUNT {
        records[index] = ServiceRecord::new(0x000b_1000 + index as u32, ATTRIBUTES);
        index += 1;
    }
    records
}

static MANY_RECORDS: [ServiceRecord; MANY_RECORD_COUNT] = many_records();

const fn many_services() -> [Service; MANY_RECORD_COUNT] {
    let mut services = [Service::new(&MANY_RECORDS[0]); MANY_RECORD_COUNT];
    let mut index = 0;
    while index < MANY_RECORD_COUNT {
        services[index] = Service::new(&MANY_RECORDS[index]);
        index += 1;
    }
    services
}

static MANY_SERVICES: [Service; MANY_RECORD_COUNT] = many_services();
static MANY_SERVICE_SET: ServiceSet = ServiceSet::new(&MANY_SERVICES);

type AttributeView = (u16, ElementType, Vec<u8>);

#[derive(Debug, PartialEq, Eq)]
enum TestEvent {
    Opened,
    Record {
        record_handle: u32,
        attributes: Vec<AttributeView>,
    },
    Complete {
        total_records: u16,
    },
    More,
    SdpError(SdpError),
    ConfigError(SdpError),
    Raw(Vec<u8>),
    Other,
}

fn drain(stack: &mut DefaultHost) -> Vec<TestEvent> {
    let mut events = Vec::new();
    while let Some(event) = stack.poll_event() {
        events.push(match event {
            Event::L2capChannelOpened { .. } => TestEvent::Opened,
            Event::SdpServiceRecord {
                record_handle,
                attributes,
                ..
            } => TestEvent::Record {
                record_handle,
                attributes: attributes
                    .iter()
                    .map(|(id, value)| (id, value.element_type(), value.data().to_vec()))
                    .collect(),
            },
            Event::SdpComplete { total_records, .. } => TestEvent::Complete { total_records },
            Event::SdpMore { .. } => TestEvent::More,
            Event::SdpError { error, .. } => TestEvent::SdpError(error),
            Event::SdpServerConfigError { error } => TestEvent::ConfigError(error),
            Event::SdpRawResponse { data, .. } => TestEvent::Raw(data.to_vec()),
            _ => TestEvent::Other,
        });
    }
    events
}

fn connected_pair(server_records: ServiceSet, acl_mtu: u16) -> Pair {
    let mut server_config = HostConfig::default();
    server_config.sdp.services = server_records;
    let mut pair = Pair::with_configs(acl_mtu, HostConfig::default(), server_config);

    pair.a.sdp_connect(pair.now, pair.handle).unwrap();
    pair.pump();
    let client_events = drain(&mut pair.a);
    assert!(
        client_events
            .iter()
            .any(|event| matches!(event, TestEvent::Opened)),
        "SDP channel did not open: {client_events:?}"
    );
    drain(&mut pair.b);

    pair
}

fn drain_routed<F>(stack: &mut DefaultHost, mut handle: F)
where
    F: for<'a> FnMut(Option<OwnerId>, Event<'a>),
{
    let mut idle = 0;
    while idle < 8 {
        let Some(routed) = stack.poll_routed_event() else {
            idle += 1;
            continue;
        };
        idle = 0;
        handle(routed.owner, routed.event);
    }
}

fn authored_pair() -> Pair {
    let mut server_config = HostConfig::default();
    server_config.sdp.services = sdp_services_from_records![RECORDS[0]];
    Pair::with_configs(1024, HostConfig::default(), server_config)
}

fn record_events(events: &[TestEvent]) -> Vec<(u32, Vec<AttributeView>)> {
    events
        .iter()
        .filter_map(|event| match event {
            TestEvent::Record {
                record_handle,
                attributes,
            } => Some((*record_handle, attributes.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn search_delivers_more_than_sixteen_handles() {
    // DefaultHost keeps 16 application events, so this also proves records are
    // pulled from the retained response instead of being capped by a queue.
    let mut pair = connected_pair(MANY_SERVICE_SET, 1024);
    pair.a
        .sdp_search(pair.handle, &[well_known::SERIAL_PORT], 32)
        .unwrap();
    pair.pump();

    let events = drain(&mut pair.a);
    let records = record_events(&events);
    assert_eq!(records.len(), MANY_RECORD_COUNT);
    for (index, (handle, _)) in records.iter().enumerate() {
        assert_eq!(*handle, 0x000b_1000 + index as u32);
    }
    assert!(events.iter().any(|event| matches!(
        event,
        TestEvent::Complete { total_records }
            if usize::from(*total_records) == MANY_RECORD_COUNT
    )));
}

#[test]
fn search_finds_a_record() {
    let mut pair = connected_pair(sdp_services_from_records![RECORDS[0]], 1024);
    pair.a
        .sdp_search(pair.handle, &[well_known::SERIAL_PORT], 4)
        .unwrap();
    pair.pump();

    let events = drain(&mut pair.a);
    let records = record_events(&events);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, RECORD_HANDLE);
    assert!(
        records[0].1.is_empty(),
        "search responses carry no attributes"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { total_records: 1 }))
    );
}

#[test]
fn last_response_is_retained_for_diagnostics() {
    let mut pair = connected_pair(sdp_services_from_records![RECORDS[0]], 1024);
    pair.a
        .sdp_search_attributes(
            pair.handle,
            &[well_known::SERIAL_PORT],
            &[AttributeRange::single(0x0100)],
            64,
        )
        .unwrap();
    pair.pump();

    let events = drain(&mut pair.a);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { .. })),
        "the search did not complete: {events:?}"
    );

    let response = pair
        .a
        .sdp_last_response(pair.handle)
        .expect("the last response is retained");
    assert_eq!(
        response.first().copied(),
        Some(bt_classic_core::sdp::PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE),
        "the retained bytes are the raw response PDU"
    );
}

#[test]
fn get_attributes_returns_a_complete_record() {
    let mut pair = connected_pair(sdp_services_from_records![RECORDS[0]], 1024);
    pair.a
        .sdp_get_attributes(
            pair.handle,
            RECORD_HANDLE,
            &[AttributeRange::range(0x0000, 0xffff).unwrap()],
            256,
        )
        .unwrap();
    pair.pump();

    let events = drain(&mut pair.a);
    let records = record_events(&events);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, RECORD_HANDLE);
    let attributes = &records[0].1;
    assert_eq!(attributes[0].0, 0x0000);
    assert_eq!(attributes[0].1, ElementType::Uint);
    assert_eq!(
        u64::from_be_bytes([
            0,
            0,
            0,
            0,
            attributes[0].2[0],
            attributes[0].2[1],
            attributes[0].2[2],
            attributes[0].2[3],
        ]),
        u64::from(RECORD_HANDLE)
    );
    assert!(
        attributes.iter().any(|(id, kind, data)| *id == 0x0100
            && *kind == ElementType::Text
            && data == b"hello")
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { total_records: 1 }))
    );
}

#[test]
fn continuation_retrieves_a_large_attribute_list() {
    let mut pair = connected_pair(sdp_services_from_records![RECORDS[0]], 1024);
    pair.a
        .sdp_get_attributes(
            pair.handle,
            RECORD_HANDLE,
            &[
                AttributeRange::single(0x0001),
                AttributeRange::single(0x0100),
                AttributeRange::single(0x0101),
            ],
            20,
        )
        .unwrap();

    // The continuation is the remainder of one attribute-list sequence, so the
    // client reassembles it and delivers the record once the declared length is
    // reached (Appendix B.3).
    let mut records = Vec::new();
    let mut rounds = 0;
    loop {
        pair.pump();
        let events = drain(&mut pair.a);
        rounds += 1;
        records.extend(record_events(&events));
        if events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { .. }))
        {
            break;
        }
        assert!(
            events.iter().any(|event| matches!(event, TestEvent::More)),
            "expected a continuation: {events:?}"
        );
        assert!(rounds < 8, "continuation never completed");
        pair.a.sdp_continue(pair.handle).unwrap();
    }

    assert!(rounds > 1, "the list was not split");
    assert_eq!(records.len(), 1, "the record is delivered exactly once");
    assert_eq!(records[0].0, RECORD_HANDLE);
    let ids: Vec<u16> = records[0].1.iter().map(|(id, _, _)| *id).collect();
    assert_eq!(ids, [0x0001, 0x0100, 0x0101]);
}

#[test]
fn get_attributes_accepts_more_than_sixteen_attribute_ids() {
    let mut pair = connected_pair(sdp_services_from_records![RECORDS[0]], 1024);
    let mut ranges = [AttributeRange::single(0); 24];
    for (index, range) in ranges.iter_mut().enumerate() {
        *range = AttributeRange::single(0x0100 + index as u16);
    }

    pair.a
        .sdp_get_attributes(pair.handle, RECORD_HANDLE, &ranges, 256)
        .unwrap();
    pair.pump();

    let events = drain(&mut pair.a);
    let records = record_events(&events);
    assert_eq!(records.len(), 1);
    assert!(
        records[0].1.iter().any(|(id, kind, data)| *id == 0x0100
            && *kind == ElementType::Text
            && data == b"hello")
    );
    assert!(
        records[0].1.iter().any(|(id, kind, data)| *id == 0x0101
            && *kind == ElementType::Text
            && data == b"world")
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { total_records: 1 }))
    );
}

#[test]
fn get_attributes_reassembles_an_oversized_value() {
    let mut pair = connected_pair(sdp_services_from_records![OVERSIZED_RECORD], 1024);
    pair.a
        .sdp_get_attributes(
            pair.handle,
            OVERSIZED_RECORD.handle,
            &[AttributeRange::single(0x0100)],
            7,
        )
        .unwrap();

    let mut records = Vec::new();
    let mut rounds = 0;
    loop {
        pair.pump();
        let events = drain(&mut pair.a);
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, TestEvent::SdpError(_))),
            "oversized value failed: {events:?}"
        );
        records.extend(record_events(&events));
        if events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { .. }))
        {
            break;
        }
        assert!(
            events.iter().any(|event| matches!(event, TestEvent::More)),
            "expected a continuation: {events:?}"
        );
        rounds += 1;
        assert!(rounds < 8, "continuation never completed");
        pair.a.sdp_continue(pair.handle).unwrap();
    }

    assert!(rounds > 1, "the value was not split");
    assert_eq!(records.len(), 1, "the record is delivered exactly once");
    assert_eq!(records[0].0, OVERSIZED_RECORD.handle);
    assert!(
        records[0].1.iter().any(|(id, kind, data)| *id == 0x0100
            && *kind == ElementType::Text
            && data == OVERSIZED_NAME),
        "reassembled ServiceName mismatch: {:?}",
        records[0].1
    );
}

#[test]
fn search_attributes_reassembles_an_oversized_value() {
    let mut pair = connected_pair(sdp_services_from_records![OVERSIZED_RECORD], 1024);
    pair.a
        .sdp_search_attributes(
            pair.handle,
            &[well_known::SERIAL_PORT],
            &[
                AttributeRange::single(0x0000),
                AttributeRange::single(0x0100),
            ],
            7,
        )
        .unwrap();

    let mut records = Vec::new();
    let mut rounds = 0;
    loop {
        pair.pump();
        let events = drain(&mut pair.a);
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, TestEvent::SdpError(_))),
            "oversized value failed: {events:?}"
        );
        records.extend(record_events(&events));
        if events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { .. }))
        {
            break;
        }
        assert!(
            events.iter().any(|event| matches!(event, TestEvent::More)),
            "expected a continuation: {events:?}"
        );
        rounds += 1;
        assert!(rounds < 8, "continuation never completed");
        pair.a.sdp_continue(pair.handle).unwrap();
    }

    assert!(rounds > 1, "the value was not split");
    assert_eq!(records.len(), 1, "the record is delivered exactly once");
    assert_eq!(records[0].0, OVERSIZED_RECORD.handle);
    assert!(
        records[0].1.iter().any(|(id, kind, data)| *id == 0x0100
            && *kind == ElementType::Text
            && data == OVERSIZED_NAME),
        "reassembled ServiceName mismatch: {:?}",
        records[0].1
    );
}

#[test]
fn search_attributes_split_attribute_list_is_delivered_once() {
    let mut pair = connected_pair(sdp_services_from_records![BULK_RECORD], 1024);
    pair.a
        .sdp_search_attributes(
            pair.handle,
            &[well_known::SERIAL_PORT],
            &[
                AttributeRange::single(0x0000),
                AttributeRange::single(0x0001),
                AttributeRange::single(0x0100),
                AttributeRange::single(0x0101),
                AttributeRange::single(0x0102),
            ],
            40,
        )
        .unwrap();

    let mut records = Vec::new();
    let mut rounds = 0;
    loop {
        pair.pump();
        let events = drain(&mut pair.a);
        rounds += 1;
        records.extend(record_events(&events));
        if events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { .. }))
        {
            break;
        }
        assert!(
            events.iter().any(|event| matches!(event, TestEvent::More)),
            "split response should ask for a continuation: {events:?}"
        );
        assert!(rounds < 8, "continuation never completed");
        pair.a.sdp_continue(pair.handle).unwrap();
    }

    assert!(rounds > 1, "the response was not split");
    assert_eq!(records.len(), 1, "the record is delivered exactly once");
    assert_eq!(records[0].0, BULK_RECORD.handle);
    let ids: Vec<u16> = records[0].1.iter().map(|(id, _, _)| *id).collect();
    assert_eq!(ids, [0x0000, 0x0001, 0x0100, 0x0101, 0x0102]);
    for (_, kind, data) in &records[0].1 {
        if *kind == ElementType::Text {
            assert_eq!(data, BULK_TEXT);
        }
    }
}

#[test]
fn search_matches_a_uuid_in_the_protocol_descriptor_list() {
    // AVCTP peers search for the AVCTP protocol UUID, not the service class
    // UUID. A record matches when the UUID appears anywhere in the record.
    let mut pair = connected_pair(sdp_services_from_records![AVCTP_RECORDS[0]], 1024);
    pair.a
        .sdp_search(pair.handle, &[well_known::AVCTP], 4)
        .unwrap();
    pair.pump();

    let events = drain(&mut pair.a);
    let records = record_events(&events);
    assert_eq!(records.len(), 1, "AVCTP protocol UUID did not match");
    assert_eq!(records[0].0, 0x0004_0001);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { total_records: 1 }))
    );
}

#[test]
fn search_attributes_continues_across_records() {
    let mut pair = connected_pair(
        sdp_services_from_records![RECORDS_TWO[0], RECORDS_TWO[1]],
        1024,
    );
    pair.a
        .sdp_search_attributes(
            pair.handle,
            &[well_known::SERIAL_PORT],
            &[
                AttributeRange::single(0x0000),
                AttributeRange::single(0x0001),
                AttributeRange::single(0x0100),
            ],
            34,
        )
        .unwrap();

    // Both matching records do not fit one response. The whole-record path
    // declares the complete assembled length and appends the rest without a
    // repeated header, so the client reassembles before delivering records.
    let mut records = Vec::new();
    let mut rounds = 0;
    loop {
        pair.pump();
        let events = drain(&mut pair.a);
        rounds += 1;
        records.extend(record_events(&events));
        if events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { .. }))
        {
            break;
        }
        assert!(
            events.iter().any(|event| matches!(event, TestEvent::More)),
            "expected a continuation: {events:?}"
        );
        assert!(rounds < 8, "continuation never completed");
        pair.a.sdp_continue(pair.handle).unwrap();
    }

    assert!(rounds > 1, "the response was not split");
    assert_eq!(records.len(), 2, "both records are delivered once");
    assert_ne!(records[0].0, records[1].0);
    assert_eq!(records[0].0, 0x0006_0001);
    assert_eq!(records[1].0, 0x0006_0002);
}

#[test]
fn search_attributes_delivers_more_than_l2cap_mtu_of_attributes() {
    // The complete reassembled attribute list exceeds the 672-octet L2CAP
    // MTU; the client must still consume every record from its own server.
    let mut pair = connected_pair(MANY_SERVICE_SET, 1024);
    pair.a
        .sdp_search_attributes(
            pair.handle,
            &[well_known::SERIAL_PORT],
            &[AttributeRange::range(0, 0xffff).unwrap()],
            672,
        )
        .unwrap();

    let mut records = Vec::new();
    let mut rounds = 0;
    loop {
        pair.pump();
        let events = drain(&mut pair.a);
        rounds += 1;
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, TestEvent::SdpError(_))),
            "oversized response failed: {events:?}"
        );
        records.extend(record_events(&events));
        if events
            .iter()
            .any(|event| matches!(event, TestEvent::Complete { .. }))
        {
            break;
        }
        assert!(
            events.iter().any(|event| matches!(event, TestEvent::More)),
            "expected a continuation: {events:?}"
        );
        assert!(rounds < 8, "continuation never completed");
        pair.a.sdp_continue(pair.handle).unwrap();
    }

    assert!(rounds > 1, "the response was not split");
    assert_eq!(records.len(), MANY_RECORD_COUNT);
}

#[test]
fn request_timeout_is_reported() {
    let mut pair = connected_pair(sdp_services_from_records![RECORDS[0]], 1024);
    pair.a
        .sdp_search(pair.handle, &[well_known::SERIAL_PORT], 4)
        .unwrap();
    let deadline = pair.a.next_deadline().expect("SDP request deadline");
    pair.a
        .handle_timeout(deadline.wrapping_add(bt_core::Duration::from_micros(1)));
    let events = drain(&mut pair.a);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::SdpError(SdpError::Timeout)))
    );
}

#[test]
fn malformed_request_gets_an_error_response() {
    let mut pair = connected_pair(sdp_services_from_records![RECORDS[0]], 1024);
    // Service Search Request with an empty parameter length.
    pair.a
        .sdp_send_raw_pdu(pair.handle, &[0x02, 0x00, 0x2a, 0x00, 0x00])
        .unwrap();
    pair.pump();

    let events = drain(&mut pair.a);
    let raw = events
        .iter()
        .find_map(|event| match event {
            TestEvent::Raw(data) => Some(data.clone()),
            _ => None,
        })
        .expect("raw response");
    assert_eq!(raw[0], 0x01, "error response PDU");
    assert_eq!(&raw[1..3], &[0x00, 0x2a], "transaction id");
    assert_eq!(&raw[5..7], &[0x00, 0x04], "invalid PDU size");
}

#[test]
fn missing_record_reports_invalid_handle() {
    let mut pair = connected_pair(sdp_services_from_records![RECORDS[0]], 1024);
    pair.a
        .sdp_get_attributes(
            pair.handle,
            0xdead_beef,
            &[AttributeRange::single(0x0000)],
            64,
        )
        .unwrap();
    pair.pump();

    let events = drain(&mut pair.a);
    assert!(events.iter().any(|event| matches!(
        event,
        TestEvent::SdpError(SdpError::InvalidServiceRecordHandle)
    )));
}

#[test]
fn sdp_transaction_events_carry_the_owner_and_reject_foreign_access() {
    let first = OwnerId::new(1);
    let second = OwnerId::new(2);
    let mut pair = authored_pair();

    pair.a
        .sdp_connect_for(pair.now, pair.handle, first)
        .unwrap();
    assert_eq!(pair.a.sdp_owner(pair.handle), Some(first));
    pair.pump();

    let mut channel_opened = false;
    drain_routed(&mut pair.a, |owner, event| {
        if let Event::L2capChannelOpened { psm, .. } = event
            && psm == SDP_PSM
        {
            assert_eq!(owner, Some(first));
            channel_opened = true;
        }
    });
    assert!(channel_opened, "the SDP channel did not open");

    let pattern = [well_known::SERIAL_PORT];
    let attributes = [AttributeRange::single(0x0000)];
    assert_eq!(
        pair.a
            .sdp_search_attributes_for(pair.handle, &pattern, &attributes, 1024, second),
        Err(Error::NotOwner)
    );
    assert_eq!(
        pair.a.sdp_disconnect_for(pair.handle, second),
        Err(Error::NotOwner)
    );
    assert_eq!(pair.a.sdp_owner(pair.handle), Some(first));

    pair.a
        .sdp_search_attributes_for(pair.handle, &pattern, &attributes, 1024, first)
        .unwrap();
    pair.pump();
    let mut records = 0;
    let mut complete = false;
    drain_routed(&mut pair.a, |owner, event| {
        if event.sdp().is_some() {
            assert_eq!(owner, Some(first));
        }
        match event {
            Event::SdpServiceRecord { .. } => records += 1,
            Event::SdpComplete { .. } => complete = true,
            _ => {}
        }
    });
    assert!(records > 0);
    assert!(complete);

    pair.a.sdp_disconnect_for(pair.handle, first).unwrap();
    for _ in 0..8 {
        pair.pump();
        drain_routed(&mut pair.a, |owner, event| {
            if let Event::L2capChannelClosed { psm, .. } = event
                && psm == SDP_PSM
            {
                assert_eq!(owner, Some(first));
            }
        });
        if pair.a.sdp_owner(pair.handle).is_none() {
            break;
        }
    }
    assert_eq!(pair.a.sdp_owner(pair.handle), None);

    pair.a
        .sdp_connect_for(pair.now, pair.handle, second)
        .unwrap();
    assert_eq!(pair.a.sdp_owner(pair.handle), Some(second));
    pair.pump();
    let mut channel_opened = false;
    drain_routed(&mut pair.a, |owner, event| {
        if let Event::L2capChannelOpened { psm, .. } = event
            && psm == SDP_PSM
        {
            assert_eq!(owner, Some(second));
            channel_opened = true;
        }
    });
    assert!(channel_opened, "the second SDP channel did not open");
}

#[test]
fn concurrent_profiles_keep_their_sdp_transactions_separate() {
    let first = OwnerId::new(1);
    let second = OwnerId::new(2);
    let pattern = [well_known::SERIAL_PORT];
    let attributes = [AttributeRange::single(0x0000)];
    let mut pair = authored_pair();
    let mut pending = PendingActions::new();

    L2capAction::SdpConnect {
        handle: pair.handle,
    }
    .apply_for(first, &mut pair.a, pair.now, &mut pending)
    .unwrap();
    L2capAction::SdpConnect {
        handle: pair.handle,
    }
    .apply_for(second, &mut pair.a, pair.now, &mut pending)
    .unwrap();
    assert_eq!(pair.a.sdp_owner(pair.handle), Some(first));
    assert!(!pending.is_empty());

    pair.pump();
    let mut opened_first = false;
    drain_routed(&mut pair.a, |owner, event| {
        if let Event::L2capChannelOpened { psm, .. } = event
            && psm == SDP_PSM
        {
            assert_eq!(owner, Some(first));
            opened_first = true;
        }
    });
    assert!(opened_first);

    // The first profile discovers while the second is still queued.
    L2capAction::SdpSearch {
        handle: pair.handle,
        pattern: &pattern,
        attributes: &attributes,
        max_bytes: 1024,
    }
    .apply_for(first, &mut pair.a, pair.now, &mut pending)
    .unwrap();
    pair.pump();
    let mut first_sdp_events = 0;
    let mut first_complete = false;
    drain_routed(&mut pair.a, |owner, event| {
        if event.sdp().is_some() {
            assert_eq!(owner, Some(first));
            first_sdp_events += 1;
        }
        if matches!(event, Event::SdpComplete { .. }) {
            first_complete = true;
        }
    });
    assert!(first_sdp_events > 0);
    assert!(first_complete);
    assert_eq!(pair.a.sdp_owner(pair.handle), Some(first));

    L2capAction::SdpDisconnect {
        handle: pair.handle,
    }
    .apply_for(first, &mut pair.a, pair.now, &mut pending)
    .unwrap();
    for _ in 0..8 {
        pair.pump();
        drain_routed(&mut pair.a, |_, _| {});
        if pair.a.sdp_owner(pair.handle).is_none() {
            break;
        }
    }
    assert_eq!(pair.a.sdp_owner(pair.handle), None);

    // The deferred connect from the second profile now runs under its owner.
    pending.retry(&mut pair.a, pair.now).unwrap();
    assert_eq!(pair.a.sdp_owner(pair.handle), Some(second));
    pair.pump();
    let mut opened_second = false;
    drain_routed(&mut pair.a, |owner, event| {
        if let Event::L2capChannelOpened { psm, .. } = event
            && psm == SDP_PSM
        {
            assert_eq!(owner, Some(second));
            opened_second = true;
        }
    });
    assert!(opened_second);

    L2capAction::SdpSearch {
        handle: pair.handle,
        pattern: &pattern,
        attributes: &attributes,
        max_bytes: 1024,
    }
    .apply_for(second, &mut pair.a, pair.now, &mut pending)
    .unwrap();
    pair.pump();
    let mut second_sdp_events = 0;
    let mut second_complete = false;
    drain_routed(&mut pair.a, |owner, event| {
        if event.sdp().is_some() {
            assert_eq!(owner, Some(second));
            second_sdp_events += 1;
        }
        if matches!(event, Event::SdpComplete { .. }) {
            second_complete = true;
        }
    });
    assert!(second_sdp_events > 0);
    assert!(second_complete);
    assert_eq!(pair.a.sdp_owner(pair.handle), Some(second));
}

#[test]
fn invalid_server_configuration_is_reported() {
    static DUPLICATE_A: ServiceRecord = ServiceRecord {
        handle: 0x000b_0001,
        attributes: ATTRIBUTES,
    };
    static DUPLICATE_B: ServiceRecord = ServiceRecord {
        handle: 0x000b_0001,
        attributes: ATTRIBUTES,
    };
    static DUPLICATE: ServiceSet = sdp_services_from_records![DUPLICATE_A, DUPLICATE_B];
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut config = HostConfig::default();
    config.sdp.services = DUPLICATE;
    let mut stack = DefaultHost::new(config);
    let events = drain(&mut stack);
    assert!(events.iter().any(|event| matches!(
        event,
        TestEvent::ConfigError(SdpError::InvalidServiceRecordHandle)
    )));
    assert_eq!(
        stack.sdp_config_error(),
        Some(SdpError::InvalidServiceRecordHandle)
    );
    stack.init(now);
    controller.run_until_ready(&mut stack, now).unwrap();
}

/// A peer may negotiate or lower the SDP channel's Basic-mode MTU to 48 octets.
/// A valid typed SDP request larger than that closes the SDP channel cleanly
/// instead of returning `InvalidParameter` out of `PendingActions` / `service`,
/// while raw diagnostic sends keep reporting `InvalidParameter`.
#[test]
fn an_sdp_request_above_the_peers_mtu_closes_the_sdp_channel() {
    use bt_classic_core::ChannelState;
    use bt_core::{PbFlag, Uuid};
    use support::stack::{l2cap_pdu, poll_pdu, signal_command};

    const OWNER: OwnerId = OwnerId::new(5);
    let mut server = HostConfig::default();
    server.sdp.services = sdp_services_from_records![BULK_RECORD];
    let mut pair = Pair::with_configs(672, HostConfig::default(), server);
    let (now, handle) = (pair.now, pair.handle);

    let lower_open_sdp_mtu = |pair: &mut Pair, sdp_cid: bt_classic_core::ChannelId, id: u8| {
        let mut req = Vec::new();
        req.extend_from_slice(&sdp_cid.raw().to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.extend_from_slice(&[0x01, 0x02]); // MTU option
        req.extend_from_slice(&48u16.to_le_bytes());
        let pdu = l2cap_pdu(0x0001, &signal_command(0x04, id, &req));
        pair.a
            .handle_acl_data(now, handle, PbFlag::Complete, &pdu)
            .unwrap();
        let response = poll_pdu(&mut pair.a, &pair.ca, now);
        assert_eq!(response[4], 0x05, "expected a Configure Response");
        let reverse = poll_pdu(&mut pair.a, &pair.ca, now);
        assert_eq!(reverse[4], 0x04, "expected a Configure Request");
        let mut acceptance = Vec::new();
        acceptance.extend_from_slice(&sdp_cid.raw().to_le_bytes());
        acceptance.extend_from_slice(&[0; 4]);
        let accept_pdu = l2cap_pdu(0x0001, &signal_command(0x05, reverse[5], &acceptance));
        pair.a
            .handle_acl_data(now, handle, PbFlag::Complete, &accept_pdu)
            .unwrap();
        let info = pair.a.l2cap_channel(sdp_cid).expect("SDP channel");
        assert_eq!(
            (info.state, info.remote_mtu),
            (ChannelState::Open, Some(48))
        );
        drain(&mut pair.a);
    };

    let open_sdp_channel = |pair: &mut Pair| {
        pair.a.sdp_connect_for(now, handle, OWNER).unwrap();
        pair.pump();
        drain(&mut pair.a);
        drain(&mut pair.b);
        pair.a
            .l2cap_channels()
            .find(|channel| channel.psm == SDP_PSM)
            .expect("open SDP channel")
            .local_cid
    };

    // 1. Typed search request larger than 48 octets closes the SDP channel.
    let sdp_cid = open_sdp_channel(&mut pair);
    lower_open_sdp_mtu(&mut pair, sdp_cid, 51);
    let pattern = [Uuid::Uuid128([0x11; 16])];
    let attributes = [
        AttributeRange::single(0x0000),
        AttributeRange::single(0x0001),
        AttributeRange::single(0x0004),
        AttributeRange::single(0x0005),
        AttributeRange::single(0x0009),
        AttributeRange::single(0x0100),
        AttributeRange::single(0x0200),
        AttributeRange::single(0x0315),
        AttributeRange::single(0x0316),
        AttributeRange::single(0x0317),
    ];
    let mut pending = PendingActions::default();
    L2capAction::SdpSearch {
        handle,
        pattern: &pattern,
        attributes: &attributes,
        max_bytes: 512,
    }
    .apply_for(OWNER, &mut pair.a, now, &mut pending)
    .unwrap();
    assert_eq!(
        pair.a.l2cap_channel(sdp_cid).map(|info| info.state),
        Some(ChannelState::WaitDisconnect)
    );
    pair.pump();
    let mut closed_for_owner = false;
    drain_routed(&mut pair.a, |owner, event| {
        if matches!(event, Event::L2capChannelClosed { psm, .. } if psm == SDP_PSM) {
            assert_eq!(owner, Some(OWNER));
            closed_for_owner = true;
        }
    });
    assert!(closed_for_owner, "owner must see SDP channel close");
    assert_eq!(pair.a.sdp_owner(handle), None);

    // 2. Typed continuation whose request exceeds a lowered 48-octet MTU also
    // closes the SDP channel cleanly.
    let sdp_cid = open_sdp_channel(&mut pair);
    let cont_pattern = [well_known::SERIAL_PORT];
    let cont_attributes = [
        AttributeRange::single(0x0000),
        AttributeRange::single(0x0001),
        AttributeRange::single(0x0004),
        AttributeRange::single(0x0005),
        AttributeRange::single(0x0009),
        AttributeRange::single(0x0100),
        AttributeRange::single(0x0101),
        AttributeRange::single(0x0102),
        AttributeRange::single(0x0200),
        AttributeRange::single(0x0201),
        AttributeRange::single(0x0300),
        AttributeRange::single(0x0301),
        AttributeRange::single(0x0302),
        AttributeRange::single(0x0303),
    ];
    L2capAction::SdpSearch {
        handle,
        pattern: &cont_pattern,
        attributes: &cont_attributes,
        max_bytes: 34,
    }
    .apply_for(OWNER, &mut pair.a, now, &mut pending)
    .unwrap();
    pair.pump();
    let events = drain(&mut pair.a);
    assert!(
        events.iter().any(|event| matches!(event, TestEvent::More)),
        "expected a continuation before shrinking MTU: {events:?}"
    );
    lower_open_sdp_mtu(&mut pair, sdp_cid, 52);
    L2capAction::SdpContinue { handle }
        .apply_for(OWNER, &mut pair.a, now, &mut pending)
        .unwrap();
    assert_eq!(
        pair.a.l2cap_channel(sdp_cid).map(|info| info.state),
        Some(ChannelState::WaitDisconnect)
    );
    pair.pump();
    let mut cont_closed = false;
    drain_routed(&mut pair.a, |owner, event| {
        if matches!(event, Event::L2capChannelClosed { psm, .. } if psm == SDP_PSM) {
            assert_eq!(owner, Some(OWNER));
            cont_closed = true;
        }
    });
    assert!(
        cont_closed,
        "owner must see SDP channel close on oversized continuation"
    );
    assert_eq!(pair.a.sdp_owner(handle), None);

    // 3. Invalid caller arguments still return `InvalidParameter` without
    // closing the SDP channel.
    let sdp_cid = open_sdp_channel(&mut pair);
    lower_open_sdp_mtu(&mut pair, sdp_cid, 53);
    assert_eq!(
        pair.a
            .sdp_search_attributes_for(handle, &[], &attributes, 512, OWNER),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        pair.a
            .sdp_search_attributes_for(handle, &pattern, &attributes, 0, OWNER),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        pair.a.l2cap_channel(sdp_cid).map(|info| info.state),
        Some(ChannelState::Open)
    );

    // 4. Raw diagnostic PDU sends still report `InvalidParameter` and leave
    // the channel open.
    assert_eq!(
        pair.a.sdp_send_raw_pdu_for(handle, &[0x02; 60], OWNER),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        pair.a.l2cap_channel(sdp_cid).map(|info| info.state),
        Some(ChannelState::Open)
    );

    // 5. When the link's signaling TX queue is transiently full (17 queued
    // signaling responses, no pending request), an oversized typed SDP request
    // returns `WouldBlock` so `PendingActions` retries and closes the channel
    // once ACL polling frees a slot instead of wedging the SDP client.
    let oversize_echo = l2cap_pdu(0x0001, &signal_command(0x08, 1, &[0u8; 64]));
    for id in 0..17u8 {
        let mut pdu = oversize_echo.clone();
        pdu[5] = id.wrapping_add(1);
        pair.a
            .handle_acl_data(now, handle, PbFlag::Complete, &pdu)
            .unwrap();
    }
    L2capAction::SdpSearch {
        handle,
        pattern: &pattern,
        attributes: &attributes,
        max_bytes: 512,
    }
    .apply_for(OWNER, &mut pair.a, now, &mut pending)
    .unwrap();
    assert!(
        !pending.is_empty(),
        "oversized SDP request must queue for retry while signal_tx is full"
    );
    assert_eq!(
        pair.a.l2cap_channel(sdp_cid).map(|info| info.state),
        Some(ChannelState::Open)
    );
    // Drain one queued Command Reject so L2CAP signaling has room for Disconnect.
    let reject = poll_pdu(&mut pair.a, &pair.ca, now);
    assert_eq!(reject[4], 0x01, "expected Command Reject from full queue");
    pending.retry(&mut pair.a, now).unwrap();
    assert!(pending.is_empty());
    assert_eq!(
        pair.a.l2cap_channel(sdp_cid).map(|info| info.state),
        Some(ChannelState::WaitDisconnect)
    );
    pair.pump();
    let mut full_closed = false;
    drain_routed(&mut pair.a, |owner, event| {
        if matches!(event, Event::L2capChannelClosed { psm, .. } if psm == SDP_PSM) {
            assert_eq!(owner, Some(OWNER));
            full_closed = true;
        }
    });
    assert!(
        full_closed,
        "owner must see SDP channel close after signal_tx drains"
    );
    assert_eq!(pair.a.sdp_owner(handle), None);

    // 6. An oversized typed SDP request submitted while the SDP channel is
    // mid-reconfiguration to MTU 48 is deferred in `PendingActions` and closes
    // the SDP channel on retry once reconfiguration completes.
    let sdp_cid = open_sdp_channel(&mut pair);
    let mut req = Vec::new();
    req.extend_from_slice(&sdp_cid.raw().to_le_bytes());
    req.extend_from_slice(&0u16.to_le_bytes());
    req.extend_from_slice(&[0x01, 0x02]); // MTU option
    req.extend_from_slice(&48u16.to_le_bytes());
    let cfg_pdu = l2cap_pdu(0x0001, &signal_command(0x04, 54, &req));
    pair.a
        .handle_acl_data(now, handle, PbFlag::Complete, &cfg_pdu)
        .unwrap();
    let response = poll_pdu(&mut pair.a, &pair.ca, now);
    assert_eq!(response[4], 0x05);
    let reverse = poll_pdu(&mut pair.a, &pair.ca, now);
    assert_eq!(reverse[4], 0x04);
    assert_eq!(
        pair.a.l2cap_channel(sdp_cid).map(|info| info.state),
        Some(ChannelState::Config)
    );
    L2capAction::SdpSearch {
        handle,
        pattern: &pattern,
        attributes: &attributes,
        max_bytes: 512,
    }
    .apply_for(OWNER, &mut pair.a, now, &mut pending)
    .unwrap();
    assert!(!pending.is_empty());
    let mut acceptance = Vec::new();
    acceptance.extend_from_slice(&sdp_cid.raw().to_le_bytes());
    acceptance.extend_from_slice(&[0; 4]);
    let accept_pdu = l2cap_pdu(0x0001, &signal_command(0x05, reverse[5], &acceptance));
    pair.a
        .handle_acl_data(now, handle, PbFlag::Complete, &accept_pdu)
        .unwrap();
    pending.retry(&mut pair.a, now).unwrap();
    assert!(pending.is_empty());
    assert_eq!(
        pair.a.l2cap_channel(sdp_cid).map(|info| info.state),
        Some(ChannelState::WaitDisconnect)
    );
    pair.pump();
    let mut reconfig_closed = false;
    drain_routed(&mut pair.a, |owner, event| {
        if matches!(event, Event::L2capChannelClosed { psm, .. } if psm == SDP_PSM) {
            assert_eq!(owner, Some(OWNER));
            reconfig_closed = true;
        }
    });
    assert!(
        reconfig_closed,
        "owner must see SDP channel close after reconfig retry"
    );
    assert_eq!(pair.a.sdp_owner(handle), None);
}
