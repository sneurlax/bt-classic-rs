mod support;

use bt_classic_core::{
    AssociationModel, AuthenticationFailurePolicy, ChannelState, DefaultHost, EncryptionEnabled,
    Event, HostConfig, OobData, PsmPolicy, SecurityAction, SecurityLevel, SecurityManager,
    SecurityNotice, SecurityPolicy, SecurityRequestKind, SecurityRequirements, SecurityStage,
    SecurityState, StoredLinkKey,
};
use bt_core::{
    AuthenticationRequirements, BdAddr, ClassOfDevice, ConnHandle, Duration, Error, Instant,
    IoCapabilities, IoCapabilityNegativeReplyReason, LinkKey, LinkKeyType, Passkey, PbFlag,
    PinCode, Status, hci::codes::op,
};
use support::{
    fake_controller::FakeController,
    stack::{establish_link, initialized_with, l2cap_pdu, poll_pdu, signal_command},
};

const PEER: BdAddr = BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]);
const PEER_TWO: BdAddr = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
const PSM: u16 = 0x1001;
const SIGNALING_CID: u16 = 0x0001;

fn poll_one(stack: &mut DefaultHost) -> bt_classic_core::hci::Command {
    stack.poll_command().expect("expected an HCI command")
}

fn encode(command: &bt_classic_core::hci::Command) -> Vec<u8> {
    let mut packet = [0u8; 259];
    let len = command.encode(&mut packet).unwrap();
    packet[..len].to_vec()
}

fn l2cap_connection_request(identifier: u8, psm: u16, source_cid: u16) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&psm.to_le_bytes());
    payload.extend_from_slice(&source_cid.to_le_bytes());
    l2cap_pdu(SIGNALING_CID, &signal_command(0x02, identifier, &payload))
}

#[test]
fn link_key_request_before_connection_is_answered_and_notified() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);

    // The controller may request a key while a connection is still being set
    // up, before this stack has a connection table entry.
    controller.link_key_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        })
    );

    let key = LinkKey::new([0x5a; 16]);
    stack.reply_link_key(PEER, &key, None).unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::LINK_KEY_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(&packet[3..9], &PEER.octets());
    assert_eq!(&packet[9..25], key.as_bytes());

    // The request is only cleared once the controller confirms the reply; a
    // duplicate is refused while that command is in flight.
    assert_eq!(
        stack.reply_link_key(PEER, &key, None),
        Err(Error::WouldBlock)
    );
    controller.command_status(&mut stack, now, command.opcode(), Status::SUCCESS);

    // A duplicate reply is rejected deterministically once the prompt is
    // answered.
    assert_eq!(stack.reply_link_key(PEER, &key, None), Err(Error::NotFound));

    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &key,
        LinkKeyType::AuthenticatedCombination,
    );
    match stack.poll_event().unwrap() {
        Event::LinkKeyNotification {
            addr,
            key: reported,
            key_type,
            bonded,
            ..
        } => {
            assert_eq!(addr, PEER);
            assert_eq!(reported.as_bytes(), key.as_bytes());
            assert_eq!(key_type, LinkKeyType::AuthenticatedCombination);
            // The key must never appear in debug output.
            let text = std::format!(
                "{:?}",
                Event::LinkKeyNotification {
                    handle: None,
                    addr,
                    key: reported,
                    key_type,
                    bonded,
                    security: SecurityState::NONE,
                }
            );
            assert!(!text.contains("5a"), "{text}");
            assert!(text.contains("LinkKey(***)"), "{text}");
        }
        other => panic!("expected LinkKeyNotification, got {other:?}"),
    }
}

#[test]
fn link_key_request_can_be_rejected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);

    controller.link_key_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        })
    );

    stack
        .reject_pairing(PEER, IoCapabilityNegativeReplyReason::PIN_OR_KEY_MISSING)
        .unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::LINK_KEY_REQUEST_NEGATIVE_REPLY);
    assert_eq!(
        stack.reject_pairing(PEER, IoCapabilityNegativeReplyReason::PIN_OR_KEY_MISSING),
        Err(Error::WouldBlock)
    );
    controller.command_status(&mut stack, now, command.opcode(), Status::SUCCESS);
    assert_eq!(
        stack.reject_pairing(PEER, IoCapabilityNegativeReplyReason::PIN_OR_KEY_MISSING),
        Err(Error::NotFound)
    );
}

#[test]
fn rejected_security_reply_is_reported_and_can_be_retried() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);

    controller.link_key_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        })
    );

    let key = LinkKey::new([0x5a; 16]);
    stack.reply_link_key(PEER, &key, None).unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::LINK_KEY_REQUEST_REPLY);

    // The controller rejects the reply, for example because the LMP procedure
    // already timed out. The host must not consider the prompt answered.
    controller.command_status(
        &mut stack,
        now,
        command.opcode(),
        Status::COMMAND_DISALLOWED,
    );
    assert_eq!(
        stack.poll_event(),
        Some(Event::SecurityReplyFailed {
            addr: PEER,
            kind: SecurityRequestKind::LinkKey,
            status: Status::COMMAND_DISALLOWED,
            prompt_available: true,
        })
    );

    // The request was kept, so the application can retry the reply.
    stack.reply_link_key(PEER, &key, None).unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::LINK_KEY_REQUEST_REPLY);
    controller.command_status(&mut stack, now, command.opcode(), Status::SUCCESS);

    // A confirmed reply clears the prompt.
    assert_eq!(stack.reply_link_key(PEER, &key, None), Err(Error::NotFound));
}

#[test]
fn legacy_pin_and_authentication_update_security_state() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    controller.pin_code_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::PinCodeRequest { addr: PEER })
    );

    stack.reply_pin(PEER, b"1234").unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::PIN_CODE_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(&packet[3..9], &PEER.octets());
    assert_eq!(packet[9], 4);
    assert_eq!(&packet[10..14], b"1234");
    assert!(packet[14..].iter().all(|byte| *byte == 0));
    controller.command_status(&mut stack, now, command.opcode(), Status::SUCCESS);

    // An empty or over-long PIN is rejected without consuming the request.
    controller.pin_code_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::PinCodeRequest { addr: PEER })
    );
    assert_eq!(stack.reply_pin(PEER, b""), Err(Error::InvalidParameter));
    assert_eq!(
        stack.reply_pin(PEER, &[0u8; 17]),
        Err(Error::InvalidParameter)
    );
    assert!(stack.reply_pin(PEER, b"0000").is_ok());

    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::AuthenticationComplete {
            handle: Some(event_handle),
            addr: PEER,
            status: Status::SUCCESS,
            ..
        }) if event_handle == handle
    ));
    assert!(stack.security(handle).unwrap().authenticated);

    // A failed re-authentication clears the authenticated state.
    controller.authentication_complete(&mut stack, now, Status::AUTHENTICATION_FAILURE, handle);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::AuthenticationComplete {
            handle: Some(event_handle),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
            ..
        }) if event_handle == handle
    ));
    assert!(!stack.security(handle).unwrap().authenticated);
}

#[test]
fn ssp_numeric_comparison_flow_completes() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_io_capability(IoCapabilities::DisplayYesNo)
            .with_authentication_requirements(AuthenticationRequirements::from_hci(0x01)),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(2).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    controller.io_capability_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::IoCapabilityRequest { addr: PEER })
    );
    stack
        .reply_io_capability(PEER, IoCapabilities::DisplayYesNo)
        .unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::IO_CAPABILITY_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(&packet[3..9], &PEER.octets());
    assert_eq!(packet[9], IoCapabilities::DisplayYesNo.to_hci());
    assert_eq!(packet[10], 0); // OOB data present
    // MITM Protection Required - No Bonding (Core Vol 4 Part E §7.1.29).
    assert_eq!(packet[11], 0x01);
    assert_eq!(packet[11], AuthenticationRequirements::from_hci(0x01).raw());
    controller.command_complete(&mut stack, now, command.opcode(), &[Status::SUCCESS.raw()]);

    // DisplayYesNo + DisplayYesNo selects Numeric Comparison (Table 5.7).
    controller.io_capability_response(&mut stack, now, PEER, 0x01, 0x00, 0x02);

    controller.user_confirmation_request(&mut stack, now, PEER, 123456);
    assert_eq!(
        stack.poll_event(),
        Some(Event::UserConfirmationRequest {
            addr: PEER,
            numeric_value: 123456,
        })
    );
    stack.reply_user_confirmation(PEER, true).unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::USER_CONFIRMATION_REQUEST_REPLY);
    controller.command_complete(&mut stack, now, command.opcode(), &[Status::SUCCESS.raw()]);

    controller.simple_pairing_complete(&mut stack, now, Status::SUCCESS, PEER);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::SimplePairingComplete {
            handle: Some(event_handle),
            addr: PEER,
            status: Status::SUCCESS,
            ..
        }) if event_handle == handle
    ));
    // A successful Simple Pairing Complete marks the link authenticated (a
    // responder never receives Authentication Complete); the link key type
    // reported separately decides MITM protection.
    let security = stack.security(handle).unwrap();
    assert!(security.authenticated);
    assert!(!security.mitm_protected);

    let key = LinkKey::new([0x5a; 16]);
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &key,
        LinkKeyType::AuthenticatedCombination,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::LinkKeyNotification {
            addr: PEER,
            key_type: LinkKeyType::AuthenticatedCombination,
            ..
        })
    ));
    let security = stack.security(handle).unwrap();
    assert!(security.authenticated);
    assert!(security.mitm_protected);
}

#[test]
fn unauthenticated_repairing_clears_mitm_state() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(15).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let authenticated_key = LinkKey::new([0x11; 16]);
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &authenticated_key,
        LinkKeyType::AuthenticatedCombination,
    );
    let security = stack.security(handle).unwrap();
    assert!(security.authenticated);
    assert!(security.mitm_protected);

    // A later Just Works re-pairing reports an unauthenticated key and must
    // clear the previous MITM guarantee, while the successful re-pairing still
    // leaves the link authenticated.
    let unauthenticated_key = LinkKey::new([0x22; 16]);
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &unauthenticated_key,
        LinkKeyType::UnauthenticatedCombination,
    );
    let security = stack.security(handle).unwrap();
    assert!(security.authenticated);
    assert!(!security.mitm_protected);

    // A changed-combination key retains the properties of its predecessor.
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &authenticated_key,
        LinkKeyType::AuthenticatedCombination,
    );
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &unauthenticated_key,
        LinkKeyType::ChangedCombination,
    );
    let security = stack.security(handle).unwrap();
    assert!(security.authenticated);
    assert!(security.mitm_protected);
}

#[test]
fn ssp_passkey_and_oob_flows() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_oob_data(PEER, OobData::new([0x11; 16], [0x22; 16]))
            .unwrap(),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);

    controller.user_passkey_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::UserPasskeyRequest { addr: PEER })
    );
    stack
        .reply_passkey(PEER, Passkey::new(42).unwrap())
        .unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::USER_PASSKEY_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(&packet[9..13], &42u32.to_le_bytes());
    controller.command_complete(&mut stack, now, command.opcode(), &[Status::SUCCESS.raw()]);

    controller.user_passkey_notification(&mut stack, now, PEER, 987654);
    match stack.poll_event().unwrap() {
        Event::UserPasskeyNotification { addr, passkey } => {
            assert_eq!(addr, PEER);
            assert_eq!(passkey, 987654);
            let text = std::format!("{:?}", Event::UserPasskeyNotification { addr, passkey });
            assert!(!text.contains("987654"), "{text}");
            assert!(text.contains("***"), "{text}");
        }
        other => panic!("expected UserPasskeyNotification, got {other:?}"),
    }

    // OOB data is configured, so the request is answered automatically. Secure
    // Connections is accepted, so the missing P-256 pair is reported as zeros.
    controller.remote_oob_data_request(&mut stack, now, PEER);
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::REMOTE_OOB_EXTENDED_DATA_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(&packet[9..25], &[0x11; 16]);
    assert_eq!(&packet[25..41], &[0x22; 16]);
    assert_eq!(&packet[41..57], &[0; 16]);
    assert_eq!(&packet[57..73], &[0; 16]);
}

#[test]
fn oob_request_is_rejected_when_not_configured() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);

    controller.remote_oob_data_request(&mut stack, now, PEER);
    assert_eq!(
        poll_one(&mut stack).opcode(),
        op::REMOTE_OOB_DATA_REQUEST_NEGATIVE_REPLY
    );
}

#[test]
fn oob_extended_reply_carries_both_p192_and_p256_values() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_oob_extended_data(
                PEER,
                OobData::new([0x11; 16], [0x22; 16]),
                OobData::new([0x33; 16], [0x44; 16]),
            )
            .unwrap(),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    assert!(stack.secure_connections_host_support());

    controller.remote_oob_data_request(&mut stack, now, PEER);
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::REMOTE_OOB_EXTENDED_DATA_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(&packet[3..9], &PEER.octets());
    assert_eq!(&packet[9..25], &[0x11; 16]);
    assert_eq!(&packet[25..41], &[0x22; 16]);
    assert_eq!(&packet[41..57], &[0x33; 16]);
    assert_eq!(&packet[57..73], &[0x44; 16]);
}

#[test]
fn oob_extended_peer_without_p256_reports_zero_p256_on_secure_connections() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_oob_data(PEER, OobData::new([0x11; 16], [0x22; 16]))
            .unwrap(),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    assert!(stack.secure_connections_host_support());

    controller.remote_oob_data_request(&mut stack, now, PEER);
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::REMOTE_OOB_EXTENDED_DATA_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(&packet[3..9], &PEER.octets());
    assert_eq!(&packet[9..25], &[0x11; 16]);
    assert_eq!(&packet[25..41], &[0x22; 16]);
    assert_eq!(&packet[41..57], &[0; 16]);
    assert_eq!(&packet[57..73], &[0; 16]);
}

#[test]
fn oob_reply_selects_the_requested_peers_values() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_oob_data(PEER, OobData::new([0x11; 16], [0x22; 16]))
            .unwrap()
            .with_oob_extended_data(
                PEER_TWO,
                OobData::new([0x55; 16], [0x66; 16]),
                OobData::new([0x77; 16], [0x88; 16]),
            )
            .unwrap(),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);

    controller.remote_oob_data_request(&mut stack, now, PEER_TWO);
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::REMOTE_OOB_EXTENDED_DATA_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(&packet[3..9], &PEER_TWO.octets());
    assert_eq!(&packet[9..25], &[0x55; 16]);
    assert_eq!(&packet[25..41], &[0x66; 16]);
    assert_eq!(&packet[41..57], &[0x77; 16]);
    assert_eq!(&packet[57..73], &[0x88; 16]);
    controller.command_complete(&mut stack, now, command.opcode(), &[Status::SUCCESS.raw()]);

    controller.remote_oob_data_request(&mut stack, now, PEER);
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::REMOTE_OOB_EXTENDED_DATA_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(&packet[3..9], &PEER.octets());
    assert_eq!(&packet[9..25], &[0x11; 16]);
    assert_eq!(&packet[25..41], &[0x22; 16]);
    assert_eq!(&packet[41..57], &[0; 16]);
    assert_eq!(&packet[57..73], &[0; 16]);
}

#[test]
fn io_capability_can_be_answered_automatically() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_io_capability(IoCapabilities::DisplayYesNo)
            .with_auto_reply_io_capability(true),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);

    controller.io_capability_request(&mut stack, now, PEER);
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::IO_CAPABILITY_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(packet[9], IoCapabilities::DisplayYesNo.to_hci());
    // No application event is needed for an automatic reply.
    assert_eq!(stack.poll_event(), None);
}

#[test]
fn security_manager_uses_the_stack_io_capability() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_io_capability(IoCapabilities::DisplayYesNo),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(12).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());

    controller.io_capability_request(&mut stack, now, PEER);
    let event = stack.poll_event().expect("io capability event");
    security.handle_event(&event);
    security.service(now, &mut stack);

    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::IO_CAPABILITY_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(
        packet[9],
        IoCapabilities::DisplayYesNo.to_hci(),
        "the manager replies with the stack's configured capability"
    );
}

#[test]
fn security_manager_rejects_an_insufficient_link_key_and_requests_mitm() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(21).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security =
        SecurityManager::new(PinCode::new(b"1234").unwrap()).with_level(SecurityLevel::Level3);

    // The controller reports a Just Works (unauthenticated) key, which cannot
    // satisfy the Level 3 requirement.
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &LinkKey::new([0x33; 16]),
        LinkKeyType::UnauthenticatedCombination,
    );
    let event = stack.poll_event().expect("link key notification");
    security.handle_event(&event);

    controller.link_key_request(&mut stack, now, PEER);
    let event = stack.poll_event().expect("link key request");
    assert_eq!(
        event,
        Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: Some(true),
        }
    );
    security.handle_event(&event);
    security.service(now, &mut stack);

    // §7.7.23: the host answers negatively so the controller falls back to
    // pairing instead of using the weaker key.
    assert_eq!(
        poll_one(&mut stack).opcode(),
        op::LINK_KEY_REQUEST_NEGATIVE_REPLY
    );
    controller.command_status(
        &mut stack,
        now,
        op::LINK_KEY_REQUEST_NEGATIVE_REPLY,
        Status::SUCCESS,
    );

    // Pairing starts; the IO capability reply asks for MITM protection so the
    // new key can satisfy Level 3.
    controller.io_capability_request(&mut stack, now, PEER);
    let event = stack.poll_event().expect("io capability request");
    security.handle_event(&event);
    security.service(now, &mut stack);

    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::IO_CAPABILITY_REQUEST_REPLY);
    let packet = encode(&command);
    assert_ne!(
        packet[11] & AuthenticationRequirements::from_hci(0x01).raw(),
        0,
        "{packet:?}"
    );
}

#[test]
fn security_manager_returns_a_link_key_that_meets_the_level() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(22).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security =
        SecurityManager::new(PinCode::new(b"1234").unwrap()).with_level(SecurityLevel::Level3);
    let key = LinkKey::new([0x44; 16]);
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &key,
        LinkKeyType::AuthenticatedCombination,
    );
    let event = stack.poll_event().expect("link key notification");
    security.handle_event(&event);

    controller.link_key_request(&mut stack, now, PEER);
    let event = stack.poll_event().expect("link key request");
    assert_eq!(
        event,
        Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: Some(true),
        }
    );
    security.handle_event(&event);
    security.service(now, &mut stack);

    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::LINK_KEY_REQUEST_REPLY);
    let packet = encode(&command);
    assert_eq!(&packet[3..9], &PEER.octets());
    assert_eq!(&packet[9..25], key.as_bytes());
}

#[test]
fn security_manager_authorizes_pairing() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_pairing_authorization(bt_classic_core::PairingAuthorization::AppDecision),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(13).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());

    controller.io_capability_request(&mut stack, now, PEER);
    let event = stack.poll_event().expect("pairing request");
    assert_eq!(event, Event::PairingRequest { addr: PEER });
    security.handle_event(&event);

    security.accept_pairing(PEER);
    security.service(now, &mut stack);
    assert_eq!(
        stack.poll_event(),
        Some(Event::IoCapabilityRequest { addr: PEER }),
        "accepting through the manager releases the held prompt"
    );

    security.handle_event(&Event::IoCapabilityRequest { addr: PEER });
    security.service(now, &mut stack);
    assert_eq!(
        poll_one(&mut stack).opcode(),
        op::IO_CAPABILITY_REQUEST_REPLY
    );
}

#[test]
fn pairing_request_can_be_authorized_before_the_reply() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_pairing_authorization(bt_classic_core::PairingAuthorization::AppDecision),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(3).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    controller.io_capability_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::PairingRequest { addr: PEER }),
        "the prompt is held until the application decides"
    );
    assert_eq!(stack.poll_command(), None);

    stack.accept_pairing(PEER).unwrap();
    assert_eq!(
        stack.poll_event(),
        Some(Event::IoCapabilityRequest { addr: PEER }),
        "accepting releases the held prompt"
    );
    assert_eq!(stack.poll_command(), None);

    stack
        .reply_io_capability(PEER, IoCapabilities::NoInputNoOutput)
        .unwrap();
    assert_eq!(
        poll_one(&mut stack).opcode(),
        op::IO_CAPABILITY_REQUEST_REPLY
    );
}

#[test]
fn pairing_request_can_be_rejected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_pairing_authorization(bt_classic_core::PairingAuthorization::AppDecision),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(4).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    controller.io_capability_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::PairingRequest { addr: PEER })
    );

    stack
        .reject_pairing(
            PEER,
            IoCapabilityNegativeReplyReason::AUTHENTICATION_FAILURE,
        )
        .unwrap();
    assert_eq!(
        poll_one(&mut stack).opcode(),
        op::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY
    );
}

#[test]
fn authenticate_and_encrypt_commands_update_state() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(3).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    stack.authenticate(now, handle).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);
    assert_eq!(stack.authenticate(now, handle), Err(Error::WouldBlock));
    controller.command_status(
        &mut stack,
        now,
        op::AUTHENTICATION_REQUESTED,
        Status::SUCCESS,
    );
    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::AuthenticationComplete {
            handle: Some(event_handle),
            addr: PEER,
            status: Status::SUCCESS,
            ..
        }) if event_handle == handle
    ));
    assert!(stack.security(handle).unwrap().authenticated);

    stack.encrypt(now, handle, true).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);
    assert_eq!(stack.encrypt(now, handle, false), Err(Error::WouldBlock));
    controller.command_status(
        &mut stack,
        now,
        op::SET_CONNECTION_ENCRYPTION,
        Status::SUCCESS,
    );

    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            handle: event_handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            ..
        }) if event_handle == handle
    ));
    let security = stack.security(handle).unwrap();
    assert!(security.encrypted());
    assert_eq!(security.key_size, 16);

    controller.encryption_change(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::Off,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            handle: event_handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::Off,
            key_size: None,
            ..
        }) if event_handle == handle
    ));
    assert!(!stack.security(handle).unwrap().encrypted());

    // A disabled link can be encrypted again without re-authenticating.
    stack.encrypt(now, handle, true).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);
    controller.command_status(
        &mut stack,
        now,
        op::SET_CONNECTION_ENCRYPTION,
        Status::SUCCESS,
    );
    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            handle: event_handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            ..
        }) if event_handle == handle
    ));
    let security = stack.security(handle).unwrap();
    assert!(security.encrypted());
    assert_eq!(security.key_size, 16);
}

#[test]
fn v1_encryption_change_queries_and_applies_key_size() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(15).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    // A v1 event reports the cipher but no key size, so the stack keeps the
    // size unknown and asks the controller for it.
    controller.encryption_change(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnE0,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            handle: event_handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnE0,
            key_size: None,
            ..
        }) if event_handle == handle
    ));
    assert_eq!(stack.security(handle).unwrap().key_size, 0);

    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::READ_ENCRYPTION_KEY_SIZE);
    let packet = encode(&command);
    assert_eq!(&packet[3..5], &handle.raw().to_le_bytes());

    // The query occupies the single in-flight slot; another request waits.
    assert_eq!(stack.poll_command(), None);
    assert_eq!(
        stack.read_encryption_key_size(now, handle),
        Err(Error::WouldBlock)
    );

    controller.read_encryption_key_size_complete(&mut stack, now, Status::SUCCESS, handle, 7);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            handle: event_handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnE0,
            key_size: Some(7),
            ..
        }) if event_handle == handle
    ));
    let security = stack.security(handle).unwrap();
    assert!(security.encrypted());
    assert_eq!(security.encryption, EncryptionEnabled::OnE0);
    assert_eq!(security.key_size, 7);
}

#[test]
fn failed_key_size_query_keeps_the_size_unknown() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(16).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    controller.encryption_change(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged { key_size: None, .. })
    ));
    assert_eq!(poll_one(&mut stack).opcode(), op::READ_ENCRYPTION_KEY_SIZE);

    // The controller may omit the handle and key size on failure.
    controller.command_complete(
        &mut stack,
        now,
        op::READ_ENCRYPTION_KEY_SIZE,
        &[Status::INSUFFICIENT_SECURITY.raw()],
    );
    // The failed query is reported as an `EncryptionChanged` failure with the
    // key size still unknown, so a security manager can fail closed.
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            handle: event_handle,
            status: Status::INSUFFICIENT_SECURITY,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: None,
            ..
        }) if event_handle == handle
    ));
    assert_eq!(stack.security(handle).unwrap().key_size, 0);
    assert_eq!(stack.poll_command(), None, "the command slot is free again");
}

#[test]
fn encryption_key_size_can_be_queried_on_demand() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(17).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    while stack.poll_event().is_some() {}

    stack.read_encryption_key_size(now, handle).unwrap();
    assert_eq!(
        stack.read_encryption_key_size(now, handle),
        Err(Error::WouldBlock)
    );
    assert_eq!(poll_one(&mut stack).opcode(), op::READ_ENCRYPTION_KEY_SIZE);
    controller.read_encryption_key_size_complete(&mut stack, now, Status::SUCCESS, handle, 16);
    assert_eq!(
        stack.poll_event(),
        None,
        "an unchanged size is not re-emitted"
    );
    assert_eq!(stack.security(handle).unwrap().key_size, 16);

    assert_eq!(
        stack.read_encryption_key_size(now, ConnHandle::new(0x0eff).unwrap()),
        Err(Error::NotFound)
    );
}

#[test]
fn encryption_change_v1_reports_cipher_without_key_size() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(12).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    // A v1 Encryption Change never carries a key size, yet its parameter table
    // still distinguishes E0 from AES-CCM. The event must preserve that
    // distinction and the state must not invent a 16-octet key.
    for cipher in [
        EncryptionEnabled::OnE0,
        EncryptionEnabled::OnAesCcm,
        EncryptionEnabled::Unknown(0x7f),
    ] {
        controller.encryption_change(&mut stack, now, Status::SUCCESS, handle, cipher);
        assert!(matches!(
            stack.poll_event(),
            Some(Event::EncryptionChanged {
                handle: event_handle,
                encryption,
                key_size: None,
                ..
            }) if event_handle == handle && encryption == cipher
        ));
        let security = stack.security(handle).unwrap();
        assert_eq!(security.encryption, cipher);
        assert_eq!(security.encrypted(), cipher.is_enabled());
        assert_eq!(security.key_size, 0, "v1 has no key size");
    }
}

#[test]
fn encryption_requirement_blocks_until_link_is_encrypted() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(7).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let requirements = SecurityRequirements::encrypted();
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672).with_security(requirements),
        )
        .unwrap();

    // An unencrypted inbound request is rejected and reported to the
    // application, even though the link may already be authenticated.
    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::AuthenticationComplete {
            status: Status::SUCCESS,
            ..
        })
    ));

    let request = l2cap_connection_request(1, PSM, 0x0040);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();
    assert_eq!(
        stack.poll_event(),
        Some(Event::SecurityRequired {
            handle,
            addr: PEER,
            psm: PSM,
            requirements,
        })
    );

    // Vol 3 Part C §5.2.2.2: the responder sends Pending and keeps the request
    // alive while the link does not satisfy the policy.
    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[12..14], &0x0001u16.to_le_bytes()); // Pending
    let pending = stack.l2cap_channels().next().expect("request retained");
    assert_eq!(pending.state, ChannelState::WaitConnect);
    assert_eq!(pending.psm, PSM);

    // Outbound channels are refused with the same event.
    assert_eq!(
        stack.l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap()),
        Err(Error::InsufficientSecurity)
    );
    assert_eq!(
        stack.poll_event(),
        Some(Event::SecurityRequired {
            handle,
            addr: PEER,
            psm: PSM,
            requirements,
        })
    );

    // Encryption alone satisfies the requirement. The retained request is
    // accepted and the channel proceeds to configuration.
    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            handle: event_handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            ..
        }) if event_handle == handle
    ));
    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[4..6], &[0x03, 1]); // Connection Response, identifier 1
    assert_eq!(&response[12..14], &0x0000u16.to_le_bytes()); // Success
    let channel = stack.l2cap_channels().next().expect("channel retained");
    assert_eq!(channel.state, ChannelState::Config);
    assert_eq!(channel.psm, PSM);
}

#[test]
fn encryption_failure_is_reported_and_can_be_retried() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(8).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    stack.encrypt(now, handle, true).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);
    controller.command_status(
        &mut stack,
        now,
        op::SET_CONNECTION_ENCRYPTION,
        Status::SUCCESS,
    );
    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::AUTHENTICATION_FAILURE,
        handle,
        EncryptionEnabled::Off,
        0,
    );

    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            handle: event_handle,
            status: Status::AUTHENTICATION_FAILURE,
            encryption: EncryptionEnabled::Off,
            key_size: None,
            ..
        }) if event_handle == handle
    ));
    assert!(!stack.security(handle).unwrap().encrypted());

    // The failed procedure is complete, so the application may retry.
    stack.encrypt(now, handle, true).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);
}

#[test]
fn encryption_timeout_clears_the_procedure() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security_timeout: Duration::from_millis(1_000),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(9).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    stack.encrypt(now, handle, true).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);
    controller.command_status(
        &mut stack,
        now,
        op::SET_CONNECTION_ENCRYPTION,
        Status::SUCCESS,
    );

    let expired = now.wrapping_add(Duration::from_millis(1_001));
    stack.handle_timeout(expired);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            handle: event_handle,
            status: Status::HOST_TIMEOUT,
            encryption: EncryptionEnabled::Off,
            key_size: None,
            ..
        }) if event_handle == handle
    ));
    assert!(!stack.security(handle).unwrap().encrypted());

    // The procedure no longer blocks a retry.
    stack.encrypt(expired, handle, true).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);
}

#[test]
fn security_prompt_expires_with_the_security_timeout() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security_timeout: Duration::from_millis(1_000),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);

    controller.link_key_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        })
    );

    // The unanswered prompt is the only active deadline.
    let deadline = now.wrapping_add(Duration::from_millis(1_000));
    assert_eq!(stack.next_deadline(), Some(deadline));

    let expired = now.wrapping_add(Duration::from_millis(1_001));
    stack.handle_timeout(expired);
    assert_eq!(
        stack.poll_event(),
        Some(Event::SecurityReplyFailed {
            addr: PEER,
            kind: SecurityRequestKind::LinkKey,
            status: Status::HOST_TIMEOUT,
            prompt_available: false,
        })
    );
    assert_eq!(stack.next_deadline(), None);

    // The stale prompt is gone, so answering it reports a missing prompt.
    let key = LinkKey::new([0x5a; 16]);
    assert_eq!(stack.reply_link_key(PEER, &key, None), Err(Error::NotFound));

    // A fresh prompt for the same peer is accepted and answered.
    controller.user_passkey_request(&mut stack, expired, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::UserPasskeyRequest { addr: PEER })
    );
    stack
        .reply_passkey(PEER, Passkey::new(42).unwrap())
        .unwrap();
    assert_eq!(
        poll_one(&mut stack).opcode(),
        op::USER_PASSKEY_REQUEST_REPLY
    );
}

#[test]
fn simple_pairing_complete_clears_a_pending_security_prompt() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);

    controller.link_key_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        })
    );

    controller.simple_pairing_complete(&mut stack, now, Status::SUCCESS, PEER);
    while stack.poll_event().is_some() {}

    let key = LinkKey::new([0x5a; 16]);
    assert_eq!(stack.reply_link_key(PEER, &key, None), Err(Error::NotFound));
}

#[test]
fn authentication_complete_clears_a_pending_security_prompt() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(7).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    controller.link_key_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: Some(true),
        })
    );

    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    while stack.poll_event().is_some() {}

    let key = LinkKey::new([0x5a; 16]);
    assert_eq!(stack.reply_link_key(PEER, &key, None), Err(Error::NotFound));
}

#[test]
fn peer_encryption_change_keeps_the_authentication_procedure() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security_timeout: Duration::from_millis(1_000),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(11).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    stack.authenticate(now, handle).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);
    controller.command_status(
        &mut stack,
        now,
        op::AUTHENTICATION_REQUESTED,
        Status::SUCCESS,
    );

    // `Encryption Change` is generated on both devices, so the peer can report
    // one while this host's `Authentication Requested` is still outstanding.
    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            handle: event_handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            ..
        }) if event_handle == handle
    ));

    // The encryption event must not cancel the authentication procedure: it
    // still owns the link's security slot.
    assert_eq!(stack.encrypt(now, handle, true), Err(Error::WouldBlock));

    // The authentication deadline is still armed, so the lost `Authentication
    // Complete` surfaces through the security timeout and frees the link.
    let expired = now.wrapping_add(Duration::from_millis(1_001));
    stack.handle_timeout(expired);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::AuthenticationComplete {
            handle: Some(event_handle),
            status: Status::HOST_TIMEOUT,
            ..
        }) if event_handle == handle
    ));
    stack.encrypt(expired, handle, true).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);
}

#[test]
fn authentication_failure_is_reported_from_the_command() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(4).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    stack.authenticate(now, handle).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);
    controller.command_status(
        &mut stack,
        now,
        op::AUTHENTICATION_REQUESTED,
        Status::AUTHENTICATION_FAILURE,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::AuthenticationComplete {
            handle: Some(event_handle),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
            ..
        }) if event_handle == handle
    ));
    assert!(!stack.security(handle).unwrap().authenticated);
}

#[test]
fn psm_security_requirement_blocks_and_reports() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(5).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);
    while stack.poll_event().is_some() {}

    let requirements = SecurityRequirements {
        authentication: true,
        ..SecurityRequirements::NONE
    };
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672).with_security(requirements),
        )
        .unwrap();

    // An unauthenticated inbound request is answered with Pending and surfaced
    // to the application while the link stays unauthenticated.
    let request = l2cap_connection_request(1, PSM, 0x0040);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();

    assert_eq!(
        stack.poll_event(),
        Some(Event::SecurityRequired {
            handle,
            addr: PEER,
            psm: PSM,
            requirements,
        })
    );

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[4..6], &[0x03, 0x01]); // Connection Response, identifier 1
    assert_eq!(&response[12..14], &0x0001u16.to_le_bytes()); // Pending
    let pending = stack.l2cap_channels().next().expect("request retained");
    assert_eq!(pending.state, ChannelState::WaitConnect);

    // Outbound channels with the same requirement are refused until the link is
    // authenticated.
    assert_eq!(
        stack.l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap()),
        Err(Error::InsufficientSecurity)
    );
    assert_eq!(
        stack.poll_event(),
        Some(Event::SecurityRequired {
            handle,
            addr: PEER,
            psm: PSM,
            requirements,
        })
    );

    // Authenticate the link; the held request is accepted and the channel
    // proceeds to configuration.
    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::AuthenticationComplete { .. })
    ));

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[4..6], &[0x03, 0x01]);
    assert_eq!(&response[12..14], &0x0000u16.to_le_bytes()); // Success
    let channel = stack.l2cap_channels().next().expect("channel retained");
    assert_eq!(channel.state, ChannelState::Config);
}

#[test]
fn inbound_security_request_is_blocked_after_authentication_failure() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(13).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);
    while stack.poll_event().is_some() {}

    let requirements = SecurityRequirements {
        authentication: true,
        ..SecurityRequirements::NONE
    };
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672).with_security(requirements),
        )
        .unwrap();

    let request = l2cap_connection_request(9, PSM, 0x0070);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();
    assert_eq!(
        stack.poll_event(),
        Some(Event::SecurityRequired {
            handle,
            addr: PEER,
            psm: PSM,
            requirements,
        })
    );

    let pending = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&pending[4..6], &[0x03, 9]); // Connection Response, identifier 9
    assert_eq!(&pending[12..14], &0x0001u16.to_le_bytes()); // Pending
    assert_eq!(stack.l2cap_channels().count(), 1);

    // A failed authentication is conclusive: the held request is refused with
    // Security Block instead of leaving the peer waiting.
    controller.authentication_complete(&mut stack, now, Status::AUTHENTICATION_FAILURE, handle);
    let mut closed = false;
    let mut failed = false;
    while let Some(event) = stack.poll_event() {
        match event {
            Event::L2capChannelClosed { reason, .. } => {
                assert_eq!(reason, Status::INSUFFICIENT_SECURITY);
                closed = true;
            }
            Event::AuthenticationComplete { status, .. } => {
                assert_eq!(status, Status::AUTHENTICATION_FAILURE);
                failed = true;
            }
            _ => {}
        }
    }
    assert!(closed, "held channel was not released");
    assert!(failed, "authentication result was not reported");

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[4..6], &[0x03, 9]);
    assert_eq!(&response[12..14], &0x0003u16.to_le_bytes()); // Security Block
    assert_eq!(stack.l2cap_channels().count(), 0);
}

#[test]
fn disconnect_clears_security_state_and_pending_requests() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(6).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    controller.link_key_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: Some(true),
        })
    );

    controller.disconnection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    assert_eq!(
        stack.poll_event(),
        Some(Event::Disconnected {
            handle,
            addr: PEER,
            reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
        })
    );
    assert_eq!(stack.security(handle), None);
    assert_eq!(
        stack.reply_link_key(PEER, &LinkKey::new([0; 16]), None),
        Err(Error::NotFound)
    );
}

#[test]
fn security_state_defaults_are_empty() {
    assert_eq!(SecurityState::default(), SecurityState::NONE);
    assert!(SecurityRequirements::NONE.is_satisfied_by(SecurityState::NONE));
}

#[test]
fn security_manager_drives_authentication_and_encryption() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(10).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    security.on_connected(handle);
    assert_eq!(security.stage(), SecurityStage::Authenticating);

    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);

    controller.command_status(
        &mut stack,
        now,
        op::AUTHENTICATION_REQUESTED,
        Status::SUCCESS,
    );
    // The controller reports the generated SSP key and its type before
    // authentication completes; the type is what proves the GAP level.
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &LinkKey::new([0x33; 16]),
        LinkKeyType::UnauthenticatedCombination,
    );
    let event = stack.poll_event().expect("link key notification");
    security.handle_event(&event);
    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    let event = stack.poll_event().expect("authentication event");
    security.handle_event(&event);
    assert_eq!(security.stage(), SecurityStage::Encrypting);

    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);

    controller.command_status(
        &mut stack,
        now,
        op::SET_CONNECTION_ENCRYPTION,
        Status::SUCCESS,
    );
    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    let event = stack.poll_event().expect("encryption event");
    security.handle_event(&event);
    assert!(security.is_ready());
    assert!(!security.failed());
}

#[test]
fn security_manager_does_not_report_ready_for_an_unencrypted_peer() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(12).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    assert_eq!(security.level(), SecurityLevel::Level2);
    security.on_connected(handle);
    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);
    controller.command_status(
        &mut stack,
        now,
        op::AUTHENTICATION_REQUESTED,
        Status::SUCCESS,
    );
    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    let event = stack.poll_event().expect("authentication event");
    security.handle_event(&event);
    while security.poll_notice().is_some() {}

    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);
    controller.command_status(
        &mut stack,
        now,
        op::SET_CONNECTION_ENCRYPTION,
        Status::SUCCESS,
    );
    // The peer accepts the link but leaves it unencrypted.
    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::Off,
        0,
    );
    let event = stack.poll_event().expect("encryption event");
    security.handle_event(&event);

    assert_eq!(security.stage(), SecurityStage::Authenticated);
    assert!(!security.is_ready());
    assert!(security.is_authenticated_unencrypted());
    assert_eq!(
        security.poll_notice(),
        Some(SecurityNotice::EncryptionChanged {
            handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::Off,
            key_size: None,
        })
    );
    assert_eq!(
        security.poll_notice(),
        Some(SecurityNotice::AuthenticatedUnencrypted {
            handle,
            ready: false,
        })
    );
}

#[test]
fn security_manager_does_not_report_ready_when_encryption_is_rejected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(13).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    security.on_connected(handle);
    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);
    controller.command_status(
        &mut stack,
        now,
        op::AUTHENTICATION_REQUESTED,
        Status::SUCCESS,
    );
    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    let event = stack.poll_event().expect("authentication event");
    security.handle_event(&event);
    while security.poll_notice().is_some() {}

    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);
    controller.command_status(
        &mut stack,
        now,
        op::SET_CONNECTION_ENCRYPTION,
        Status::COMMAND_DISALLOWED,
    );
    let event = stack.poll_event().expect("encryption event");
    security.handle_event(&event);

    assert_eq!(security.stage(), SecurityStage::Authenticated);
    assert!(!security.is_ready());
    assert!(security.is_authenticated_unencrypted());
    assert_eq!(
        security.poll_notice(),
        Some(SecurityNotice::EncryptionChanged {
            handle,
            status: Status::COMMAND_DISALLOWED,
            encryption: EncryptionEnabled::Off,
            key_size: None,
        })
    );
    assert_eq!(
        security.poll_notice(),
        Some(SecurityNotice::AuthenticatedUnencrypted {
            handle,
            ready: false,
        })
    );
}

#[test]
fn security_manager_does_not_report_ready_when_encryption_cannot_start() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(15).unwrap();

    // The link is not in the stack, so requesting encryption fails
    // synchronously instead of producing an `Encryption Change` event.
    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    security.on_connected(handle);
    security.handle_event(&Event::AuthenticationComplete {
        handle: Some(handle),
        addr: PEER,
        status: Status::SUCCESS,
        security: SecurityState::NONE,
    });
    while security.poll_notice().is_some() {}
    assert_eq!(security.stage(), SecurityStage::Encrypting);

    security.service(now, &mut stack);

    assert_eq!(security.stage(), SecurityStage::Authenticated);
    assert!(!security.is_ready());
    assert_eq!(
        security.poll_notice(),
        Some(SecurityNotice::AuthenticatedUnencrypted {
            handle,
            ready: false,
        })
    );
}

#[test]
fn security_manager_level_zero_becomes_ready_without_encryption() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(16).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security =
        SecurityManager::new(PinCode::new(b"1234").unwrap()).with_level(SecurityLevel::Level0);
    security.on_connected(handle);
    assert_eq!(security.stage(), SecurityStage::Ready);
    assert!(security.is_ready());

    // Level 0 skips authentication entirely and does not request encryption.
    security.service(now, &mut stack);
    assert_eq!(stack.poll_command(), None);
    assert_eq!(security.poll_notice(), None);
}

#[test]
fn security_manager_waits_for_authentication_before_encrypting_after_pairing() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(14).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    security.on_connected(handle);
    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);
    controller.command_status(
        &mut stack,
        now,
        op::AUTHENTICATION_REQUESTED,
        Status::SUCCESS,
    );

    // Secure Simple Pairing reports the completed pairing phase while the
    // `Authentication Requested` procedure is still outstanding. The manager
    // moves on to encryption, but the controller has not finished yet.
    controller.simple_pairing_complete(&mut stack, now, Status::SUCCESS, PEER);
    let event = stack.poll_event().expect("pairing event");
    security.handle_event(&event);
    assert_eq!(security.stage(), SecurityStage::Encrypting);

    // The generated SSP key and its type follow the pairing phase; the type
    // is what proves the GAP level at readiness.
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &LinkKey::new([0x34; 16]),
        LinkKeyType::UnauthenticatedCombination,
    );
    let event = stack.poll_event().expect("link key notification");
    security.handle_event(&event);

    // Encryption must wait for the real `Authentication Complete`. Starting it
    // now makes some controllers (the ESP32 among them) drop the command, and
    // the host never sees an encryption event, so it stays stuck forever.
    security.service(now, &mut stack);
    assert_eq!(stack.poll_command(), None);

    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    let event = stack.poll_event().expect("authentication event");
    security.handle_event(&event);

    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);

    controller.command_status(
        &mut stack,
        now,
        op::SET_CONNECTION_ENCRYPTION,
        Status::SUCCESS,
    );
    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    let event = stack.poll_event().expect("encryption event");
    security.handle_event(&event);
    assert!(security.is_ready());
}

#[test]
fn security_manager_notifies_on_authentication_failure_without_disconnecting() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(11).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    security.on_connected(handle);
    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);

    controller.command_status(
        &mut stack,
        now,
        op::AUTHENTICATION_REQUESTED,
        Status::SUCCESS,
    );
    controller.authentication_complete(&mut stack, now, Status::AUTHENTICATION_FAILURE, handle);
    let event = stack.poll_event().expect("authentication event");
    security.handle_event(&event);
    assert!(security.failed());

    // The default policy notifies the application and leaves the link up so
    // it can decide whether to retry pairing or disconnect (GAP Table 5.2).
    security.service(now, &mut stack);
    assert_eq!(stack.poll_command(), None);
}

#[test]
fn level_four_requirement_rejects_legacy_56_bit_and_accepts_p256_128_bit() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(12).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let requirements = SecurityRequirements::at_level(SecurityLevel::Level4);
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672).with_security(requirements),
        )
        .unwrap();

    // An authenticated SSP (non-P256) key over a 56-bit link only proves Level 3.
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &LinkKey::new([0x11; 16]),
        LinkKeyType::AuthenticatedCombination,
    );
    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        7,
    );
    while stack.poll_event().is_some() {}

    let security = stack.security(handle).unwrap();
    assert_eq!(
        security.key_type,
        Some(LinkKeyType::AuthenticatedCombination)
    );
    assert_eq!(security.level(), SecurityLevel::Level3);

    // Inbound auto-accept is held pending and surfaced to the application
    // because the link does not prove Level 4 yet.
    let request = l2cap_connection_request(1, PSM, 0x0040);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();
    assert_eq!(
        stack.poll_event(),
        Some(Event::SecurityRequired {
            handle,
            addr: PEER,
            psm: PSM,
            requirements,
        })
    );
    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[12..14], &0x0001u16.to_le_bytes()); // Pending
    let cid = stack
        .l2cap_channels()
        .next()
        .expect("request retained")
        .local_cid;

    // The application can deny the held request conclusively.
    stack
        .l2cap_reject(cid, bt_classic_core::ConnectionResult::SecurityBlock)
        .unwrap();
    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[12..14], &0x0003u16.to_le_bytes()); // Security Block
    assert_eq!(stack.l2cap_channels().count(), 0);
    while stack.poll_event().is_some() {}

    // The outbound API path applies the same level.
    assert_eq!(
        stack.l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap()),
        Err(Error::InsufficientSecurity)
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::SecurityRequired { .. })
    ));

    // Secure Connections authenticated P-256 key with a 128-bit encryption key.
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &LinkKey::new([0x22; 16]),
        LinkKeyType::AuthenticatedCombinationP256,
    );
    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    controller.encryption_change_v2(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    while stack.poll_event().is_some() {}

    let security = stack.security(handle).unwrap();
    assert_eq!(
        security.key_type,
        Some(LinkKeyType::AuthenticatedCombinationP256)
    );
    assert_eq!(security.level(), SecurityLevel::Level4);

    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .expect("Level 4 link must accept the channel");
    assert!(stack.l2cap_channel(cid).is_some());
}

#[test]
fn non_bondable_mode_rejects_bonding_io_capability_requests() {
    let now = Instant::from_micros(0);

    for requirements in [0x02, 0x03, 0x04, 0x05] {
        let controller = FakeController::default();
        let config = HostConfig {
            security: bt_classic_core::SecurityConfig::new().with_bondable(false),
            ..HostConfig::default()
        };
        let mut stack = initialized_with(&controller, config, now);
        let handle = ConnHandle::new(30 + u16::from(requirements)).unwrap();
        establish_link(&mut stack, &controller, now, handle, PEER);

        controller.io_capability_response(
            &mut stack,
            now,
            PEER,
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            requirements,
        );
        controller.io_capability_request(&mut stack, now, PEER);

        let command = poll_one(&mut stack);
        assert_eq!(command.opcode(), op::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY);
        let packet = encode(&command);
        assert_eq!(&packet[3..9], &PEER.octets());
        assert_eq!(packet[9], Status::PAIRING_NOT_ALLOWED.raw());
        assert_eq!(
            stack.poll_event(),
            None,
            "a declined request must not reach the application"
        );
    }
}

#[test]
fn non_bondable_mode_rejects_bonding_after_the_peer_response_arrives() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new().with_bondable(false),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(43).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    // The request reaches the application before the controller reports the
    // peer's requirements; the reply still declines the bond.
    controller.io_capability_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::IoCapabilityRequest { addr: PEER })
    );
    controller.io_capability_response(
        &mut stack,
        now,
        PEER,
        IoCapabilities::DisplayOnly.to_hci(),
        0,
        0x02,
    );

    stack
        .reply_io_capability(PEER, IoCapabilities::DisplayOnly)
        .unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY);
    assert_eq!(encode(&command)[9], Status::PAIRING_NOT_ALLOWED.raw());
}

#[test]
fn bondable_mode_still_accepts_bonding_io_capability_requests() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_bondable(true)
            .with_authentication_requirements(AuthenticationRequirements::GENERAL_BONDING),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(40).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    controller.io_capability_response(
        &mut stack,
        now,
        PEER,
        IoCapabilities::DisplayOnly.to_hci(),
        0,
        0x04,
    );
    controller.io_capability_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::IoCapabilityRequest { addr: PEER })
    );

    stack
        .reply_io_capability(PEER, IoCapabilities::DisplayOnly)
        .unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::IO_CAPABILITY_REQUEST_REPLY);
    assert_eq!(
        encode(&command)[11] & 0x06,
        0x04,
        "general bonding is preserved in bondable mode"
    );
}

#[test]
fn mitm_requirement_that_the_io_capabilities_cannot_meet_is_rejected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_io_capability(IoCapabilities::DisplayOnly)
            .with_authentication_requirements(AuthenticationRequirements::from_hci(0x01)),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(41).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    // Both sides are DisplayOnly and require MITM protection. Table 5.7 maps
    // that pair to Numeric Comparison with automatic confirmation, which yields
    // an unauthenticated key, so the requested protection cannot be achieved.
    controller.io_capability_response(
        &mut stack,
        now,
        PEER,
        IoCapabilities::DisplayOnly.to_hci(),
        0,
        0x01,
    );
    controller.io_capability_request(&mut stack, now, PEER);

    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY);
    assert_eq!(encode(&command)[9], Status::INSUFFICIENT_SECURITY.raw());
}

#[test]
fn association_model_mismatch_is_reported_for_a_weaker_key() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_io_capability(IoCapabilities::KeyboardOnly)
            .with_authentication_requirements(AuthenticationRequirements::from_hci(0x01)),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(42).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    // KeyboardOnly + DisplayOnly maps to Passkey Entry, which must produce an
    // authenticated key.
    controller.io_capability_response(
        &mut stack,
        now,
        PEER,
        IoCapabilities::DisplayOnly.to_hci(),
        0,
        0x00,
    );
    controller.io_capability_request(&mut stack, now, PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::IoCapabilityRequest { addr: PEER })
    );
    stack
        .reply_io_capability(PEER, IoCapabilities::KeyboardOnly)
        .unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::IO_CAPABILITY_REQUEST_REPLY);
    controller.command_complete(&mut stack, now, command.opcode(), &[Status::SUCCESS.raw()]);

    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &LinkKey::new([0x55; 16]),
        LinkKeyType::UnauthenticatedCombination,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::LinkKeyNotification {
            addr: PEER,
            key_type: LinkKeyType::UnauthenticatedCombination,
            ..
        })
    ));
    assert!(matches!(
        stack.poll_event(),
        Some(Event::SecurityMismatch {
            handle: Some(event_handle),
            addr: PEER,
            expected: Some(AssociationModel::PasskeyEntry),
            key_type: LinkKeyType::UnauthenticatedCombination,
        }) if event_handle == handle
    ));
    // The link is authenticated (a key was generated) but the unauthenticated
    // key type proves no MITM protection, which is what the mismatch reports.
    let security = stack.security(handle).unwrap();
    assert!(security.authenticated);
    assert!(!security.mitm_protected);

    // An authenticated key matches the model and produces no notice.
    controller.link_key_notification(
        &mut stack,
        now,
        PEER,
        &LinkKey::new([0x66; 16]),
        LinkKeyType::AuthenticatedCombination,
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::LinkKeyNotification { .. })
    ));
    assert_eq!(stack.poll_event(), None);
}

#[test]
fn security_manager_answers_two_reconnecting_peers_with_their_own_keys() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let first_handle = ConnHandle::new(31).unwrap();
    let second_handle = ConnHandle::new(32).unwrap();
    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    let first_key = LinkKey::new([0x71; 16]);
    let second_key = LinkKey::new([0x72; 16]);

    // Two peers bond in turn. The second notification must not discard the
    // first peer's key.
    for (handle, peer, key) in [
        (first_handle, PEER, first_key),
        (second_handle, PEER_TWO, second_key),
    ] {
        establish_link(&mut stack, &controller, now, handle, peer);
        controller.link_key_notification(
            &mut stack,
            now,
            peer,
            &key,
            LinkKeyType::AuthenticatedCombination,
        );
        let event = stack.poll_event().expect("link key notification");
        security.handle_event(&event);
    }
    assert_eq!(
        security.link_key(PEER),
        Some(
            StoredLinkKey::with_type(PEER, first_key, LinkKeyType::AuthenticatedCombination)
                .with_bonded(false)
        )
    );
    assert_eq!(
        security.link_key(PEER_TWO),
        Some(
            StoredLinkKey::with_type(PEER_TWO, second_key, LinkKeyType::AuthenticatedCombination)
                .with_bonded(false)
        )
    );

    // Both peers drop and later reconnect.
    for handle in [first_handle, second_handle] {
        controller.disconnection_complete(
            &mut stack,
            now,
            Status::SUCCESS,
            handle,
            Status::REMOTE_USER_TERMINATED_CONNECTION,
        );
    }
    while stack.poll_event().is_some() {}

    // Each `Link Key Request` is answered from that peer's own entry.
    for (handle, peer, key) in [
        (first_handle, PEER, first_key),
        (second_handle, PEER_TWO, second_key),
    ] {
        establish_link(&mut stack, &controller, now, handle, peer);
        controller.link_key_request(&mut stack, now, peer);
        let event = stack.poll_event().expect("link key request");
        assert_eq!(
            event,
            Event::LinkKeyRequest {
                addr: peer,
                remote_supports_ssp: Some(true),
            }
        );
        security.handle_event(&event);
        security.service(now, &mut stack);

        let command = poll_one(&mut stack);
        assert_eq!(command.opcode(), op::LINK_KEY_REQUEST_REPLY);
        let packet = encode(&command);
        assert_eq!(&packet[3..9], &peer.octets());
        assert_eq!(&packet[9..25], key.as_bytes());
        controller.command_status(&mut stack, now, op::LINK_KEY_REQUEST_REPLY, Status::SUCCESS);
    }
}

#[test]
fn auto_security_starts_authentication_on_connection_complete() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security: bt_classic_core::SecurityConfig::new()
            .with_auto_security(SecurityRequirements::at_level(SecurityLevel::Level2)),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(2).unwrap();

    // Establish an inbound link without the shared helper so the commands
    // queued by the connection-complete path can be observed in order.
    stack
        .set_scan_enable(bt_classic_core::ScanEnable::Both)
        .unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::WRITE_SCAN_ENABLE);
    controller.command_complete(&mut stack, now, command.opcode(), &[Status::SUCCESS.raw()]);

    controller.connection_request(&mut stack, now, PEER, ClassOfDevice::UNSPECIFIED, 0x01);
    stack
        .accept_connection(PEER, bt_core::Role::Central)
        .unwrap();
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::ACCEPT_CONNECTION_REQUEST);
    controller.command_status(&mut stack, now, command.opcode(), Status::SUCCESS);

    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);

    // Role discovery is queued first because the accepted role requested a
    // setup-time role switch; once it resolves, link discovery and the
    // security policy proceed.
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::ROLE_DISCOVERY);
    controller.role_discovery_complete(&mut stack, now, handle, bt_core::Role::Central);
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::READ_REMOTE_SUPPORTED_FEATURES);
    controller.command_status(&mut stack, now, command.opcode(), Status::SUCCESS);
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::AUTHENTICATION_REQUESTED);
}

#[test]
fn auto_security_is_opt_in() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(2).unwrap();

    stack
        .set_scan_enable(bt_classic_core::ScanEnable::Both)
        .unwrap();
    let command = poll_one(&mut stack);
    controller.command_complete(&mut stack, now, command.opcode(), &[Status::SUCCESS.raw()]);

    controller.connection_request(&mut stack, now, PEER, ClassOfDevice::UNSPECIFIED, 0x01);
    stack
        .accept_connection(PEER, bt_core::Role::Central)
        .unwrap();
    let command = poll_one(&mut stack);
    controller.command_status(&mut stack, now, command.opcode(), Status::SUCCESS);

    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);

    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::ROLE_DISCOVERY);
    controller.role_discovery_complete(&mut stack, now, handle, bt_core::Role::Central);
    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::READ_REMOTE_SUPPORTED_FEATURES);
    controller.command_status(&mut stack, now, command.opcode(), Status::SUCCESS);
    // With the default configuration no security command follows.
    assert!(stack.poll_command().is_none());
}

#[test]
fn security_manager_rejects_a_late_answer_after_prompt_expiry() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        security_timeout: Duration::from_millis(1_000),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(23).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let policy = SecurityPolicy {
        user_confirmation: bt_classic_core::UserConfirmationPolicy::Deferred,
        ..SecurityPolicy::default()
    };
    let mut security = SecurityManager::with_policy(policy);
    security.on_connected(handle);

    controller.user_confirmation_request(&mut stack, now, PEER, 123_456);
    let event = stack.poll_event().expect("confirmation request");
    security.handle_event(&event);
    assert_eq!(
        security.poll_notice(),
        Some(SecurityNotice::UserConfirmation {
            addr: PEER,
            numeric_value: 123_456,
        })
    );

    let expired = now.wrapping_add(Duration::from_millis(1_001));
    stack.handle_timeout(expired);
    let event = stack.poll_event().expect("prompt expiry");
    assert!(matches!(
        event,
        Event::SecurityReplyFailed {
            addr,
            kind: SecurityRequestKind::UserConfirmation,
            status: Status::HOST_TIMEOUT,
            prompt_available: false,
        } if addr == PEER
    ));
    security.handle_event(&event);

    // The expired prompt is no longer answerable.
    assert_eq!(
        security.confirm_user_confirmation(PEER, true),
        Err(Error::NotFound)
    );
    assert!(matches!(
        security.poll_notice(),
        Some(SecurityNotice::ReplyFailed {
            prompt_available: false,
            ..
        })
    ));
}

/// The user compares the number of one device while another one connects and
/// leaves again.
#[test]
fn security_manager_keeps_a_question_while_another_link_comes_and_goes() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let mut security = SecurityManager::with_policy(SecurityPolicy {
        user_confirmation: bt_classic_core::UserConfirmationPolicy::Deferred,
        ..SecurityPolicy::default()
    });
    let [first, second] = [31, 32].map(|raw| ConnHandle::new(raw).unwrap());
    establish_link(&mut stack, &controller, now, first, PEER);
    security.on_connected(first);
    controller.user_confirmation_request(&mut stack, now, PEER, 123_456);
    forward_events(&mut stack, &mut security);

    establish_link(&mut stack, &controller, now, second, PEER_TWO);
    security.on_connected(second);
    controller.disconnection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        second,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    forward_events(&mut stack, &mut security);

    assert_eq!(security.confirm_user_confirmation(PEER, true), Ok(()));
    security.service(now, &mut stack);
    assert_eq!(
        poll_one(&mut stack).opcode(),
        op::USER_CONFIRMATION_REQUEST_REPLY
    );

    // A crossing outbound page failing with CONNECTION_ALREADY_EXISTS also
    // leaves the inbound deferred prompt open.
    let config = HostConfig {
        scan_enable: bt_classic_core::ScanEnable::Both,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let mut security = SecurityManager::with_policy(SecurityPolicy {
        user_confirmation: bt_classic_core::UserConfirmationPolicy::Deferred,
        ..SecurityPolicy::default()
    });
    stack.connect(now, PEER).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::CREATE_CONNECTION);
    controller.connection_request(&mut stack, now, PEER, ClassOfDevice::UNSPECIFIED, 0x01);
    forward_events(&mut stack, &mut security);
    stack
        .accept_connection(PEER, bt_core::Role::Central)
        .unwrap();
    controller.user_confirmation_request(&mut stack, now, PEER, 654_321);
    controller.command_status(
        &mut stack,
        now,
        op::CREATE_CONNECTION,
        Status::CONNECTION_ALREADY_EXISTS,
    );
    forward_events(&mut stack, &mut security);
    assert_eq!(security.confirm_user_confirmation(PEER, true), Ok(()));
}

#[test]
fn security_manager_fails_closed_when_the_key_size_query_fails() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(24).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    security.on_connected(handle);
    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);
    controller.command_status(
        &mut stack,
        now,
        op::AUTHENTICATION_REQUESTED,
        Status::SUCCESS,
    );
    controller.authentication_complete(&mut stack, now, Status::SUCCESS, handle);
    let event = stack.poll_event().expect("authentication event");
    security.handle_event(&event);

    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::SET_CONNECTION_ENCRYPTION);
    controller.command_status(
        &mut stack,
        now,
        op::SET_CONNECTION_ENCRYPTION,
        Status::SUCCESS,
    );
    controller.encryption_change(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        EncryptionEnabled::OnAesCcm,
    );
    let event = stack.poll_event().expect("encryption event");
    security.handle_event(&event);
    assert_eq!(security.stage(), SecurityStage::Encrypting);

    let command = poll_one(&mut stack);
    assert_eq!(command.opcode(), op::READ_ENCRYPTION_KEY_SIZE);
    controller.command_complete(
        &mut stack,
        now,
        command.opcode(),
        &[Status::INSUFFICIENT_SECURITY.raw()],
    );
    let event = stack.poll_event().expect("key size query failure");
    assert!(matches!(
        event,
        Event::EncryptionChanged {
            handle: event_handle,
            status: Status::INSUFFICIENT_SECURITY,
            key_size: None,
            ..
        } if event_handle == handle
    ));
    security.handle_event(&event);

    assert_eq!(security.stage(), SecurityStage::Failed);
    assert!(!security.is_ready());
}

#[test]
fn security_manager_reinitiates_authentication_after_a_non_bonded_failure() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let handle = ConnHandle::new(25).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);

    let policy = SecurityPolicy {
        authentication_failure: AuthenticationFailurePolicy::Reinitiate,
        ..SecurityPolicy::default()
    };
    let mut security = SecurityManager::with_policy(policy);
    security.on_connected(handle);
    security.service(now, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);
    controller.command_status(
        &mut stack,
        now,
        op::AUTHENTICATION_REQUESTED,
        Status::SUCCESS,
    );

    controller.authentication_complete(&mut stack, now, Status::AUTHENTICATION_FAILURE, handle);
    let event = stack.poll_event().expect("authentication failure");
    security.handle_event(&event);
    assert!(security.failed());

    // Re-initiation is held by the authentication-failure backoff. No event
    // reports the end of it, only the deadline does.
    security.service(now, &mut stack);
    assert_eq!(stack.poll_command(), None);
    let later = now.wrapping_add(Duration::from_millis(1_000));
    assert_eq!(security.next_deadline(), Some(later));
    security.service(later, &mut stack);
    assert_eq!(poll_one(&mut stack).opcode(), op::AUTHENTICATION_REQUESTED);
    assert_eq!(security.stage(), SecurityStage::Authenticating);
    assert_eq!(security.next_deadline(), None);
}

const POLL_BOUND: usize = 10_000;

/// Forwards every host event to the manager.
fn forward_events(stack: &mut DefaultHost, security: &mut SecurityManager) {
    for count in 0.. {
        assert!(count < POLL_BOUND, "event queue did not drain");
        let Some(event) = stack.poll_event() else {
            break;
        };
        security.handle_event(&event);
    }
}

/// Runs one service pass and returns the link key replies that it sent.
fn link_key_replies(
    stack: &mut DefaultHost,
    controller: &FakeController,
    security: &mut SecurityManager,
    now: Instant,
) -> Vec<(u16, BdAddr)> {
    security.service(now, stack);
    let mut replies = Vec::new();
    for count in 0.. {
        assert!(count < POLL_BOUND, "command queue did not drain");
        let commands = controller.poll_commands(stack);
        if commands.is_empty() {
            return replies;
        }
        for command in commands {
            controller.command_status(stack, now, command.opcode, Status::SUCCESS);
            if matches!(
                command.opcode,
                op::LINK_KEY_REQUEST_REPLY | op::LINK_KEY_REQUEST_NEGATIVE_REPLY
            ) {
                let addr = command.packet[3..9].try_into().unwrap();
                replies.push((command.opcode, BdAddr::new(addr)));
            }
        }
    }
    unreachable!()
}

/// Connects two peers. `PEER` has just failed to authenticate, so its backoff
/// of one second runs. `PEER_TWO` is bonded. The manager follows `PEER`.
fn failing_and_bonded_peer(
    controller: &FakeController,
    now: Instant,
) -> (DefaultHost, SecurityManager, [ConnHandle; 2]) {
    let handles = [31, 32].map(|raw| ConnHandle::new(raw).unwrap());
    let mut stack = initialized_with(controller, HostConfig::default(), now);
    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    security
        .store_link_key(StoredLinkKey::with_type(
            PEER_TWO,
            LinkKey::new([0x72; 16]),
            LinkKeyType::AuthenticatedCombination,
        ))
        .unwrap();
    establish_link(&mut stack, controller, now, handles[0], PEER);
    establish_link(&mut stack, controller, now, handles[1], PEER_TWO);
    security.on_connected(handles[0]);
    controller.simple_pairing_complete(&mut stack, now, Status::AUTHENTICATION_FAILURE, PEER);
    forward_events(&mut stack, &mut security);
    assert!(security.failed());
    security.service(now, &mut stack);
    (stack, security, handles)
}

#[test]
fn security_manager_holds_back_only_the_failing_peer() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let (mut stack, mut security, _) = failing_and_bonded_peer(&controller, now);
    assert_eq!(security.next_deadline(), None, "nothing waits yet");

    controller.link_key_request(&mut stack, now, PEER);
    controller.link_key_request(&mut stack, now, PEER_TWO);
    forward_events(&mut stack, &mut security);
    assert_eq!(
        link_key_replies(&mut stack, &controller, &mut security, now),
        [(op::LINK_KEY_REQUEST_REPLY, PEER_TWO)]
    );

    let end = now.wrapping_add(Duration::from_millis(1_000));
    assert_eq!(security.next_deadline(), Some(end));
    assert_eq!(
        link_key_replies(&mut stack, &controller, &mut security, end),
        [(op::LINK_KEY_REQUEST_NEGATIVE_REPLY, PEER)]
    );
    assert_eq!(security.next_deadline(), None);
}

/// A peer in backoff asks again with each new attempt. It must not use up the
/// queue that it shares with the other peers.
#[test]
fn security_manager_answers_a_bonded_peer_while_another_one_asks_again() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let (mut stack, mut security, handles) = failing_and_bonded_peer(&controller, now);
    for _ in 0..20 {
        controller.link_key_request(&mut stack, now, PEER);
        forward_events(&mut stack, &mut security);
        assert_eq!(
            link_key_replies(&mut stack, &controller, &mut security, now),
            []
        );
    }
    security.on_connected(handles[1]);
    controller.link_key_request(&mut stack, now, PEER_TWO);
    forward_events(&mut stack, &mut security);
    assert_eq!(
        link_key_replies(&mut stack, &controller, &mut security, now),
        [(op::LINK_KEY_REQUEST_REPLY, PEER_TWO)]
    );

    // The application finds the key of the first peer. The next request gets this
    // answer and no older one.
    security
        .store_link_key(StoredLinkKey::with_type(
            PEER,
            LinkKey::new([0x71; 16]),
            LinkKeyType::AuthenticatedCombination,
        ))
        .unwrap();
    controller.link_key_request(&mut stack, now, PEER);
    forward_events(&mut stack, &mut security);
    let end = now.wrapping_add(Duration::from_millis(1_000));
    assert_eq!(
        link_key_replies(&mut stack, &controller, &mut security, end),
        [(op::LINK_KEY_REQUEST_REPLY, PEER)]
    );
}

#[test]
fn security_manager_drops_only_the_replies_of_the_lost_link() {
    let now = Instant::from_micros(0);
    for follows_lost_link in [true, false] {
        let controller = FakeController::default();
        let (mut stack, mut security, handles) = failing_and_bonded_peer(&controller, now);
        if !follows_lost_link {
            security.on_connected(handles[1]);
        }
        controller.link_key_request(&mut stack, now, PEER);
        controller.link_key_request(&mut stack, now, PEER_TWO);
        controller.disconnection_complete(
            &mut stack,
            now,
            Status::SUCCESS,
            handles[0],
            Status::REMOTE_USER_TERMINATED_CONNECTION,
        );
        forward_events(&mut stack, &mut security);

        assert_eq!(
            link_key_replies(&mut stack, &controller, &mut security, now),
            [(op::LINK_KEY_REQUEST_REPLY, PEER_TWO)],
            "follows the lost link: {follows_lost_link}"
        );
        // Nothing is left for the peer that is gone.
        assert_eq!(security.next_deadline(), None);
        assert_eq!(security.pop_action(), None);
    }
}

/// The controller can ask for a key while it still sets up the link, and the
/// application may see that request and the link in the same pass.
#[test]
fn security_manager_answers_a_request_that_came_before_the_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    controller.link_key_request(&mut stack, now, PEER);
    forward_events(&mut stack, &mut security);

    let handle = ConnHandle::new(31).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);
    security.on_connected(handle);
    assert_eq!(
        link_key_replies(&mut stack, &controller, &mut security, now),
        [(op::LINK_KEY_REQUEST_NEGATIVE_REPLY, PEER)]
    );
}

#[test]
fn security_manager_drops_replies_when_link_setup_fails() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let (mut stack, mut security, handles) = failing_and_bonded_peer(&controller, now);
    controller.disconnection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        handles[0],
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    forward_events(&mut stack, &mut security);

    let setup_at = now.wrapping_add(Duration::from_millis(100));
    controller.connection_request(&mut stack, setup_at, PEER, ClassOfDevice::UNSPECIFIED, 0x01);
    forward_events(&mut stack, &mut security);
    stack
        .accept_connection(PEER, bt_core::Role::Central)
        .unwrap();
    let _ = link_key_replies(&mut stack, &controller, &mut security, setup_at);
    controller.link_key_request(&mut stack, setup_at, PEER);
    forward_events(&mut stack, &mut security);
    assert_eq!(
        link_key_replies(&mut stack, &controller, &mut security, setup_at),
        []
    );

    let failed_at = now.wrapping_add(Duration::from_millis(150));
    controller.connection_complete(
        &mut stack,
        failed_at,
        Status::AUTHENTICATION_FAILURE,
        ConnHandle::new(33).unwrap(),
        PEER,
        0x01,
        false,
    );
    forward_events(&mut stack, &mut security);

    let end = now.wrapping_add(Duration::from_millis(1_000));
    assert_eq!(
        link_key_replies(&mut stack, &controller, &mut security, end),
        []
    );
    assert_eq!(security.pop_action(), None);
}

#[test]
fn security_manager_keeps_inbound_reply_on_crossing_connection_already_exists() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        scan_enable: bt_classic_core::ScanEnable::Both,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    security
        .store_link_key(StoredLinkKey::with_type(
            PEER,
            LinkKey::new([0x72; 16]),
            LinkKeyType::AuthenticatedCombination,
        ))
        .unwrap();

    // Local pages PEER while PEER connects inbound and requests the link key
    // before Connection Complete arrives.
    stack.connect(now, PEER).unwrap();
    assert_eq!(poll_one(&mut stack).opcode(), op::CREATE_CONNECTION);
    controller.connection_request(&mut stack, now, PEER, ClassOfDevice::UNSPECIFIED, 0x01);
    forward_events(&mut stack, &mut security);
    stack
        .accept_connection(PEER, bt_core::Role::Central)
        .unwrap();
    controller.link_key_request(&mut stack, now, PEER);
    controller.command_status(
        &mut stack,
        now,
        op::CREATE_CONNECTION,
        Status::CONNECTION_ALREADY_EXISTS,
    );
    forward_events(&mut stack, &mut security);

    assert_eq!(
        link_key_replies(&mut stack, &controller, &mut security, now),
        [(op::LINK_KEY_REQUEST_REPLY, PEER)]
    );
}

#[test]
fn security_manager_keeps_the_order_of_waiting_actions() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let (mut stack, mut security, handles) = failing_and_bonded_peer(&controller, now);
    controller.link_key_request(&mut stack, now, PEER);
    controller.link_key_request(&mut stack, now, PEER_TWO);
    forward_events(&mut stack, &mut security);
    security.disconnect(
        handles[1],
        bt_core::DisconnectReason::REMOTE_USER_TERMINATED_CONNECTION,
    );

    // The host is busy with an answer that the application gave by itself.
    stack
        .reply_link_key(PEER_TWO, &LinkKey::new([0x72; 16]), None)
        .unwrap();
    security.service(now, &mut stack);
    let waiting: Vec<_> = core::iter::from_fn(|| security.pop_action()).collect();
    assert!(
        matches!(
            waiting[..],
            [
                SecurityAction::RejectLinkKey { addr: PEER, .. },
                SecurityAction::ReplyLinkKey { addr: PEER_TWO, .. },
                SecurityAction::Disconnect { .. },
            ]
        ),
        "{waiting:?}"
    );
}

/// The link can still be busy when the backoff ends. The event loop must not
/// spin on a deadline that has passed.
#[test]
fn security_manager_reports_no_deadline_that_has_passed() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let (mut stack, mut security, handles) = failing_and_bonded_peer(&controller, now);
    security.retry_authentication().unwrap();
    security.service(now, &mut stack);
    let end = now.wrapping_add(Duration::from_millis(1_000));
    assert_eq!(security.next_deadline(), Some(end));

    stack.encrypt(end, handles[0], true).unwrap();
    security.service(end, &mut stack);
    assert_eq!(security.stage(), SecurityStage::Authenticating);
    assert_eq!(security.next_deadline(), None);
}

/// Two backoffs across a clock wrap and a sleeping loop that wakes only on
/// `next_deadline()` reach every retry without spinning.
#[test]
fn security_manager_deadline_handles_clock_wrap_and_sleeping_loop() {
    let failed = |raw: u16, addr: BdAddr| Event::SimplePairingComplete {
        handle: Some(ConnHandle::new(raw).unwrap()),
        addr,
        status: Status::AUTHENTICATION_FAILURE,
        security: SecurityState::NONE,
    };

    for before_wrap in [0u64, 1, 500_000, 1_000_000, 1_500_000, 2_500_000] {
        let controller = FakeController::default();
        let now = Instant::from_micros(u64::MAX - before_wrap);
        let mut stack = initialized_with(&controller, HostConfig::default(), now);
        let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
        for (raw, addr, times) in [(1, PEER, 2), (2, PEER_TWO, 1)] {
            security.on_connected(ConnHandle::new(raw).unwrap());
            for _ in 0..times {
                security.handle_event(&failed(raw, addr));
                let _ = security.retry_authentication();
            }
        }
        security.service(now, &mut stack);
        security.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.next_deadline(),
            Some(now.wrapping_add(Duration::from_millis(1_000))),
            "tracked retry of PEER_TWO comes first, {before_wrap}"
        );
        security.handle_event(&Event::Disconnected {
            handle: ConnHandle::new(2).unwrap(),
            addr: PEER_TWO,
            reason: Status::SUCCESS,
        });
        assert_eq!(
            security.next_deadline(),
            Some(now.wrapping_add(Duration::from_millis(2_000)))
        );
        security.service(
            now.wrapping_add(Duration::from_micros(1_999_999)),
            &mut stack,
        );
        assert!(security.next_deadline().is_some());
        security.service(now.wrapping_add(Duration::from_millis(2_000)), &mut stack);
        assert_eq!(security.next_deadline(), None);
    }

    let controller = FakeController::default();
    let mut now = Instant::from_micros(7);
    let mut stack = initialized_with(&controller, HostConfig::default(), now);
    let mut security = SecurityManager::with_policy(SecurityPolicy {
        authentication_failure: AuthenticationFailurePolicy::Reinitiate,
        ..SecurityPolicy::default()
    });
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);
    security.on_connected(handle);
    security.handle_event(&Event::Connected {
        handle,
        addr: PEER,
        role: bt_core::Role::Central,
        encryption: EncryptionEnabled::Off,
    });
    let mut log = Vec::new();
    let mut asleep = false;
    for _ in 0..200 {
        forward_events(&mut stack, &mut security);
        security.service(now, &mut stack);
        let mut commands = Vec::new();
        for count in 0.. {
            assert!(count < POLL_BOUND, "command queue did not drain");
            let Some(command) = stack.poll_command() else {
                break;
            };
            commands.push(command.opcode());
        }
        if !commands.is_empty() {
            for opcode in commands {
                log.push((now.as_micros(), opcode));
                controller.command_status(&mut stack, now, opcode, Status::SUCCESS);
                if opcode == op::AUTHENTICATION_REQUESTED {
                    controller.authentication_complete(
                        &mut stack,
                        now,
                        Status::AUTHENTICATION_FAILURE,
                        handle,
                    );
                }
                if opcode == op::DISCONNECT {
                    controller.disconnection_complete(
                        &mut stack,
                        now,
                        Status::SUCCESS,
                        handle,
                        Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                    );
                }
            }
            continue;
        }
        match security.next_deadline() {
            Some(deadline) => {
                assert!(!Instant::reached(now, deadline), "deadline spun at {now:?}");
                now = deadline;
            }
            None => {
                asleep = true;
                break;
            }
        }
    }
    assert!(asleep, "loop never went idle: {log:?}");
    assert_eq!(
        log,
        [
            (7, op::AUTHENTICATION_REQUESTED),
            (1_000_007, op::AUTHENTICATION_REQUESTED),
            (3_000_007, op::AUTHENTICATION_REQUESTED),
            (3_000_007, op::DISCONNECT),
        ]
    );
}

/// Runs one service pass and returns every command opcode sent to the controller.
fn service_opcodes(
    stack: &mut DefaultHost,
    controller: &FakeController,
    security: &mut SecurityManager,
    now: Instant,
) -> Vec<u16> {
    security.service(now, stack);
    let mut sent = Vec::new();
    for count in 0.. {
        assert!(count < POLL_BOUND, "command queue did not drain");
        let commands = controller.poll_commands(stack);
        if commands.is_empty() {
            return sent;
        }
        for command in commands {
            controller.command_status(stack, now, command.opcode, Status::SUCCESS);
            sent.push(command.opcode);
        }
    }
    unreachable!()
}

/// Sets up a host and deferred-confirmation manager where `PEER` has failed once
/// at `t = 10 ms` (1 s backoff) and then disconnected at `t = 20 ms`.
fn peer_in_deferred_backoff(
    automatic_io_reply: bool,
) -> (FakeController, DefaultHost, SecurityManager) {
    let at = |ms: u64| Instant::from_micros(0).wrapping_add(Duration::from_millis(ms));
    let controller = FakeController::default();
    let mut config = HostConfig::default();
    config.security.auto_reply_io_capability = automatic_io_reply;
    let mut stack = initialized_with(&controller, config, at(0));
    let mut security = SecurityManager::with_policy(SecurityPolicy {
        user_confirmation: bt_classic_core::UserConfirmationPolicy::Deferred,
        passkey: bt_classic_core::PasskeyPolicy::Deferred,
        ..SecurityPolicy::default()
    });
    let h1 = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, at(0), h1, PEER);
    security.on_connected(h1);
    security.handle_event(&Event::Connected {
        handle: h1,
        addr: PEER,
        role: bt_core::Role::Central,
        encryption: EncryptionEnabled::Off,
    });
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(0));
    controller.simple_pairing_complete(&mut stack, at(10), Status::AUTHENTICATION_FAILURE, PEER);
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(10));
    controller.disconnection_complete(
        &mut stack,
        at(20),
        Status::SUCCESS,
        h1,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(20));
    (controller, stack, security)
}

/// An old "yes" or passkey held in backoff must never answer a new deferred
/// prompt after the earlier attempt ended.
#[test]
fn security_manager_does_not_send_an_old_yes_for_a_new_number() {
    let at = |ms: u64| Instant::from_micros(0).wrapping_add(Duration::from_millis(ms));
    for automatic in [true, false] {
        for new_link in [false, true] {
            let controller = FakeController::default();
            let mut config = HostConfig::default();
            config.security.auto_reply_io_capability = automatic;
            let mut stack = initialized_with(&controller, config, at(0));
            let mut security = SecurityManager::with_policy(SecurityPolicy {
                user_confirmation: bt_classic_core::UserConfirmationPolicy::Deferred,
                ..SecurityPolicy::default()
            });
            let h1 = ConnHandle::new(1).unwrap();
            establish_link(&mut stack, &controller, at(0), h1, PEER);
            security.on_connected(h1);
            security.handle_event(&Event::Connected {
                handle: h1,
                addr: PEER,
                role: bt_core::Role::Central,
                encryption: EncryptionEnabled::Off,
            });
            let _ = service_opcodes(&mut stack, &controller, &mut security, at(0));
            controller.simple_pairing_complete(
                &mut stack,
                at(10),
                Status::AUTHENTICATION_FAILURE,
                PEER,
            );
            forward_events(&mut stack, &mut security);
            let _ = service_opcodes(&mut stack, &controller, &mut security, at(10));

            controller.io_capability_request(&mut stack, at(100), PEER);
            forward_events(&mut stack, &mut security);
            let _ = service_opcodes(&mut stack, &controller, &mut security, at(100));
            controller.user_confirmation_request(&mut stack, at(200), PEER, 111_111);
            forward_events(&mut stack, &mut security);
            security.confirm_user_confirmation(PEER, true).unwrap();
            let _ = service_opcodes(&mut stack, &controller, &mut security, at(300));

            controller.simple_pairing_complete(
                &mut stack,
                at(400),
                Status::AUTHENTICATION_FAILURE,
                PEER,
            );
            forward_events(&mut stack, &mut security);
            let _ = service_opcodes(&mut stack, &controller, &mut security, at(400));
            if new_link {
                controller.disconnection_complete(
                    &mut stack,
                    at(450),
                    Status::SUCCESS,
                    h1,
                    Status::REMOTE_USER_TERMINATED_CONNECTION,
                );
                forward_events(&mut stack, &mut security);
                let h2 = ConnHandle::new(2).unwrap();
                establish_link(&mut stack, &controller, at(460), h2, PEER);
                security.on_connected(h2);
                security.handle_event(&Event::Connected {
                    handle: h2,
                    addr: PEER,
                    role: bt_core::Role::Central,
                    encryption: EncryptionEnabled::Off,
                });
            }

            controller.io_capability_request(&mut stack, at(500), PEER);
            forward_events(&mut stack, &mut security);
            let _ = service_opcodes(&mut stack, &controller, &mut security, at(500));
            controller.user_confirmation_request(&mut stack, at(600), PEER, 222_222);
            forward_events(&mut stack, &mut security);

            let mut sent = Vec::new();
            for step in 0..100 {
                sent.extend(service_opcodes(
                    &mut stack,
                    &controller,
                    &mut security,
                    at(700 + step * 100),
                ));
            }
            assert!(
                !sent.contains(&op::USER_CONFIRMATION_REQUEST_REPLY),
                "automatic={automatic} new_link={new_link} sent={sent:x?}"
            );
        }
    }

    // Same for deferred passkey entry across two prompts without SimplePairingComplete.
    let (controller, mut stack, mut security) = peer_in_deferred_backoff(true);
    let h2 = ConnHandle::new(2).unwrap();
    establish_link(&mut stack, &controller, at(50), h2, PEER);
    security.on_connected(h2);
    security.handle_event(&Event::Connected {
        handle: h2,
        addr: PEER,
        role: bt_core::Role::Central,
        encryption: EncryptionEnabled::Off,
    });
    controller.user_passkey_request(&mut stack, at(100), PEER);
    forward_events(&mut stack, &mut security);
    security
        .enter_passkey(PEER, Passkey::new(111_111).unwrap())
        .unwrap();
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(150));
    controller.user_passkey_request(&mut stack, at(200), PEER);
    forward_events(&mut stack, &mut security);
    let mut sent = Vec::new();
    for step in 0..20 {
        sent.extend(service_opcodes(
            &mut stack,
            &controller,
            &mut security,
            at(300 + step * 100),
        ));
    }
    assert!(
        !sent.contains(&op::USER_PASSKEY_REQUEST_REPLY),
        "stale passkey sent: {sent:x?}"
    );
}

#[test]
fn security_manager_drops_a_held_yes_after_failed_link_setup() {
    let at = |ms: u64| Instant::from_micros(0).wrapping_add(Duration::from_millis(ms));
    let (controller, mut stack, mut security) = peer_in_deferred_backoff(true);
    controller.connection_request(&mut stack, at(100), PEER, ClassOfDevice::UNSPECIFIED, 0x01);
    forward_events(&mut stack, &mut security);
    stack
        .accept_connection(PEER, bt_core::Role::Central)
        .unwrap();
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(100));
    controller.io_capability_request(&mut stack, at(110), PEER);
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(110));
    controller.user_confirmation_request(&mut stack, at(120), PEER, 111_111);
    forward_events(&mut stack, &mut security);
    security.confirm_user_confirmation(PEER, true).unwrap();
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(130));
    controller.connection_complete(
        &mut stack,
        at(140),
        Status::AUTHENTICATION_FAILURE,
        ConnHandle::new(2).unwrap(),
        PEER,
        0x01,
        false,
    );
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(140));

    let h3 = ConnHandle::new(3).unwrap();
    establish_link(&mut stack, &controller, at(200), h3, PEER);
    security.on_connected(h3);
    security.handle_event(&Event::Connected {
        handle: h3,
        addr: PEER,
        role: bt_core::Role::Central,
        encryption: EncryptionEnabled::Off,
    });
    controller.io_capability_request(&mut stack, at(210), PEER);
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(210));
    controller.user_confirmation_request(&mut stack, at(220), PEER, 222_222);
    forward_events(&mut stack, &mut security);
    let mut sent = Vec::new();
    for step in 0..50 {
        sent.extend(service_opcodes(
            &mut stack,
            &controller,
            &mut security,
            at(300 + step * 100),
        ));
    }
    assert!(
        !sent.contains(&op::USER_CONFIRMATION_REQUEST_REPLY),
        "stale yes sent after failed setup: {sent:x?}"
    );
}

#[test]
fn security_manager_drops_a_held_refusal_after_failed_link_setup() {
    let at = |ms: u64| Instant::from_micros(0).wrapping_add(Duration::from_millis(ms));
    let (controller, mut stack, mut security) = peer_in_deferred_backoff(true);
    controller.connection_request(&mut stack, at(100), PEER, ClassOfDevice::UNSPECIFIED, 0x01);
    forward_events(&mut stack, &mut security);
    stack
        .accept_connection(PEER, bt_core::Role::Central)
        .unwrap();
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(100));
    controller.user_confirmation_request(&mut stack, at(120), PEER, 111_111);
    forward_events(&mut stack, &mut security);
    security.reject_pairing(PEER, IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(130));
    controller.connection_complete(
        &mut stack,
        at(140),
        Status::AUTHENTICATION_FAILURE,
        ConnHandle::new(2).unwrap(),
        PEER,
        0x01,
        false,
    );
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(140));

    security
        .store_link_key(StoredLinkKey::with_type(
            PEER,
            LinkKey::new([0x72; 16]),
            LinkKeyType::AuthenticatedCombination,
        ))
        .unwrap();
    let h3 = ConnHandle::new(3).unwrap();
    establish_link(&mut stack, &controller, at(200), h3, PEER);
    security.on_connected(h3);
    security.handle_event(&Event::Connected {
        handle: h3,
        addr: PEER,
        role: bt_core::Role::Central,
        encryption: EncryptionEnabled::Off,
    });
    controller.link_key_request(&mut stack, at(210), PEER);
    forward_events(&mut stack, &mut security);

    let mut sent = Vec::new();
    for step in 0..50 {
        sent.extend(service_opcodes(
            &mut stack,
            &controller,
            &mut security,
            at(300 + step * 100),
        ));
    }
    let replies: Vec<u16> = sent
        .into_iter()
        .filter(|opcode| *opcode != op::AUTHENTICATION_REQUESTED)
        .collect();
    assert_eq!(replies, [op::LINK_KEY_REQUEST_REPLY]);
}

#[test]
fn security_manager_refusal_replaces_a_held_yes() {
    let at = |ms: u64| Instant::from_micros(0).wrapping_add(Duration::from_millis(ms));
    for automatic in [true, false] {
        let (controller, mut stack, mut security) = peer_in_deferred_backoff(automatic);
        let h3 = ConnHandle::new(3).unwrap();
        establish_link(&mut stack, &controller, at(100), h3, PEER);
        security.on_connected(h3);
        security.handle_event(&Event::Connected {
            handle: h3,
            addr: PEER,
            role: bt_core::Role::Central,
            encryption: EncryptionEnabled::Off,
        });
        controller.io_capability_request(&mut stack, at(110), PEER);
        forward_events(&mut stack, &mut security);
        let _ = service_opcodes(&mut stack, &controller, &mut security, at(110));
        controller.user_confirmation_request(&mut stack, at(120), PEER, 111_111);
        forward_events(&mut stack, &mut security);
        security.confirm_user_confirmation(PEER, true).unwrap();
        let _ = service_opcodes(&mut stack, &controller, &mut security, at(130));
        security.reject_pairing(PEER, IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED);

        let mut sent = Vec::new();
        for step in 0..50 {
            sent.extend(service_opcodes(
                &mut stack,
                &controller,
                &mut security,
                at(200 + step * 100),
            ));
        }
        let replies: Vec<u16> = sent
            .into_iter()
            .filter(|opcode| *opcode != op::AUTHENTICATION_REQUESTED)
            .collect();
        let expected = if automatic {
            op::USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY
        } else {
            op::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY
        };
        assert_eq!(replies, [expected], "automatic={automatic}");
    }
}

/// When an earlier `Authentication Requested` procedure times out in `Host`
/// while a fresh controller prompt is open and held in backoff, the held reply
/// and its deadline must survive `Event::AuthenticationComplete(HOST_TIMEOUT)`.
#[test]
fn security_manager_keeps_held_reply_when_authenticate_procedure_times_out() {
    let at = |ms: u64| Instant::from_micros(0).wrapping_add(Duration::from_millis(ms));
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, HostConfig::default(), at(0));
    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, at(0), handle, PEER);
    security.on_connected(handle);
    security.handle_event(&Event::Connected {
        handle,
        addr: PEER,
        role: bt_core::Role::Central,
        encryption: EncryptionEnabled::Off,
    });
    assert_eq!(
        service_opcodes(&mut stack, &controller, &mut security, at(0)),
        [op::AUTHENTICATION_REQUESTED]
    );

    // Simple Pairing fails while the 30 s `Authenticate` procedure stays pending.
    controller.simple_pairing_complete(
        &mut stack,
        at(29_500),
        Status::AUTHENTICATION_FAILURE,
        PEER,
    );
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(29_500));

    // A fresh prompt arrives during the 1 s backoff.
    controller.link_key_request(&mut stack, at(29_600), PEER);
    forward_events(&mut stack, &mut security);
    assert_eq!(
        service_opcodes(&mut stack, &controller, &mut security, at(29_600)),
        []
    );
    assert_eq!(security.next_deadline(), Some(at(30_500)));

    // The older `Authenticate` procedure times out with `HOST_TIMEOUT`, leaving
    // the fresh `LinkKeyRequest` open in `Host`.
    stack.handle_timeout(at(30_001));
    forward_events(&mut stack, &mut security);
    assert_eq!(
        service_opcodes(&mut stack, &controller, &mut security, at(30_001)),
        []
    );
    assert_eq!(security.next_deadline(), Some(at(32_001)));

    // Once the extended 2 s backoff elapses, the held reply still answers the prompt.
    assert_eq!(
        service_opcodes(&mut stack, &controller, &mut security, at(32_001)),
        [op::LINK_KEY_REQUEST_NEGATIVE_REPLY]
    );
    assert_eq!(security.next_deadline(), None);
}

/// Callers such as the Embassy examples react to `Event::PairingRequest` or
/// prompt events before forwarding the event to `SecurityManager::handle_event`.
#[test]
fn security_manager_preserves_decisions_made_before_handle_event() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut config = HostConfig::default();
    config.security.pairing_authorization = bt_classic_core::PairingAuthorization::AppDecision;
    let mut stack = initialized_with(&controller, config, now);
    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER);
    security.on_connected(handle);

    controller.io_capability_request(&mut stack, now, PEER);
    let event = stack.poll_event().expect("pairing request");
    assert_eq!(event, Event::PairingRequest { addr: PEER });
    security.accept_pairing(PEER);
    security.handle_event(&event);
    security.service(now, &mut stack);
    assert_eq!(
        stack.poll_event(),
        Some(Event::IoCapabilityRequest { addr: PEER }),
        "accept_pairing before handle_event must release the held prompt"
    );

    // Calling reject_pairing before handle_event must reject, never accept.
    for confirmation in [
        bt_classic_core::UserConfirmationPolicy::Accept,
        bt_classic_core::UserConfirmationPolicy::Deferred,
    ] {
        let controller = FakeController::default();
        let mut stack = initialized_with(&controller, HostConfig::default(), now);
        let mut security = SecurityManager::with_policy(SecurityPolicy {
            user_confirmation: confirmation,
            ..SecurityPolicy::default()
        });
        establish_link(&mut stack, &controller, now, handle, PEER);
        security.on_connected(handle);
        let _ = service_opcodes(&mut stack, &controller, &mut security, now);

        controller.user_confirmation_request(&mut stack, now, PEER, 123_456);
        let event = stack.poll_event().expect("confirmation request");
        security.reject_pairing(PEER, IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED);
        security.handle_event(&event);
        let sent = service_opcodes(&mut stack, &controller, &mut security, now);
        assert!(
            sent.contains(&op::USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY),
            "confirmation={confirmation:?} sent={sent:x?}"
        );
        assert!(
            !sent.contains(&op::USER_CONFIRMATION_REQUEST_REPLY),
            "confirmation={confirmation:?} flipped reject to accept: {sent:x?}"
        );
    }
}

/// Controller `Authentication Complete` clears stale `RejectLinkKey` and
/// `AcceptPairing` actions so they cannot reject a later SSP prompt or bypass
/// `PairingAuthorization::AppDecision`.
#[test]
fn security_manager_authentication_complete_drops_stale_link_key_and_gate_replies() {
    let at = |ms: u64| Instant::from_micros(0).wrapping_add(Duration::from_millis(ms));
    let (controller, mut stack, mut security) = peer_in_deferred_backoff(true);
    let handle = ConnHandle::new(2).unwrap();
    establish_link(&mut stack, &controller, at(50), handle, PEER);
    security.on_connected(handle);
    security.handle_event(&Event::Connected {
        handle,
        addr: PEER,
        role: bt_core::Role::Central,
        encryption: EncryptionEnabled::Off,
    });

    // Stale RejectLinkKey held during backoff is dropped when HCI Authentication Complete ends the attempt.
    controller.link_key_request(&mut stack, at(100), PEER);
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(100));
    controller.authentication_complete(&mut stack, at(150), Status::AUTHENTICATION_FAILURE, handle);
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(150));

    controller.io_capability_request(&mut stack, at(200), PEER);
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(200));
    controller.user_confirmation_request(&mut stack, at(250), PEER, 123_456);
    forward_events(&mut stack, &mut security);
    security.confirm_user_confirmation(PEER, true).unwrap();

    let mut sent = Vec::new();
    for step in 0..40 {
        sent.extend(service_opcodes(
            &mut stack,
            &controller,
            &mut security,
            at(300 + step * 100),
        ));
    }
    let replies: Vec<u16> = sent
        .into_iter()
        .filter(|opcode| *opcode != op::AUTHENTICATION_REQUESTED)
        .collect();
    assert_eq!(replies, [op::USER_CONFIRMATION_REQUEST_REPLY]);

    // Stale AcceptPairing held during backoff is dropped on controller Authentication Complete.
    let controller = FakeController::default();
    let mut config = HostConfig::default();
    config.security.pairing_authorization = bt_classic_core::PairingAuthorization::AppDecision;
    let mut stack = initialized_with(&controller, config, at(0));
    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    let h1 = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, at(0), h1, PEER);
    security.on_connected(h1);
    security.handle_event(&Event::Connected {
        handle: h1,
        addr: PEER,
        role: bt_core::Role::Central,
        encryption: EncryptionEnabled::Off,
    });
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(0));
    controller.simple_pairing_complete(&mut stack, at(10), Status::AUTHENTICATION_FAILURE, PEER);
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(10));

    controller.pin_code_request(&mut stack, at(100), PEER);
    let event = stack.poll_event().expect("pairing request");
    assert_eq!(event, Event::PairingRequest { addr: PEER });
    security.accept_pairing(PEER);
    security.handle_event(&event);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(100));

    controller.authentication_complete(&mut stack, at(200), Status::AUTHENTICATION_FAILURE, h1);
    forward_events(&mut stack, &mut security);
    for step in 0..40 {
        let _ = service_opcodes(&mut stack, &controller, &mut security, at(300 + step * 100));
    }

    // A later legacy PIN prompt must still be gated by PairingRequest.
    controller.pin_code_request(&mut stack, at(5_000), PEER);
    assert_eq!(
        stack.poll_event(),
        Some(Event::PairingRequest { addr: PEER })
    );
}

/// Prompt expiry (`SecurityReplyFailed` with `prompt_available: false`) drops
/// a queued `SecurityAction::Reject` and disarms `next_deadline()`.
#[test]
fn security_manager_drops_held_reject_on_prompt_expiry() {
    let at = |ms: u64| Instant::from_micros(0).wrapping_add(Duration::from_millis(ms));
    for explicit_reject in [false, true] {
        let controller = FakeController::default();
        let config = HostConfig {
            security_timeout: Duration::from_millis(500),
            ..HostConfig::default()
        };
        let mut stack = initialized_with(&controller, config, at(0));
        let mut security = SecurityManager::with_policy(SecurityPolicy {
            user_confirmation: bt_classic_core::UserConfirmationPolicy::Deferred,
            passkey: bt_classic_core::PasskeyPolicy::Reject,
            ..SecurityPolicy::default()
        });
        let h1 = ConnHandle::new(1).unwrap();
        establish_link(&mut stack, &controller, at(0), h1, PEER);
        security.on_connected(h1);
        security.handle_event(&Event::Connected {
            handle: h1,
            addr: PEER,
            role: bt_core::Role::Central,
            encryption: EncryptionEnabled::Off,
        });
        let _ = service_opcodes(&mut stack, &controller, &mut security, at(0));
        // End the `t = 0` Authenticate procedure cleanly so `handle_timeout(560)`
        // expires only the prompt and does not record a second failure.
        controller.authentication_complete(&mut stack, at(10), Status::AUTHENTICATION_FAILURE, h1);
        forward_events(&mut stack, &mut security);
        let _ = service_opcodes(&mut stack, &controller, &mut security, at(10));

        if explicit_reject {
            controller.user_confirmation_request(&mut stack, at(50), PEER, 111_111);
            forward_events(&mut stack, &mut security);
            security.reject_pairing(PEER, IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED);
        } else {
            controller.user_passkey_request(&mut stack, at(50), PEER);
            forward_events(&mut stack, &mut security);
        }
        let _ = service_opcodes(&mut stack, &controller, &mut security, at(50));
        assert_eq!(security.next_deadline(), Some(at(1_010)));

        // Prompt expires at 550 ms before the 1 s backoff ends at 1010 ms.
        stack.handle_timeout(at(560));
        forward_events(&mut stack, &mut security);
        let _ = service_opcodes(&mut stack, &controller, &mut security, at(560));
        assert_eq!(
            security.next_deadline(),
            None,
            "explicit_reject={explicit_reject}"
        );
        assert_eq!(
            security.pop_action(),
            None,
            "explicit_reject={explicit_reject}"
        );

        let mut bound = 0usize;
        while security.poll_notice().is_some() {
            bound += 1;
            assert!(bound < POLL_BOUND);
        }
        let sent = service_opcodes(&mut stack, &controller, &mut security, at(1_100));
        assert_eq!(sent, [], "explicit_reject={explicit_reject}");
        assert_eq!(
            security.poll_notice(),
            None,
            "explicit_reject={explicit_reject}"
        );
    }
}

/// An explicit `accept_pairing`, `confirm_user_confirmation`, or `enter_passkey`
/// during backoff replaces an earlier held `reject_pairing` for the same peer.
#[test]
fn security_manager_explicit_acceptance_replaces_earlier_reject_during_backoff() {
    let at = |ms: u64| Instant::from_micros(0).wrapping_add(Duration::from_millis(ms));

    // AppDecision: reject_pairing then accept_pairing during backoff.
    let controller = FakeController::default();
    let mut config = HostConfig::default();
    config.security.pairing_authorization = bt_classic_core::PairingAuthorization::AppDecision;
    let mut stack = initialized_with(&controller, config, at(0));
    let mut security = SecurityManager::new(PinCode::new(b"1234").unwrap());
    let h1 = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, at(0), h1, PEER);
    security.on_connected(h1);
    security.handle_event(&Event::Connected {
        handle: h1,
        addr: PEER,
        role: bt_core::Role::Central,
        encryption: EncryptionEnabled::Off,
    });
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(0));
    controller.authentication_complete(&mut stack, at(10), Status::AUTHENTICATION_FAILURE, h1);
    forward_events(&mut stack, &mut security);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(10));

    controller.io_capability_request(&mut stack, at(50), PEER);
    let event = stack.poll_event().expect("pairing request 1");
    assert_eq!(event, Event::PairingRequest { addr: PEER });
    security.handle_event(&event);
    security.reject_pairing(PEER, IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(60));

    controller.io_capability_request(&mut stack, at(70), PEER);
    let event = stack.poll_event().expect("pairing request 2");
    assert_eq!(event, Event::PairingRequest { addr: PEER });
    security.accept_pairing(PEER);
    security.handle_event(&event);

    security.service(at(1_100), &mut stack);
    assert_eq!(
        stack.poll_event(),
        Some(Event::IoCapabilityRequest { addr: PEER })
    );
    assert_eq!(stack.poll_command(), None);

    // Deferred confirmation: reject_pairing then confirm_user_confirmation on a
    // newer prompt during backoff sends the confirmation reply, not the old reject.
    let (controller, mut stack, mut security) = peer_in_deferred_backoff(true);
    let h2 = ConnHandle::new(2).unwrap();
    establish_link(&mut stack, &controller, at(50), h2, PEER);
    security.on_connected(h2);
    security.handle_event(&Event::Connected {
        handle: h2,
        addr: PEER,
        role: bt_core::Role::Central,
        encryption: EncryptionEnabled::Off,
    });
    controller.user_confirmation_request(&mut stack, at(100), PEER, 111_111);
    forward_events(&mut stack, &mut security);
    security.reject_pairing(PEER, IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED);
    let _ = service_opcodes(&mut stack, &controller, &mut security, at(110));

    controller.user_confirmation_request(&mut stack, at(120), PEER, 222_222);
    forward_events(&mut stack, &mut security);
    security.confirm_user_confirmation(PEER, true).unwrap();

    let mut sent = Vec::new();
    for step in 0..20 {
        sent.extend(service_opcodes(
            &mut stack,
            &controller,
            &mut security,
            at(200 + step * 100),
        ));
    }
    let replies: Vec<u16> = sent
        .into_iter()
        .filter(|opcode| *opcode != op::AUTHENTICATION_REQUESTED)
        .collect();
    assert_eq!(replies, [op::USER_CONFIRMATION_REQUEST_REPLY]);
}
