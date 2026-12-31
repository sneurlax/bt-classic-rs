#[path = "../common/mod.rs"]
mod common;

#[allow(dead_code)]
#[path = "../../examples-embassy-esp32/src/bond_record.rs"]
mod bond_record;

use bt_classic_core::{Event, SecurityAction, SecurityManager, SecurityState, StoredLinkKey};
use bt_core::{BdAddr, LinkKey, LinkKeyType, PinCode};

const PEER: BdAddr = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
const KEY: LinkKey = LinkKey::new([
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
]);

const PERSISTABLE_TYPES: [LinkKeyType; 5] = [
    LinkKeyType::Combination,
    LinkKeyType::UnauthenticatedCombination,
    LinkKeyType::AuthenticatedCombination,
    LinkKeyType::UnauthenticatedCombinationP256,
    LinkKeyType::AuthenticatedCombinationP256,
];

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[test]
fn linux_link_key_format_carries_the_key_type() {
    for key_type in PERSISTABLE_TYPES {
        assert!(common::is_persistable_key_type(key_type));
        let formatted = common::format_link_key(&KEY, key_type);
        assert_eq!(formatted.len(), 34);
        assert_eq!(common::parse_link_key(&formatted), Some((KEY, key_type)));
        assert_eq!(
            common::parse_link_key(&formatted.to_ascii_uppercase()),
            Some((KEY, key_type))
        );

        let separated = format!(
            "{}:{}-{}",
            &formatted[..16],
            &formatted[16..32],
            &formatted[32..]
        );
        assert_eq!(common::parse_link_key(&separated), Some((KEY, key_type)));
    }

    let sample = common::format_link_key(&KEY, LinkKeyType::UnauthenticatedCombination);

    // Untyped 32-digit keys, unexpected characters, and all-zero keys are rejected.
    assert_eq!(common::parse_link_key(&sample[..32]), None);
    assert_eq!(common::parse_link_key(&format!("{sample}z")), None);
    assert_eq!(common::parse_link_key(&format!(" {sample}")), None);
    let zero = common::format_link_key(&LinkKey::new([0; 16]), LinkKeyType::Combination);
    assert_eq!(common::parse_link_key(&zero), None);

    // Debug keys, ChangedCombination, legacy removed unit keys (0x01/0x02), and
    // unknown HCI key types are rejected by both the allowlist and parser.
    for rejected in [
        LinkKeyType::DebugCombination,
        LinkKeyType::ChangedCombination,
        LinkKeyType::Unknown(0x01),
        LinkKeyType::Unknown(0x02),
        LinkKeyType::Unknown(0xff),
    ] {
        assert!(!common::is_persistable_key_type(rejected));
        let hex = common::format_link_key(&KEY, rejected);
        assert_eq!(common::parse_link_key(&hex), None);
    }
}

#[test]
fn esp32_bond_record_carries_the_key_type() {
    assert_eq!(bond_record::RECORD_LEN, 36);

    for key_type in PERSISTABLE_TYPES {
        assert!(bond_record::is_persistable_key_type(key_type));
        let bond = bond_record::Bond {
            addr: PEER,
            key: KEY,
            key_type,
            sequence: 7,
        };
        // Pre-fill with a non-zero sentinel so encode must overwrite byte 31.
        let mut record = [0xaa; bond_record::RECORD_LEN];
        bond_record::encode(&bond, &mut record);
        assert_eq!(&record[..4], b"BND2");
        assert_eq!(record[30], key_type.to_hci());
        assert_eq!(record[31], 0);

        let decoded = bond_record::decode(&record).expect("valid BND2 record");
        assert_eq!(decoded.addr, PEER);
        assert_eq!(decoded.key, KEY);
        assert_eq!(decoded.key_type, key_type);
        assert_eq!(decoded.sequence, 7);
    }

    let base_bond = bond_record::Bond {
        addr: PEER,
        key: KEY,
        key_type: LinkKeyType::AuthenticatedCombination,
        sequence: 7,
    };
    let mut record = [0xaa; bond_record::RECORD_LEN];
    bond_record::encode(&base_bond, &mut record);

    // Corrupting the key, key_type byte, or padding byte breaks CRC-32 validation.
    for offset in [15, 30, 31] {
        let mut corrupt = record;
        corrupt[offset] ^= 0x01;
        assert!(bond_record::decode(&corrupt).is_none());
    }

    // Non-zero reserved padding byte is rejected even with a matching CRC-32.
    let mut bad_padding = record;
    bad_padding[31] = 1;
    let pad_crc = crc32(&bad_padding[..32]);
    bad_padding[32..].copy_from_slice(&pad_crc.to_le_bytes());
    assert!(bond_record::decode(&bad_padding).is_none());

    // A genuine legacy BND1 record (zeroed bytes 30..32 and valid CRC-32 over
    // the BND1 layout) is rejected by the magic check.
    let mut legacy = [0u8; bond_record::RECORD_LEN];
    legacy[0..4].copy_from_slice(b"BND1");
    legacy[4..8].copy_from_slice(&7u32.to_le_bytes());
    legacy[8..14].copy_from_slice(&PEER.octets());
    legacy[14..30].copy_from_slice(KEY.as_bytes());
    legacy[30..32].fill(0);
    let legacy_crc = crc32(&legacy[..32]);
    legacy[32..].copy_from_slice(&legacy_crc.to_le_bytes());
    assert!(bond_record::decode(&legacy).is_none());

    // All-zero keys are rejected.
    let mut zero_record = [0u8; bond_record::RECORD_LEN];
    bond_record::encode(
        &bond_record::Bond {
            key: LinkKey::new([0; 16]),
            ..base_bond
        },
        &mut zero_record,
    );
    assert!(bond_record::decode(&zero_record).is_none());

    // Debug keys, ChangedCombination, legacy removed unit keys, and unknown
    // HCI key types are rejected by both the allowlist and decoder.
    for rejected in [
        LinkKeyType::DebugCombination,
        LinkKeyType::ChangedCombination,
        LinkKeyType::Unknown(0x01),
        LinkKeyType::Unknown(0x02),
        LinkKeyType::Unknown(0xff),
    ] {
        assert!(!bond_record::is_persistable_key_type(rejected));
        let mut rejected_record = [0u8; bond_record::RECORD_LEN];
        bond_record::encode(
            &bond_record::Bond {
                key_type: rejected,
                ..base_bond
            },
            &mut rejected_record,
        );
        assert!(bond_record::decode(&rejected_record).is_none());
    }
}

#[test]
fn restoring_the_key_type_answers_link_key_requests_including_after_a_key_change() {
    let pin = PinCode::new(b"0000").unwrap();
    let request = Event::LinkKeyRequest {
        addr: PEER,
        remote_supports_ssp: Some(true),
    };

    // Without a key type, `SecurityManager` at its default level refuses the
    // stored key and forces a new pairing.
    let mut untyped = SecurityManager::new(pin);
    untyped
        .store_link_key(StoredLinkKey::new(PEER, KEY))
        .unwrap();
    untyped.handle_event(&request);
    assert!(matches!(
        untyped.pop_action(),
        Some(SecurityAction::RejectLinkKey { addr, .. }) if addr == PEER
    ));

    // A ChangedCombination notification with no prior typed key leaves
    // `key_type: None`, so examples do not persist or print an untyped key.
    let mut fresh = SecurityManager::new(pin);
    fresh.handle_event(&Event::LinkKeyNotification {
        handle: None,
        addr: PEER,
        key: KEY,
        key_type: LinkKeyType::ChangedCombination,
        bonded: true,
        security: SecurityState::NONE,
    });
    assert_eq!(fresh.link_key(PEER).and_then(|entry| entry.key_type), None);

    // Round-tripping through both the Linux CLI format and the ESP32 flash
    // record keeps the key type, so `SecurityManager` answers positively.
    let formatted = common::format_link_key(&KEY, LinkKeyType::UnauthenticatedCombination);
    let (parsed_key, parsed_type) = common::parse_link_key(&formatted).unwrap();
    let mut linux = SecurityManager::new(pin);
    linux
        .store_link_key(StoredLinkKey::with_type(PEER, parsed_key, parsed_type))
        .unwrap();
    linux.handle_event(&request);
    assert_eq!(
        linux.pop_action(),
        Some(SecurityAction::ReplyLinkKey {
            addr: PEER,
            key: KEY,
            key_type: Some(LinkKeyType::UnauthenticatedCombination),
        })
    );

    // After a controller link-key change (`ChangedCombination`), reading the
    // entry from `SecurityManager` after `handle_event` preserves the replaced
    // key's strength type so the next boot's restored bond is still accepted.
    let changed = LinkKey::new([0x42; 16]);
    linux.handle_event(&Event::LinkKeyNotification {
        handle: None,
        addr: PEER,
        key: changed,
        key_type: LinkKeyType::ChangedCombination,
        bonded: true,
        security: SecurityState::NONE,
    });
    let saved = linux.link_key(PEER).expect("updated bond");
    assert!(saved.bonded);
    assert_eq!(saved.key, changed);
    let saved_type = saved.key_type.expect("preserved strength type");
    assert_eq!(saved_type, LinkKeyType::UnauthenticatedCombination);
    assert!(bond_record::is_persistable_key_type(saved_type));

    // A synthetic all-zero notification is ignored by `SecurityManager`, so
    // matching `stored.key == event_key` prevents re-saving the prior bond.
    let zero_key = LinkKey::new([0; 16]);
    linux.handle_event(&Event::LinkKeyNotification {
        handle: None,
        addr: PEER,
        key: zero_key,
        key_type: LinkKeyType::AuthenticatedCombination,
        bonded: true,
        security: SecurityState::NONE,
    });
    assert_ne!(linux.link_key(PEER).map(|entry| entry.key), Some(zero_key));

    let mut record = [0u8; bond_record::RECORD_LEN];
    bond_record::encode(
        &bond_record::Bond {
            addr: PEER,
            key: saved.key,
            key_type: saved_type,
            sequence: 1,
        },
        &mut record,
    );
    let decoded = bond_record::decode(&record).expect("restored changed bond");
    let mut next_boot = SecurityManager::new(pin);
    next_boot
        .store_link_key(StoredLinkKey::with_type(
            decoded.addr,
            decoded.key,
            decoded.key_type,
        ))
        .unwrap();
    next_boot.handle_event(&request);
    assert_eq!(
        next_boot.pop_action(),
        Some(SecurityAction::ReplyLinkKey {
            addr: PEER,
            key: changed,
            key_type: Some(LinkKeyType::UnauthenticatedCombination),
        })
    );

    // Non-bonding pairings remain marked `bonded: false`, and debug or unknown
    // key types fail `is_persistable_key_type`, so examples skip persisting or
    // printing them.
    let transient = LinkKey::new([0x77; 16]);
    next_boot.handle_event(&Event::LinkKeyNotification {
        handle: None,
        addr: PEER,
        key: transient,
        key_type: LinkKeyType::UnauthenticatedCombination,
        bonded: false,
        security: SecurityState::NONE,
    });
    assert_eq!(
        next_boot.link_key(PEER).map(|entry| entry.bonded),
        Some(false)
    );
}
