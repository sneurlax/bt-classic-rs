//! The persisted bond record: magic, sequence, address, key, key type, and
//! CRC-32.
//!
//! The record is self-describing so the flash-backed bond store can pick the
//! newest of two sectors and reject a torn write without trusting the flash
//! contents. Its length is a multiple of four because the ESP32 flash driver
//! reads and writes whole words.

use bt_core::{BdAddr, LinkKey, LinkKeyType};

/// Marks a record written by this firmware. Records with `BND1` have no key
/// type.
const MAGIC: [u8; 4] = *b"BND2";

/// Number of bytes in a record: magic, sequence, address, key, key type, one
/// padding byte, and CRC-32. Kept word-aligned for the flash driver.
pub const RECORD_LEN: usize = 36;

/// Offset of the CRC-32, which covers everything before it. Also the end of
/// the meaningful data; the byte before it is padding.
const CRC_OFFSET: usize = 32;

/// A stored pairing.
///
/// Deliberately not `Debug`/`Format`: it holds the link key, which stays out of
/// logs.
#[derive(Clone, Copy)]
pub struct Bond {
    /// The bonded peer.
    pub addr: BdAddr,
    /// The link key the controller generated for it.
    pub key: LinkKey,
    /// The type of the key. Without it, nobody knows how strong the key is, and
    /// the security manager does not use it.
    pub key_type: LinkKeyType,
    /// The record's sequence number, used to pick the newest sector.
    pub sequence: u32,
}

/// Returns whether `key_type` identifies a BR/EDR link key strength that may
/// be persisted in flash and restored on the next boot.
///
/// Rejects [`LinkKeyType::ChangedCombination`] (an HCI notification tag rather
/// than a key strength), [`LinkKeyType::DebugCombination`] (Core v5.4 Vol 2
/// Part H §7.1 forbids storing debug link keys in non-volatile memory), and
/// [`LinkKeyType::Unknown`].
pub const fn is_persistable_key_type(key_type: LinkKeyType) -> bool {
    matches!(
        key_type,
        LinkKeyType::Combination
            | LinkKeyType::UnauthenticatedCombination
            | LinkKeyType::AuthenticatedCombination
            | LinkKeyType::UnauthenticatedCombinationP256
            | LinkKeyType::AuthenticatedCombinationP256
    )
}

/// Encodes `bond` into `record`.
pub fn encode(bond: &Bond, record: &mut [u8; RECORD_LEN]) {
    record[0..4].copy_from_slice(&MAGIC);
    record[4..8].copy_from_slice(&bond.sequence.to_le_bytes());
    record[8..14].copy_from_slice(&bond.addr.octets());
    record[14..30].copy_from_slice(bond.key.as_bytes());
    record[30] = bond.key_type.to_hci();
    record[31] = 0;
    let crc = crc32(&record[..CRC_OFFSET]);
    record[CRC_OFFSET..].copy_from_slice(&crc.to_le_bytes());
}

/// Decodes a record, or returns `None` if it is empty, damaged, has non-zero
/// reserved padding, carries an all-zero key, or has a non-persistable key type.
pub fn decode(record: &[u8; RECORD_LEN]) -> Option<Bond> {
    if record[..4] != MAGIC {
        return None;
    }
    let crc = u32::from_le_bytes(record[CRC_OFFSET..].try_into().ok()?);
    if crc != crc32(&record[..CRC_OFFSET]) {
        return None;
    }
    if record[31] != 0 {
        return None;
    }

    let sequence = u32::from_le_bytes(record[4..8].try_into().ok()?);
    let mut addr = [0u8; 6];
    addr.copy_from_slice(&record[8..14]);
    let mut key = [0u8; 16];
    key.copy_from_slice(&record[14..30]);
    let key = LinkKey::new(key);
    let key_type = LinkKeyType::from_hci(record[30])?;
    if key.is_zero() || !is_persistable_key_type(key_type) {
        return None;
    }

    Some(Bond {
        addr: BdAddr::new(addr),
        key,
        key_type,
        sequence,
    })
}

/// CRC-32 (the reflected IEEE polynomial used by zlib).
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
