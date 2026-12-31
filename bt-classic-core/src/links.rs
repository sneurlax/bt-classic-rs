//! The ACL links that are up, for profiles that connect to a device address.

use bt_core::collections::Vec;
use bt_core::{BdAddr, ConnHandle, warn};

use crate::{LinkEvent, SecurityState};

/// Maximum number of links to remember. A piconet has at most seven active
/// peripherals. With `alloc`, where unused places cost nothing, it is as many
/// as [`crate::DefaultHost`] can have.
const MAX_LINKS: usize = if cfg!(feature = "alloc") { 16 } else { 8 };

/// An ACL link and how secure it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Link {
    /// Connection handle.
    pub handle: ConnHandle,
    /// Remote address, or [`BdAddr::NULL`] for a link that came up before the
    /// table was made.
    pub addr: BdAddr,
    /// Current security state.
    pub security: SecurityState,
}

/// The ACL links that are up.
///
/// The host reports a link and its security when they change, which can be long
/// before a profile is asked to connect to that device. A profile that takes an
/// address finds the link here.
#[derive(Clone, Debug, Default)]
pub struct Links(Vec<Link, MAX_LINKS>);

impl Links {
    /// Creates an empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Follows the links that come and go. Every link event belongs here.
    pub fn update(&mut self, event: LinkEvent) {
        match event {
            LinkEvent::Connected { handle, addr } => {
                self.0
                    .retain(|link| link.handle != handle && (addr.is_null() || link.addr != addr));
                self.insert(handle, addr, SecurityState::NONE);
            }
            LinkEvent::Disconnected { handle, .. } => {
                self.0.retain(|link| link.handle != handle);
            }
            LinkEvent::SecurityState { handle, state } => {
                if let Some(link) = self.0.iter_mut().find(|link| link.handle == handle) {
                    link.security = state;
                } else if state != SecurityState::NONE {
                    // The link came up before this table was made. An empty
                    // state is not worth a place, and the link can be gone.
                    self.insert(handle, BdAddr::NULL, state);
                }
            }
            LinkEvent::SecurityRequired { .. } => {}
        }
    }

    fn insert(&mut self, handle: ConnHandle, addr: BdAddr, security: SecurityState) {
        let link = Link {
            handle,
            addr,
            security,
        };
        if self.0.push(link).is_err() {
            warn!(
                "links",
                "too many links to remember",
                u16("handle", handle.raw())
            );
        }
    }

    /// Returns the link to `addr`, if it is up and came up after the table was
    /// made.
    #[must_use]
    pub fn by_addr(&self, addr: BdAddr) -> Option<Link> {
        if addr.is_null() {
            return None;
        }
        self.0.iter().find(|link| link.addr == addr).copied()
    }

    /// Returns the link with this handle, if it is up.
    #[must_use]
    pub fn by_handle(&self, handle: ConnHandle) -> Option<Link> {
        self.0.iter().find(|link| link.handle == handle).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EncryptionEnabled;
    use bt_core::Status;

    const HEADSET: BdAddr = BdAddr::new([1; 6]);
    const KEYBOARD: BdAddr = BdAddr::new([2; 6]);

    fn handle(raw: u16) -> ConnHandle {
        ConnHandle::new(raw).unwrap()
    }

    fn up(raw: u16, addr: BdAddr) -> LinkEvent {
        let handle = handle(raw);
        LinkEvent::Connected { handle, addr }
    }

    fn down(raw: u16) -> LinkEvent {
        LinkEvent::Disconnected {
            handle: handle(raw),
            reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
        }
    }

    fn encrypted(raw: u16) -> LinkEvent {
        LinkEvent::SecurityState {
            handle: handle(raw),
            state: SecurityState {
                encryption: EncryptionEnabled::On,
                ..SecurityState::NONE
            },
        }
    }

    #[test]
    fn each_device_has_its_own_link() {
        let mut links = Links::new();
        links.update(up(1, KEYBOARD));
        links.update(up(2, HEADSET));
        links.update(encrypted(2));
        // The link of a device that is not in the table.
        links.update(encrypted(3));

        let keyboard = links.by_addr(KEYBOARD).unwrap();
        assert_eq!(
            (keyboard.handle, keyboard.security),
            (handle(1), SecurityState::NONE)
        );
        let headset = links.by_addr(HEADSET).unwrap();
        assert_eq!(headset.handle, handle(2));
        assert_eq!(headset.security.encryption, EncryptionEnabled::On);

        assert_eq!(links.by_handle(handle(2)), Some(headset));

        links.update(down(1));
        assert_eq!(links.by_addr(KEYBOARD), None);
        assert_eq!(links.by_handle(handle(1)), None);
        assert_eq!(links.by_addr(HEADSET), Some(headset));
    }

    #[test]
    fn a_link_from_before_the_table_has_no_address() {
        let mut links = Links::new();
        // This is also what the host reports for a link that is gone.
        links.update(LinkEvent::SecurityState {
            handle: handle(1),
            state: SecurityState::NONE,
        });
        assert_eq!(links.by_handle(handle(1)), None);

        links.update(encrypted(1));
        let link = links.by_handle(handle(1)).unwrap();
        assert!(link.addr.is_null());
        assert_eq!(links.by_addr(BdAddr::NULL), None);
        assert_eq!(link.security.encryption, EncryptionEnabled::On);

        links.update(down(1));
        assert_eq!(links.by_handle(handle(1)), None);
    }

    #[test]
    fn a_new_link_starts_without_security() {
        // The controller may assign the same handle again, or a new one before
        // the end of the old link was reported.
        for next in [1, 2] {
            let mut links = Links::new();
            links.update(up(1, HEADSET));
            links.update(encrypted(1));
            links.update(up(next, HEADSET));
            let link = links.by_addr(HEADSET).unwrap();
            assert_eq!(
                (link.handle, link.security),
                (handle(next), SecurityState::NONE)
            );
        }
    }

    #[test]
    fn a_null_address_connect_does_not_wipe_preexisting_security_links() {
        let mut links = Links::new();
        links.update(encrypted(1));
        links.update(up(2, BdAddr::NULL));
        assert!(links.by_handle(handle(1)).is_some());
        assert!(links.by_handle(handle(2)).is_some());
    }

    #[test]
    fn a_full_table_keeps_the_links_it_has() {
        let mut links = Links::new();
        let device = |raw: u16| BdAddr::new([raw as u8; 6]);
        for raw in 1..=MAX_LINKS as u16 + 1 {
            links.update(up(raw, device(raw)));
        }
        assert!((1..=MAX_LINKS as u16).all(|raw| links.by_addr(device(raw)).is_some()));
        assert_eq!(links.by_addr(device(MAX_LINKS as u16 + 1)), None);
    }
}
