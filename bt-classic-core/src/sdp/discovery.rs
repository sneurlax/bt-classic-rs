//! A profile-agnostic client-side SDP discovery state machine.
//!
//! Profiles discover a peer's service record with the same sequence: open an
//! SDP channel, search for one service class (or an AND pattern of several),
//! request a fixed attribute set, collect one usable record, continue while
//! the response is partial, and
//! close the channel. [`Discovery`] implements that sequence; a profile
//! supplies the search pattern, the attributes it needs, and the parsed
//! record type.
//!
//! The state-changing methods queue the corresponding [`DiscoveryAction`];
//! call [`Discovery::pop_action`] to apply them to the core SDP client.

use bt_core::collections::{Deque, Vec};

use crate::sdp::pdu::MAX_SERVICE_UUIDS;
use crate::{AttributeRange, ChannelDirection, ChannelId, sdp::SDP_PSM, sdp::SdpError};
use bt_core::{ConnHandle, Uuid};

/// Maximum number of actions the discovery can have queued at once.
const MAX_DISCOVERY_ACTIONS: usize = 8;

/// Maximum number of channels of earlier discoveries to remember.
const MAX_EARLIER_CHANNELS: usize = 8;

/// An action a profile must apply to the core SDP client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum DiscoveryAction {
    /// Open an SDP channel to the peer.
    Connect(ConnHandle),
    /// Issue a combined service search and attribute request.
    Search(ConnHandle),
    /// Continue an SDP transaction after a partial response.
    Continue(ConnHandle),
    /// Close the SDP channel.
    Disconnect(ConnHandle),
}

/// Why a profile's SDP discovery failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum DiscoveryError {
    /// No usable service record was found.
    NotFound,
    /// The service record or the search pattern was structurally malformed.
    Malformed,
    /// The SDP transaction failed.
    Sdp(SdpError),
    /// The discovery is already active.
    UnexpectedState,
    /// The pending-action queue is full.
    NoResources,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Connecting,
    Searching,
}

enum Pattern {
    Static(&'static [Uuid]),
    Single(Uuid),
    Multiple(Vec<Uuid, MAX_SERVICE_UUIDS>),
}

impl Pattern {
    fn as_slice(&self) -> &[Uuid] {
        match self {
            Self::Static(uuids) => uuids,
            Self::Single(uuid) => core::slice::from_ref(uuid),
            Self::Multiple(uuids) => uuids.as_slice(),
        }
    }
}

/// The shared client-side SDP discovery state machine.
///
/// `T` is the profile's parsed record summary.
pub struct Discovery<T: Copy> {
    phase: Phase,
    handle: Option<ConnHandle>,
    cid: Option<ChannelId>,
    /// The channels that earlier discoveries left behind: with an id the ones
    /// that are closing, without one the ones that may still open.
    earlier: Vec<(ConnHandle, Option<ChannelId>), MAX_EARLIER_CHANNELS>,
    info: Option<T>,
    error: Option<DiscoveryError>,
    pending: Deque<DiscoveryAction, MAX_DISCOVERY_ACTIONS>,
    pattern: Pattern,
    attributes: &'static [AttributeRange],
}

impl<T: Copy> Discovery<T> {
    /// Creates an idle discovery for `pattern` and `attributes`.
    #[must_use]
    pub const fn new(pattern: Uuid, attributes: &'static [AttributeRange]) -> Self {
        Self {
            phase: Phase::Idle,
            handle: None,
            cid: None,
            earlier: Vec::new(),
            info: None,
            error: None,
            pending: Deque::new(),
            pattern: Pattern::Single(pattern),
            attributes,
        }
    }

    /// Creates an idle discovery for a static search `pattern` and
    /// `attributes`.
    ///
    /// This is the constructor the declarative [`SdpProbeDescriptor`](super::SdpProbeDescriptor)
    /// uses so a descriptor's pattern slice is borrowed rather than copied into
    /// the discovery state.
    #[must_use]
    pub const fn new_with_pattern(
        pattern: &'static [Uuid],
        attributes: &'static [AttributeRange],
    ) -> Self {
        Self {
            phase: Phase::Idle,
            handle: None,
            cid: None,
            earlier: Vec::new(),
            info: None,
            error: None,
            pending: Deque::new(),
            pattern: Pattern::Static(pattern),
            attributes,
        }
    }

    /// Starts discovery on `handle` using the configured pattern.
    pub fn start(&mut self, handle: ConnHandle) -> Result<(), DiscoveryError> {
        self.begin(handle)
    }

    /// Starts discovery on `handle` with a different single-UUID pattern.
    pub fn start_with(&mut self, handle: ConnHandle, uuid: Uuid) -> Result<(), DiscoveryError> {
        self.start_with_pattern(handle, core::slice::from_ref(&uuid))
    }

    /// Starts discovery on `handle` with a custom search pattern.
    ///
    /// The pattern must contain between one and [`MAX_SERVICE_UUIDS`] UUIDs;
    /// every UUID must appear in a matching record (an AND search).
    pub fn start_with_pattern(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
    ) -> Result<(), DiscoveryError> {
        if self.phase != Phase::Idle {
            return Err(DiscoveryError::UnexpectedState);
        }
        if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
            return Err(DiscoveryError::Malformed);
        }
        self.pattern = if let [uuid] = pattern {
            Pattern::Single(*uuid)
        } else {
            let mut uuids = Vec::new();
            uuids
                .extend_from_slice(pattern)
                .map_err(|_| DiscoveryError::NoResources)?;
            Pattern::Multiple(uuids)
        };
        self.begin(handle)
    }

    fn begin(&mut self, handle: ConnHandle) -> Result<(), DiscoveryError> {
        if self.phase != Phase::Idle {
            return Err(DiscoveryError::UnexpectedState);
        }
        let pattern = self.pattern.as_slice();
        if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
            return Err(DiscoveryError::Malformed);
        }
        // This discovery uses the channel of an aborted one if that still opens.
        // It asks for a channel in any case, because the earlier request may have
        // failed without an event. The link has one SDP client, so the request
        // waits as long as the other channel is there, and the disconnect at the
        // end takes it back.
        self.pending
            .push_back(DiscoveryAction::Connect(handle))
            .map_err(|_| DiscoveryError::NoResources)?;
        self.phase = Phase::Connecting;
        self.handle = Some(handle);
        self.info = None;
        self.error = None;
        Ok(())
    }

    /// Returns whether discovery is in progress.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    /// Returns the SDP channel, once open.
    pub const fn cid(&self) -> Option<ChannelId> {
        self.cid
    }

    /// Returns whether this discovery owns the active SDP transaction on
    /// `handle`.
    ///
    /// Discovery owns the core SDP client only once its outbound channel is
    /// open. A discovery still connecting, or following another link, must
    /// ignore SDP client events that belong to another profile's transaction.
    #[must_use]
    pub fn owns_transaction(&self, handle: ConnHandle) -> bool {
        self.phase == Phase::Searching && self.handle == Some(handle)
    }

    /// Abandons an active discovery and closes its channel.
    ///
    /// A channel that is still opening is closed once it is open, unless the next
    /// discovery on the same connection starts before that and uses it. Until the
    /// peer has answered, the channel occupies the SDP client of the connection.
    pub fn abort(&mut self, handle: ConnHandle) {
        if !self.is_active() {
            return;
        }
        let active = self.handle.unwrap_or(handle);
        let cid = self.cid;
        let mut queued = self.pending.iter();
        let applied = !queued.any(|action| matches!(action, DiscoveryAction::Connect(_)));
        self.end();
        if let Some(cid) = cid {
            self.close(active, cid);
        } else if applied {
            self.remember(active, None);
        }
    }

    /// Ends the discovery, but keeps the work that earlier ones left.
    fn end(&mut self) {
        self.phase = Phase::Idle;
        self.handle = None;
        self.cid = None;
        self.pending
            .retain(|action| matches!(action, DiscoveryAction::Disconnect(_)));
    }

    fn close(&mut self, handle: ConnHandle, cid: ChannelId) {
        self.remember(handle, Some(cid));
        self.queue_disconnect(handle);
    }

    fn queue_disconnect(&mut self, handle: ConnHandle) {
        let action = DiscoveryAction::Disconnect(handle);
        if !self.pending.iter().any(|queued| *queued == action) {
            let _ = self.pending.push_back(action);
        }
    }

    fn remember(&mut self, handle: ConnHandle, cid: Option<ChannelId>) {
        if self.earlier.contains(&(handle, cid)) {
            return;
        }
        if self.earlier.is_full()
            && let (oldest, None) = self.earlier.remove(0)
        {
            // Nobody would close it later.
            self.queue_disconnect(oldest);
        }
        let _ = self.earlier.push((handle, cid));
    }

    /// Forgets a channel and returns whether an earlier discovery left it.
    fn forget(&mut self, handle: ConnHandle, cid: Option<ChannelId>) -> bool {
        let count = self.earlier.len();
        self.earlier.retain(|channel| *channel != (handle, cid));
        self.earlier.len() < count
    }

    /// Forgets the connection `handle`, which went down.
    ///
    /// A discovery on another connection goes on, and the channels that earlier
    /// ones left there are still closed.
    pub fn link_down(&mut self, handle: ConnHandle) {
        if self.handle == Some(handle) {
            self.end();
        }
        self.earlier.retain(|(link, _)| *link != handle);
        self.pending
            .retain(|action| *action != DiscoveryAction::Disconnect(handle));
    }

    /// Resets discovery on every connection without queueing an action.
    pub fn reset(&mut self) {
        self.phase = Phase::Idle;
        self.handle = None;
        self.cid = None;
        self.earlier.clear();
        self.info = None;
        self.error = None;
        self.pending.clear();
    }

    /// Adopts a locally initiated SDP channel and queues the search.
    ///
    /// An inbound channel belongs to the core SDP server and is ignored; it can
    /// complete concurrently with discovery on the same link. Channels on a
    /// different connection are ignored as well. The channel of an aborted
    /// discovery is closed.
    pub fn on_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
    ) {
        if psm != SDP_PSM || direction != ChannelDirection::Outbound {
            return;
        }
        let abandoned = self.forget(handle, None);
        if !self.is_active() || self.handle != Some(handle) {
            if abandoned {
                self.close(handle, cid);
            }
            return;
        }
        self.cid = Some(cid);
        if self.phase == Phase::Connecting {
            self.pending
                .retain(|action| !matches!(action, DiscoveryAction::Connect(h) if *h == handle));
            self.phase = Phase::Searching;
            let _ = self.pending.push_back(DiscoveryAction::Search(handle));
        }
    }

    /// Handles the close of the channel discovery owns.
    ///
    /// An outbound SDP connection can fail before a channel is opened (for
    /// example when the peer refuses the L2CAP connection request). The
    /// channel id is only learned from [`Self::on_channel_opened`], so nothing
    /// can be matched by cid while `Connecting`; a close of an outbound SDP
    /// channel on the target connection in that phase fails the active
    /// discovery instead of leaving it stuck. Closes of other PSMs, inbound
    /// channels, channels on another connection, or the channel of an earlier
    /// discovery are ignored.
    pub fn on_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
    ) -> Result<(), DiscoveryError> {
        if psm != SDP_PSM || direction != ChannelDirection::Outbound {
            return Ok(());
        }
        if self.forget(handle, Some(cid)) {
            return Ok(());
        }
        let abandoned = self.forget(handle, None);
        let own = self.handle == Some(handle);
        let lost = own && self.cid == Some(cid);
        let failed = lost || (own && self.phase == Phase::Connecting);
        if failed {
            self.end();
        }
        if abandoned || lost {
            // An aborted discovery may have asked for this channel. The request
            // of a later one has waited for it since then and is taken back.
            self.queue_disconnect(handle);
        }
        if failed {
            return Err(DiscoveryError::NotFound);
        }
        Ok(())
    }

    /// Records a parsed service record for the transaction on `handle`.
    ///
    /// Returns whether the record belonged to this discovery's transaction;
    /// events outside it are ignored. `Ok(None)` means the record parsed but
    /// is not usable for this profile. A [`DiscoveryError::NotFound`] is
    /// treated the same way; other errors are remembered and reported when
    /// the transaction completes.
    pub fn on_record(
        &mut self,
        handle: ConnHandle,
        result: Result<Option<T>, DiscoveryError>,
    ) -> bool {
        if !self.owns_transaction(handle) {
            return false;
        }
        match result {
            Ok(Some(info)) => self.info = Some(info),
            Ok(None) | Err(DiscoveryError::NotFound) => {}
            Err(error) => self.error = Some(error),
        }
        true
    }

    /// Completes discovery, queues the channel close, and returns the record.
    ///
    /// Returns `Ok(None)` when this discovery does not own the active
    /// transaction on `handle`, so a profile that receives a broadcast SDP
    /// event ignores another transaction without treating it as an error.
    pub fn on_complete(&mut self, handle: ConnHandle) -> Result<Option<T>, DiscoveryError> {
        if !self.owns_transaction(handle) {
            return Ok(None);
        }
        self.abort(handle);
        match self.info.take() {
            Some(info) => Ok(Some(info)),
            None => Err(self.error.take().unwrap_or(DiscoveryError::NotFound)),
        }
    }

    /// Queues a continuation after a partial response.
    pub fn on_more(&mut self, handle: ConnHandle) {
        if self.owns_transaction(handle) {
            let _ = self.pending.push_back(DiscoveryAction::Continue(handle));
        }
    }

    /// Abandons discovery after an SDP transaction error.
    ///
    /// Returns `None` when the error belongs to another transaction, so a
    /// broadcast SDP event cannot fail an idle profile.
    #[must_use]
    pub fn on_error(&mut self, handle: ConnHandle, error: SdpError) -> Option<DiscoveryError> {
        if !self.owns_transaction(handle) {
            return None;
        }
        self.abort(handle);
        Some(DiscoveryError::Sdp(error))
    }

    /// Returns the next queued action.
    pub fn pop_action(&mut self) -> Option<DiscoveryAction> {
        self.pending.pop_front()
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Returns the current service search pattern.
    #[must_use]
    pub fn pattern(&self) -> &[Uuid] {
        self.pattern.as_slice()
    }

    /// Returns the attribute ranges to request.
    #[must_use]
    pub const fn attributes(&self) -> &'static [AttributeRange] {
        self.attributes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MIN_DYNAMIC_CID;

    static ATTRIBUTES: [AttributeRange; 1] = [AttributeRange::single(0x0001)];

    fn handle() -> ConnHandle {
        ConnHandle::new(0x0001).unwrap()
    }

    fn cid() -> ChannelId {
        ChannelId::new(MIN_DYNAMIC_CID).unwrap()
    }

    #[test]
    fn successful_discovery_walks_connect_search_continue_and_disconnect() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);

        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(discovery.cid(), Some(cid()));
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Search(handle))
        );

        discovery.on_record(handle, Ok(Some(7)));
        discovery.on_more(handle);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Continue(handle))
        );

        assert_eq!(discovery.on_complete(handle), Ok(Some(7)));
        assert!(!discovery.is_active());
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
    }

    #[test]
    fn inbound_channels_are_ignored() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Inbound);
        assert_eq!(discovery.cid(), None);
        assert_eq!(discovery.pop_action(), None);
    }

    #[test]
    fn unusable_records_are_not_returned() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Search(handle))
        );
        discovery.on_record(handle, Ok(None));
        assert_eq!(discovery.on_complete(handle), Err(DiscoveryError::NotFound));
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
    }

    #[test]
    fn start_with_pattern_retains_every_uuid() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        let pattern = [Uuid::Uuid16(0x1101), Uuid::Uuid16(0x0008)];

        discovery.start_with_pattern(handle, &pattern).unwrap();
        assert_eq!(discovery.pattern(), &pattern);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        let _ = discovery.pop_action();
        assert_eq!(discovery.pattern(), &pattern);
    }

    #[test]
    fn start_with_pattern_rejects_empty_and_oversized_patterns() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        assert_eq!(
            discovery.start_with_pattern(handle, &[]),
            Err(DiscoveryError::Malformed)
        );
        let too_many = [Uuid::Uuid16(0x1101); MAX_SERVICE_UUIDS + 1];
        assert_eq!(
            discovery.start_with_pattern(handle, &too_many),
            Err(DiscoveryError::Malformed)
        );
        assert!(!discovery.is_active());
        assert_eq!(discovery.pattern(), &[Uuid::Uuid16(0x1101)]);
    }

    #[test]
    fn channel_close_while_connecting_fails_the_discovery() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        // The peer refuses the connection before any channel is opened.
        assert_eq!(
            discovery.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Outbound),
            Err(DiscoveryError::NotFound)
        );
        assert!(!discovery.is_active());
        assert!(!discovery.has_action());
        // The link can be retried once the failure has been reported.
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );
    }

    #[test]
    fn a_restart_closes_the_previous_channel_and_ignores_its_close() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();
        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        let _ = discovery.pop_action();

        discovery.abort(handle);
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );
        assert_eq!(
            discovery.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Outbound),
            Ok(())
        );
        assert!(discovery.is_active());

        let next = ChannelId::new(MIN_DYNAMIC_CID + 1).unwrap();
        discovery.on_channel_opened(handle, next, SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(discovery.cid(), Some(next));
    }

    #[test]
    fn an_abandoned_channel_is_closed_once_it_opens() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();
        discovery.abort(handle);
        assert!(!discovery.is_active());
        assert_eq!(discovery.pop_action(), None);

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
        assert!(!discovery.is_active());
    }

    #[test]
    fn a_restart_takes_over_an_abandoned_channel() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();
        discovery.abort(handle);
        discovery.start(handle).unwrap();
        // The earlier channel may never open, so this one is always asked for.
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Search(handle))
        );
    }

    /// Adopting an abandoned channel before the restarted `Connect` is polled
    /// drops the redundant `Connect` action instead of queuing it behind `Search`.
    #[test]
    fn adopting_an_abandoned_channel_drops_unpolled_connect() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();
        discovery.abort(handle);
        discovery.start(handle).unwrap();

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Search(handle))
        );
        assert_eq!(discovery.pop_action(), None);
    }

    /// The restarted discovery shares the fate of the channel it waits for, and
    /// takes back its own request.
    #[test]
    fn a_restart_fails_with_the_abandoned_channel() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();
        discovery.abort(handle);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();

        assert_eq!(
            discovery.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Outbound),
            Err(DiscoveryError::NotFound)
        );
        assert!(!discovery.is_active());
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
        assert_eq!(discovery.pop_action(), None);
    }

    #[test]
    fn aborts_on_several_connections_close_every_channel() {
        let handles = [1, 2, 3].map(|raw| ConnHandle::new(raw).unwrap());
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        for handle in handles {
            discovery.start(handle).unwrap();
            assert_eq!(
                discovery.pop_action(),
                Some(DiscoveryAction::Connect(handle))
            );
            discovery.abort(handle);
        }
        assert_eq!(discovery.pop_action(), None);
        for handle in handles {
            discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        }
        for handle in handles {
            assert_eq!(
                discovery.pop_action(),
                Some(DiscoveryAction::Disconnect(handle))
            );
        }
    }

    /// Goes to another connection and back before the first channel is open.
    #[test]
    fn a_discovery_can_return_to_the_channel_it_left() {
        let (first, second) = (handle(), ConnHandle::new(0x0002).unwrap());
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        for handle in [first, second] {
            discovery.start(handle).unwrap();
            assert_eq!(
                discovery.pop_action(),
                Some(DiscoveryAction::Connect(handle))
            );
            discovery.abort(handle);
        }
        discovery.start(first).unwrap();
        discovery.on_channel_opened(first, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(discovery.pop_action(), Some(DiscoveryAction::Search(first)));
        assert_eq!(discovery.pop_action(), None);

        discovery.on_channel_opened(second, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(second))
        );
        assert!(discovery.owns_transaction(first));
    }

    /// Two earlier channels close while the next discovery waits for its own.
    #[test]
    fn a_discovery_survives_the_close_of_every_earlier_channel() {
        let (first, second) = (handle(), ConnHandle::new(0x0002).unwrap());
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        for handle in [first, second] {
            discovery.start(handle).unwrap();
            discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
            discovery.abort(handle);
        }
        discovery.start(first).unwrap();
        for handle in [first, second] {
            assert_eq!(
                discovery.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Outbound),
                Ok(())
            );
        }
        assert!(discovery.is_active());
    }

    /// Starts a discovery and aborts it while its channel is opening.
    fn start_and_abort(discovery: &mut Discovery<u16>, handle: ConnHandle) {
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );
        discovery.abort(handle);
        assert_eq!(discovery.pop_action(), None);
    }

    #[test]
    fn a_connection_that_ends_takes_only_its_own_channels() {
        let (first, second) = (handle(), ConnHandle::new(0x0002).unwrap());
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        start_and_abort(&mut discovery, first);
        discovery.start(second).unwrap();
        discovery.link_down(second);
        assert!(!discovery.is_active());
        assert_eq!(discovery.pop_action(), None);

        discovery.on_channel_opened(first, cid(), SDP_PSM, ChannelDirection::Outbound);
        discovery.link_down(second);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(first))
        );

        discovery.start(first).unwrap();
        discovery.link_down(second);
        assert!(discovery.is_active());
        discovery.link_down(first);
        assert!(!discovery.is_active());
    }

    /// The request of the second discovery waits behind that of the first one.
    #[test]
    fn a_refusal_takes_back_the_request_of_a_later_discovery() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        start_and_abort(&mut discovery, handle);
        start_and_abort(&mut discovery, handle);
        assert_eq!(
            discovery.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Outbound),
            Ok(())
        );
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
    }

    #[test]
    fn a_refusal_keeps_the_close_on_another_connection() {
        let (first, second) = (handle(), ConnHandle::new(0x0002).unwrap());
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        start_and_abort(&mut discovery, first);
        discovery.start(second).unwrap();
        let _ = discovery.pop_action();

        // Both answers arrive before the actions are applied.
        discovery.on_channel_opened(first, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(
            discovery.on_channel_closed(second, cid(), SDP_PSM, ChannelDirection::Outbound),
            Err(DiscoveryError::NotFound)
        );
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(first))
        );
        assert_eq!(discovery.pop_action(), None);
    }

    #[test]
    fn abort_takes_back_a_connect_that_was_not_polled() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        discovery.abort(handle);
        assert_eq!(discovery.pop_action(), None);
        start_and_abort(&mut discovery, handle);

        // The close of another channel is queued behind the connect.
        let other = ConnHandle::new(0x0002).unwrap();
        discovery.start(other).unwrap();
        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        discovery.abort(other);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
        discovery.on_channel_opened(other, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(discovery.pop_action(), None);
    }

    #[test]
    fn unrelated_channel_closes_do_not_fail_connecting_discovery() {
        let handle = handle();
        let other_handle = ConnHandle::new(2).unwrap();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();

        // Another PSM, an inbound SDP channel, and a channel on another
        // connection are all ignored while the SDP channel is connecting.
        assert_eq!(
            discovery.on_channel_closed(handle, cid(), 0x0019, ChannelDirection::Outbound,),
            Ok(())
        );
        assert_eq!(
            discovery.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Inbound,),
            Ok(())
        );
        assert_eq!(
            discovery.on_channel_closed(other_handle, cid(), SDP_PSM, ChannelDirection::Outbound,),
            Ok(())
        );
        assert!(discovery.is_active());

        // Only an outbound SDP channel close on the target connection fails it.
        assert_eq!(
            discovery.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Outbound),
            Err(DiscoveryError::NotFound)
        );
        assert!(!discovery.is_active());
    }

    #[test]
    fn other_connections_are_not_adopted() {
        let handle = handle();
        let other_handle = ConnHandle::new(2).unwrap();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();

        discovery.on_channel_opened(other_handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(discovery.cid(), None);
        assert!(!discovery.has_action());
    }

    #[test]
    fn channel_loss_and_sdp_errors_release_the_channel() {
        let handle = handle();

        let mut closed = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        closed.start(handle).unwrap();
        let _ = closed.pop_action();
        closed.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        let _ = closed.pop_action();
        assert_eq!(
            closed.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Outbound),
            Err(DiscoveryError::NotFound)
        );
        assert!(!closed.is_active());

        let mut failed = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        failed.start(handle).unwrap();
        let _ = failed.pop_action();
        failed.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        let _ = failed.pop_action();
        assert_eq!(
            failed.on_error(handle, SdpError::Malformed),
            Some(DiscoveryError::Sdp(SdpError::Malformed))
        );
        assert!(!failed.is_active());
        assert_eq!(
            failed.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
    }

    #[test]
    fn events_outside_an_owned_transaction_are_ignored() {
        let handle = handle();
        let other_handle = ConnHandle::new(2).unwrap();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();
        assert!(!discovery.owns_transaction(handle));

        // A profile that is still connecting must not consume another
        // profile's SDP transaction on the same link.
        discovery.on_record(handle, Ok(Some(7)));
        discovery.on_more(handle);
        assert_eq!(discovery.pop_action(), None);
        assert_eq!(discovery.on_complete(handle), Ok(None));
        assert!(discovery.is_active());

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        let _ = discovery.pop_action();
        assert!(discovery.owns_transaction(handle));
        assert!(!discovery.owns_transaction(other_handle));

        // Once it owns the transaction, another link's completion is ignored.
        assert_eq!(discovery.on_complete(other_handle), Ok(None));
        assert_eq!(discovery.on_error(other_handle, SdpError::Malformed), None);
        assert!(discovery.is_active());
        discovery.on_record(handle, Ok(Some(7)));
        assert_eq!(discovery.on_complete(handle), Ok(Some(7)));
    }

    #[test]
    fn a_full_action_queue_leaves_discovery_idle_and_deduplicates_disconnects() {
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        // Repeated aborts on one link deduplicate its Disconnect action.
        let one = ConnHandle::new(1).unwrap();
        for n in 0..10u16 {
            discovery.start(one).unwrap();
            discovery.on_channel_opened(
                one,
                ChannelId::new(MIN_DYNAMIC_CID + n).unwrap(),
                SDP_PSM,
                ChannelDirection::Outbound,
            );
            discovery.abort(one);
        }
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(one))
        );
        assert_eq!(discovery.pop_action(), None);

        // Filling all 8 action slots with distinct disconnects must not wedge
        // a failing start() in Connecting.
        for raw in 1..=MAX_DISCOVERY_ACTIONS as u16 {
            let link = ConnHandle::new(raw).unwrap();
            discovery
                .pending
                .push_back(DiscoveryAction::Disconnect(link))
                .unwrap();
        }
        let extra = ConnHandle::new(9).unwrap();
        assert_eq!(discovery.start(extra), Err(DiscoveryError::NoResources));
        assert!(!discovery.is_active());
        while discovery.pop_action().is_some() {}
        discovery.start(extra).unwrap();
        assert!(discovery.is_active());
    }

    #[test]
    fn abort_closes_the_active_handle_even_if_another_is_passed() {
        let active = ConnHandle::new(1).unwrap();
        let wrong = ConnHandle::new(2).unwrap();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(active).unwrap();
        let _ = discovery.pop_action();
        discovery.on_channel_opened(active, cid(), SDP_PSM, ChannelDirection::Outbound);
        let _ = discovery.pop_action();
        discovery.abort(wrong);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(active))
        );
    }
}
