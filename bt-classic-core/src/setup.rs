//! Bookkeeping for the L2CAP channels that a profile facade is opening.
//!
//! A channel request cannot be taken back once it has left. Its answer may come
//! after the application gave up, or during the next attempt. It never comes when
//! the host refused the request. [`ChannelSetup`] tells these cases apart, so that
//! a facade neither keeps a channel nobody wants nor waits for a lost answer.

use bt_core::collections::Deque;

use crate::{ChannelDirection, ChannelId};

/// The number of channels of one kind that [`ChannelSetup`] tracks.
const MAX_CHANNELS: usize = 4;

/// What a facade does with a channel that opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum OpenedChannel {
    /// Use the channel.
    Wanted,
    /// Close the channel. The request was given up on, or another one was faster.
    Unwanted,
    /// Do nothing. The channel is not one of this facade, or it is closing.
    Unknown,
}

/// The request for a channel on a PSM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Request {
    /// There is none, or it was answered.
    #[default]
    None,
    /// The facade still holds the action.
    Queued(u16),
    /// The action has left, and there is no answer yet.
    Sent(u16),
}

/// The channels of one link that a facade is opening or closing.
///
/// A facade opens one channel after the other, so there is one request at a time.
#[derive(Debug, Default)]
pub struct ChannelSetup {
    request: Request,
    /// A request was given up on. The peer may still accept it.
    given_up: bool,
    /// The PSMs of the channels this side accepted that are not open yet.
    accepted: Deque<(u16, ChannelId), MAX_CHANNELS>,
    /// The channels this side asked to close.
    closing: Deque<ChannelId, MAX_CHANNELS>,
}

impl ChannelSetup {
    /// Creates a setup without channels.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            request: Request::None,
            given_up: false,
            accepted: Deque::new(),
            closing: Deque::new(),
        }
    }

    /// Records that the facade queued the request for a channel on `psm`.
    pub const fn request(&mut self, psm: u16) {
        self.request = Request::Queued(psm);
    }

    /// Records that the request for a channel on `psm` leaves the facade.
    pub fn sent(&mut self, psm: u16) {
        if self.request == Request::Queued(psm) {
            self.request = Request::Sent(psm);
        }
    }

    /// Records that this side accepts `cid` on `psm`. Returns `false` when the peer
    /// opens too many channels at once and this one is to be rejected.
    #[must_use]
    pub fn accept(&mut self, psm: u16, cid: ChannelId) -> bool {
        self.accepted.push_back((psm, cid)).is_ok()
    }

    /// Records that this side closes `cid`, so that its close is not taken for the
    /// answer to a request.
    pub fn close(&mut self, cid: ChannelId) {
        if self.closing.is_full() {
            self.closing.pop_front();
        }
        let _ = self.closing.push_back(cid);
    }

    /// Returns whether a channel may still open that the facade wants.
    #[must_use]
    pub fn is_opening(&self) -> bool {
        self.request != Request::None || !self.accepted.is_empty()
    }

    /// Stops waiting for channels. Returns the accepted ones one by one, and the
    /// facade closes them. It also drops a request that it still holds.
    pub fn give_up(&mut self) -> Option<ChannelId> {
        self.given_up |= matches!(core::mem::take(&mut self.request), Request::Sent(_));
        self.accepted.pop_front().map(|(_, cid)| cid)
    }

    /// Handles a channel that opened on one of the facade's PSMs.
    ///
    /// The first channel that opens answers the request, although an earlier
    /// request may have opened it.
    pub fn on_channel_opened(
        &mut self,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
    ) -> OpenedChannel {
        if direction == ChannelDirection::Inbound {
            return if self.remove_accepted(cid) {
                OpenedChannel::Wanted
            } else {
                OpenedChannel::Unknown
            };
        }
        if self.request == Request::Sent(psm) {
            self.request = Request::None;
            return OpenedChannel::Wanted;
        }
        if self.given_up {
            self.close(cid);
            return OpenedChannel::Unwanted;
        }
        OpenedChannel::Unknown
    }

    /// Handles the close of a channel on one of the facade's PSMs. Returns whether
    /// it refuses the request, and the peer is not opening such a channel itself.
    pub fn on_channel_closed(
        &mut self,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
    ) -> bool {
        let closing = self.closing.len();
        self.closing.retain(|closed| *closed != cid);
        if self.closing.len() < closing || self.remove_accepted(cid) {
            return false;
        }
        if direction == ChannelDirection::Inbound || self.request != Request::Sent(psm) {
            return false;
        }
        self.request = Request::None;
        !(&self.accepted)
            .into_iter()
            .any(|(accepted, _)| *accepted == psm)
    }

    fn remove_accepted(&mut self, cid: ChannelId) -> bool {
        let accepted = self.accepted.len();
        self.accepted.retain(|(_, channel)| *channel != cid);
        self.accepted.len() < accepted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ChannelDirection::{Inbound, Outbound};

    const PSM: u16 = 0x0011;
    const OTHER_PSM: u16 = 0x0013;

    fn cid(raw: u16) -> ChannelId {
        ChannelId::new(raw).unwrap()
    }

    fn send(setup: &mut ChannelSetup) {
        setup.request(PSM);
        setup.sent(PSM);
    }

    #[test]
    fn answers_belong_to_the_request() {
        let mut setup = ChannelSetup::new();
        assert_eq!(
            setup.on_channel_opened(cid(0x40), PSM, Outbound),
            OpenedChannel::Unknown
        );

        setup.request(PSM);
        assert!(setup.is_opening());
        assert!(!setup.on_channel_closed(cid(0x40), PSM, Outbound));
        setup.sent(OTHER_PSM);
        assert!(!setup.on_channel_closed(cid(0x40), PSM, Outbound));
        setup.sent(PSM);
        assert!(!setup.on_channel_closed(cid(0x40), OTHER_PSM, Outbound));
        assert!(!setup.on_channel_closed(cid(0x40), PSM, Inbound));
        assert!(setup.on_channel_closed(cid(0x40), PSM, Outbound));
        assert!(!setup.is_opening());

        send(&mut setup);
        assert_eq!(
            setup.on_channel_opened(cid(0x41), PSM, Outbound),
            OpenedChannel::Wanted
        );
        // The channel was in use and closes.
        assert!(!setup.on_channel_closed(cid(0x41), PSM, Outbound));
    }

    #[test]
    fn a_late_answer_does_not_disturb_the_next_attempt() {
        let mut setup = ChannelSetup::new();
        send(&mut setup);
        assert_eq!(setup.give_up(), None);
        assert!(!setup.is_opening());
        assert_eq!(
            setup.on_channel_opened(cid(0x40), PSM, Outbound),
            OpenedChannel::Unwanted
        );
        send(&mut setup);
        assert!(!setup.on_channel_closed(cid(0x40), PSM, Outbound));
        assert!(setup.is_opening());
        // The next request may get the same channel identifier.
        assert!(setup.on_channel_closed(cid(0x40), PSM, Outbound));
    }

    #[test]
    fn a_request_that_never_left_opens_no_channel() {
        let mut setup = ChannelSetup::new();
        setup.request(PSM);
        assert_eq!(setup.give_up(), None);
        assert_eq!(
            setup.on_channel_opened(cid(0x40), PSM, Outbound),
            OpenedChannel::Unknown
        );
    }

    #[test]
    fn a_request_without_an_answer_does_not_block_the_next_one() {
        let mut setup = ChannelSetup::new();
        // The host refused the first request, so only the second one is answered.
        send(&mut setup);
        assert_eq!(setup.give_up(), None);
        send(&mut setup);
        assert_eq!(
            setup.on_channel_opened(cid(0x40), PSM, Outbound),
            OpenedChannel::Wanted
        );
        // Or both are answered.
        assert_eq!(
            setup.on_channel_opened(cid(0x41), PSM, Outbound),
            OpenedChannel::Unwanted
        );
    }

    #[test]
    fn accepted_channels_are_tracked_until_they_open() {
        let mut setup = ChannelSetup::new();
        for raw in 0x40..0x44 {
            assert!(setup.accept(PSM, cid(raw)));
        }
        assert!(!setup.accept(PSM, cid(0x44)));
        assert_eq!(
            setup.on_channel_opened(cid(0x40), PSM, Inbound),
            OpenedChannel::Wanted
        );
        assert!(!setup.on_channel_closed(cid(0x41), PSM, Inbound));
        assert_eq!(setup.give_up(), Some(cid(0x42)));
        assert_eq!(setup.give_up(), Some(cid(0x43)));
        assert_eq!(setup.give_up(), None);
        assert!(!setup.is_opening());
        assert_eq!(
            setup.on_channel_opened(cid(0x42), PSM, Inbound),
            OpenedChannel::Unknown
        );
    }

    #[test]
    fn a_refusal_does_not_count_while_the_peer_opens_the_channel() {
        for (psm, refused) in [(PSM, false), (OTHER_PSM, true)] {
            let mut setup = ChannelSetup::new();
            send(&mut setup);
            assert!(setup.accept(psm, cid(0x40)));
            assert_eq!(setup.on_channel_closed(cid(0x41), PSM, Outbound), refused);
            assert!(setup.is_opening());
        }
    }

    #[test]
    fn the_oldest_closing_channel_is_forgotten_first() {
        let mut setup = ChannelSetup::new();
        for raw in 0x40..0x45 {
            setup.close(cid(raw));
        }
        send(&mut setup);
        assert!(!setup.on_channel_closed(cid(0x41), PSM, Inbound));
        for raw in 0x42..0x45 {
            assert!(!setup.on_channel_closed(cid(raw), PSM, Outbound));
        }
        assert!(setup.on_channel_closed(cid(0x40), PSM, Outbound));
    }
}
