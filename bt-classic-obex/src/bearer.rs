//! A bearer-neutral surface for OBEX servers.
//!
//! Profiles that accept inbound OBEX connections can be generic over
//! [`ObexBearer`] instead of owning both a full L2CAP and RFCOMM adapter.
//! The bearer owns only transport state; the profile facade owns exactly one
//! [`ObexSession`] and passes `&mut` to the bearer operations that need it.
//!
//! - [`ObexL2capTransport`] — L2CAP only.
//! - [`ObexRfcommTransport`] — shared-RFCOMM only.
//! - [`DualBearer`] — both, with the first connection winning, sharing one
//!   session across the two transports.
//!
//! Methods that do not apply to a bearer default to a no-op or `None`.

use bt_classic_core::{ChannelId, Event, HostOps, OwnerId};
use bt_classic_rfcomm::{RfcommEvent, ServerChannel};
use bt_core::{ConnHandle, Instant};

use crate::action::ObexAction;
use crate::error::Error;
use crate::l2cap::ObexL2capTransport;
use crate::profile::{ObexEvent, ObexState, ResponseSpec};
use crate::protocol::ObexSession;
use crate::rfcomm::ObexRfcommTransport;
use crate::sdp::Bearer;

/// The OBEX bearer operations used by a server facade.
pub trait ObexBearer {
    /// The [`ObexSession`] the operations act on.
    type Core;

    /// Registers the bearer's inbound L2CAP PSM, if it uses L2CAP.
    fn register_psms<S: HostOps>(
        &self,
        stack: &mut S,
        owner: OwnerId,
    ) -> Result<(), bt_core::Error> {
        let _ = (stack, owner);
        Ok(())
    }

    /// Makes the bearer ready to accept inbound OBEX connections.
    fn listen(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error>;

    /// Closes the active OBEX connection.
    fn disconnect(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error>;

    /// Returns whether the bearer is accepting inbound connections.
    fn is_listening(&self) -> bool;

    /// Returns the OBEX session state.
    fn state(&self) -> ObexState;

    /// Returns the bearer this facade is using, when known.
    ///
    /// A single-bearer implementation always reports its bearer; a dual bearer
    /// reports the active one.
    fn bearer(&self) -> Option<Bearer>;

    /// Returns whether an OBEX connection is established.
    fn is_connected(&self, core: &Self::Core) -> bool;

    /// Returns the ACL connection handle.
    fn handle(&self) -> Option<ConnHandle>;

    /// Returns the OBEX connection identifier.
    fn connection_id(&self, core: &Self::Core) -> Option<u32>;

    /// Returns the peer's maximum OBEX packet length.
    fn peer_max_packet(&self, core: &Self::Core) -> u16;

    /// Returns the number of dropped events.
    fn events_dropped(&self, core: &Self::Core) -> u32;

    /// Returns the number of malformed packets observed.
    fn protocol_errors(&self, core: &Self::Core) -> u32;

    /// Handles a normalized core event.
    fn handle_core_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &Event<'_>,
    ) -> Result<(), Error>;

    /// Consumes an RFCOMM event from the application's shared session.
    fn handle_rfcomm_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        let _ = (core, now, event);
        Ok(())
    }

    /// Advances time-based state.
    fn handle_timeout(&mut self, core: &mut Self::Core, now: Instant);

    /// Returns the next timer deadline.
    fn next_deadline(&self, core: &Self::Core) -> Option<Instant>;

    /// Returns the next action to apply.
    fn poll_action<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexAction<'a>>;

    /// Commits or retries the RFCOMM send most recently returned by
    /// [`Self::poll_action`].
    fn send_complete(
        &mut self,
        core: &mut Self::Core,
        result: Result<(), bt_classic_rfcomm::Error>,
    ) {
        let _ = (core, result);
    }

    /// Returns whether an application event is queued.
    fn has_event(&self, core: &Self::Core) -> bool;

    /// Returns the next application event.
    fn poll_event<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexEvent<'a>>;

    /// Answers the current request with an explicit response header set.
    fn respond_with(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        spec: ResponseSpec<'_>,
    ) -> Result<(), Error>;

    /// Returns the local L2CAP PSM, when this bearer uses L2CAP.
    fn l2cap_psm(&self) -> Option<u16> {
        None
    }

    /// Returns the RFCOMM server channel, when this bearer uses RFCOMM.
    fn rfcomm_server_channel(&self) -> Option<ServerChannel> {
        None
    }

    /// Returns the local L2CAP channel for the L2CAP bearer.
    fn channel(&self) -> Option<ChannelId> {
        None
    }

    /// Returns the local RFCOMM DLCI for the RFCOMM bearer.
    fn dlci(&self) -> Option<u8> {
        None
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexBearer for ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Core = ObexSession<PACKET, BODY, EVENTS, OUT>;

    fn register_psms<S: HostOps>(
        &self,
        stack: &mut S,
        owner: OwnerId,
    ) -> Result<(), bt_core::Error> {
        ObexL2capTransport::register_psms(self, stack, owner)
    }

    fn listen(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        ObexL2capTransport::listen(self, core, now)
    }

    fn disconnect(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        ObexL2capTransport::disconnect(self, core, now)
    }

    fn is_listening(&self) -> bool {
        ObexL2capTransport::is_listening(self)
    }

    fn state(&self) -> ObexState {
        ObexL2capTransport::state(self)
    }

    fn bearer(&self) -> Option<Bearer> {
        Some(Bearer::L2cap {
            psm: ObexL2capTransport::psm(self),
        })
    }

    fn is_connected(&self, core: &Self::Core) -> bool {
        ObexL2capTransport::is_connected(self, core)
    }

    fn handle(&self) -> Option<ConnHandle> {
        ObexL2capTransport::handle(self)
    }

    fn connection_id(&self, core: &Self::Core) -> Option<u32> {
        ObexL2capTransport::connection_id(self, core)
    }

    fn peer_max_packet(&self, core: &Self::Core) -> u16 {
        ObexL2capTransport::peer_max_packet(self, core)
    }

    fn events_dropped(&self, core: &Self::Core) -> u32 {
        ObexL2capTransport::events_dropped(self, core)
    }

    fn protocol_errors(&self, core: &Self::Core) -> u32 {
        ObexL2capTransport::protocol_errors(self, core)
    }

    fn handle_core_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &Event<'_>,
    ) -> Result<(), Error> {
        ObexL2capTransport::handle_core_event(self, core, now, event)
    }

    fn handle_timeout(&mut self, core: &mut Self::Core, now: Instant) {
        ObexL2capTransport::handle_timeout(self, core, now);
    }

    fn next_deadline(&self, core: &Self::Core) -> Option<Instant> {
        ObexL2capTransport::next_deadline(self, core)
    }

    fn poll_action<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexAction<'a>> {
        ObexL2capTransport::poll_action(self, core).map(ObexAction::L2cap)
    }

    fn has_event(&self, core: &Self::Core) -> bool {
        ObexL2capTransport::has_event(self, core)
    }

    fn poll_event<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexEvent<'a>> {
        ObexL2capTransport::poll_event(self, core)
    }

    fn respond_with(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        spec: ResponseSpec<'_>,
    ) -> Result<(), Error> {
        ObexL2capTransport::respond_with(self, core, now, spec)
    }

    fn l2cap_psm(&self) -> Option<u16> {
        Some(ObexL2capTransport::psm(self))
    }

    fn channel(&self) -> Option<ChannelId> {
        ObexL2capTransport::channel(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexBearer for ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Core = ObexSession<PACKET, BODY, EVENTS, OUT>;

    fn listen(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        ObexRfcommTransport::listen(self, core, now)
    }

    fn disconnect(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        ObexRfcommTransport::disconnect(self, core, now)
    }

    fn is_listening(&self) -> bool {
        ObexRfcommTransport::is_listening(self)
    }

    fn state(&self) -> ObexState {
        ObexRfcommTransport::state(self)
    }

    fn bearer(&self) -> Option<Bearer> {
        Some(Bearer::Rfcomm {
            server_channel: ObexRfcommTransport::config(self).server_channel,
        })
    }

    fn is_connected(&self, core: &Self::Core) -> bool {
        ObexRfcommTransport::is_connected(self, core)
    }

    fn handle(&self) -> Option<ConnHandle> {
        ObexRfcommTransport::handle(self)
    }

    fn connection_id(&self, core: &Self::Core) -> Option<u32> {
        ObexRfcommTransport::connection_id(self, core)
    }

    fn peer_max_packet(&self, core: &Self::Core) -> u16 {
        ObexRfcommTransport::peer_max_packet(self, core)
    }

    fn events_dropped(&self, core: &Self::Core) -> u32 {
        ObexRfcommTransport::events_dropped(self, core)
    }

    fn protocol_errors(&self, core: &Self::Core) -> u32 {
        ObexRfcommTransport::protocol_errors(self, core)
    }

    fn handle_core_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &Event<'_>,
    ) -> Result<(), Error> {
        ObexRfcommTransport::handle_core_event(self, core, now, event)
    }

    fn handle_rfcomm_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        ObexRfcommTransport::handle_rfcomm_event(self, core, now, event)
    }

    fn handle_timeout(&mut self, core: &mut Self::Core, now: Instant) {
        ObexRfcommTransport::handle_timeout(self, core, now);
    }

    fn next_deadline(&self, core: &Self::Core) -> Option<Instant> {
        ObexRfcommTransport::next_deadline(self, core)
    }

    fn poll_action<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexAction<'a>> {
        ObexRfcommTransport::poll_action(self, core)
    }

    fn send_complete(
        &mut self,
        core: &mut Self::Core,
        result: Result<(), bt_classic_rfcomm::Error>,
    ) {
        ObexRfcommTransport::send_complete(self, core, result);
    }

    fn has_event(&self, core: &Self::Core) -> bool {
        ObexRfcommTransport::has_event(self, core)
    }

    fn poll_event<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexEvent<'a>> {
        ObexRfcommTransport::poll_event(self, core)
    }

    fn respond_with(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        spec: ResponseSpec<'_>,
    ) -> Result<(), Error> {
        ObexRfcommTransport::respond_with(self, core, now, spec)
    }

    fn rfcomm_server_channel(&self) -> Option<ServerChannel> {
        Some(ObexRfcommTransport::config(self).server_channel)
    }

    fn dlci(&self) -> Option<u8> {
        ObexRfcommTransport::dlci(self)
    }
}

/// An OBEX server that accepts L2CAP and RFCOMM connections on one facade.
///
/// The first bearer to open a channel wins. A channel on the other one is refused
/// until the first is closed. Both transports share the single `ObexSession`
/// supplied by the profile facade.
pub struct DualBearer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    l2cap: ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    rfcomm: ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    active: Option<Bearer>,
}

/// One of the two transports of a [`DualBearer`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    L2cap,
    Rfcomm,
}

/// A [`DualBearer`] with the default capacities.
pub type DefaultDualBearer = DualBearer<512, 512, 8, 8, 4>;

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> DualBearer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates a dual-bearer adapter from its two bearer transports.
    #[must_use]
    pub const fn new(
        l2cap: ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
        rfcomm: ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    ) -> Self {
        Self {
            l2cap,
            rfcomm,
            active: None,
        }
    }

    /// Returns the transport that currently holds an open channel or DLC.
    fn transport(&self) -> Option<Transport> {
        if ObexL2capTransport::channel(&self.l2cap).is_some() {
            Some(Transport::L2cap)
        } else if ObexRfcommTransport::dlci(&self.rfcomm).is_some() {
            Some(Transport::Rfcomm)
        } else {
            None
        }
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexBearer for DualBearer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Core = ObexSession<PACKET, BODY, EVENTS, OUT>;

    fn register_psms<S: HostOps>(
        &self,
        stack: &mut S,
        owner: OwnerId,
    ) -> Result<(), bt_core::Error> {
        ObexL2capTransport::register_psms(&self.l2cap, stack, owner)
    }

    fn listen(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        ObexL2capTransport::listen(&mut self.l2cap, core, now)?;
        ObexRfcommTransport::listen(&mut self.rfcomm, core, now)?;
        Ok(())
    }

    fn disconnect(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        match self.active {
            Some(Bearer::L2cap { .. }) => {
                ObexL2capTransport::disconnect(&mut self.l2cap, core, now)?
            }
            Some(Bearer::Rfcomm { .. }) => {
                ObexRfcommTransport::disconnect(&mut self.rfcomm, core, now)?
            }
            None => {
                ObexL2capTransport::disconnect(&mut self.l2cap, core, now)?;
                ObexRfcommTransport::disconnect(&mut self.rfcomm, core, now)?;
            }
        }
        Ok(())
    }

    fn is_listening(&self) -> bool {
        ObexL2capTransport::is_listening(&self.l2cap)
            || ObexRfcommTransport::is_listening(&self.rfcomm)
    }

    fn state(&self) -> ObexState {
        match self.active {
            Some(Bearer::L2cap { .. }) => ObexL2capTransport::state(&self.l2cap),
            Some(Bearer::Rfcomm { .. }) => ObexRfcommTransport::state(&self.rfcomm),
            None => {
                if ObexL2capTransport::state(&self.l2cap) == ObexState::Listening
                    || ObexRfcommTransport::state(&self.rfcomm) == ObexState::Listening
                {
                    ObexState::Listening
                } else {
                    ObexL2capTransport::state(&self.l2cap)
                }
            }
        }
    }

    fn bearer(&self) -> Option<Bearer> {
        self.active
    }

    fn is_connected(&self, core: &Self::Core) -> bool {
        match self.active {
            Some(Bearer::L2cap { .. }) => ObexL2capTransport::is_connected(&self.l2cap, core),
            Some(Bearer::Rfcomm { .. }) => ObexRfcommTransport::is_connected(&self.rfcomm, core),
            None => false,
        }
    }

    fn handle(&self) -> Option<ConnHandle> {
        match self.active {
            Some(Bearer::L2cap { .. }) => ObexL2capTransport::handle(&self.l2cap),
            Some(Bearer::Rfcomm { .. }) => ObexRfcommTransport::handle(&self.rfcomm),
            None => ObexL2capTransport::handle(&self.l2cap)
                .or(ObexRfcommTransport::handle(&self.rfcomm)),
        }
    }

    fn connection_id(&self, core: &Self::Core) -> Option<u32> {
        match self.active {
            Some(Bearer::L2cap { .. }) => ObexL2capTransport::connection_id(&self.l2cap, core),
            Some(Bearer::Rfcomm { .. }) => ObexRfcommTransport::connection_id(&self.rfcomm, core),
            None => None,
        }
    }

    fn peer_max_packet(&self, core: &Self::Core) -> u16 {
        match self.active {
            Some(Bearer::L2cap { .. }) => ObexL2capTransport::peer_max_packet(&self.l2cap, core),
            Some(Bearer::Rfcomm { .. }) => ObexRfcommTransport::peer_max_packet(&self.rfcomm, core),
            None => 0,
        }
    }

    fn events_dropped(&self, core: &Self::Core) -> u32 {
        core.events_dropped()
    }

    fn protocol_errors(&self, core: &Self::Core) -> u32 {
        core.protocol_errors()
    }

    fn handle_core_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &Event<'_>,
    ) -> Result<(), Error> {
        // Link events go to both transports so whichever bearer arrives first
        // sees the correct link state. Once a bearer has a channel, L2CAP events
        // are hidden from RFCOMM and vice versa.
        let transport = self.transport();
        let result = (|| {
            if transport != Some(Transport::Rfcomm) || event.link().is_some() {
                ObexL2capTransport::handle_core_event(&mut self.l2cap, core, now, event)?;
            } else {
                self.l2cap.refuse_while_busy(self.rfcomm.handle(), event)?;
            }
            if transport != Some(Transport::L2cap) || event.link().is_some() {
                ObexRfcommTransport::handle_core_event(&mut self.rfcomm, core, now, event)?;
            }
            Ok(())
        })();
        if self.transport().is_none() || !core.is_connected() {
            self.active = None;
        }
        result
    }

    fn handle_rfcomm_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        if self.transport() == Some(Transport::L2cap) {
            return self.rfcomm.refuse_while_busy(self.l2cap.handle(), event);
        }
        let result = ObexRfcommTransport::handle_rfcomm_event(&mut self.rfcomm, core, now, event);
        if self.transport().is_none() || !core.is_connected() {
            self.active = None;
        }
        result
    }

    fn handle_timeout(&mut self, core: &mut Self::Core, now: Instant) {
        ObexL2capTransport::handle_timeout(&mut self.l2cap, core, now);
        ObexRfcommTransport::handle_timeout(&mut self.rfcomm, core, now);
        if self.transport().is_none() || !core.is_connected() {
            self.active = None;
        }
    }

    fn next_deadline(&self, core: &Self::Core) -> Option<Instant> {
        core.next_deadline()
    }

    fn poll_action<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexAction<'a>> {
        // Channel actions belong to a transport and not to the session: a refusal
        // for the second bearer goes out while the first one has the channel.
        if let Some(action) = self.l2cap.poll_channel_action() {
            return Some(ObexAction::L2cap(action));
        }
        if let Some(action) = self.rfcomm.poll_channel_action() {
            return Some(action);
        }
        match self.transport()? {
            Transport::L2cap => {
                ObexL2capTransport::poll_action(&mut self.l2cap, core).map(ObexAction::L2cap)
            }
            Transport::Rfcomm => ObexRfcommTransport::poll_action(&mut self.rfcomm, core),
        }
    }

    fn send_complete(
        &mut self,
        core: &mut Self::Core,
        result: Result<(), bt_classic_rfcomm::Error>,
    ) {
        ObexRfcommTransport::send_complete(&mut self.rfcomm, core, result);
    }

    fn has_event(&self, core: &Self::Core) -> bool {
        core.has_event()
    }

    fn poll_event<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexEvent<'a>> {
        let server_channel = ObexRfcommTransport::config(&self.rfcomm).server_channel;
        let l2cap_psm = ObexL2capTransport::psm(&self.l2cap);
        let live = self.transport();
        let still_connected = core.is_connected();
        let transport = match live {
            Some(transport) => transport,
            None if ObexL2capTransport::handle(&self.l2cap).is_some() => Transport::L2cap,
            None => Transport::Rfcomm,
        };
        let event = match transport {
            Transport::L2cap => ObexL2capTransport::poll_event(&mut self.l2cap, core)?,
            Transport::Rfcomm => ObexRfcommTransport::poll_event(&mut self.rfcomm, core)?,
        };
        match (&event, live) {
            (ObexEvent::Connected { .. }, Some(Transport::L2cap)) if still_connected => {
                self.active = Some(Bearer::L2cap { psm: l2cap_psm });
            }
            (ObexEvent::Connected { .. }, Some(Transport::Rfcomm)) if still_connected => {
                self.active = Some(Bearer::Rfcomm { server_channel });
            }
            (ObexEvent::Connected { .. }, _) | (ObexEvent::Disconnected { .. }, _) => {
                self.active = None;
            }
            _ => {}
        }
        Some(event)
    }

    fn respond_with(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        spec: ResponseSpec<'_>,
    ) -> Result<(), Error> {
        match self.active {
            Some(Bearer::L2cap { .. }) => {
                ObexL2capTransport::respond_with(&mut self.l2cap, core, now, spec)
            }
            Some(Bearer::Rfcomm { .. }) => {
                ObexRfcommTransport::respond_with(&mut self.rfcomm, core, now, spec)
            }
            None => Err(Error::UnexpectedState),
        }
    }

    fn l2cap_psm(&self) -> Option<u16> {
        Some(ObexL2capTransport::psm(&self.l2cap))
    }

    fn rfcomm_server_channel(&self) -> Option<ServerChannel> {
        Some(ObexRfcommTransport::config(&self.rfcomm).server_channel)
    }

    fn channel(&self) -> Option<ChannelId> {
        ObexL2capTransport::channel(&self.l2cap)
    }

    fn dlci(&self) -> Option<u8> {
        ObexRfcommTransport::dlci(&self.rfcomm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::RfcommObexAction;
    use crate::header::PacketWriter;
    use crate::packet::{self, Message, ResponseCode};
    use crate::{ObexConfig, ObexL2capConfig, ObexRfcommConfig, ObexRole};
    use bt_classic_core::{ChannelDirection, L2capAction};
    use bt_classic_rfcomm::frame;
    use bt_core::{BdAddr, Role};

    const TARGET: [u8; 16] = [0x11; 16];
    const LINK: ConnHandle = ConnHandle::new(1).unwrap();
    const OTHER_LINK: ConnHandle = ConnHandle::new(2).unwrap();
    const CID: ChannelId = ChannelId::new(0x40).unwrap();

    struct Server {
        core: ObexSession<512, 512, 8, 4>,
        bearer: DefaultDualBearer,
    }

    impl Server {
        /// A listening server on a link that has no channel yet.
        fn new() -> Self {
            let obex = ObexConfig {
                target: Some(TARGET),
                ..ObexConfig::DEFAULT
            };
            let l2cap = ObexL2capConfig {
                security: None,
                ..ObexL2capConfig::DEFAULT
            };
            let rfcomm = ObexRfcommConfig {
                security: None,
                ..ObexRfcommConfig::DEFAULT
            };
            let mut server = Self {
                core: ObexSession::new(ObexRole::Server, obex).unwrap(),
                bearer: DualBearer::new(
                    ObexL2capTransport::new(ObexRole::Server, l2cap).unwrap(),
                    ObexRfcommTransport::new(ObexRole::Server, rfcomm).unwrap(),
                ),
            };
            server.core_event(&Event::Connected {
                handle: LINK,
                addr: BdAddr::new([1; 6]),
                role: Role::Peripheral,
                encryption: Default::default(),
            });
            let now = Instant::ZERO;
            server.bearer.listen(&mut server.core, now).unwrap();
            while server.action().is_some() {}
            server
        }

        fn core_event(&mut self, event: &Event<'_>) {
            self.bearer
                .handle_core_event(&mut self.core, Instant::ZERO, event)
                .unwrap();
        }

        fn rfcomm_event(&mut self, event: &RfcommEvent<'_>) {
            self.bearer
                .handle_rfcomm_event(&mut self.core, Instant::ZERO, event)
                .unwrap();
        }

        fn action(&mut self) -> Option<ObexAction<'_>> {
            self.bearer.poll_action(&mut self.core)
        }

        fn dlci(&self) -> u8 {
            let channel = self.bearer.rfcomm_server_channel().unwrap();
            frame::dlci_for(channel.get(), false)
        }

        fn l2cap_opened(&mut self, cid: ChannelId) {
            let psm = self.bearer.l2cap_psm().unwrap();
            self.core_event(&Event::L2capChannelOpened {
                handle: LINK,
                cid,
                psm,
                mtu: 512,
                direction: ChannelDirection::Inbound,
            });
        }

        fn rfcomm_opened(&mut self) {
            let dlci = self.dlci();
            self.rfcomm_event(&RfcommEvent::ChannelOpened { handle: LINK, dlci });
        }

        /// Sends `CONNECT` for `target` over the L2CAP channel or the DLC.
        fn connect(&mut self, over_l2cap: bool, target: &[u8]) {
            let mut buffer = [0u8; 64];
            let mut writer = PacketWriter::request(&mut buffer, packet::opcode::CONNECT).unwrap();
            writer.push(&[packet::VERSION, 0, 0x02, 0x00]).unwrap();
            writer.add_target(target).unwrap();
            let data = writer.finish().unwrap();
            if over_l2cap {
                self.core_event(&Event::L2capData {
                    handle: LINK,
                    cid: CID,
                    data,
                });
            } else {
                let dlci = self.dlci();
                self.rfcomm_event(&RfcommEvent::Data {
                    handle: LINK,
                    dlci,
                    data,
                });
            }
        }
    }

    #[test]
    fn a_refused_connect_is_answered_before_a_bearer_is_active() {
        let mut server = Server::new();
        server.l2cap_opened(CID);
        server.connect(true, &[0x22; 16]);
        assert_eq!(server.bearer.bearer(), None);
        match server.action() {
            Some(ObexAction::L2cap(L2capAction::Send { data, .. })) => assert_eq!(
                Message::parse(data).unwrap().response_code(),
                ResponseCode::NotAcceptable
            ),
            other => panic!("no refusal: {other:?}"),
        }
        assert!(server.action().is_none());
        assert!(matches!(
            server.action(),
            Some(ObexAction::L2cap(L2capAction::Disconnect { cid: CID }))
        ));
        assert!(server.action().is_none());
    }

    #[test]
    fn a_silent_channel_is_closed_after_the_response_timeout() {
        let mut server = Server::new();
        server.l2cap_opened(CID);
        let deadline = server.bearer.next_deadline(&server.core).unwrap();
        server.bearer.handle_timeout(&mut server.core, deadline);
        assert!(matches!(
            server.action(),
            Some(ObexAction::L2cap(L2capAction::Disconnect { cid: CID }))
        ));
    }

    /// With and without a session, because `CONNECT` may still be on its way.
    #[test]
    fn the_other_bearer_is_refused_while_one_has_a_channel() {
        for connected in [false, true] {
            let mut server = Server::new();
            let dlci = server.dlci();
            server.l2cap_opened(CID);
            if connected {
                server.connect(true, &TARGET);
                while server.bearer.poll_event(&mut server.core).is_some() {}
                while server.action().is_some() {}
            }
            let incoming = |handle| RfcommEvent::Incoming {
                handle,
                dlci,
                server_channel: ObexRfcommConfig::DEFAULT.server_channel,
            };
            server.rfcomm_event(&incoming(LINK));
            assert!(matches!(
                server.action(),
                Some(ObexAction::Rfcomm(RfcommObexAction::Reject { dlci: refused })) if refused == dlci
            ));
            // The RFCOMM session may have accepted the DLC by itself.
            server.rfcomm_opened();
            assert!(matches!(
                server.action(),
                Some(ObexAction::Rfcomm(RfcommObexAction::Disconnect { dlci: closed })) if closed == dlci
            ));
            // The application may have another server for another link.
            server.rfcomm_event(&incoming(OTHER_LINK));
            assert!(server.action().is_none());

            let mut server = Server::new();
            server.rfcomm_opened();
            if connected {
                server.connect(false, &TARGET);
                while server.bearer.poll_event(&mut server.core).is_some() {}
                while server.action().is_some() {
                    server.bearer.send_complete(&mut server.core, Ok(()));
                }
            }
            let psm = server.bearer.l2cap_psm().unwrap();
            let request = |handle| Event::L2capChannelRequest {
                handle,
                cid: CID,
                psm,
            };
            server.core_event(&request(LINK));
            assert!(matches!(
                server.action(),
                Some(ObexAction::L2cap(L2capAction::Reject { cid: CID, .. }))
            ));
            // This one was accepted before the DLC opened.
            server.l2cap_opened(CID);
            assert!(matches!(
                server.action(),
                Some(ObexAction::L2cap(L2capAction::Disconnect { cid: CID }))
            ));
            server.core_event(&request(OTHER_LINK));
            assert!(server.action().is_none());
        }
    }

    #[test]
    fn the_other_bearer_can_connect_after_a_session_closes_before_poll_event() {
        let mut server = Server::new();
        let dlci = server.dlci();
        server.l2cap_opened(CID);
        server.connect(true, &TARGET);
        while server.bearer.poll_event(&mut server.core).is_some() {}
        while server.action().is_some() {}
        assert!(matches!(server.bearer.bearer(), Some(Bearer::L2cap { .. })));

        // Close L2CAP without polling `Disconnected` first (also models a full
        // queue dropping `Disconnected`).
        let psm = server.bearer.l2cap_psm().unwrap();
        server.core_event(&Event::L2capChannelClosed {
            handle: LINK,
            cid: CID,
            psm,
            direction: ChannelDirection::Inbound,
            reason: bt_core::Status::SUCCESS,
        });
        assert_eq!(server.bearer.bearer(), None);

        // RFCOMM must be accepted right away instead of rejected as busy.
        server.rfcomm_event(&RfcommEvent::Incoming {
            handle: LINK,
            dlci,
            server_channel: ObexRfcommConfig::DEFAULT.server_channel,
        });
        assert!(matches!(
            server.action(),
            Some(ObexAction::Rfcomm(RfcommObexAction::Accept { dlci: accepted })) if accepted == dlci
        ));
    }
}
