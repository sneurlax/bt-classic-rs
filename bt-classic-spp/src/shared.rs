//! The session-less Serial Port Profile state machine.
//!
//! [`SppCore`] owns the SDP discovery, the serial-port state, and the queued
//! application events, but it does not own an RFCOMM multiplexer. Every method
//! that needs to open, close, accept, or send on a DLC takes the caller's
//! session. That lets a composed stack own one `RfcommSession` per ACL link and
//! share it with HFP/HSP, SPP, and the OBEX profiles.
//!
//! [`super::Spp`] wraps this type with an owned session for applications that
//! use SPP alone. A shared session must have routing enabled (the composed
//! stack disables `auto_accept` and routes inbound DLCs by server channel).

use bt_classic_core::{
    Event, HostOps, L2capAction, Link, LinkEvent, SecurityState, sdp::SdpProbe,
    sdp::SdpProbeOutcome,
};
use bt_classic_rfcomm::{MAX_DATA_EVENT, RfcommEvent, RfcommSession, ServerChannel, frame};
use bt_core::collections::Deque;
use bt_core::{BdAddr, ConnHandle, Error as CoreError, Instant, Status};

use crate::error::Error;
use crate::profile::{SppConfig, SppEvent, SppState};
use crate::sdp::{self, RecordInfo};

#[derive(Clone, Copy, Debug)]
enum QueuedEvent {
    Connected {
        handle: ConnHandle,
        dlci: u8,
        server_channel: ServerChannel,
    },
    Incoming {
        handle: ConnHandle,
        dlci: u8,
        server_channel: ServerChannel,
    },
    Data {
        handle: ConnHandle,
        dlci: u8,
        len: u16,
        data: [u8; MAX_DATA_EVENT],
    },
    WriteReady {
        handle: ConnHandle,
        dlci: u8,
    },
    Disconnected {
        handle: ConnHandle,
        reason: Status,
    },
    SecurityRequired {
        handle: ConnHandle,
        requirements: bt_classic_core::SecurityRequirements,
    },
    Error(Error),
}

#[derive(Clone, Copy, Debug)]
enum RfcommStep {
    None,
    Incoming,
    Opened {
        handle: ConnHandle,
        dlci: u8,
    },
    Data {
        handle: ConnHandle,
        dlci: u8,
        len: usize,
    },
    Closed {
        handle: ConnHandle,
        dlci: u8,
        reason: Status,
    },
    Credit {
        handle: ConnHandle,
        dlci: u8,
    },
    Error(bt_classic_rfcomm::Error),
}

/// A sans-IO Serial Port Profile state machine that borrows its RFCOMM session.
///
/// `MAX_EVENTS` bounds the application event queue. The data event scratch
/// buffer is [`bt_classic_rfcomm::MAX_DATA_EVENT`] bytes.
pub struct SppCore<const MAX_EVENTS: usize = 16> {
    config: SppConfig,
    now: Instant,
    discovery: SdpProbe<RecordInfo>,
    state: SppState,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    dlci: Option<u8>,
    requested: Option<u8>,
    listening: bool,
    /// The device that a `connect` waits for.
    target: Option<BdAddr>,
    /// Cached link for `target` when `Links` was full on arrival.
    target_link: Option<Link>,
    direct_channel: Option<ServerChannel>,
    awaiting_security: bool,
    security: SecurityState,
    session_active: bool,
    write_ready_queued: bool,
    events: Deque<QueuedEvent, MAX_EVENTS>,
    event_scratch: [u8; MAX_DATA_EVENT],
    events_dropped: u32,
    protocol_errors: u32,
}

/// The default session-less SPP capacities.
pub type DefaultSppCore = SppCore<16>;

impl<const MAX_EVENTS: usize> SppCore<MAX_EVENTS> {
    /// Creates a serial-port core with the given configuration.
    pub fn new(config: SppConfig) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self {
            config,
            now: Instant::ZERO,
            discovery: sdp::discovery().with_max_bytes(config.sdp_max_bytes),
            state: SppState::Idle,
            handle: None,
            addr: None,
            dlci: None,
            requested: None,
            listening: false,
            target: None,
            target_link: None,
            direct_channel: None,
            awaiting_security: false,
            security: SecurityState::NONE,
            session_active: false,
            write_ready_queued: false,
            events: Deque::new(),
            event_scratch: [0; MAX_DATA_EVENT],
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    /// Returns the configuration.
    #[must_use]
    pub const fn config(&self) -> SppConfig {
        self.config
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> SppState {
        self.state
    }

    /// Returns the bound ACL connection handle.
    #[must_use]
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns the address of the peer, or of the device that a `connect` waits
    /// for.
    #[must_use]
    pub const fn peer_addr(&self) -> Option<BdAddr> {
        match self.target {
            Some(addr) => Some(addr),
            None => self.addr,
        }
    }

    /// Returns the open RFCOMM DLCI.
    #[must_use]
    pub const fn dlci(&self) -> Option<u8> {
        self.dlci
    }

    /// Returns the peer server channel of the outgoing DLC being opened.
    #[must_use]
    pub const fn requested_channel(&self) -> Option<ServerChannel> {
        match self.requested {
            Some(dlci) => ServerChannel::new(frame::server_channel(dlci)),
            None => None,
        }
    }

    /// Returns whether the serial-port data channel is open.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.session_active && matches!(self.state, SppState::Connected)
    }

    /// Returns whether the server is listening for an inbound connection.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.listening
    }

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    /// Returns the number of malformed frames or connection attempts observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    /// Registers the shared RFCOMM PSM for a server that accepts every channel.
    ///
    /// Composed stacks register PSM `0x0003` once through the session they own;
    /// this helper mirrors that policy for callers that drive the core alone.
    pub fn register_psms(
        &self,
        stack: &mut impl HostOps,
        owner: bt_classic_core::OwnerId,
    ) -> Result<(), CoreError> {
        stack.register_psm_for(
            bt_classic_core::Psm::RFCOMM,
            owner,
            bt_classic_core::PsmPolicy::from_channel_params(self.config.rfcomm.l2cap_params),
        )
    }

    /// Connects to the Serial Port service at `addr`.
    ///
    /// Only the ACL link to `addr` is used. If it is not up yet, the request
    /// waits for it. Until then a listening server still serves other devices,
    /// and the first one that opens the serial port ends the request.
    ///
    /// Returns [`bt_classic_rfcomm::Error::UnexpectedState`] if `rfcomm` is in
    /// use on another link. [`SppEvent::Error`] reports that for a request that
    /// had to wait.
    pub fn connect<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        addr: BdAddr,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.begin_connect(now, addr, None, rfcomm)
    }

    /// Connects to `server_channel` at `addr` without SDP discovery.
    pub fn connect_channel<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        addr: BdAddr,
        server_channel: ServerChannel,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.begin_connect(now, addr, Some(server_channel), rfcomm)
    }

    fn begin_connect<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        addr: BdAddr,
        channel: Option<ServerChannel>,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            SppState::Idle
                | SppState::WaitingForLink
                | SppState::WaitingForSecurity
                | SppState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.target = Some(addr);
        self.target_link = None;
        self.direct_channel = channel;
        let link = rfcomm.link(addr).or_else(|| {
            if !addr.is_null() && self.addr == Some(addr) {
                self.handle.map(|handle| Link {
                    handle,
                    addr,
                    security: self.security,
                })
            } else {
                None
            }
        });
        match link {
            Some(link) => {
                self.target_link = Some(link);
                self.serve_target(link, rfcomm)
            }
            None => {
                self.state = SppState::WaitingForLink;
                Ok(())
            }
        }
    }

    /// Starts the `connect` that waits if the link of its device is up already.
    fn find_target<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        if (self.state == SppState::WaitingForLink
            || self.target != self.addr
            || rfcomm.handle() != self.handle)
            && let Some(link) = self.target.and_then(|addr| {
                rfcomm
                    .link(addr)
                    .or_else(|| self.target_link.filter(|link| link.addr == addr))
                    .or_else(|| {
                        if !addr.is_null() && self.addr == Some(addr) {
                            self.handle.map(|handle| Link {
                                handle,
                                addr,
                                security: self.security,
                            })
                        } else {
                            None
                        }
                    })
            })
        {
            self.target_link = Some(link);
            if let Err(error) = self.serve_target(link, rfcomm) {
                self.emit(QueuedEvent::Error(error));
            }
        }
    }

    /// Starts the `connect` that waits for the device on `link`.
    fn serve_target<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        link: Link,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        let own = self.listening.then_some(self.config.server_channel);
        match rfcomm.move_to(link.handle, own) {
            Ok(()) => self.use_link(link, rfcomm),
            // The next call of `find_target` tries again.
            Err(bt_classic_rfcomm::Error::WouldBlock) => {
                self.state = SppState::WaitingForLink;
                Ok(())
            }
            Err(error) => {
                self.end_attempt();
                Err(error.into())
            }
        }
    }

    /// Listens for an inbound Serial Port connection on the configured channel.
    pub fn listen<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            SppState::Idle
                | SppState::WaitingForLink
                | SppState::WaitingForSecurity
                | SppState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.listening = true;
        match self.handle {
            Some(handle) => {
                if !self.security_satisfied() {
                    self.require_security();
                    return Ok(());
                }
                rfcomm.listen(now, handle, self.config.server_channel)?;
                self.state = SppState::Listening;
                Ok(())
            }
            None => {
                self.state = SppState::WaitingForLink;
                Ok(())
            }
        }
    }

    /// Accepts a data channel reported with [`SppEvent::Incoming`].
    pub fn accept<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        dlci: u8,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        rfcomm.accept(now, dlci)?;
        Ok(())
    }

    /// Rejects a data channel reported with [`SppEvent::Incoming`].
    pub fn reject<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        dlci: u8,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        rfcomm.reject(now, dlci)?;
        Ok(())
    }

    /// Queues bytes for transmission on the open DLC.
    pub fn send<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        data: &[u8],
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<usize, Error> {
        if !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        let dlci = self.dlci.ok_or(Error::UnexpectedState)?;
        if data.is_empty() {
            return Ok(0);
        }
        let free = rfcomm.tx_free(dlci);
        if free == 0 {
            return Ok(0);
        }
        let count = data.len().min(free);
        rfcomm.send(dlci, &data[..count])?;
        Ok(count)
    }

    /// Returns whether the transmit buffer has no queued bytes.
    #[must_use]
    pub fn tx_is_empty<const D: usize, const T: usize, const R: usize, const E: usize>(
        &self,
        rfcomm: &RfcommSession<D, T, R, E>,
    ) -> bool {
        match self.dlci {
            Some(dlci) => rfcomm.tx_is_empty(dlci),
            None => true,
        }
    }

    /// Closes the data channel but leaves the RFCOMM multiplexer open.
    pub fn close<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        let Some(dlci) = self.dlci else {
            return Ok(());
        };
        self.state = SppState::Disconnecting;
        rfcomm.close_at(now, dlci)?;
        Ok(())
    }

    /// Closes the data channel, the RFCOMM multiplexer, and the L2CAP channel.
    pub fn disconnect<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        self.target = None;
        self.target_link = None;
        self.direct_channel = None;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        let result = rfcomm.disconnect(now);
        let was_active = self.session_active;
        self.requested = None;
        self.dlci = None;
        self.session_active = false;
        if was_active {
            self.state = SppState::Disconnecting;
            if let Some(handle) = self.handle {
                self.emit(QueuedEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                });
            }
        } else {
            self.state = self.resting_state();
        }
        match result {
            Ok(()) => Ok(()),
            Err(bt_classic_rfcomm::Error::UnexpectedState)
            | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
            Err(error) => Err(Error::Rfcomm(error)),
        }
    }

    /// Starts a `connect` that had to wait for `rfcomm` to close a channel.
    ///
    /// Call this before [`Self::poll_action`].
    pub fn flush<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        self.find_target(rfcomm);
    }

    /// Returns the next queued SDP action.
    ///
    /// RFCOMM lifecycle and data actions are emitted by the shared session, not
    /// by this core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        self.discovery.pop_action()
    }

    /// Returns whether an SDP action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        self.discovery.has_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<SppEvent<'_>> {
        let event = self.events.pop_front()?;
        Some(match event {
            QueuedEvent::Connected {
                handle,
                dlci,
                server_channel,
            } => SppEvent::Connected {
                handle,
                dlci,
                server_channel,
            },
            QueuedEvent::Incoming {
                handle,
                dlci,
                server_channel,
            } => SppEvent::Incoming {
                handle,
                dlci,
                server_channel,
            },
            QueuedEvent::Data {
                handle,
                dlci,
                len,
                data,
            } => {
                let len = usize::from(len);
                self.event_scratch[..len].copy_from_slice(&data[..len]);
                SppEvent::Data {
                    handle,
                    dlci,
                    data: &self.event_scratch[..len],
                }
            }
            QueuedEvent::WriteReady { handle, dlci } => {
                self.write_ready_queued = false;
                SppEvent::WriteReady { handle, dlci }
            }
            QueuedEvent::Disconnected { handle, reason } => {
                SppEvent::Disconnected { handle, reason }
            }
            QueuedEvent::SecurityRequired {
                handle,
                requirements,
            } => SppEvent::SecurityRequired {
                handle,
                requirements,
            },
            QueuedEvent::Error(error) => SppEvent::Error(error),
        })
    }

    /// Consumes one core event.
    ///
    /// Only link and SDP events are handled here; the caller forwards L2CAP and
    /// link events to the shared RFCOMM session separately. `rfcomm` is used to
    /// start a listen or connect once the link is ready.
    pub fn handle_core_event<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        event: &Event<'_>,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;

        if let Some(link) = event.link() {
            match link {
                LinkEvent::Connected { handle, addr } => {
                    let link = Link {
                        handle,
                        addr,
                        security: SecurityState::NONE,
                    };
                    self.on_link(link, rfcomm)?;
                }
                LinkEvent::Disconnected { handle, reason } => {
                    self.discovery.link_down(handle);
                    if self.target_link.is_some_and(|link| link.handle == handle) {
                        self.target_link = None;
                    }
                    if self.handle == Some(handle) {
                        let aborting_connect = self.state == SppState::Discovering
                            || self.requested.is_some()
                            || (self.target.is_some() && self.target == self.addr);
                        if self.session_active || aborting_connect {
                            self.emit(QueuedEvent::Disconnected { handle, reason });
                        }
                        self.reset_link();
                    }
                }
                LinkEvent::SecurityState { handle, state } => {
                    if let Some(cached) = self
                        .target_link
                        .as_mut()
                        .filter(|link| link.handle == handle)
                    {
                        cached.security = state;
                    }
                    self.on_security(handle, state, rfcomm)?
                }
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    if self.handle != Some(handle) {
                        return Ok(());
                    }
                    self.awaiting_security = true;
                    if !matches!(self.state, SppState::Connected) {
                        self.state = SppState::WaitingForSecurity;
                    }
                    self.emit(QueuedEvent::SecurityRequired {
                        handle,
                        requirements,
                    });
                }
            }
        }

        match self.discovery.handle_event(event) {
            Ok(SdpProbeOutcome::Complete { info, .. }) => self.on_record(info, rfcomm)?,
            Ok(SdpProbeOutcome::Record { .. } | SdpProbeOutcome::Ignored) => {}
            Err(error) => {
                let error = Error::from(error);
                if self.state == SppState::Discovering {
                    self.end_attempt();
                }
                self.emit(QueuedEvent::Error(error));
                return Err(error);
            }
        }
        Ok(())
    }

    /// Routes one RFCOMM event from the shared session to this serial port.
    ///
    /// Inbound DLCs are not accepted here; use [`Self::is_listening`] and the
    /// caller's server-channel routing, then either accept the DLC through the
    /// session or call [`Self::handle_incoming`] to report it.
    pub fn handle_rfcomm_event(
        &mut self,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        let mut data = [0u8; MAX_DATA_EVENT];
        match Self::rfcomm_step(*event, &mut data) {
            RfcommStep::None | RfcommStep::Incoming => {}
            RfcommStep::Opened { handle, dlci } => self.on_channel_opened(handle, dlci),
            RfcommStep::Data { handle, dlci, len } => {
                if self.dlci == Some(dlci) {
                    self.queue_data(handle, dlci, &data[..len]);
                }
            }
            RfcommStep::Closed {
                handle,
                dlci,
                reason,
            } => self.on_closed(handle, dlci, reason),
            RfcommStep::Credit { handle, dlci } => {
                if self.dlci == Some(dlci) && self.handle == Some(handle) {
                    self.queue_write_ready();
                }
            }
            RfcommStep::Error(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Rfcomm(error)));
            }
        }
        Ok(())
    }

    /// Reports an inbound DLC owned by this server when manual accept is enabled.
    ///
    /// Call this instead of accepting the DLC when
    /// [`SppConfig::rfcomm`] has `auto_accept = false`. The application answers
    /// with [`Self::accept`] or [`Self::reject`].
    pub fn handle_incoming(
        &mut self,
        _now: Instant,
        handle: ConnHandle,
        dlci: u8,
        server_channel: ServerChannel,
    ) {
        self.emit(QueuedEvent::Incoming {
            handle,
            dlci,
            server_channel,
        });
    }

    /// Returns whether this core wants an inbound DLC on `server_channel`.
    #[must_use]
    pub fn owns_server_channel(&self, server_channel: ServerChannel) -> bool {
        self.listening && server_channel == self.config.server_channel
    }

    /// Queues a write-ready event after the session reports room to send.
    pub fn handle_tx_ready(&mut self) {
        if self.is_connected() {
            self.queue_write_ready();
        }
    }

    /// Queues a profile error for the application.
    pub fn push_error(&mut self, error: Error) {
        self.emit(QueuedEvent::Error(error));
    }

    /// Advances the profile timers.
    ///
    /// SPP has no timers of its own; the shared session owns the RFCOMM
    /// deadlines.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
    }

    /// Returns the next profile deadline, which is always `None`.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        None
    }

    /// Uses `link` if a `connect` waits for its device, or if there is no other
    /// link for the server.
    fn on_link<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        link: Link,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        if self.target == Some(link.addr) {
            let link = rfcomm.link(link.addr).unwrap_or(link);
            self.target_link = Some(link);
            if let Err(error) = self.serve_target(link, rfcomm) {
                self.emit(QueuedEvent::Error(error));
            }
            return Ok(());
        }
        if self.handle.is_some()
            || (self.target.is_some() && !self.listening)
            || rfcomm
                .handle()
                .is_some_and(|current| current != link.handle)
        {
            return Ok(());
        }
        self.use_link(link, rfcomm)
    }

    fn use_link<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        link: Link,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        if self.handle != Some(link.handle) {
            if let Some(old_handle) = self.handle {
                self.discovery.abort(old_handle);
            }
            self.handle = Some(link.handle);
            self.addr = Some(link.addr);
            self.security = link.security;
            // Security requested for another link does not count for this one.
            self.awaiting_security = false;
        }
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.link_ready(rfcomm)
    }

    fn on_security<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        state: SecurityState,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        // The state of another link says nothing about the next one.
        if self.handle != Some(handle) {
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            if !self.session_active {
                let had_target = self.target.is_some() && self.target == self.addr;
                if rfcomm.handle() != Some(handle) {
                    if had_target {
                        if self.target_link.is_none() {
                            self.target_link = self.addr.map(|addr| Link {
                                handle,
                                addr,
                                security: self.security,
                            });
                        }
                        self.state = SppState::WaitingForLink;
                    } else if self.listening {
                        self.handle = None;
                        self.addr = None;
                        self.security = SecurityState::NONE;
                        self.state = self.resting_state();
                    }
                    return Ok(());
                }
                if let Err(error) = self.link_ready(rfcomm) {
                    if matches!(error, Error::Rfcomm(bt_classic_rfcomm::Error::WouldBlock)) {
                        if had_target {
                            self.target = self.addr;
                            if self.target_link.is_none() {
                                self.target_link = self.addr.map(|addr| Link {
                                    handle,
                                    addr,
                                    security: self.security,
                                });
                            }
                            self.state = SppState::WaitingForLink;
                        } else if self.listening {
                            if rfcomm.handle() != Some(handle) {
                                self.handle = None;
                                self.addr = None;
                                self.security = SecurityState::NONE;
                            }
                            self.state = self.resting_state();
                        }
                        return Ok(());
                    }
                    if had_target {
                        self.end_attempt();
                        self.emit(QueuedEvent::Error(error));
                    } else if self.listening && rfcomm.handle() != Some(handle) {
                        // Another profile moved the shared RFCOMM session while
                        // we waited for security on this link.
                        self.handle = None;
                        self.addr = None;
                        self.security = SecurityState::NONE;
                        self.state = self.resting_state();
                    } else {
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }

    fn link_ready<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        if self.listening {
            rfcomm.listen(self.now, handle, self.config.server_channel)?;
            if !matches!(self.state, SppState::Connected) {
                self.state = SppState::Listening;
            }
        }
        if self.target.is_none() {
            return Ok(());
        }
        if self.target != self.addr {
            self.state = SppState::WaitingForLink;
            return Ok(());
        }
        self.target = None;
        self.target_link = None;
        match self.direct_channel.take() {
            Some(channel) => self.begin_rfcomm(handle, channel, rfcomm),
            None => self.begin_discovery(handle),
        }
    }

    fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.state = SppState::Discovering;
        self.discovery.start(handle)?;
        Ok(())
    }

    fn begin_rfcomm<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        server_channel: ServerChannel,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.state = SppState::Connecting;
        if let Err(error) = rfcomm.connect(self.now, handle, server_channel) {
            if error == bt_classic_rfcomm::Error::WouldBlock {
                self.target = self.addr;
                self.target_link = self.addr.map(|addr| Link {
                    handle,
                    addr,
                    security: self.security,
                });
                self.direct_channel = Some(server_channel);
                self.state = SppState::WaitingForLink;
                return Ok(());
            }
            self.end_attempt();
            return Err(error.into());
        }
        let initiator = matches!(
            rfcomm.role(),
            Some(bt_classic_rfcomm::RfcommRole::Initiator)
        );
        self.requested = Some(frame::dlci_for(server_channel.get(), initiator));
        Ok(())
    }

    /// Leaves an outgoing connection attempt that failed before it had a DLC.
    fn end_attempt(&mut self) {
        self.target = None;
        self.target_link = None;
        self.direct_channel = None;
        self.requested = None;
        self.state = self.resting_state();
    }

    /// The state without a data channel or an attempt to open one.
    fn resting_state(&self) -> SppState {
        if self.target.is_some() || (self.listening && self.handle.is_none()) {
            SppState::WaitingForLink
        } else if self.listening && self.awaiting_security {
            SppState::WaitingForSecurity
        } else if self.listening {
            SppState::Listening
        } else {
            SppState::Idle
        }
    }

    fn on_record<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        info: RecordInfo,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Ok(());
        };
        if self.dlci.is_some()
            || !matches!(
                self.state,
                SppState::Discovering | SppState::WaitingForSecurity
            )
        {
            return Ok(());
        }
        let Some(channel) = info.server_channel else {
            self.end_attempt();
            self.emit(QueuedEvent::Error(Error::NotFound));
            return Ok(());
        };
        if let Err(error) = self.begin_rfcomm(handle, channel, rfcomm) {
            self.emit(QueuedEvent::Error(error));
        }
        Ok(())
    }

    fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    fn require_security(&mut self) {
        self.state = SppState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            self.emit(QueuedEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    fn reset_link(&mut self) {
        self.handle = None;
        // A `connect` to another device still waits for its link.
        if self.target == self.addr.take() {
            self.target = None;
            self.target_link = None;
            self.direct_channel = None;
        }
        self.dlci = None;
        self.requested = None;
        self.awaiting_security = false;
        self.security = SecurityState::NONE;
        self.session_active = false;
        self.state = self.resting_state();
    }

    fn rfcomm_step(event: RfcommEvent<'_>, data: &mut [u8; MAX_DATA_EVENT]) -> RfcommStep {
        match event {
            RfcommEvent::Connected { .. } => RfcommStep::None,
            RfcommEvent::Incoming { .. } => RfcommStep::Incoming,
            RfcommEvent::ChannelOpened { handle, dlci } => RfcommStep::Opened { handle, dlci },
            RfcommEvent::Data {
                handle,
                dlci,
                data: bytes,
            } => {
                let len = bytes.len().min(MAX_DATA_EVENT);
                data[..len].copy_from_slice(&bytes[..len]);
                RfcommStep::Data { handle, dlci, len }
            }
            RfcommEvent::Closed {
                handle,
                dlci,
                reason,
            } => RfcommStep::Closed {
                handle,
                dlci,
                reason,
            },
            RfcommEvent::Credit { handle, dlci, .. } => RfcommStep::Credit { handle, dlci },
            RfcommEvent::Error(error) => RfcommStep::Error(error),
        }
    }

    fn on_channel_opened(&mut self, handle: ConnHandle, dlci: u8) {
        if self.handle.is_some_and(|current| current != handle)
            || (self.handle.is_none() && self.target.is_some() && !self.listening)
        {
            return;
        }
        if let Some(current) = self.dlci {
            if current == dlci {
                return;
            }
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.emit(QueuedEvent::Error(Error::NoResources));
            return;
        }
        self.discovery.abort(handle);
        self.handle = Some(handle);
        self.dlci = Some(dlci);
        self.requested = None;
        self.session_active = true;
        self.target = None;
        self.target_link = None;
        self.direct_channel = None;
        self.state = SppState::Connected;
        let Some(server_channel) = ServerChannel::new(frame::server_channel(dlci)) else {
            return;
        };
        self.emit(QueuedEvent::Connected {
            handle,
            dlci,
            server_channel,
        });
        self.write_ready_queued = false;
        self.queue_write_ready();
    }

    fn on_closed(&mut self, handle: ConnHandle, dlci: u8, reason: Status) {
        // The peer refused the DLC, or did not answer: no DLCI is known yet.
        let is_data_dlc = self.dlci == Some(dlci);
        let refused = self.dlci.is_none()
            && self
                .requested
                .is_some_and(|expected| dlci == 0 || dlci == expected);
        let mux_closed = dlci == 0
            && (self.dlci.is_some()
                || self.session_active
                || refused
                || matches!(self.state, SppState::Disconnecting));
        if !is_data_dlc && !refused && !mux_closed {
            return;
        }
        // The session may have moved on to another link.
        if self.handle.is_some_and(|current| current != handle)
            || (self.handle.is_none() && self.target.is_some())
        {
            return;
        }
        let handle = self.handle.unwrap_or(handle);
        let was_active = self.session_active || refused;
        self.requested = None;
        self.dlci = None;
        self.session_active = false;
        if was_active {
            self.emit(QueuedEvent::Disconnected { handle, reason });
        }
        self.state = self.resting_state();
    }

    fn queue_data(&mut self, handle: ConnHandle, dlci: u8, bytes: &[u8]) {
        let len = bytes.len().min(MAX_DATA_EVENT);
        let mut data = [0u8; MAX_DATA_EVENT];
        data[..len].copy_from_slice(&bytes[..len]);
        self.emit(QueuedEvent::Data {
            handle,
            dlci,
            len: len as u16,
            data,
        });
    }

    fn queue_write_ready(&mut self) {
        if self.write_ready_queued {
            return;
        }
        let (Some(handle), Some(dlci)) = (self.handle, self.dlci) else {
            return;
        };
        self.write_ready_queued = true;
        self.emit(QueuedEvent::WriteReady { handle, dlci });
    }

    fn emit(&mut self, event: QueuedEvent) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
            if matches!(event, QueuedEvent::WriteReady { .. }) {
                self.write_ready_queued = false;
            }
        }
    }
}
