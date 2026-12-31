//! Role (controller/target) commands.

use super::*;

impl<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
    const BROWSING_PACKET: usize,
> Engine<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS, BROWSING_PACKET>
{
    pub(crate) fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller {
            return Err(Error::UnexpectedState);
        }
        if !matches!(
            self.state,
            AvrcpState::Idle | AvrcpState::WaitingForLink | AvrcpState::WaitingForSecurity
        ) {
            return Err(Error::UnexpectedState);
        }
        self.wanted = Some(addr);
        match self.links.by_addr(addr) {
            Some(link) => self.use_link(link),
            None => {
                if let Some(last) = self.handle.take() {
                    self.discovery.abort(last);
                    self.end_session();
                }
                self.addr = None;
                self.security = SecurityState::NONE;
                self.awaiting_security = false;
                self.forget_peer();
                self.state = AvrcpState::WaitingForLink;
                Ok(())
            }
        }
    }

    pub(crate) fn connect_direct(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        let running = matches!(self.state, AvrcpState::Discovering | AvrcpState::Connecting);
        if self.role != AvrcpRole::Controller
            || self.control.is_open()
            || (running && self.handle == Some(handle))
        {
            return Err(Error::UnexpectedState);
        }
        self.wanted = None;
        self.follow(handle);
        self.begin_control(handle, CONTROL_PSM, None)
    }

    pub(crate) fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Target {
            return Err(Error::UnexpectedState);
        }
        if !matches!(
            self.state,
            AvrcpState::Idle
                | AvrcpState::WaitingForLink
                | AvrcpState::WaitingForSecurity
                | AvrcpState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.listening = true;
        if self.handle.is_some() {
            if !self.security_satisfied() {
                self.require_security();
                return Ok(());
            }
            self.link_ready()?;
        } else {
            self.state = AvrcpState::WaitingForLink;
        }
        Ok(())
    }

    pub(crate) fn connect_browsing(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != AvrcpRole::Controller || !self.control.is_open() {
            return Err(Error::UnexpectedState);
        }
        if self.browsing.is_open() || self.state == AvrcpState::BrowsingConnecting {
            return Ok(());
        }
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        self.begin_browsing(handle, BROWSING_PSM)
    }

    pub(crate) fn disconnect_browsing(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let Some(cid) = self.browsing.cid else {
            return Err(Error::NotFound);
        };
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        info!(
            "avrcp",
            "browsing channel down",
            u16("cid", cid.raw()),
            text("requested locally")
        );
        self.push_action(ControlAction::Disconnect { handle, cid })?;
        self.browsing.release();
        self.emit(QueuedEvent::BrowsingDisconnected { handle });
        if self.state == AvrcpState::Browsing {
            self.state = AvrcpState::Connected;
        }
        Ok(())
    }

    pub(crate) fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.wanted = None;
        self.awaiting_security = false;
        self.pending_browsing_psm = None;
        self.end_session();
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
            if let Some(cid) = self.browsing.release() {
                let _ = self.push_action(ControlAction::Disconnect { handle, cid });
            }
            if let Some(cid) = self.control.release() {
                let _ = self.push_action(ControlAction::Disconnect { handle, cid });
            }
        } else {
            self.browsing.release();
            self.control.release();
        }
        self.clear_transactions();
        if self.session_active {
            self.session_active = false;
            self.state = AvrcpState::Idle;
            if let Some(handle) = self.handle {
                self.emit(QueuedEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                });
            }
        } else {
            self.state = AvrcpState::Idle;
        }
        Ok(())
    }
}
