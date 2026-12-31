//! Indicator reporting and call-state tracking.

use super::*;

/// Returns how many calls the indicators describe.
pub(super) fn calls(indicators: Indicators) -> u8 {
    let established = match (indicators.call, indicators.call_held) {
        (0, _) => 0,
        (_, 1) => 2,
        _ => 1,
    };
    established + u8::from(indicators.call_setup != 0)
}

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn indicators_from_values(&self, values: IndicatorValues) -> Indicators {
        let mut indicators = self.indicators;
        let layout = self.indicator_layout;
        if let Some(value) = layout.service.and_then(|index| values.get(index)) {
            indicators.service = value;
        }
        if let Some(value) = layout.call.and_then(|index| values.get(index)) {
            indicators.call = value;
        }
        if let Some(value) = layout.call_setup.and_then(|index| values.get(index)) {
            indicators.call_setup = value;
        }
        if let Some(value) = layout.call_held.and_then(|index| values.get(index)) {
            indicators.call_held = value;
        }
        if let Some(value) = layout.signal.and_then(|index| values.get(index)) {
            indicators.signal = value;
        }
        if let Some(value) = layout.roam.and_then(|index| values.get(index)) {
            indicators.roam = value;
        }
        if let Some(value) = layout.battery.and_then(|index| values.get(index)) {
            indicators.battery = value;
        }
        indicators
    }

    pub(super) fn apply_ciev(&mut self, index: u8, value: u8) {
        let mut indicators = self.indicators;
        let layout = self.indicator_layout;
        if layout.service == Some(index) {
            indicators.service = value;
        } else if layout.call == Some(index) {
            indicators.call = value;
        } else if layout.call_setup == Some(index) {
            indicators.call_setup = value;
        } else if layout.call_held == Some(index) {
            indicators.call_held = value;
        } else if layout.signal == Some(index) {
            indicators.signal = value;
        } else if layout.roam == Some(index) {
            indicators.roam = value;
        } else if layout.battery == Some(index) {
            indicators.battery = value;
        } else {
            return;
        }
        self.apply_indicators(indicators);
    }

    pub(super) fn apply_indicators(&mut self, indicators: Indicators) {
        if indicators == self.indicators {
            return;
        }
        // The stored number and direction belong to the newest call. Drop them
        // when a different call starts, a call ends, no calls remain, or two
        // established calls exist without a setup call to identify.
        let new_setup = indicators.call_setup != 0
            && indicators.call_setup != self.indicators.call_setup
            && !(self.indicators.call_setup == 2 && indicators.call_setup == 3);
        let two_established =
            indicators.call != 0 && indicators.call_held == 1 && indicators.call_setup == 0;
        if new_setup
            || calls(indicators) < calls(self.indicators)
            || two_established
            || calls(indicators) == 0
        {
            self.call_incoming = false;
            self.call_number = None;
        }
        if indicators.call_setup != 0 {
            self.call_incoming = indicators.call_setup == 1;
        }
        self.indicators = indicators;
        if let Some(handle) = self.handle {
            self.emit(HfpEvent::Indicators { handle, indicators });
        }
        let state = CallState::from_indicators(indicators);
        if state != self.call_state {
            self.call_state = state;
            info!("hfp", "call state", |line| {
                line.text(match state {
                    CallState::Idle => "idle",
                    CallState::Incoming => "incoming",
                    CallState::Dialing => "dialing",
                    CallState::Alerting => "alerting",
                    CallState::Active => "active",
                    CallState::Held => "held",
                    CallState::ActiveAndHeld => "active and held",
                });
            });
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::CallState { handle, state });
            }
        }
    }

    pub(super) fn set_indicators(&mut self, indicators: Indicators) -> Result<(), Error> {
        let old = self.indicators;
        if indicators == old {
            return Ok(());
        }
        if self.role == HfpRole::AudioGateway && self.indicator_mode && self.slc_established {
            if indicators.service != old.service {
                self.send_ciev(1, indicators.service)?;
            }
            if indicators.call != old.call {
                self.send_ciev(2, indicators.call)?;
            }
            if indicators.call_setup != old.call_setup {
                self.send_ciev(3, indicators.call_setup)?;
            }
            if indicators.call_held != old.call_held {
                self.send_ciev(4, indicators.call_held)?;
            }
            if indicators.signal != old.signal {
                self.send_ciev(5, indicators.signal)?;
            }
            if indicators.roam != old.roam {
                self.send_ciev(6, indicators.roam)?;
            }
            if indicators.battery != old.battery {
                self.send_ciev(7, indicators.battery)?;
            }
        }
        self.apply_indicators(indicators);
        Ok(())
    }

    pub(super) fn set_indicator_field(
        &mut self,
        field: IndicatorField,
        value: u8,
    ) -> Result<(), Error> {
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        let mut indicators = self.indicators;
        match field {
            IndicatorField::Service => indicators.service = value,
            IndicatorField::Signal => indicators.signal = value,
            IndicatorField::Battery => indicators.battery = value,
            IndicatorField::Roam => indicators.roam = value,
        }
        self.set_indicators(indicators)
    }

    pub(super) fn apply_call_state(&mut self, state: CallState) -> Result<(), Error> {
        let indicators = state.apply(self.indicators);
        self.set_indicators(indicators)?;
        if self.call_state != state {
            self.call_state = state;
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::CallState { handle, state });
            }
        }
        match state {
            CallState::Active | CallState::ActiveAndHeld => self.start_ag_audio(),
            // The link may already carry the ringback tone.
            CallState::Dialing | CallState::Alerting => Ok(()),
            CallState::Idle | CallState::Incoming | CallState::Held => self.stop_audio(),
        }
    }

    /// Applies `AT+CHLD=<action>` as HFP 1.6 section 4.33.2 defines it.
    pub(super) fn handle_chld(&mut self, action: u8) -> Result<(), Error> {
        let state = match (action, self.call_state) {
            // Release the held call.
            (0, CallState::ActiveAndHeld) => CallState::Active,
            (0, CallState::Held) => CallState::Idle,
            // Release the active call and resume the held one.
            (1, CallState::ActiveAndHeld | CallState::Held) => CallState::Active,
            (1, _) => CallState::Idle,
            // Put the active call on hold and resume the held one.
            (2, CallState::Active) => CallState::Held,
            (2, CallState::Held) => CallState::Active,
            (2, CallState::ActiveAndHeld) => return self.swap_calls(),
            // Join the held call to the active one.
            (3, CallState::ActiveAndHeld | CallState::Held) => CallState::Active,
            _ => return Ok(()),
        };
        self.apply_call_state(state)
    }

    /// The active and the held call change places. The state stays the same, but
    /// section 4.31.2 asks for a report, and the application has to swap the calls.
    fn swap_calls(&mut self) -> Result<(), Error> {
        if self.indicator_mode {
            self.send_ciev(4, self.indicators.call_held)?;
        }
        if let Some(handle) = self.handle {
            let state = self.call_state;
            self.emit(HfpEvent::CallState { handle, state });
        }
        Ok(())
    }

    /// Applies `AT+CHUP`, which has no effect on a held call (HFP 1.6 section
    /// 4.33.2).
    pub(super) fn handle_chup(&mut self) -> Result<(), Error> {
        self.apply_call_state(match self.call_state {
            CallState::ActiveAndHeld => CallState::Held,
            CallState::Held => return Ok(()),
            _ => CallState::Idle,
        })
    }

    pub(super) fn emit_volume(&mut self) {
        if let Some(handle) = self.handle {
            self.emit(HfpEvent::Volume {
                handle,
                speaker: self.peer_speaker_gain,
                microphone: self.peer_microphone_gain,
            });
        }
    }
}
