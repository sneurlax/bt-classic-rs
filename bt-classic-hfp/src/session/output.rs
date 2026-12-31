//! Outbound RFCOMM output queueing.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn send_line(&mut self, bytes: &[u8]) -> Result<(), Error> {
        push_response_line(&mut self.at_tx, bytes).map_err(|_| Error::NoResources)?;
        Ok(())
    }

    pub(super) fn send_command(&mut self, line: &[u8], pending: HfPending) -> Result<(), Error> {
        push_line(&mut self.at_tx, line).map_err(|_| Error::NoResources)?;
        self.hf_pending = pending;
        Ok(())
    }

    pub(super) fn send_u8_command(
        &mut self,
        prefix: &[u8],
        value: u8,
        pending: HfPending,
    ) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(value))
            .map_err(|_| Error::NoResources)?;
        self.hf_pending = pending;
        self.send_built(&line)
    }

    pub(super) fn send_u32_command(
        &mut self,
        prefix: &[u8],
        value: u32,
        pending: HfPending,
    ) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(value).map_err(|_| Error::NoResources)?;
        self.hf_pending = pending;
        self.send_built(&line)
    }

    pub(super) fn send_u8_report(&mut self, prefix: &[u8], value: u8) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(value))
            .map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    pub(super) fn send_u32_report(&mut self, prefix: &[u8], value: u32) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(value).map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    pub(super) fn send_clip(&mut self, number: &PhoneNumber) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(b"+CLIP: \"").map_err(|_| Error::NoResources)?;
        line.push(number.as_bytes())
            .map_err(|_| Error::NoResources)?;
        line.push(b"\",145").map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    /// Queues a multi-line response atomically so a full TX buffer never emits
    /// a truncated reply without its final result code.
    pub(super) fn send_response_lines(&mut self, lines: &[&[u8]]) -> Result<(), Error> {
        let needed: usize = lines.iter().map(|line| line.len() + 4).sum();
        if needed > AT_TX_CAPACITY - self.at_tx.len() {
            return Err(Error::NoResources);
        }
        for line in lines {
            self.send_line(line)?;
        }
        Ok(())
    }

    /// Reports the calls the indicators describe, one `+CLCC` line each,
    /// followed by `OK`, queued atomically.
    ///
    /// The indicators do not tell two calls apart. The stored number and
    /// direction belong to the newest call, so earlier calls report direction
    /// `0` and omit the number.
    pub(super) fn send_current_calls_response(&mut self) -> Result<(), Error> {
        let indicators = self.indicators;
        // The states of HFP 1.6 section 4.33: active, held, dialing, alerting,
        // incoming, and waiting.
        let mut calls = bt_core::collections::Vec::<u8, 3>::new();
        let established: &[u8] = match (indicators.call, indicators.call_held) {
            (0, _) => &[],
            (_, 1) => &[0, 1],
            (_, 2) => &[1],
            _ => &[0],
        };
        let _ = calls.extend_from_slice(established);
        let _ = match (indicators.call_setup, indicators.call) {
            (1, 0) => calls.push(4),
            (1, _) => calls.push(5),
            (2, _) => calls.push(2),
            (3, _) => calls.push(3),
            _ => Ok(()),
        };
        let mut needed = b"OK".len() + 4;
        for (index, state) in calls.iter().enumerate() {
            let newest = index + 1 == calls.len() && (calls.len() == 1 || *state > 1);
            let incoming = newest && self.call_incoming;
            let number = self.call_number.filter(|_| newest);
            let line = format_clcc_line(index, *state, incoming, number)?;
            needed += line.as_slice().len() + 4;
        }
        if needed > AT_TX_CAPACITY - self.at_tx.len() {
            return Err(Error::NoResources);
        }
        for (index, state) in calls.iter().enumerate() {
            let newest = index + 1 == calls.len() && (calls.len() == 1 || *state > 1);
            let incoming = newest && self.call_incoming;
            let number = self.call_number.filter(|_| newest);
            let line = format_clcc_line(index, *state, incoming, number)?;
            self.send_built_response(&line)?;
        }
        self.send_line(b"OK")
    }

    pub(super) fn send_cind_values(&mut self) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(b"+CIND: ").map_err(|_| Error::NoResources)?;
        let values = [
            self.indicators.service,
            self.indicators.call,
            self.indicators.call_setup,
            self.indicators.call_held,
            self.indicators.signal,
            self.indicators.roam,
            self.indicators.battery,
        ];
        let mut first = true;
        for value in values {
            if !first {
                line.push_byte(b',').map_err(|_| Error::NoResources)?;
            }
            first = false;
            line.push_decimal(u32::from(value))
                .map_err(|_| Error::NoResources)?;
        }
        self.send_built_response(&line)
    }

    pub(super) fn send_ciev(&mut self, index: u8, value: u8) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(b"+CIEV: ").map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(index))
            .map_err(|_| Error::NoResources)?;
        line.push_byte(b',').map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(value))
            .map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    pub(super) fn send_built(&mut self, line: &LineBuilder) -> Result<(), Error> {
        push_line(&mut self.at_tx, line.as_slice()).map_err(|_| Error::NoResources)?;
        Ok(())
    }

    pub(super) fn send_built_response(&mut self, line: &LineBuilder) -> Result<(), Error> {
        push_response_line(&mut self.at_tx, line.as_slice()).map_err(|_| Error::NoResources)?;
        Ok(())
    }

    pub(crate) fn flush_at<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        let Some(dlci) = self.dlci else {
            return;
        };
        // Emit one complete AT line per RFCOMM frame. Appending a second line
        // while the first is still waiting for credits makes peers that parse
        // a single command per frame (Zephyr, for example) drop the second. A
        // response is framed as `<CR><LF>line<CR><LF>`; a command ends with a
        // single `<CR>`.
        loop {
            let slice = self.at_tx.as_slice();
            if slice.is_empty() {
                break;
            }
            if !rfcomm.tx_is_empty(dlci) {
                break;
            }
            let end = if let Some(rest) = slice.strip_prefix(b"\r\n") {
                match rest.windows(2).position(|pair| pair == b"\r\n") {
                    Some(index) => 2 + index + 2,
                    None => break,
                }
            } else {
                match slice.iter().position(|&byte| byte == b'\r') {
                    Some(index) => index + 1,
                    None => break,
                }
            };
            let len = end.min(slice.len());
            match rfcomm.send(dlci, &slice[..len]) {
                Ok(()) => self.at_tx.remove_prefix(len),
                Err(_) => {
                    debug!("hfp", "at line deferred", dec("len", len as u32));
                    break;
                }
            }
        }
    }
}

fn format_clcc_line(
    index: usize,
    state: u8,
    incoming: bool,
    number: Option<PhoneNumber>,
) -> Result<LineBuilder, Error> {
    let mut line = LineBuilder::new();
    line.push(b"+CLCC: ").map_err(|_| Error::NoResources)?;
    line.push_decimal(index as u32 + 1)
        .map_err(|_| Error::NoResources)?;
    line.push(if incoming { b",1," } else { b",0," })
        .map_err(|_| Error::NoResources)?;
    line.push_decimal(u32::from(state))
        .map_err(|_| Error::NoResources)?;
    line.push(b",0,0").map_err(|_| Error::NoResources)?;
    if let Some(number) = number.filter(|number| !number.is_empty()) {
        line.push(b",\"").map_err(|_| Error::NoResources)?;
        line.push(number.as_bytes())
            .map_err(|_| Error::NoResources)?;
        let international = number.as_bytes().starts_with(b"+");
        line.push(if international { b"\",145" } else { b"\",129" })
            .map_err(|_| Error::NoResources)?;
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway_engine<'a>(tx: &'a mut [i16], rx: &'a mut [i16]) -> Engine<'a, 60, 8> {
        let config = HfpConfig::audio_gateway(bt_classic_rfcomm::ServerChannel::new(1).unwrap());
        Engine::new(HfpRole::AudioGateway, config, PcmBuffers::new(tx, rx)).unwrap()
    }

    #[test]
    fn multi_line_responses_check_exact_remaining_capacity() {
        let mut tx = [0i16; 128];
        let mut rx = [0i16; 128];
        let mut engine = gateway_engine(&mut tx, &mut rx);
        engine.indicators = CallState::Active.apply(Indicators::DEFAULT);

        // One active call without a number:
        // `\r\n+CLCC: 1,0,0,0,0\r\n` (20 bytes) + `\r\nOK\r\n` (6 bytes) = 26 bytes.
        let exact_clcc = 26;
        let fill = AT_TX_CAPACITY - (exact_clcc - 1);
        for _ in 0..fill {
            engine.at_tx.push(b'x').unwrap();
        }
        assert_eq!(
            engine.send_current_calls_response(),
            Err(Error::NoResources)
        );
        assert_eq!(
            engine.at_tx.len(),
            fill,
            "failed +CLCC response must not leave truncated lines in at_tx"
        );

        engine.at_tx.remove_prefix(1);
        assert_eq!(engine.send_current_calls_response(), Ok(()));
        assert_eq!(engine.at_tx.len(), AT_TX_CAPACITY);

        // `AT+COPS?` response: `\r\n+COPS: 0\r\n` (12 bytes) + `\r\nOK\r\n` (6 bytes) = 18 bytes.
        engine.at_tx.clear();
        let exact_cops = 18;
        let fill = AT_TX_CAPACITY - (exact_cops - 1);
        for _ in 0..fill {
            engine.at_tx.push(b'x').unwrap();
        }
        assert_eq!(
            engine.send_response_lines(&[b"+COPS: 0", b"OK"]),
            Err(Error::NoResources)
        );
        assert_eq!(engine.at_tx.len(), fill);

        engine.at_tx.remove_prefix(1);
        assert_eq!(engine.send_response_lines(&[b"+COPS: 0", b"OK"]), Ok(()));
        assert_eq!(engine.at_tx.len(), AT_TX_CAPACITY);
    }
}
