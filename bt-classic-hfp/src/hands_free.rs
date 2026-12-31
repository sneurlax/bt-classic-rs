//! The HFP Hands-Free unit facade.

use bt_core::{BdAddr, Instant};

use super::at::PhoneNumber;
use super::session::{Engine, Rfcomm};
use super::{DEFAULT_MAX_EVENTS, DEFAULT_SCO_PACKET, HfpConfig, HfpRole};
use crate::error::Error;
use bt_classic_core::pcm::PcmBuffers;

/// A sans-IO HFP Hands-Free unit.
///
/// The PCM rings borrow their storage from the caller through [`PcmBuffers`].
/// `SCO_PACKET` is the largest narrowband audio packet the facade can return,
/// and `EVENTS` bounds the event queue.
pub struct HfpHandsFree<
    'a,
    const SCO_PACKET: usize = DEFAULT_SCO_PACKET,
    const EVENTS: usize = DEFAULT_MAX_EVENTS,
> {
    pub(super) engine: Engine<'a, SCO_PACKET, EVENTS>,
    pub(super) rfcomm: Rfcomm,
}

/// The default Hands-Free capacities.
pub type DefaultHfpHandsFree<'a> = HfpHandsFree<'a, DEFAULT_SCO_PACKET, DEFAULT_MAX_EVENTS>;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> HfpHandsFree<'a, SCO_PACKET, EVENTS> {
    /// Creates a Hands-Free unit over caller-provided PCM rings.
    pub fn new(config: HfpConfig, pcm: PcmBuffers<'a, i16>) -> Result<Self, Error> {
        let rfcomm = Rfcomm::new(config.rfcomm)?;
        Ok(Self {
            engine: Engine::new(HfpRole::HandsFree, config, pcm)?,
            rfcomm,
        })
    }

    /// Connects to the Audio Gateway at `addr`.
    ///
    /// SDP discovery starts as soon as the ACL handle is known through
    /// [`Event::Connected`](bt_classic_core::Event::Connected).
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.engine.connect(now, addr)
    }

    /// Starts accepting an Audio-Gateway-initiated service-level connection on
    /// the configured RFCOMM server channel.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.listen(now, &mut self.rfcomm)
    }

    /// Answers a call with `ATA`.
    pub fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.answer(now)
    }

    /// Ends the active call, or one that is being set up, with `AT+CHUP`.
    ///
    /// That command has no effect on a held call. [`Self::release`] ends it.
    pub fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.hang_up(now)
    }

    /// Dials `number` with `ATD<number>;`.
    pub fn dial(&mut self, now: Instant, number: PhoneNumber) -> Result<(), Error> {
        self.engine.dial(now, number)
    }

    /// Requests a redial with `AT+BLDN`.
    pub fn redial(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.redial(now)
    }

    /// Puts the active call on hold and resumes a held one, with `AT+CHLD=2`.
    pub fn hold(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.hold(now)
    }

    /// Ends the held call with `AT+CHLD=0`.
    ///
    /// A phone also rejects a waiting call with this command. The gateway of this
    /// library has no state for one. It answers `OK` and does nothing.
    pub fn release(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.release(now)
    }

    /// Sends `AT+VGS=<gain>`.
    pub fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_speaker_gain(now, gain)
    }

    /// Sends `AT+VGM=<gain>`.
    pub fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_microphone_gain(now, gain)
    }

    /// Requests an audio connection with `AT+BCC`.
    ///
    /// The Audio Gateway owns the actual SCO/eSCO setup.
    pub fn start_audio(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.start_audio(now)
    }
}
