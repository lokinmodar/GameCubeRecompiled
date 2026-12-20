use std::time::{Duration, Instant};

pub(super) const CONTROL: u32 = 0xCC00_6C00;
pub(super) const SAMPLE_COUNTER: u32 = CONTROL + 8;
const PLAYING: u32 = 1;
const RATE_48_KHZ: u32 = 1 << 1;
const RESET_COUNTER: u32 = 1 << 5;

/// Guest streaming counter. Its clock runs independently of host audio output.
#[derive(Debug)]
pub(super) struct AudioStream {
    control: u32,
    base: u32,
    since: Instant,
}

impl AudioStream {
    pub(super) fn new() -> Self {
        Self {
            control: RATE_48_KHZ | (1 << 6),
            base: 0,
            since: Instant::now(),
        }
    }

    pub(super) fn control(&self) -> u32 {
        self.control
    }

    pub(super) fn count(&self) -> u32 {
        self.count_after(self.since.elapsed())
    }

    fn count_after(&self, elapsed: Duration) -> u32 {
        if self.control & PLAYING == 0 {
            return self.base;
        }
        // The GameCube divides its 108 MHz audio clock by 2248 or 3372.
        let divisor = if self.control & RATE_48_KHZ != 0 {
            2248
        } else {
            3372
        };
        let samples = elapsed.as_nanos() * 108_000_000 / (1_000_000_000 * divisor);
        self.base.wrapping_add(samples as u32)
    }

    pub(super) fn write_control(&mut self, value: u32) {
        self.update_control(value, Instant::now());
    }

    fn update_control(&mut self, value: u32, now: Instant) {
        if value & RESET_COUNTER != 0 {
            self.base = 0;
            self.since = now;
        } else if (self.control ^ value) & (PLAYING | RATE_48_KHZ) != 0 {
            self.base = self.count_after(now - self.since);
            self.since = now;
        }
        // Bit 5 requests reset, and bit 3 acknowledges an interrupt.
        self.control = value & 0x57;
    }

    pub(super) fn write_count(&mut self, value: u32) {
        self.base = value;
        self.since = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_counter_tracks_rate_stop_and_reset() {
        let mut stream = AudioStream::new();
        let start = stream.since;
        let second = Duration::from_secs(1);
        assert_eq!(stream.count_after(second), 0);

        stream.update_control(PLAYING, start);
        assert_eq!(stream.count_after(second), 32_028);

        stream.update_control(PLAYING | RATE_48_KHZ, start + second);
        assert_eq!(stream.count_after(second), 32_028 + 48_042);

        stream.update_control(RATE_48_KHZ, start + second * 2);
        assert_eq!(stream.count_after(second), 32_028 + 48_042);

        stream.update_control(PLAYING | RATE_48_KHZ | RESET_COUNTER, start + second * 3);
        assert_eq!(stream.control(), PLAYING | RATE_48_KHZ);
        assert_eq!(stream.count_after(Duration::ZERO), 0);
        assert_eq!(stream.count_after(second), 48_042);

        stream.base = u32::MAX;
        assert_eq!(stream.count_after(second), 48_041);
    }
}
