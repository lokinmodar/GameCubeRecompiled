use std::time::Duration;

pub(super) const PI_CAUSE: u32 = 0xCC00_3000;
pub(super) const PI_MASK: u32 = PI_CAUSE + 4;
const VI_CONTROL: usize = 0x2002;
const DISPLAY_INTERRUPTS: [usize; 4] = [0x2030, 0x2034, 0x2038, 0x203C];
const VI_PENDING: u16 = 0x8000;
const VI_MASK: u16 = 0x1000;
const PI_VIDEO: u32 = 0x100;

#[derive(Debug, Default)]
pub(super) struct VideoInterrupts {
    next_field: Option<Duration>,
    field: usize,
}

impl VideoInterrupts {
    pub(super) fn write(&mut self, regs: &mut [u8], address: u32) {
        let offset = address.wrapping_sub(0xCC00_0000) as usize;
        if offset == VI_CONTROL && read(regs, VI_CONTROL) & 2 != 0 {
            let control = read(regs, VI_CONTROL) & !2;
            regs[VI_CONTROL..VI_CONTROL + 2].copy_from_slice(&control.to_be_bytes());
            for offset in DISPLAY_INTERRUPTS {
                regs[offset..offset + 4].fill(0);
            }
            *self = Self::default();
        }
        if offset == VI_CONTROL || DISPLAY_INTERRUPTS.contains(&offset) {
            Self::update_cause(regs);
        }
    }

    /// Advance the two field boundaries used by the SDK's retrace wait.
    pub(super) fn advance(&mut self, regs: &mut [u8], elapsed: Duration) {
        let control = read(regs, VI_CONTROL);
        if control & 1 == 0 {
            self.next_field = None;
            return;
        }
        let period = if control >> 8 & 3 == 1 {
            Duration::from_millis(20)
        } else {
            Duration::from_micros(16_683)
        };
        let next = *self.next_field.get_or_insert(elapsed + period);
        if elapsed < next {
            return;
        }
        let count = (elapsed - next).as_nanos() / period.as_nanos() + 1;
        for _ in 0..count.min(2) {
            let offset = DISPLAY_INTERRUPTS[self.field];
            let status = read(regs, offset) | VI_PENDING;
            regs[offset..offset + 2].copy_from_slice(&status.to_be_bytes());
            self.field ^= 1;
        }
        if count > 2 {
            self.field ^= (count & 1) as usize;
        }
        let remainder = ((elapsed - next).as_nanos() % period.as_nanos()) as u64;
        self.next_field = Some(elapsed + period - Duration::from_nanos(remainder));
        Self::update_cause(regs);
    }

    fn update_cause(regs: &mut [u8]) {
        let asserted = DISPLAY_INTERRUPTS
            .iter()
            .any(|&offset| read(regs, offset) & (VI_MASK | VI_PENDING) == VI_MASK | VI_PENDING);
        let mut cause = u32::from_be_bytes(regs[0x3000..0x3004].try_into().unwrap());
        cause = (cause & !PI_VIDEO) | if asserted { PI_VIDEO } else { 0 };
        regs[0x3000..0x3004].copy_from_slice(&cause.to_be_bytes());
    }
}

fn read(regs: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(regs[offset..offset + 2].try_into().unwrap())
}
