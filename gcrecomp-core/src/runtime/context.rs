fn quantization_scale(control: u32) -> i32 {
    ((control << 18) as i32) >> 26
}

// CPU context
#[derive(Debug, Clone)]
pub struct CpuContext {
    pub gpr: [u32; 32], // General Purpose Registers (r0-r31)
    pub pc: u32,        // Program Counter
    pub lr: u32,        // Link Register
    pub ctr: u32,       // Count Register
    pub cr: u32,        // Condition Register
    pub xer: u32,       // Fixed-Point Exception Register
    pub fpscr: u32,     // Floating-Point Status and Control Register
    pub fpr: [f64; 32], // Floating-Point Registers
    pub msr: u32,       // Machine State Register
    pub srr0: u32,
    pub srr1: u32,
    pub gqr: [u32; 8],
    ps1: [f64; 32],
    continuation_owners: std::collections::HashMap<u32, u32>,
    resume_block: Option<u32>,
    timebase: std::time::Instant,
}

impl CpuContext {
    pub fn new() -> Self {
        Self {
            gpr: [0; 32],
            pc: 0,
            lr: 0,
            ctr: 0,
            cr: 0,
            xer: 0,
            fpscr: 0,
            fpr: [0.0; 32],
            msr: 0,
            srr0: 0,
            srr1: 0,
            gqr: [0; 8],
            ps1: [0.0; 32],
            continuation_owners: Default::default(),
            resume_block: None,
            timebase: std::time::Instant::now(),
        }
    }

    pub fn timebase(&self) -> u64 {
        super::sdk::timer::timebase_ticks(self.elapsed())
    }

    pub fn load_quantized_pair(
        &mut self,
        memory: &super::memory::MemoryManager,
        address: u32,
        register: usize,
        single: bool,
        gqr: usize,
    ) -> anyhow::Result<()> {
        let control = self.gqr[gqr] >> 16;
        let format = control & 7;
        let scale = 2.0f64.powi(-quantization_scale(control));
        let load = |address| -> anyhow::Result<f64> {
            Ok(match format {
                0 => f64::from(f32::from_bits(memory.read_u32(address)?)),
                4 => f64::from(memory.read_u8(address)?) * scale,
                5 => f64::from(memory.read_u16(address)?) * scale,
                6 => f64::from(memory.read_u8(address)? as i8) * scale,
                7 => f64::from(memory.read_u16(address)? as i16) * scale,
                _ => anyhow::bail!("reserved paired-single load format {format}"),
            })
        };
        let first = load(address)?;
        let second = if single {
            1.0
        } else {
            let width = if format == 0 { 4 } else { 1 + (format & 1) };
            load(address.wrapping_add(width))?
        };
        self.fpr[register] = first;
        self.ps1[register] = second;
        Ok(())
    }

    pub fn store_quantized_pair(
        &self,
        memory: &mut super::memory::MemoryManager,
        address: u32,
        register: usize,
        single: bool,
        gqr: usize,
    ) -> anyhow::Result<()> {
        let [first, second] = [self.fpr[register], self.ps1[register]];
        let control = self.gqr[gqr];
        let scale = 2.0f64.powi(quantization_scale(control));
        match control & 7 {
            0 => {
                let first = (first as f32).to_bits();
                if single {
                    memory.write_u32(address, first)
                } else {
                    let second = (second as f32).to_bits();
                    memory.write_u64(address, (u64::from(first) << 32) | u64::from(second))
                }
            }
            4 | 6 => {
                let encode = |value: f64| {
                    if control & 2 == 0 {
                        (value * scale) as u8
                    } else {
                        (value * scale) as i8 as u8
                    }
                };
                if single {
                    memory.write_u8(address, encode(first))
                } else {
                    memory.write_u16(address, u16::from_be_bytes([encode(first), encode(second)]))
                }
            }
            5 | 7 => {
                let encode = |value: f64| {
                    if control & 2 == 0 {
                        (value * scale) as u16
                    } else {
                        (value * scale) as i16 as u16
                    }
                };
                if single {
                    memory.write_u16(address, encode(first))
                } else {
                    memory.write_u32(
                        address,
                        (u32::from(encode(first)) << 16) | u32::from(encode(second)),
                    )
                }
            }
            format => anyhow::bail!("reserved paired-single store format {format}"),
        }
    }

    pub(super) fn elapsed(&self) -> std::time::Duration {
        self.timebase.elapsed()
    }

    pub fn remember_continuation(&mut self, address: u32, owner: u32) {
        self.continuation_owners.entry(address).or_insert(owner);
    }

    pub fn take_resume_block(&mut self, blocks: &[u32], entry: u32) -> u32 {
        let pc = self.resume_block.take().unwrap_or(entry);
        blocks
            .binary_search(&pc)
            .expect("invalid translated continuation") as u32
    }

    pub(super) fn resume_owner(&mut self, address: u32) -> u32 {
        if let Some(&owner) = self.continuation_owners.get(&address) {
            self.resume_block = Some(address);
            owner
        } else {
            address
        }
    }

    pub fn return_from_interrupt(
        &mut self,
        memory: &mut super::memory::MemoryManager,
        dispatch: super::GuestDispatch,
    ) -> anyhow::Result<Option<u32>> {
        const RESTORED_MSR: u32 = 0x87C0_FFFF;
        self.msr = (self.msr & !RESTORED_MSR) | (self.srr1 & RESTORED_MSR);
        self.msr &= !0x0004_0000;
        let destination = self.srr0 & !3;
        if self.msr & 0x20 == 0 && destination < 0x0180_0000 {
            return match dispatch(destination | 0x8000_0000, self, memory) {
                Ok(None) => Err(super::ResumeAt(destination).into()),
                result => result,
            };
        }
        Err(super::ResumeAt(destination).into())
    }

    pub fn set_cr_fields(&mut self, fields: u8, value: u32) {
        for field in 0..8 {
            if fields & (0x80 >> field) != 0 {
                self.set_cr_field(field, (value >> (28 - 4 * field)) as u8);
            }
        }
    }

    pub fn record_integer_result(&mut self, value: u32) {
        let result = match (value as i32).cmp(&0) {
            std::cmp::Ordering::Less => 8,
            std::cmp::Ordering::Equal => 2,
            std::cmp::Ordering::Greater => 4,
        };
        self.set_cr_field(0, result | (self.xer >> 31) as u8);
    }

    pub fn shift_right_arithmetic_word(&mut self, source: u32, shift: u32) -> u32 {
        let shift = shift.min(32);
        let carry = (source as i32) < 0 && source.trailing_zeros() < shift;
        self.xer = (self.xer & !(1 << 29)) | ((carry as u32) << 29);
        ((source as i32) >> shift.min(31)) as u32
    }

    pub fn integer_sum(
        &mut self,
        left: u32,
        right: u32,
        carry_in: u32,
        update_carry: bool,
        update_overflow: bool,
    ) -> u32 {
        let sum = u64::from(left) + u64::from(right) + u64::from(carry_in);
        if update_carry {
            self.xer = (self.xer & !(1 << 29)) | (((sum >> 32) as u32) << 29);
        }
        if update_overflow {
            let signed = i64::from(left as i32) + i64::from(right as i32) + i64::from(carry_in);
            self.xer &= !(1 << 30);
            if i32::try_from(signed).is_err() {
                self.xer |= 3 << 30;
            }
        }
        sum as u32
    }

    pub fn get_register(&self, reg: u8) -> u32 {
        if reg < 32 {
            self.gpr[reg as usize]
        } else {
            0
        }
    }

    pub fn set_register(&mut self, reg: u8, value: u32) {
        if reg < 32 {
            self.gpr[reg as usize] = value;
        }
    }

    pub fn get_cr_field(&self, field: u8) -> u8 {
        if field < 8 {
            ((self.cr >> (28 - 4 * field)) & 0xF) as u8
        } else {
            0
        }
    }

    pub fn set_cr_field(&mut self, field: u8, value: u8) {
        if field < 8 {
            let shift = 28 - 4 * field;
            let mask = !(0xF << shift);
            self.cr = (self.cr & mask) | ((value as u32 & 0xF) << shift);
        }
    }

    pub fn get_fpr(&self, reg: u8) -> f64 {
        if reg < 32 {
            self.fpr[reg as usize]
        } else {
            0.0
        }
    }

    pub fn set_fpr(&mut self, reg: u8, value: f64) {
        if reg < 32 {
            self.fpr[reg as usize] = value;
        }
    }
}

impl Default for CpuContext {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::CpuContext;

    #[test]
    fn integer_sum_propagates_carry_and_borrow_between_words() {
        let mut ctx = CpuContext::new();
        assert_eq!(ctx.integer_sum(u32::MAX, 1, 0, true, false), 0);
        let carry = (ctx.xer >> 29) & 1;
        assert_eq!(ctx.integer_sum(1, 2, carry, true, false), 4);

        assert_eq!(ctx.integer_sum(!1, 0, 1, true, false), u32::MAX);
        let carry = (ctx.xer >> 29) & 1;
        assert_eq!(ctx.integer_sum(!0, 1, carry, true, false), 0);

        assert_eq!(ctx.integer_sum(i32::MAX as u32, 1, 0, true, true), 0x8000_0000);
        assert_eq!(ctx.xer, 0xC000_0000);
        ctx.record_integer_result(0x8000_0000);
        assert_eq!(ctx.get_cr_field(0), 9);
        assert_eq!(ctx.integer_sum(1, 1, 0, true, true), 2);
        assert_eq!(ctx.xer, 0x8000_0000);
    }

    #[test]
    fn arithmetic_word_shift_sets_carry_for_discarded_ones() {
        let mut ctx = CpuContext::new();
        ctx.xer = 1 << 31;
        assert_eq!(ctx.shift_right_arithmetic_word(0x8000_0000, 1), 0xC000_0000);
        assert_eq!(ctx.xer, 0x8000_0000);
        assert_eq!(ctx.shift_right_arithmetic_word(0x8000_0001, 1), 0xC000_0000);
        assert_eq!(ctx.xer, 0xA000_0000);
        assert_eq!(ctx.shift_right_arithmetic_word(0xFFFF_FFFE, 63), u32::MAX);
        assert_eq!(ctx.xer, 0xA000_0000);
        assert_eq!(ctx.shift_right_arithmetic_word(0x7FFF_FFFF, 32), 0);
        assert_eq!(ctx.xer, 0x8000_0000);
    }
}
