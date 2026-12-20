use anyhow::{ensure, Context, Result};

pub(super) const BASE: u32 = 0xCC00_6800;
const CHANNEL_SIZE: u32 = 0x14;
const CHANNELS: u32 = 3;
const CHIP_SELECT: u32 = 0x380;
const STATUS_FLAGS: u32 = 0x080A;
const TRANSFER_COMPLETE: u32 = 0x08;
const SRAM_COMMAND_ADDRESS: u32 = 0x80_0000;

#[derive(Debug)]
pub(super) struct ExpansionInterface {
    // The four RTC bytes precede the 64-byte settings area on the bus.
    sram: [u8; 68],
    command: u32,
    command_bytes: u8,
    cursor: u32,
}

impl ExpansionInterface {
    pub(super) fn new() -> Self {
        let mut sram = [0; 68];
        // Default settings words are zero; their complemented sum is 0xFFFC.
        sram[6..8].copy_from_slice(&0xFFFCu16.to_be_bytes());
        Self {
            sram,
            command: 0,
            command_bytes: 0,
            cursor: 0,
        }
    }

    pub(super) fn handles(address: u32) -> bool {
        (BASE..BASE + CHANNEL_SIZE * CHANNELS).contains(&address) && address & 3 == 0
    }

    pub(super) fn write(
        &mut self,
        regs: &mut [u8],
        ram: &mut [u8],
        address: u32,
        value: u32,
    ) -> Result<()> {
        // `regs` starts at the first EXI register, and was checked by the caller.
        let offset = address - BASE;
        let channel = offset / CHANNEL_SIZE;
        let register = offset % CHANNEL_SIZE;
        let regs = &mut regs[(channel * CHANNEL_SIZE) as usize..][..CHANNEL_SIZE as usize];
        let status = read_word(regs, 0);
        match register {
            0 => {
                if channel == 0 && (status ^ value) & CHIP_SELECT != 0 {
                    self.command = 0;
                    self.command_bytes = 0;
                    self.cursor = 0;
                }
                write_word(
                    regs,
                    0,
                    (value & !STATUS_FLAGS) | (status & STATUS_FLAGS & !value),
                );
            }
            12 if value & 1 != 0 => {
                let selected = (status & CHIP_SELECT) >> 7;
                if !matches!(selected, 1 | 2 | 4) {
                    write_word(regs, 12, value);
                    return Ok(());
                }
                let sram_selected = channel == 0 && selected == 2;
                let direction = (value >> 2) & 3;
                if value & 2 != 0 {
                    ensure!(direction <= 1, "Invalid EXI DMA direction {direction}");
                    let start = (read_word(regs, 4) & 0x03FF_FFE0) as usize;
                    let len = (read_word(regs, 8) & 0x03FF_FFE0) as usize;
                    let buffer = ram
                        .get_mut(start..start + len)
                        .context("EXI DMA outside MEM1")?;
                    for byte in buffer {
                        let incoming =
                            self.exchange(sram_selected, if direction == 1 { *byte } else { 0 });
                        if direction == 0 {
                            *byte = incoming;
                        }
                    }
                } else {
                    ensure!(
                        direction <= 2,
                        "Invalid EXI immediate direction {direction}"
                    );
                    let mut data = read_word(regs, 16).to_be_bytes();
                    let len = ((value >> 4) & 3) as usize + 1;
                    for byte in &mut data[..len] {
                        let incoming =
                            self.exchange(sram_selected, if direction == 0 { 0 } else { *byte });
                        if direction != 1 {
                            *byte = incoming;
                        }
                    }
                    write_word(regs, 16, u32::from_be_bytes(data));
                }
                write_word(regs, 12, value & !1);
                write_word(regs, 0, status | TRANSFER_COMPLETE);
            }
            _ => write_word(regs, register as usize, value),
        }
        Ok(())
    }

    fn exchange(&mut self, selected: bool, outgoing: u8) -> u8 {
        if !selected {
            return 0xFF;
        }
        if self.command_bytes < 4 {
            self.command = (self.command << 8) | u32::from(outgoing);
            self.command_bytes += 1;
            return 0xFF;
        }
        let address = (self.command >> 6) & 0x1FF_FFFF;
        let offset = address.saturating_sub(SRAM_COMMAND_ADDRESS);
        if address < SRAM_COMMAND_ADDRESS || offset >= self.sram.len() as u32 {
            return 0xFF;
        }
        let byte = &mut self.sram[((offset + self.cursor) % self.sram.len() as u32) as usize];
        self.cursor = (self.cursor + 1) % 68;
        if self.command >> 31 != 0 {
            *byte = outgoing;
            0xFF
        } else {
            *byte
        }
    }
}

fn read_word(regs: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(regs[offset..offset + 4].try_into().unwrap())
}

fn write_word(regs: &mut [u8], offset: usize, value: u32) {
    regs[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}
