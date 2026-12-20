use anyhow::{Context, Result};
use std::cell::Cell;

pub(super) const BASE: u32 = 0xCC00_5000;
const CONTROL: usize = 0x0A;
const ARAM_MODE: usize = 0x16;
const DMA_MAIN: usize = 0x20;
const DMA_ARAM: usize = 0x24;
const DMA_COUNT: usize = 0x28;
const RESET: u16 = 1;
const HALT: u16 = 4;
const INIT: u16 = 0x0800;
const IRQ_STATUS: u16 = 0x00A8;
const ARAM_COMPLETE: u16 = 0x20;
const DSP_INTERRUPT: u16 = 0x80;
const BOOT_MESSAGE: u32 = 0x8054_4348;
const ROM_READY: u32 = 0x8071_FEED;
const TASK_INITIALIZED: u32 = 0xDCD1_0000;
const IRAM_BYTES: usize = 0x2000;

/// Parameters accepted by the DSP boot ROM before transferring control to a task.
#[derive(Debug, Default)]
struct RomUpload {
    command: Option<u16>,
    source: u32,
    destination: u16,
    length: u16,
    dram_length: u16,
}

/// DSP boot protocol and the guest-visible ARAM controller.
#[derive(Debug, Default)]
pub(super) struct DspInterface {
    aram: Vec<u8>,
    mail: Cell<u32>,
    pending_boot_mail: Option<u32>,
    cpu_mail_ready: bool,
    rom_upload: Option<RomUpload>,
    iram: Vec<u8>,
}

impl DspInterface {
    pub(super) fn read_halfword(&self, address: u32) -> Option<u16> {
        match address.wrapping_sub(BASE) as usize {
            4 => Some((self.mail.get() >> 16) as u16),
            6 => {
                let mail = self.mail.get();
                self.mail.set(mail & 0x7FFF_FFFF);
                Some(mail as u16)
            }
            ARAM_MODE => Some(1),
            _ => None,
        }
    }

    pub(super) fn write_halfword(
        &mut self,
        regs: &mut [u8],
        ram: &mut [u8],
        offset: usize,
        value: u16,
    ) -> Result<()> {
        match offset {
            CONTROL => {
                let old = read_halfword(regs, CONTROL);
                let status = old & IRQ_STATUS & !value;
                write_halfword(
                    regs,
                    CONTROL,
                    (value & !(RESET | IRQ_STATUS | 0x0600)) | status,
                );
                if value & RESET != 0 {
                    self.mail.set(0);
                    self.pending_boot_mail = Some(ROM_READY);
                    self.cpu_mail_ready = false;
                    self.rom_upload = Some(RomUpload::default());
                    write_halfword(regs, 0, 0);
                    write_halfword(regs, 2, 0);
                    write_halfword(regs, 0x36, 0);
                } else if (old & INIT != 0) && (value & INIT == 0) {
                    self.pending_boot_mail = Some(BOOT_MESSAGE);
                    self.rom_upload = None;
                }
                if value & HALT == 0 {
                    if let Some(mail) = self.pending_boot_mail.take() {
                        self.mail.set(mail);
                    }
                    self.consume_cpu_mail(regs, ram)?;
                }
            }
            0x2A => {
                write_halfword(regs, offset, value & 0xFFE0);
                self.transfer(regs, ram)?;
                let status = read_halfword(regs, CONTROL) | ARAM_COMPLETE;
                write_halfword(regs, CONTROL, status);
            }
            2 => {
                write_halfword(regs, offset, value);
                // The boot ROM consumes the word when the CPU writes its low half.
                self.cpu_mail_ready = true;
                if read_halfword(regs, CONTROL) & HALT == 0 {
                    self.consume_cpu_mail(regs, ram)?;
                }
            }
            4 | 6 | ARAM_MODE => (),
            _ => write_halfword(regs, offset, value),
        }
        Ok(())
    }

    pub(super) fn interrupt_pending(regs: &[u8]) -> bool {
        let control = read_halfword(regs, CONTROL);
        control & (control >> 1) & IRQ_STATUS != 0
    }

    fn consume_cpu_mail(&mut self, regs: &mut [u8], ram: &[u8]) -> Result<()> {
        if !std::mem::take(&mut self.cpu_mail_ready) {
            return Ok(());
        }
        let mail = read_word(regs, 0);
        write_halfword(regs, 0, (mail >> 16) as u16 & 0x7FFF);
        let Some(upload) = &mut self.rom_upload else {
            return Ok(());
        };
        match upload.command.take() {
            Some(0xA001) => upload.source = mail & 0x03FF_FFFF,
            Some(0xC002) => upload.destination = mail as u16,
            Some(0xA002) => upload.length = mail as u16,
            Some(0xB002) => upload.dram_length = mail as u16,
            Some(0xD001) => {
                let length = usize::from(upload.length);
                let start = upload.source as usize;
                let dest = usize::from(upload.destination) * 2;
                let entry = usize::from(mail as u16) * 2;
                anyhow::ensure!(
                    upload.dram_length == 0 && length != 0 && length & 1 == 0
                        && dest + length <= IRAM_BYTES && (dest..dest + length).contains(&entry),
                    "Unsupported DSP boot ROM transfer"
                );
                let source = ram.get(start..start + length).context("DSP upload outside MEM1")?;
                self.iram.resize(IRAM_BYTES, 0);
                self.iram[dest..dest + length].copy_from_slice(source);
                self.rom_upload = None;
                // The task bootstrap announces itself through the SDK mailbox protocol.
                self.mail.set(TASK_INITIALIZED);
                let control = read_halfword(regs, CONTROL);
                write_halfword(regs, CONTROL, control | DSP_INTERRUPT);
                log::debug!("DSP task bootstrap at IRAM word {:#06x}", entry / 2);
            }
            None => {
                let command = mail as u16;
                if matches!(command, 0xA001 | 0xC002 | 0xA002 | 0xB002 | 0xD001) {
                    upload.command = Some(command);
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn transfer(&mut self, regs: &mut [u8], ram: &mut [u8]) -> Result<()> {
        const DMA_MASK: u32 = 0x03FF_FFE0;
        const ARAM_SIZE: usize = 16 * 1024 * 1024;
        let count = read_word(regs, DMA_COUNT);
        let len = (count & DMA_MASK) as usize;
        let main_addr = (read_word(regs, DMA_MAIN) & DMA_MASK) as usize;
        let aram_addr = (read_word(regs, DMA_ARAM) & DMA_MASK) as usize;
        let main = ram
            .get_mut(main_addr..main_addr + len)
            .context("ARAM DMA outside MEM1")?;
        let read = count >> 31 != 0;
        if read {
            main.fill(0);
        }
        let internal_len = len.min(ARAM_SIZE.saturating_sub(aram_addr));
        if internal_len != 0 {
            if self.aram.is_empty() {
                self.aram.resize(ARAM_SIZE, 0);
            }
            let audio = &mut self.aram[aram_addr..aram_addr + internal_len];
            if read {
                main[..internal_len].copy_from_slice(audio);
            } else {
                audio.copy_from_slice(&main[..internal_len]);
            }
        }
        write_word(regs, DMA_MAIN, ((main_addr + len) as u32) & DMA_MASK);
        write_word(regs, DMA_ARAM, ((aram_addr + len) as u32) & DMA_MASK);
        write_word(regs, DMA_COUNT, count & 0x8000_0000);
        Ok(())
    }
}

fn read_halfword(regs: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(regs[offset..offset + 2].try_into().unwrap())
}

fn write_halfword(regs: &mut [u8], offset: usize, value: u16) {
    regs[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn read_word(regs: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(regs[offset..offset + 4].try_into().unwrap())
}

fn write_word(regs: &mut [u8], offset: usize, value: u32) {
    regs[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}
