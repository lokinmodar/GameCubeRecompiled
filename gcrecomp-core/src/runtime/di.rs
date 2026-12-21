//! Disc Interface registers and read-only GameCube disc images.

use anyhow::{ensure, Context, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub(super) const BASE: u32 = 0xCC00_6000;
pub(super) const PI_CAUSE: u32 = 1 << 2;
const TRANSFER_COMPLETE: u32 = 1 << 4;
const DEVICE_ERROR: u32 = 1 << 2;
const STATUS_MASKS: u32 = 0x2a;
const STATUS_FLAGS: u32 = 0x54;
const START: u32 = 1;
const DMA: u32 = 2;

#[derive(Debug)]
pub(super) struct DiscInterface {
    file: File,
    size: u64,
    registers: [u32; 10],
    error: u32,
}

impl DiscInterface {
    pub fn mount(mut file: File, ram: &mut [u8]) -> Result<Self> {
        let mut header = [0; 0x430];
        file.read_exact(&mut header)
            .context("read GameCube disc header")?;
        ensure!(
            word(&header, 0x1c) == 0xc233_9f3d,
            "invalid GameCube disc magic"
        );
        let size = file.metadata()?.len();
        let fst_offset = u64::from(word(&header, 0x424));
        let fst_len = word(&header, 0x428) as usize;
        let reserved = (word(&header, 0x42c) as usize).max(fst_len);
        ensure!(
            fst_len >= 12
                && fst_offset >= header.len() as u64
                && fst_offset + fst_len as u64 <= size,
            "disc FST outside image"
        );
        let fst = ram
            .len()
            .checked_sub(reserved)
            .context("disc FST exceeds MEM1")?
            & !31;
        ensure!(fst >= 0x3100, "disc FST overlaps system memory");
        let mut table = vec![0; fst_len];
        file.seek(SeekFrom::Start(fst_offset))?;
        file.read_exact(&mut table)?;
        let count = word(&table, 8) as usize;
        ensure!(
            table[0] == 1 && count > 0 && count <= table.len() / 12,
            "invalid disc FST root"
        );
        ram[fst..fst + fst_len].copy_from_slice(&table);
        ram[..0x20].copy_from_slice(&header[..0x20]);
        let fst_address = 0x8000_0000 | fst as u32;
        for (offset, value) in [
            (0x20, 0x0d15_ea5e),
            (0x24, 1),
            (0x34, fst_address),
            (0x38, fst_address),
            (0x3c, reserved as u32),
            (0xf0, ram.len() as u32),
        ] {
            ram[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        }
        log::info!(
            "Mounted GameCube disc {} revision {}, FST {fst_address:#010x} ({count} entries)",
            String::from_utf8_lossy(&header[..6]),
            header[7]
        );
        let mut registers = [0; 10];
        registers[9] = 1;
        Ok(Self {
            file,
            size,
            registers,
            error: 0,
        })
    }

    pub fn read(&self, address: u32) -> Option<u32> {
        Self::index(address).map(|index| self.registers[index])
    }

    pub fn cause(&self) -> u32 {
        let status = self.registers[0];
        if status & (status << 1) & STATUS_FLAGS != 0 {
            PI_CAUSE
        } else {
            0
        }
    }

    pub fn write(&mut self, address: u32, value: u32, ram: &mut [u8]) -> bool {
        let Some(index) = Self::index(address) else {
            return false;
        };
        match index {
            0 => {
                self.registers[0] =
                    (value & STATUS_MASKS) | (self.registers[0] & STATUS_FLAGS & !value)
            }
            1 => self.registers[1] = value & 2,
            5 => self.registers[5] = value & 0x03ff_ffe0,
            6 => self.registers[6] = value & !31,
            7 => {
                self.registers[7] = value & 7;
                if value & START != 0 {
                    let command = self.registers[2];
                    let status = match self.execute(command, ram) {
                        Ok(()) => TRANSFER_COMPLETE,
                        Err(error) => {
                            log::warn!("DI command {command:#010x} failed: {error:#}");
                            DEVICE_ERROR
                        }
                    };
                    self.registers[7] &= !START;
                    self.registers[0] |= status;
                }
            }
            9 => {}
            _ => self.registers[index] = value,
        }
        true
    }

    fn index(address: u32) -> Option<usize> {
        let offset = address.wrapping_sub(BASE);
        (offset < 40 && offset & 3 == 0).then_some((offset / 4) as usize)
    }

    fn execute(&mut self, command: u32, ram: &mut [u8]) -> Result<()> {
        match (command >> 24, command & 0xff) {
            (0x12, _) => {
                let (target, length) = self.dma_range(32)?;
                let output = ram
                    .get_mut(target..target + length as usize)
                    .context("inquiry DMA outside MEM1")?;
                let mut descriptor = [0u8; 32];
                descriptor[..8].copy_from_slice(&[0, 0, 0, 2, 0x20, 0x02, 0x04, 0x02]);
                output.copy_from_slice(&descriptor[..length as usize]);
                self.complete_dma(length);
            }
            (0xa8, subcommand @ (0 | 0x40)) => {
                self.error = 0x052100; // Logical block address out of range.
                let (offset, requested) = if subcommand == 0x40 {
                    (0, 32)
                } else {
                    (u64::from(self.registers[3]) << 2, self.registers[4])
                };
                let (target, length) = self.dma_range(requested)?;
                ensure!(
                    offset + u64::from(length) <= self.size,
                    "read outside disc image"
                );
                let output = ram
                    .get_mut(target..target + length as usize)
                    .context("DMA outside MEM1")?;
                self.file.seek(SeekFrom::Start(offset))?;
                self.file.read_exact(output)?;
                self.complete_dma(length);
                log::debug!(
                    "DI read complete offset={offset:#010x} length={length:#x} mem1={target:#010x}"
                );
            }
            (0xab, _) => {} // Seek has no mechanical latency in this runtime.
            (0xe0, _) => self.registers[8] = std::mem::take(&mut self.error),
            _ => {
                self.error = 0x052000;
                anyhow::bail!("unsupported DI command");
            }
        }
        Ok(())
    }

    fn dma_range(&self, requested: u32) -> Result<(usize, u32)> {
        ensure!(self.registers[7] & DMA != 0, "DI command requires DMA");
        Ok((self.registers[5] as usize, requested.min(self.registers[6])))
    }

    fn complete_dma(&mut self, length: u32) {
        self.registers[5] += length;
        self.registers[6] -= length;
        self.error = 0;
    }
}

fn word(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap())
}
