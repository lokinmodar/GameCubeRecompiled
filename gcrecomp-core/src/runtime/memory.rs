//! Memory Manager
//!
//! This module provides memory management for the GameCube recompiler runtime.
//! It handles address translation, memory reads/writes, and bulk operations.
//!
//! # Memory Map
//! GameCube uses a flat memory model with the following regions:
//! - **0x80000000 - 0x817FFFFF**: Main RAM (24MB)
//! - **0xCC000000 - 0xCFFFFFFF**: ARAM (16MB audio RAM)
//! - **0xE0000000 - 0xE0003FFF**: Gekko locked cache scratchpad (16 KiB)
//!
//! # Memory Optimizations
//! - All hot-path functions use `#[inline(always)]` for address translation
//! - Read/write functions use `#[inline]` for performance
//! - Explicit type annotations to reduce compiler inference overhead
//! - Bulk operations use optimized copy_from_slice for non-overlapping ranges
//!
//! # Address Translation
//! GameCube uses physical addresses directly. Main RAM is mapped at 0x80000000,
//! so we subtract this base address to get the RAM offset.

use super::audio::{self, AudioStream};
use super::di::{self, DiscInterface};
use super::dsp::{self, DspInterface};
use super::exi::{self, ExpansionInterface};
use super::gx;
use super::video::{self, VideoInterrupts};
use anyhow::{Context, Result};

const LOCKED_CACHE_BASE: u32 = 0xE000_0000;
const LOCKED_CACHE_SIZE: usize = 16 * 1024;

/// Memory manager for GameCube memory operations.
///
/// # Memory Layout
/// - `ram`: 24MB byte array (heap allocation required for large size)
///
/// # Address Translation
/// GameCube main RAM is mapped to virtual addresses 0x80000000-0x817FFFFF.
/// Physical addresses are computed by subtracting the base address (0x80000000).
#[derive(Debug)]
pub struct MemoryManager {
    /// Main RAM (24MB)
    ram: Vec<u8>,
    locked_cache: Vec<u8>,
    /// I/O registers (hardware register space: 0xCC000000-0xCC00FFFF)
    io_regs: Vec<u8>,
    exi: ExpansionInterface,
    dsp: DspInterface,
    video: VideoInterrupts,
    audio: AudioStream,
    disc: Option<DiscInterface>,
    gx: gx::Fifo,
}

impl MemoryManager {
    /// Create a new memory manager with 24MB of RAM.
    ///
    /// # Returns
    /// `MemoryManager` - Initialized memory manager with all bytes set to 0
    ///
    /// # Examples
    /// ```rust
    /// let mut memory = MemoryManager::new();
    /// ```
    #[inline] // Constructor - simple, may be inlined
    pub fn new() -> Self {
        // 24MB RAM model
        const RAM_SIZE: usize = 24usize * 1024usize * 1024usize; // 24MB
        const IO_SIZE: usize = 0x10000usize; // 64KB I/O register space
        Self {
            ram: vec![0u8; RAM_SIZE],
            locked_cache: vec![0; LOCKED_CACHE_SIZE],
            io_regs: vec![0u8; IO_SIZE],
            exi: ExpansionInterface::new(),
            dsp: DspInterface::default(),
            video: VideoInterrupts::default(),
            audio: AudioStream::new(),
            disc: None,
            gx: gx::Fifo::default(),
        }
    }

    /// Mount a raw GameCube ISO and install the boot-time disc header and FST.
    pub fn mount_disc(&mut self, path: &std::path::Path) -> Result<u32> {
        let file = std::fs::File::open(path)
            .with_context(|| format!("open disc image {}", path.display()))?;
        self.disc = Some(DiscInterface::mount(file, &mut self.ram)?);
        self.read_u32(0x8000_0038)
    }

    /// Translate a virtual address to a physical RAM offset.
    ///
    /// # Algorithm
    /// GameCube uses a flat memory model with physical addresses.
    /// Main RAM is at 0x80000000 - 0x817FFFFF (24MB).
    /// Physical offset = virtual_address - 0x80000000
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address
    ///
    /// # Returns
    /// `Option<usize>` - Physical RAM offset if address is in main RAM, None otherwise
    ///
    /// # Examples
    /// ```rust
    /// let offset = memory.translate_address(0x80000000);
    /// assert_eq!(offset, Some(0));
    /// ```
    #[inline(always)] // Hot path - always inline for performance
    fn translate_address(&self, address: u32) -> Option<usize> {
        match address {
            // Main RAM: 0x80000000 - 0x817FFFFF (cached)
            0x80000000..=0x817FFFFF => Some((address.wrapping_sub(0x80000000u32)) as usize),
            // Uncached RAM mirror: 0xC0000000 - 0xC17FFFFF → same physical RAM
            0xC0000000..=0xC17FFFFF => Some((address.wrapping_sub(0xC0000000u32)) as usize),
            _ => None,
        }
    }

    /// Resolve an address to its backing buffer and offset, covering both main RAM
    /// and the hardware I/O register window (0xCC000000-0xCC00FFFF). This is what
    /// makes recompiled writes to VI/DSP/DI/etc. registers actually land somewhere.
    #[inline(always)]
    fn region(&self, address: u32) -> Option<(&[u8], usize)> {
        if let Some(off) = self.translate_address(address) {
            Some((&self.ram, off))
        } else if (0xCC000000..=0xCC00FFFF).contains(&address) {
            Some((&self.io_regs, (address - 0xCC000000) as usize))
        } else if let Some(offset) = Self::locked_cache_offset(address) {
            Some((&self.locked_cache, offset))
        } else {
            None
        }
    }

    #[inline(always)]
    fn region_mut(&mut self, address: u32) -> Option<(&mut [u8], usize)> {
        if let Some(off) = self.translate_address(address) {
            Some((&mut self.ram, off))
        } else if (0xCC000000..=0xCC00FFFF).contains(&address) {
            Some((&mut self.io_regs, (address - 0xCC000000) as usize))
        } else if let Some(offset) = Self::locked_cache_offset(address) {
            Some((&mut self.locked_cache, offset))
        } else {
            None
        }
    }

    fn locked_cache_offset(address: u32) -> Option<usize> {
        let offset = address.wrapping_sub(LOCKED_CACHE_BASE) as usize;
        (offset < LOCKED_CACHE_SIZE).then_some(offset)
    }

    /// Read a byte from I/O register space (0xCC000000-0xCC00FFFF).
    #[inline]
    pub fn read_io_u8(&self, address: u32) -> Result<u8> {
        let offset = (address.wrapping_sub(0xCC000000u32)) as usize;
        if offset < self.io_regs.len() {
            Ok(self.io_regs[offset])
        } else {
            anyhow::bail!("I/O register read out of bounds: 0x{:08X}", address);
        }
    }

    /// Write a byte to I/O register space.
    #[inline]
    pub fn write_io_u8(&mut self, address: u32, value: u8) -> Result<()> {
        if address == gx::PORT {
            self.gx.write(&[value], &self.ram);
            return Ok(());
        }
        let offset = (address.wrapping_sub(0xCC000000u32)) as usize;
        if offset < self.io_regs.len() {
            self.io_regs[offset] = value;
            Ok(())
        } else {
            anyhow::bail!("I/O register write out of bounds: 0x{:08X}", address);
        }
    }

    /// Read a 32-bit value from I/O register space.
    #[inline]
    pub fn read_io_u32(&self, address: u32) -> Result<u32> {
        if let Some(value) = self.disc.as_ref().and_then(|disc| disc.read(address)) {
            return Ok(value);
        }
        match address {
            audio::CONTROL => return Ok(self.audio.control()),
            audio::SAMPLE_COUNTER => return Ok(self.audio.count()),
            video::PI_CAUSE => {
                const PI_DSP: u32 = 0x40;
                let offset = (address - 0xCC00_0000) as usize;
                let cause = u32::from_be_bytes(self.io_regs[offset..offset + 4].try_into().unwrap());
                let base = (dsp::BASE - 0xCC00_0000) as usize;
                let dsp = if DspInterface::interrupt_pending(&self.io_regs[base..]) {
                    PI_DSP
                } else {
                    0
                };
                let disc = self.disc.as_ref().map_or(0, DiscInterface::cause);
                return Ok((cause & !(PI_DSP | gx::PI_INTERRUPTS | di::PI_CAUSE))
                    | dsp | self.gx.cause() | disc);
            }
            _ => {}
        }
        if address == dsp::BASE + 4 {
            return Ok(
                (u32::from(self.read_u16(address)?) << 16) | u32::from(self.read_u16(address + 2)?)
            );
        }
        let offset = (address.wrapping_sub(0xCC000000u32)) as usize;
        if offset + 3 < self.io_regs.len() {
            let bytes: [u8; 4] = [
                self.io_regs[offset],
                self.io_regs[offset + 1],
                self.io_regs[offset + 2],
                self.io_regs[offset + 3],
            ];
            Ok(u32::from_be_bytes(bytes))
        } else {
            anyhow::bail!("I/O register read out of bounds: 0x{:08X}", address);
        }
    }

    /// Write a 32-bit value to I/O register space.
    #[inline]
    pub fn write_io_u32(&mut self, address: u32, value: u32) -> Result<()> {
        if let Some(disc) = &mut self.disc {
            if disc.write(address, value, &mut self.ram) {
                return Ok(());
            }
        }
        match address {
            gx::PORT => {
                self.gx.write(&value.to_be_bytes(), &self.ram);
                return Ok(());
            }
            0xCC00_1008 => {
                self.write_u16(address, (value >> 16) as u16)?;
                return self.write_u16(gx::PE_CONTROL, value as u16);
            }
            audio::CONTROL => {
                self.audio.write_control(value);
                return Ok(());
            }
            audio::SAMPLE_COUNTER => {
                self.audio.write_count(value);
                return Ok(());
            }
            _ => {}
        }
        if (0xCC00_2000..0xCC00_2100).contains(&address) && address & 3 == 0 {
            self.write_u16(address, (value >> 16) as u16)?;
            return self.write_u16(address + 2, value as u16);
        }
        if (dsp::BASE..=dsp::BASE + 0x38).contains(&address) && address & 3 == 0 {
            self.write_u16(address, (value >> 16) as u16)?;
            return self.write_u16(address + 2, value as u16);
        }
        if ExpansionInterface::handles(address) {
            let base = (exi::BASE - 0xCC00_0000) as usize;
            return self
                .exi
                .write(&mut self.io_regs[base..], &mut self.ram, address, value);
        }
        let offset = (address.wrapping_sub(0xCC000000u32)) as usize;
        if offset + 3 < self.io_regs.len() {
            let bytes = value.to_be_bytes();
            self.io_regs[offset..offset + 4].copy_from_slice(&bytes);
            Ok(())
        } else {
            anyhow::bail!("I/O register write out of bounds: 0x{:08X}", address);
        }
    }

    /// Get raw RAM reference for direct access (e.g. texture decoding).
    pub fn ram_slice(&self) -> &[u8] {
        &self.ram
    }

    pub fn attach_gx_output(&mut self, output: std::sync::mpsc::SyncSender<gx::DrawBatch>) {
        self.gx.attach(output);
    }

    /// Read a single byte from memory.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address
    ///
    /// # Returns
    /// `Result<u8>` - Byte value at address, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address is not in main RAM or out of bounds
    ///
    /// # Examples
    /// ```rust
    /// let value = memory.read_u8(0x80000000)?;
    /// ```
    #[inline] // Hot path - may be inlined
    pub fn read_u8(&self, address: u32) -> Result<u8> {
        let (buf, off) = self.region(address).context("Invalid memory address")?;
        buf.get(off).copied().context("Memory read out of bounds")
    }

    /// Read a 16-bit word (big-endian) from memory.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address (must be aligned, but we don't enforce it)
    ///
    /// # Returns
    /// `Result<u16>` - 16-bit value at address, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address+1 is out of bounds
    ///
    /// # Examples
    /// ```rust
    /// let value = memory.read_u16(0x80000000)?;
    /// ```
    #[inline] // Hot path - may be inlined
    pub fn read_u16(&self, address: u32) -> Result<u16> {
        match address {
            gx::PE_CONTROL => return Ok(self.gx.control()),
            gx::PE_TOKEN => return Ok(self.gx.token()),
            _ => {}
        }
        if let Some(value) = self.dsp.read_halfword(address) {
            return Ok(value);
        }
        let (buf, off) = self.region(address).context("Invalid memory address")?;
        if off + 2 > buf.len() {
            anyhow::bail!("Memory read out of bounds");
        }
        Ok(u16::from_be_bytes([buf[off], buf[off + 1]]))
    }

    /// Read a 32-bit word (big-endian) from memory.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address (must be aligned, but we don't enforce it)
    ///
    /// # Returns
    /// `Result<u32>` - 32-bit value at address, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address+3 is out of bounds
    ///
    /// # Examples
    /// ```rust
    /// let value = memory.read_u32(0x80000000)?;
    /// ```
    #[inline] // Hot path - may be inlined
    pub fn read_u32(&self, address: u32) -> Result<u32> {
        if (0xCC00_0000..=0xCC00_FFFF).contains(&address) {
            return self.read_io_u32(address);
        }
        let (buf, off) = self.region(address).context("Invalid memory address")?;
        if off + 4 > buf.len() {
            anyhow::bail!("Memory read out of bounds");
        }
        Ok(u32::from_be_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
        ]))
    }

    /// Read a 64-bit word (big-endian) from memory.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address (must be aligned, but we don't enforce it)
    ///
    /// # Returns
    /// `Result<u64>` - 64-bit value at address, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address+7 is out of bounds
    ///
    /// # Examples
    /// ```rust
    /// let value = memory.read_u64(0x80000000)?;
    /// ```
    #[inline] // Hot path - may be inlined
    pub fn read_u64(&self, address: u32) -> Result<u64> {
        let (buf, off) = self.region(address).context("Invalid memory address")?;
        if off + 8 > buf.len() {
            anyhow::bail!("Memory read out of bounds");
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&buf[off..off + 8]);
        Ok(u64::from_be_bytes(bytes))
    }

    /// Write a single byte to memory.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address
    /// * `value` - Byte value to write
    ///
    /// # Returns
    /// `Result<()>` - Success, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address is not in main RAM or out of bounds
    ///
    /// # Examples
    /// ```rust
    /// memory.write_u8(0x80000000, 0x42)?;
    /// ```
    #[inline] // Hot path - may be inlined
    pub fn write_u8(&mut self, address: u32, value: u8) -> Result<()> {
        if address == gx::PORT {
            return self.write_io_u8(address, value);
        }
        let (buf, off) = self.region_mut(address).context("Invalid memory address")?;
        *buf.get_mut(off).context("Memory write out of bounds")? = value;
        Ok(())
    }

    /// Write a 16-bit word (big-endian) to memory.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address (must be aligned, but we don't enforce it)
    /// * `value` - 16-bit value to write
    ///
    /// # Returns
    /// `Result<()>` - Success, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address+1 is out of bounds
    ///
    /// # Examples
    /// ```rust
    /// memory.write_u16(0x80000000, 0x1234)?;
    /// ```
    #[inline] // Hot path - may be inlined
    pub fn write_u16(&mut self, address: u32, value: u16) -> Result<()> {
        match address {
            gx::PORT => {
                self.gx.write(&value.to_be_bytes(), &self.ram);
                return Ok(());
            }
            gx::PE_CONTROL => {
                self.gx.write_control(value);
                return Ok(());
            }
            _ => {}
        }
        if (dsp::BASE..=dsp::BASE + 0x3A).contains(&address) && address & 1 == 0 {
            let base = (dsp::BASE - 0xCC00_0000) as usize;
            return self.dsp.write_halfword(
                &mut self.io_regs[base..],
                &mut self.ram,
                (address - dsp::BASE) as usize,
                value,
            );
        }
        let (buf, off) = self.region_mut(address).context("Invalid memory address")?;
        if off + 2 > buf.len() {
            anyhow::bail!("Memory write out of bounds");
        }
        buf[off..off + 2].copy_from_slice(&value.to_be_bytes());
        if (0xCC00_2000..0xCC00_2100).contains(&address) {
            self.video.write(&mut self.io_regs, address);
        }
        Ok(())
    }

    pub(super) fn external_interrupt_pending(
        &mut self,
        elapsed: std::time::Duration,
    ) -> Result<bool> {
        self.gx.poll();
        self.video.advance(&mut self.io_regs, elapsed);
        Ok(self.read_io_u32(video::PI_CAUSE)? & self.read_io_u32(video::PI_MASK)? != 0)
    }

    /// Write a 32-bit word (big-endian) to memory.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address (must be aligned, but we don't enforce it)
    /// * `value` - 32-bit value to write
    ///
    /// # Returns
    /// `Result<()>` - Success, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address+3 is out of bounds
    ///
    /// # Examples
    /// ```rust
    /// memory.write_u32(0x80000000, 0x12345678)?;
    /// ```
    #[inline] // Hot path - may be inlined
    pub fn write_u32(&mut self, address: u32, value: u32) -> Result<()> {
        if (0xCC00_0000..=0xCC00_FFFF).contains(&address) {
            return self.write_io_u32(address, value);
        }
        let (buf, off) = self.region_mut(address).context("Invalid memory address")?;
        if off + 4 > buf.len() {
            anyhow::bail!("Memory write out of bounds");
        }
        buf[off..off + 4].copy_from_slice(&value.to_be_bytes());
        Ok(())
    }

    /// Write a 64-bit word (big-endian) to memory.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address (must be aligned, but we don't enforce it)
    /// * `value` - 64-bit value to write
    ///
    /// # Returns
    /// `Result<()>` - Success, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address+7 is out of bounds
    ///
    /// # Examples
    /// ```rust
    /// memory.write_u64(0x80000000, 0x1234567890ABCDEF)?;
    /// ```
    #[inline] // Hot path - may be inlined
    pub fn write_u64(&mut self, address: u32, value: u64) -> Result<()> {
        if address == gx::PORT {
            self.gx.write(&value.to_be_bytes(), &self.ram);
            return Ok(());
        }
        let (buf, off) = self.region_mut(address).context("Invalid memory address")?;
        if off + 8 > buf.len() {
            anyhow::bail!("Memory write out of bounds");
        }
        buf[off..off + 8].copy_from_slice(&value.to_be_bytes());
        Ok(())
    }

    /// Read multiple bytes from memory.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address
    /// * `len` - Number of bytes to read
    ///
    /// # Returns
    /// `Result<Vec<u8>>` - Byte vector, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address+len is out of bounds
    ///
    /// # Examples
    /// ```rust
    /// let data = memory.read_bytes(0x80000000, 1024)?;
    /// ```
    #[inline] // May be inlined for small lengths
    pub fn read_bytes(&self, address: u32, len: usize) -> Result<Vec<u8>> {
        let offset: usize = self
            .translate_address(address)
            .context("Invalid memory address")?;
        if offset.wrapping_add(len) > self.ram.len() {
            anyhow::bail!("Memory read out of bounds");
        }
        Ok(self.ram[offset..offset.wrapping_add(len)].to_vec())
    }

    /// Write multiple bytes to memory.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address
    /// * `data` - Byte slice to write
    ///
    /// # Returns
    /// `Result<()>` - Success, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address+data.len() is out of bounds
    ///
    /// # Examples
    /// ```rust
    /// memory.write_bytes(0x80000000, &[0x42, 0x43, 0x44])?;
    /// ```
    #[inline] // May be inlined for small lengths
    pub fn write_bytes(&mut self, address: u32, data: &[u8]) -> Result<()> {
        let offset: usize = self
            .translate_address(address)
            .context("Invalid memory address")?;
        if offset.wrapping_add(data.len()) > self.ram.len() {
            anyhow::bail!("Memory write out of bounds");
        }
        self.ram[offset..offset.wrapping_add(data.len())].copy_from_slice(data);
        Ok(())
    }

    /// Load a section of data into memory (convenience wrapper for write_bytes).
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address
    /// * `data` - Byte slice to write
    ///
    /// # Returns
    /// `Result<()>` - Success, or error if invalid/out of bounds
    ///
    /// # Examples
    /// ```rust
    /// memory.load_section(0x80000000, &section_data)?;
    /// ```
    #[inline] // Simple wrapper - may be inlined
    pub fn load_section(&mut self, address: u32, data: &[u8]) -> Result<()> {
        self.write_bytes(address, data)
    }

    /// Optimized bulk memory copy.
    ///
    /// # Algorithm
    /// Copies `len` bytes from `src` to `dest`. Uses optimized `copy_from_slice`
    /// for non-overlapping ranges. For overlapping ranges, uses temporary buffer
    /// to ensure correct copy semantics.
    ///
    /// # Arguments
    /// * `dest` - Destination address
    /// * `src` - Source address
    /// * `len` - Number of bytes to copy
    ///
    /// # Returns
    /// `Result<()>` - Success, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if either address is invalid or copy would go out of bounds
    ///
    /// # Examples
    /// ```rust
    /// memory.bulk_copy(0x80001000, 0x80000000, 1024)?;
    /// ```
    #[inline] // May be inlined for small lengths
    pub fn bulk_copy(&mut self, dest: u32, src: u32, len: usize) -> Result<()> {
        let dest_offset: usize = self
            .translate_address(dest)
            .context("Invalid destination address")?;
        let src_offset: usize = self
            .translate_address(src)
            .context("Invalid source address")?;

        if dest_offset.wrapping_add(len) > self.ram.len()
            || src_offset.wrapping_add(len) > self.ram.len()
        {
            anyhow::bail!("Bulk copy out of bounds");
        }

        // Always use temporary buffer to avoid borrow checker issues with overlapping slices
        let temp: Vec<u8> = self.ram[src_offset..src_offset.wrapping_add(len)].to_vec();
        self.ram[dest_offset..dest_offset.wrapping_add(len)].copy_from_slice(&temp);

        Ok(())
    }

    /// Get a read-only slice of memory.
    ///
    /// # Safety
    /// This function is safe but returns a reference to internal memory.
    /// The caller must ensure the slice is not used after the MemoryManager is dropped.
    ///
    /// # Arguments
    /// * `address` - 32-bit virtual address
    /// * `len` - Length of slice
    ///
    /// # Returns
    /// `Result<&[u8]>` - Byte slice, or error if invalid/out of bounds
    ///
    /// # Errors
    /// Returns error if address+len is out of bounds
    ///
    /// # Examples
    /// ```rust
    /// let slice = memory.get_slice(0x80000000, 1024)?;
    /// ```
    #[inline] // May be inlined for small lengths
    pub fn get_slice(&self, address: u32, len: usize) -> Result<&[u8]> {
        let offset: usize = self
            .translate_address(address)
            .context("Invalid memory address")?;
        if offset.wrapping_add(len) > self.ram.len() {
            anyhow::bail!("Memory slice out of bounds");
        }
        Ok(&self.ram[offset..offset.wrapping_add(len)])
    }
}

impl Default for MemoryManager {
    #[inline] // Simple default implementation
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn iso_dma_read_raises_and_acknowledges_di_interrupt() -> anyhow::Result<()> {
        use super::{di, video, MemoryManager};
        use std::io::Write;

        let mut iso = tempfile::NamedTempFile::new()?;
        let mut image = [0; 0x540];
        image[..8].copy_from_slice(b"GCTE0002");
        image[0x1c..0x20].copy_from_slice(&0xc233_9f3du32.to_be_bytes());
        image[0x424..0x42c].copy_from_slice(&[0, 0, 4, 0x40, 0, 0, 0, 12]);
        image[0x440] = 1;
        image[0x44b] = 1;
        image[0x500..0x520].fill(0xc7);
        iso.write_all(&image)?;

        let mut memory = MemoryManager::new();
        let fst = memory.mount_disc(iso.path())?;
        assert_eq!(fst, 0x817f_ffe0);
        assert_eq!(memory.read_u32(0x8000_0038)?, 0x817f_ffe0);
        assert_eq!(memory.read_u32(fst + 8)?, 1);
        memory.write_u32(video::PI_MASK, 4)?;
        for (offset, value) in [(0, 8), (8, 0xa800_0000), (12, 0x140), (16, 32), (20, 0x4000), (24, 32), (28, 3)] {
            memory.write_u32(di::BASE + offset, value)?;
        }
        assert_eq!(memory.read_bytes(0x8000_4000, 32)?, &[0xc7; 32]);
        assert_eq!(memory.read_u32(di::BASE + 24)?, 0);
        assert_eq!(memory.read_u32(di::BASE)?, 0x18);
        assert!(memory.external_interrupt_pending(std::time::Duration::ZERO)?);
        assert_eq!(memory.read_u32(video::PI_CAUSE)? & 4, 4);
        memory.write_u32(di::BASE, 0x18)?;
        assert_eq!(memory.read_u32(video::PI_CAUSE)? & 4, 0);

        memory.write_u32(di::BASE, 2)?;
        memory.write_u32(di::BASE + 12, 0x150)?;
        memory.write_u32(di::BASE + 24, 32)?;
        memory.write_u32(di::BASE + 28, 3)?;
        assert_eq!(memory.read_u32(di::BASE)?, 6);
        assert_eq!(memory.read_u32(di::BASE + 24)?, 32);

        memory.write_u32(di::BASE, 0x0c)?;
        memory.write_u32(di::BASE + 8, 0x1200_0000)?;
        memory.write_u32(di::BASE + 20, 0x4080)?;
        memory.write_u32(di::BASE + 28, 3)?;
        assert_eq!(memory.read_u32(0x8000_4080)?, 2);
        assert_eq!(memory.read_u32(0x8000_4084)?, 0x2002_0402);
        assert_eq!(memory.read_u32(di::BASE)?, 0x18);
        Ok(())
    }

    #[test]
    fn locked_cache_is_a_bounded_scratchpad() -> anyhow::Result<()> {
        use super::{MemoryManager, LOCKED_CACHE_BASE, LOCKED_CACHE_SIZE};
        let mut memory = MemoryManager::new();
        let end = LOCKED_CACHE_BASE + LOCKED_CACHE_SIZE as u32;
        memory.write_u64(LOCKED_CACHE_BASE, 0x3f80_0000_0000_0000)?;
        assert_eq!(memory.read_u32(LOCKED_CACHE_BASE)?, 0x3f80_0000);
        assert_eq!(memory.read_u32(0x8000_0000)?, 0);
        memory.write_u8(end - 1, 0xa5)?;
        assert_eq!(memory.read_u8(end - 1)?, 0xa5);
        assert!(memory.write_u16(end - 1, 0).is_err());
        assert!(memory.read_u8(end).is_err());
        Ok(())
    }

    #[test]
    fn quantized_matrix_writes_complete_xf_before_draw_done() -> anyhow::Result<()> {
        use super::{gx, MemoryManager};
        let mut memory = MemoryManager::new();
        let mut cpu = crate::runtime::context::CpuContext::new();
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        memory.attach_gx_output(send);
        let source = 0x8000_0100;
        let words = [-2.0f32, 1.5, 3.0, -0.5];
        for (index, value) in words.into_iter().enumerate() {
            memory.write_u32(source + index as u32 * 4, value.to_bits())?;
        }
        memory.write_u8(gx::PORT, 0x10)?;
        memory.write_u32(gx::PORT, 0x0003_0018)?;
        for register in 0..2 {
            cpu.load_quantized_pair(&memory, source + register as u32 * 8, register, false, 0)?;
            cpu.store_quantized_pair(&mut memory, gx::PORT, register, false, 0)?;
        }
        memory.write_u8(gx::PORT, 0x61)?;
        memory.write_u32(gx::PORT, 0x4500_0002)?;
        let batch = receive.try_recv()?;
        assert!(matches!(
            batch.commands.as_slice(),
            [gx::Command::Xf(0x18, values), gx::Command::Bp(0x45, 2)]
            if values.as_slice() == words.map(f32::to_bits)
        ));

        // Load signed bytes at scale 2 and store signed halfwords at scale 3.
        cpu.gqr[1] = 0x0206_0307;
        memory.write_u16(source, 0xf808)?;
        cpu.load_quantized_pair(&memory, source, 3, false, 1)?;
        cpu.store_quantized_pair(&mut memory, source + 8, 3, false, 1)?;
        assert_eq!(memory.read_u32(source + 8)?, 0xfff0_0010);
        cpu.load_quantized_pair(&memory, source, 3, true, 1)?;
        cpu.store_quantized_pair(&mut memory, source + 8, 3, false, 1)?;
        assert_eq!(memory.read_u32(source + 8)?, 0xfff0_0008);
        Ok(())
    }

    #[test]
    fn gx_fifo_decodes_mixed_widths() -> anyhow::Result<()> {
        use super::{gx, MemoryManager};
        let mut memory = MemoryManager::new();
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        memory.attach_gx_output(send);

        memory.write_u8(gx::PORT, 0x61)?;
        memory.write_u16(gx::PORT, 0x4f12)?;
        memory.write_u64(gx::PORT, 0x3456_6145_0000_0200)?;
        let batch = receive.try_recv()?;
        assert!(matches!(batch.commands.as_slice(), [gx::Command::Bp(0x4f, 0x123456), gx::Command::Bp(0x45, 2)]));
        memory.write_u16(gx::PE_CONTROL, 2)?;
        memory.write_u32(video::PI_MASK, 0x400)?;
        assert!(!memory.external_interrupt_pending(std::time::Duration::ZERO)?);
        batch.complete.send(())?;
        assert!(memory.external_interrupt_pending(std::time::Duration::ZERO)?);
        Ok(())
    }

    #[test]
    fn gx_finish_interrupt_is_masked_and_acknowledged() -> anyhow::Result<()> {
        use super::{gx, video, MemoryManager};
        let mut memory = MemoryManager::new();
        let now = std::time::Duration::ZERO;
        memory.write_u32(video::PI_MASK, 0x400)?;
        memory.write_u16(gx::PE_CONTROL, 2)?;
        // Direct RGBA8 color plus one matrix index gives a five-byte vertex.
        for (address, value) in [(0x50, 0x2001), (0x70, 5 << 14)] {
            memory.write_u16(gx::PORT, 0x0800 | address)?;
            memory.write_u32(gx::PORT, value)?;
        }
        memory.write_u64(gx::PORT, 0x9000_0161_4500_0002)?;
        assert!(!memory.external_interrupt_pending(now)?);

        memory.write_u16(gx::PE_CONTROL, 0)?;
        memory.write_u8(gx::PORT, 0x61)?;
        memory.write_u32(gx::PORT, 0x4500_0002)?;
        assert_eq!(memory.read_u32(video::PI_CAUSE)? & 0x400, 0);
        memory.write_u16(gx::PE_CONTROL, 2)?;
        assert_eq!(memory.read_u32(video::PI_CAUSE)? & 0x400, 0x400);
        assert!(memory.external_interrupt_pending(now)?);
        memory.write_u16(gx::PE_CONTROL, 10)?;
        assert_eq!(memory.read_u16(gx::PE_CONTROL)?, 2);
        assert!(!memory.external_interrupt_pending(now)?);
        Ok(())
    }
    use super::*;

    #[test]
    fn ram_roundtrip() {
        let mut m = MemoryManager::new();
        m.write_u32(0x8000_1000, 0xDEAD_BEEF).unwrap();
        assert_eq!(m.read_u32(0x8000_1000).unwrap(), 0xDEAD_BEEF);
        // Uncached mirror sees the same RAM.
        assert_eq!(m.read_u32(0xC000_1000).unwrap(), 0xDEAD_BEEF);
    }

    #[test]
    fn audio_sample_counter_is_visible_at_mmio() -> Result<()> {
        let mut memory = MemoryManager::new();
        memory.write_u32(audio::SAMPLE_COUNTER, 123)?;
        assert_eq!(memory.read_io_u32(audio::SAMPLE_COUNTER)?, 123);
        memory.write_io_u32(audio::CONTROL, 1 << 5)?;
        assert_eq!(memory.read_u32(audio::CONTROL)?, 0);
        assert_eq!(memory.read_u32(audio::SAMPLE_COUNTER)?, 0);
        Ok(())
    }

    #[test]
    fn video_interrupt_latches_and_acknowledges_retrace() -> Result<()> {
        use std::time::Duration;

        let mut memory = MemoryManager::new();
        memory.write_u16(0xCC00_2002, 1)?;
        memory.write_u32(0xCC00_2030, 0x1001_0001)?;
        assert!(!memory.external_interrupt_pending(Duration::ZERO)?);
        assert!(!memory.external_interrupt_pending(Duration::from_millis(17))?);
        assert_eq!(memory.read_u16(0xCC00_2030)?, 0x9001);
        assert_eq!(memory.read_u32(video::PI_CAUSE)?, 0x100);
        memory.write_u32(video::PI_MASK, 0x100)?;
        assert!(memory.external_interrupt_pending(Duration::from_millis(17))?);
        memory.write_u16(0xCC00_2030, 0x1001)?;
        assert_eq!(memory.read_u32(video::PI_CAUSE)?, 0);
        assert!(!memory.external_interrupt_pending(Duration::from_millis(17))?);
        memory.write_u16(0xCC00_2002, 2)?;
        assert_eq!(memory.read_u32(0xCC00_2030)?, 0);
        Ok(())
    }

    #[test]
    fn hardware_registers_route_to_io_space() {
        // 0xCC002000 is the VI register block. Before the region() fix these
        // writes returned Err and were dropped; now they persist and read back.
        let mut m = MemoryManager::new();
        m.write_u32(0xCC00_201C, 0x0123_4567).unwrap(); // VI_TFBL (XFB address)
        assert_eq!(m.read_u32(0xCC00_201C).unwrap(), 0x0123_4567);
        m.write_u16(0xCC00_2002, 0xABCD).unwrap();
        assert_eq!(m.read_u16(0xCC00_2002).unwrap(), 0xABCD);
        m.write_u8(0xCC00_3000, 0x42).unwrap(); // DSP region
        assert_eq!(m.read_u8(0xCC00_3000).unwrap(), 0x42);
    }

    #[test]
    fn exi_sram_immediate_and_dma() {
        let mut m = MemoryManager::new();
        let base = exi::BASE;
        m.write_u32(base, 0x100).unwrap();
        m.write_u32(base + 16, 0xA000_0100).unwrap();
        m.write_u32(base + 12, 0x35).unwrap();
        assert_eq!(m.read_u32(base + 12).unwrap(), 0x34);
        assert_eq!(m.read_u32(base).unwrap(), 0x108);
        m.write_u32(base + 16, 0x1234_5678).unwrap();
        m.write_u32(base + 12, 0x35).unwrap();
        m.write_u32(base, 0x08).unwrap();
        assert_eq!(m.read_u32(base).unwrap(), 0);

        m.write_u32(base, 0x100).unwrap();
        m.write_u32(base + 16, 0x2000_0100).unwrap();
        m.write_u32(base + 12, 0x35).unwrap();
        m.write_u32(base + 4, 0x1000).unwrap();
        m.write_u32(base + 8, 64).unwrap();
        m.write_u32(base + 12, 3).unwrap();
        assert_eq!(m.read_u32(base + 12).unwrap(), 2);
        assert_eq!(m.read_u32(0x8000_1000).unwrap(), 0x1234_5678);
        assert_eq!(m.read_u32(0x8000_1004).unwrap(), 0);

        m.write_u32(base + 4, 0x180_0000).unwrap();
        assert!(m.write_u32(base + 12, 3).is_err());
    }

    #[test]
    fn dsp_boot_mail_and_aram_dma() {
        let mut m = MemoryManager::new();
        let base = dsp::BASE;
        let ctl = base + 0x0A;
        m.write_u16(ctl, 0x08AD).unwrap();
        assert_eq!(m.read_u16(ctl).unwrap() & 1, 0);
        assert_eq!(m.read_u16(base + 4).unwrap(), 0);
        m.write_u32(0x8000_1000, 0x1234_5678).unwrap();
        m.write_u32(base + 0x20, 0x1000).unwrap();
        m.write_u32(base + 0x24, 0).unwrap();
        m.write_u32(base + 0x28, 32).unwrap();
        assert_eq!(m.read_u16(ctl).unwrap() & 0x20, 0x20);
        m.write_u16(ctl, 0x0820).unwrap();
        assert_eq!(m.read_u16(ctl).unwrap() & 0x20, 0);
        m.write_u32(base + 0x20, 0x2000).unwrap();
        m.write_u32(base + 0x24, 0).unwrap();
        m.write_u16(base + 0x28, 0x8000).unwrap();
        m.write_u16(base + 0x2A, 32).unwrap();
        assert_eq!(m.read_u32(0x8000_2000).unwrap(), 0x1234_5678);

        m.write_u16(ctl, 0).unwrap();
        assert_eq!(m.read_u16(base + 4).unwrap(), 0x8054);
        assert_eq!(m.read_io_u32(base + 4).unwrap(), 0x8054_4348);
        assert_eq!(m.read_u16(base + 4).unwrap(), 0x0054);
        m.write_u16(ctl, 0).unwrap();
        assert_eq!(m.read_u16(base + 4).unwrap(), 0x0054);
    }

    #[test]
    fn dsp_reset_releases_rom_mail_when_unhalted() -> Result<()> {
        let mut memory = MemoryManager::new();
        let base = dsp::BASE;
        memory.write_u16(base + 0x0A, 0x0805)?;
        assert_eq!(memory.read_u16(base + 4)?, 0);

        memory.write_u16(base, 0x80F3)?;
        memory.write_u16(base + 0x0A, 0x0800)?;
        assert_eq!(memory.read_u16(base)?, 0x80F3);
        assert_eq!(memory.read_u32(base + 4)?, 0x8071_FEED);
        assert_eq!(memory.read_u16(base + 4)?, 0x0071);

        memory.write_u16(base + 2, 0xA001)?;
        assert_eq!(memory.read_u16(base)?, 0x00F3);

        memory.write_u16(base + 0x0A, 0x0804)?;
        memory.write_u32(base, 0x80F3_C002)?;
        assert_eq!(memory.read_u16(base)?, 0x80F3);
        memory.write_u16(base + 0x0A, 0x0800)?;
        assert_eq!(memory.read_u16(base)?, 0x00F3);
        Ok(())
    }

    #[test]
    fn dsp_rom_task_start_raises_a_masked_interrupt() -> Result<()> {
        let mut memory = MemoryManager::new();
        let base = dsp::BASE;
        let control = base + 0x0A;
        memory.write_u16(control, 0x0801)?;
        assert_eq!(memory.read_u32(base + 4)?, 0x8071_FEED);
        memory.write_u32(0x8000_1000, 0x1234_5678)?;
        for mail in [
            0x80F3_A001, 0x8000_1000, 0x80F3_C002, 0x10, 0x80F3_A002, 4,
            0x80F3_B002, 0, 0x80F3_D001, 0x10,
        ] {
            memory.write_u32(base, mail)?;
            assert_eq!(memory.read_u16(base)? & 0x8000, 0);
        }
        assert_eq!(memory.read_u16(control)? & 0x80, 0x80);
        memory.write_u32(video::PI_MASK, 0x40)?;
        assert!(!memory.external_interrupt_pending(std::time::Duration::ZERO)?);
        memory.write_u16(control, 0x0900)?;
        assert!(memory.external_interrupt_pending(std::time::Duration::ZERO)?);
        assert_eq!(memory.read_u32(base + 4)?, 0xDCD1_0000);
        memory.write_u16(control, 0x0980)?;
        assert!(!memory.external_interrupt_pending(std::time::Duration::ZERO)?);
        assert_eq!(memory.read_u16(base + 4)?, 0x5CD1);
        Ok(())
    }
}
