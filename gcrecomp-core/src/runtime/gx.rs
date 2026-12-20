//! Framing for the CPU write-gather port and the Pixel Engine interrupt latch.

use std::sync::mpsc::SyncSender;

pub(super) const PORT: u32 = 0xCC00_8000;
pub(super) const PE_CONTROL: u32 = 0xCC00_100A;
pub(super) const PE_TOKEN: u32 = 0xCC00_100E;
pub(super) const PI_INTERRUPTS: u32 = 0x600;
const MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttributeKind {
    MatrixIndex,
    Position,
    Normal,
    Color(u8),
    TexCoord(u8),
}

#[derive(Clone, Copy, Debug)]
pub struct Attribute {
    pub kind: AttributeKind,
    pub mode: u8,
    pub components: u8,
    pub format: u8,
    pub fraction: u8,
}

impl Attribute {
    pub fn direct_bytes(self) -> usize {
        match self.kind {
            AttributeKind::MatrixIndex => 1,
            AttributeKind::Color(_) => [2, 3, 4, 2, 3, 4][usize::from(self.format.min(5))],
            _ => usize::from(self.components) * [1, 1, 2, 2, 4][usize::from(self.format.min(4))],
        }
    }

    pub fn fifo_bytes(self) -> usize {
        match self.mode {
            1 => self.direct_bytes(),
            2 | 3 => usize::from(self.mode - 1),
            _ => 0,
        }
    }
}

#[derive(Debug)]
pub enum Command {
    Bp(u8, u32),
    Xf(u16, Vec<u32>),
    Draw {
        primitive: u8,
        vertices: u16,
        attributes: Vec<Attribute>,
        data: Vec<u8>,
    },
}

/// Work ending at a PE finish command. The host returns the completion after
/// submitting the drawing work, before the guest's interrupt is raised.
#[derive(Debug)]
pub struct DrawBatch {
    pub commands: Vec<Command>,
    pub complete: std::sync::mpsc::Sender<()>,
}

#[derive(Debug, Default)]
struct VertexState {
    low: u32,
    high: u32,
    vat: [[u32; 3]; 8],
    array_base: [u32; 12],
    array_stride: [u8; 12],
}

impl VertexState {
    fn write(&mut self, address: u8, value: u32) {
        match address {
            0x50..=0x57 => self.low = value,
            0x60..=0x67 => self.high = value,
            0x70..=0x77 | 0x80..=0x87 | 0x90..=0x97 => {
                self.vat[usize::from(address & 7)][usize::from((address >> 4) - 7)] = value;
            }
            0xa0..=0xab => self.array_base[usize::from(address & 15)] = value & 0x03ff_ffff,
            0xb0..=0xbb => self.array_stride[usize::from(address & 15)] = value as u8,
            _ => {}
        }
    }

    fn layout(&self, format: usize) -> Vec<Attribute> {
        let [a, b, c] = self.vat[format];
        let mut result = Vec::with_capacity(21);
        let mut push = |kind, mode, components, format, fraction| {
            if mode != 0 {
                result.push(Attribute {
                    kind,
                    mode,
                    components,
                    format,
                    fraction,
                });
            }
        };
        for bit in 0..9 {
            let kind = AttributeKind::MatrixIndex;
            push(kind, ((self.low >> bit) & 1) as u8, 1, bit, 0);
        }
        push(
            AttributeKind::Position,
            (self.low >> 9) as u8 & 3,
            2 + (a as u8 & 1),
            (a >> 1) as u8 & 7,
            (a >> 4) as u8 & 31,
        );
        let normal_mode = (self.low >> 11) as u8 & 3;
        let nbt = a & (1 << 9) != 0;
        let split = nbt && a >> 31 != 0 && normal_mode >= 2;
        for _ in 0..if split { 3 } else { 1 } {
            push(
                AttributeKind::Normal,
                normal_mode,
                if nbt && !split { 9 } else { 3 },
                (a >> 10) as u8 & 7,
                0,
            );
        }
        for index in 0..2 {
            push(
                AttributeKind::Color(index),
                (self.low >> (13 + index * 2)) as u8 & 3,
                4,
                (a >> (14 + index * 4)) as u8 & 7,
                0,
            );
        }
        let textures = [
            a >> 21,
            b,
            b >> 9,
            b >> 18,
            (b >> 27 & 15) | (c << 4),
            c >> 5,
            c >> 14,
            c >> 23,
        ];
        for (index, value) in textures.into_iter().enumerate() {
            push(
                AttributeKind::TexCoord(index as u8),
                (self.high >> (index * 2)) as u8 & 3,
                1 + (value as u8 & 1),
                (value >> 1) as u8 & 7,
                (value >> 4) as u8 & 31,
            );
        }
        result
    }

    fn expand_draw(&self, opcode: u8, packet: &[u8], ram: &[u8]) -> Option<(Command, usize)> {
        let mut attributes = self.layout(usize::from(opcode & 7));
        let count = word16(packet, 1);
        let data = if attributes.iter().any(|attribute| attribute.mode > 1) {
            let stride = attributes
                .iter()
                .map(|attr| attr.direct_bytes())
                .sum::<usize>();
            let bytes = stride * usize::from(count);
            if bytes > MAX_BATCH_BYTES {
                return None;
            }
            let mut expanded = Vec::with_capacity(bytes);
            let mut offset = 3;
            for _ in 0..count {
                for &attribute in &attributes {
                    let end = offset + attribute.fifo_bytes();
                    let bytes = &packet[offset..end];
                    if attribute.mode == 1 {
                        expanded.extend_from_slice(bytes);
                    } else {
                        let slot = match attribute.kind {
                            AttributeKind::Position => 0,
                            AttributeKind::Normal => 1,
                            AttributeKind::Color(index) => 2 + usize::from(index),
                            AttributeKind::TexCoord(index) => 4 + usize::from(index),
                            AttributeKind::MatrixIndex => unreachable!(),
                        };
                        let index = if attribute.mode == 2 {
                            usize::from(bytes[0])
                        } else {
                            usize::from(word16(bytes, 0))
                        };
                        let start = self.array_base[slot] as usize
                            + index * usize::from(self.array_stride[slot]);
                        expanded
                            .extend_from_slice(ram.get(start..start + attribute.direct_bytes())?);
                    }
                    offset = end;
                }
            }
            for attribute in &mut attributes {
                attribute.mode = 1;
            }
            expanded
        } else {
            packet[3..].to_vec()
        };
        let bytes = data.len() + 3;
        Some((
            Command::Draw {
                primitive: opcode & 0xf8,
                vertices: count,
                attributes,
                data,
            },
            bytes,
        ))
    }
}

#[derive(Debug, Default)]
pub(super) struct Fifo {
    vertex: VertexState,
    pending: Vec<u8>,
    length: usize,
    pe_enable: u16,
    pe_pending: u16,
    token: u16,
    output: Option<SyncSender<DrawBatch>>,
    batch: Vec<Command>,
    batch_bytes: usize,
    finish: std::collections::VecDeque<std::sync::mpsc::Receiver<()>>,
    decode_error_logged: bool,
}

impl Fifo {
    pub fn attach(&mut self, output: SyncSender<DrawBatch>) {
        self.output = Some(output);
    }

    pub fn control(&self) -> u16 {
        self.pe_enable
    }

    pub fn write_control(&mut self, value: u16) {
        self.pe_enable = value & 3;
        self.pe_pending &= !(value >> 2 & 3);
    }

    pub fn token(&self) -> u16 {
        self.token
    }

    pub fn cause(&self) -> u32 {
        u32::from(self.pe_enable & self.pe_pending) << 9
    }

    pub fn poll(&mut self) {
        while let Some(finish) = self.finish.front() {
            match finish.try_recv() {
                Ok(()) => {
                    self.finish.pop_front();
                    self.pe_pending |= 2;
                    log::debug!("GX draw finished");
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.finish.pop_front();
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
            }
        }
    }

    pub fn write(&mut self, bytes: &[u8], ram: &[u8]) {
        for &byte in bytes {
            if let Err(error) = self.push(byte, ram, 0) {
                if !std::mem::replace(&mut self.decode_error_logged, true) {
                    log::warn!("GX FIFO: {error}");
                }
                self.pending.clear();
                self.length = 0;
            }
        }
    }

    fn push(&mut self, byte: u8, ram: &[u8], depth: usize) -> anyhow::Result<()> {
        if self.pending.is_empty() {
            self.length = match byte {
                0x00 | 0x44 | 0x48 => return Ok(()),
                0x08 => 6,
                0x10 | 0x20 | 0x28 | 0x30 | 0x38 | 0x61 => 5,
                0x40 => 9,
                0x80..=0xbf => 3,
                _ => anyhow::bail!("unknown opcode {byte:#04x}"),
            };
        }
        self.pending.push(byte);
        if self.pending.len() != self.length {
            return Ok(());
        }
        let opcode = self.pending[0];
        match opcode {
            0x10 if self.length == 5 => {
                self.length += 4 * (usize::from(word16(&self.pending, 1) & 15) + 1)
            }
            0x80..=0xbf if self.length == 3 => {
                let layout = self.vertex.layout(usize::from(opcode & 7));
                let stride = layout.iter().map(|attr| attr.fifo_bytes()).sum::<usize>();
                self.length += usize::from(word16(&self.pending, 1)) * stride;
            }
            _ => {}
        }
        if self.pending.len() == self.length {
            let mut packet = std::mem::take(&mut self.pending);
            self.decode(&packet, ram, depth)?;
            if self.pending.is_empty() && opcode != 0x40 {
                packet.clear();
                self.pending = packet;
            }
        }
        Ok(())
    }

    fn decode(&mut self, packet: &[u8], ram: &[u8], depth: usize) -> anyhow::Result<()> {
        match packet[0] {
            0x08 => self.vertex.write(packet[1], word32(packet, 2)),
            0x10 => {
                if self.output.is_some() {
                    self.emit(
                        Command::Xf(
                            word16(packet, 3),
                            packet[5..].chunks_exact(4).map(|w| word32(w, 0)).collect(),
                        ),
                        packet.len(),
                    );
                }
            }
            0x40 => {
                anyhow::ensure!(depth < 4, "nested display list limit");
                let start = (word32(packet, 1) & 0x03ff_ffe0) as usize;
                let size = (word32(packet, 5) & !31) as usize;
                anyhow::ensure!(size <= 4 * 1024 * 1024, "oversized display list");
                let list = ram
                    .get(start..start + size)
                    .ok_or_else(|| anyhow::anyhow!("display list outside MEM1"))?;
                for &byte in list {
                    self.push(byte, ram, depth + 1)?;
                }
                anyhow::ensure!(
                    self.pending.is_empty(),
                    "partial command at display list end"
                );
            }
            0x61 => {
                let register = packet[1];
                let value = word32(packet, 1) & 0x00ff_ffff;
                if self.output.is_some() {
                    self.emit(Command::Bp(register, value), packet.len());
                }
                match register {
                    0x45 if value & 255 == 2 => {
                        if let Some(output) = &self.output {
                            let (complete, submitted) = std::sync::mpsc::channel();
                            let batch = DrawBatch {
                                commands: std::mem::take(&mut self.batch),
                                complete,
                            };
                            if output.send(batch).is_ok() {
                                self.finish.push_back(submitted);
                            }
                            self.batch_bytes = 0;
                        } else {
                            self.pe_pending |= 2;
                            log::debug!("GX draw finished without a host renderer");
                        }
                    }
                    0x47 | 0x48 => {
                        self.token = value as u16;
                        if register == 0x48 {
                            self.pe_pending |= 1;
                        }
                    }
                    _ => {}
                }
            }
            0x80..=0xbf if self.output.is_some() => {
                if let Some((command, bytes)) = self.vertex.expand_draw(packet[0], packet, ram) {
                    self.emit(command, bytes);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn emit(&mut self, command: Command, bytes: usize) {
        if self.batch_bytes + bytes <= MAX_BATCH_BYTES {
            self.batch_bytes += bytes;
            self.batch.push(command);
        }
    }
}

pub fn word16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

pub fn word32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
