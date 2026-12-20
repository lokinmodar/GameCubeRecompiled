use gcrecomp_core::runtime::gx::{word16, word32, Attribute, AttributeKind, Command};

use super::draw::{convert_fan_to_triangles, convert_quads_to_triangles};

#[derive(Default)]
pub(crate) struct GuestGraphics {
    matrix: [f32; 12],
    projection: [f32; 7],
    has_matrix: bool,
    has_projection: bool,
    pub clear: [f64; 4],
}

type Vertex = [f32; 8];

impl GuestGraphics {
    pub fn consume(&mut self, batch: Vec<Command>) -> Vec<Vertex> {
        let mut frame = Vec::new();
        for command in batch {
            match command {
                Command::Bp(0x4f, value) => {
                    self.clear[0] = f64::from(value as u8) / 255.0;
                    self.clear[3] = f64::from((value >> 8) as u8) / 255.0;
                }
                Command::Bp(0x50, value) => {
                    self.clear[1] = f64::from((value >> 8) as u8) / 255.0;
                    self.clear[2] = f64::from(value as u8) / 255.0;
                }
                Command::Xf(address, data) => self.xf(address, &data),
                Command::Draw {
                    primitive,
                    vertices,
                    attributes,
                    data,
                } => {
                    self.draw(&mut frame, primitive, vertices, &attributes, &data);
                }
                _ => {}
            }
        }
        frame
    }

    fn xf(&mut self, address: u16, data: &[u32]) {
        for (i, &word) in data.iter().enumerate() {
            let index = usize::from(address) + i;
            if let Some(coefficient) = self.matrix.get_mut(index) {
                self.has_matrix = true;
                *coefficient = f32::from_bits(word);
            } else if (0x1020..=0x1026).contains(&index) {
                self.has_projection = true;
                self.projection[index - 0x1020] = if index == 0x1026 {
                    word as f32
                } else {
                    f32::from_bits(word)
                };
            }
        }
    }

    fn project(&self, mut point: [f32; 3]) -> [f32; 4] {
        if self.has_matrix {
            let [x, y, z] = point;
            point = std::array::from_fn(|row| {
                let m = &self.matrix[row * 4..];
                m[0] * x + m[1] * y + m[2] * z + m[3]
            });
        }
        let [x, y, z] = point;
        if !self.has_projection {
            return [x, y, z, 1.0];
        }
        let [a, b, c, d, e, f, orthographic] = self.projection;
        if orthographic != 0.0 {
            [a * x + b, c * y + d, e * z + f + 1.0, 1.0]
        } else {
            [a * x + b * z, c * y + d * z, e * z + f - z, -z]
        }
    }

    fn draw(
        &self,
        frame: &mut Vec<Vertex>,
        primitive: u8,
        count: u16,
        attributes: &[Attribute],
        data: &[u8],
    ) {
        let stride = attributes
            .iter()
            .map(|attribute| attribute.fifo_bytes())
            .sum::<usize>();
        if stride == 0 || data.len() != usize::from(count) * stride {
            return;
        }
        let mut vertices = Vec::with_capacity(usize::from(count));
        for source in data.chunks_exact(stride) {
            let mut offset = 0;
            let mut position = None;
            let mut color = [1.0; 4];
            for &attribute in attributes {
                let end = offset + attribute.fifo_bytes();
                if attribute.mode == 1 {
                    let bytes = &source[offset..end];
                    match attribute.kind {
                        AttributeKind::Position => position = Some(read_position(bytes, attribute)),
                        AttributeKind::Color(0) => color = read_color(bytes, attribute.format),
                        _ => {}
                    }
                }
                offset = end;
            }
            let Some(position) = position else { return };
            let [x, y, z, w] = self.project(position);
            vertices.push([x, y, z, w, color[0], color[1], color[2], color[3]]);
        }
        let flat = bytemuck::cast_slice(&vertices);
        match primitive {
            0x80 | 0x88 => {
                frame.extend_from_slice(bytemuck::cast_slice(&convert_quads_to_triangles(flat, 8)))
            }
            0x90 => frame.extend(vertices.chunks_exact(3).flatten().copied()),
            0x98 => {
                for (i, triangle) in vertices.windows(3).enumerate() {
                    frame.extend([triangle[i & 1], triangle[1 - (i & 1)], triangle[2]]);
                }
            }
            0xa0 => {
                frame.extend_from_slice(bytemuck::cast_slice(&convert_fan_to_triangles(flat, 8)))
            }
            _ => {}
        }
    }
}

fn read_position(bytes: &[u8], attr: Attribute) -> [f32; 3] {
    let mut point = [0.0; 3];
    let size = attr.direct_bytes() / usize::from(attr.components);
    let scale = (1u32 << attr.fraction) as f32;
    for (out, component) in point.iter_mut().zip(bytes.chunks_exact(size)) {
        *out = match attr.format {
            0 => f32::from(component[0]) / scale,
            1 => f32::from(component[0] as i8) / scale,
            2 => f32::from(word16(component, 0)) / scale,
            3 => f32::from(word16(component, 0) as i16) / scale,
            _ => f32::from_bits(word32(component, 0)),
        };
    }
    point
}

fn read_color(bytes: &[u8], format: u8) -> [f32; 4] {
    let n = |value: u16, bits: u8| {
        let mask = (1u16 << bits) - 1u16;
        f32::from(value & mask) / f32::from(mask)
    };
    match format {
        0 => {
            let word = word16(bytes, 0);
            [n(word >> 11, 5), n(word >> 5, 6), n(word, 5), 1.0]
        }
        3 => {
            let word = word16(bytes, 0);
            [
                n(word >> 12, 4),
                n(word >> 8, 4),
                n(word >> 4, 4),
                n(word, 4),
            ]
        }
        4 => {
            let first = word16(bytes, 0);
            [
                n(first >> 10, 6),
                n(first >> 4, 6),
                n((first << 2) | u16::from(bytes[2] >> 6), 6),
                n(u16::from(bytes[2]), 6),
            ]
        }
        _ => [
            n(u16::from(bytes[0]), 8),
            n(u16::from(bytes[1]), 8),
            n(u16::from(bytes[2]), 8),
            if format == 5 {
                n(u16::from(bytes[3]), 8)
            } else {
                1.0
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gcrecomp_core::runtime::memory::MemoryManager;

    #[test]
    fn guest_fifo_builds_colored_triangle() -> anyhow::Result<()> {
        let mut memory = MemoryManager::new();
        let port = 0xcc00_8000;
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        memory.attach_gx_output(send);
        for (address, value) in [(0x50, 0x2400), (0x70, 0x14008), (0xa0, 0x100), (0xb0, 8)] {
            memory.write_u16(port, 0x0800 | address)?;
            memory.write_u32(port, value)?;
        }
        memory.write_u8(port, 0x90)?;
        memory.write_u16(port, 3)?;
        for (index, [x, y]) in [[-0.5f32, -0.5f32], [0.5, -0.5], [0.0, 0.5]]
            .into_iter()
            .enumerate()
        {
            let address = 0x8000_0100 + index as u32 * 8;
            memory.write_u32(address, x.to_bits())?;
            memory.write_u32(address + 4, y.to_bits())?;
            memory.write_u8(port, index as u8)?;
            memory.write_u32(port, 0xff00_80ff)?;
        }
        memory.write_u8(port, 0x61)?;
        memory.write_u32(port, 0x4500_0002)?;
        let vertices = GuestGraphics::default().consume(receive.try_recv()?.commands);
        assert_eq!(
            vertices,
            [
                [-0.5, -0.5, 0.0, 1.0, 1.0, 0.0, 128.0 / 255.0, 1.0],
                [0.5, -0.5, 0.0, 1.0, 1.0, 0.0, 128.0 / 255.0, 1.0],
                [0.0, 0.5, 0.0, 1.0, 1.0, 0.0, 128.0 / 255.0, 1.0],
            ]
        );
        Ok(())
    }
}
