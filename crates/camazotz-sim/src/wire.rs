//! Leitura e escrita de campos numéricos em uma mensagem.

use camazotz_spec::Endianness;

const MAX_UINT_WIDTH: usize = 8;

/// Posição de um campo numérico dentro da mensagem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub offset: usize,
    pub width: usize,
    pub endianness: Endianness,
}

impl Place {
    /// Bytes que o campo ocupa, ou `None` quando o intervalo estoura.
    pub fn end(&self) -> Option<usize> {
        self.offset.checked_add(self.width)
    }

    /// Maior valor que cabe na largura do campo.
    pub fn max_value(&self) -> u64 {
        if self.width >= MAX_UINT_WIDTH {
            u64::MAX
        } else {
            (1u64 << (8 * self.width)) - 1
        }
    }

    /// `None` quando a largura passa de 8 bytes ou o campo sai da mensagem.
    pub fn read(&self, bytes: &[u8]) -> Option<u64> {
        if self.width == 0 || self.width > MAX_UINT_WIDTH {
            return None;
        }
        let slice = bytes.get(self.offset..self.end()?)?;
        let fold = |acc: u64, byte: &u8| (acc << 8) | u64::from(*byte);
        Some(match self.endianness {
            Endianness::Big => slice.iter().fold(0, fold),
            Endianness::Little => slice.iter().rev().fold(0, fold),
        })
    }

    /// `false` quando o valor não cabe na largura ou o campo sai da mensagem; nesse caso nada é escrito.
    pub fn write(&self, bytes: &mut [u8], value: u64) -> bool {
        if self.width == 0 || self.width > MAX_UINT_WIDTH || value > self.max_value() {
            return false;
        }
        let Some(end) = self.end() else { return false };
        let Some(slice) = bytes.get_mut(self.offset..end) else {
            return false;
        };
        let width = self.width;
        for (index, byte) in slice.iter_mut().enumerate() {
            let shift = match self.endianness {
                Endianness::Big => 8 * (width - 1 - index),
                Endianness::Little => 8 * index,
            };
            // Truncamento intencional: cada byte leva só a sua faixa de 8 bits.
            *byte = (value >> shift) as u8;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(width: usize, endianness: Endianness) -> Place {
        Place {
            offset: 1,
            width,
            endianness,
        }
    }

    #[test]
    fn reads_big_and_little_endian() {
        let bytes = [0xff, 0x12, 0x34];
        assert_eq!(place(2, Endianness::Big).read(&bytes), Some(0x1234));
        assert_eq!(place(2, Endianness::Little).read(&bytes), Some(0x3412));
    }

    #[test]
    fn read_outside_the_message_is_none() {
        assert_eq!(place(4, Endianness::Big).read(&[0, 1, 2]), None);
    }

    #[test]
    fn read_wider_than_eight_bytes_is_none() {
        assert_eq!(place(9, Endianness::Big).read(&[0; 16]), None);
    }

    #[test]
    fn writes_what_it_reads() {
        for endianness in [Endianness::Big, Endianness::Little] {
            let mut bytes = [0u8; 4];
            let field = place(3, endianness);
            assert!(field.write(&mut bytes, 0x0a0b0c));
            assert_eq!(field.read(&bytes), Some(0x0a0b0c));
            assert_eq!(bytes[0], 0);
        }
    }

    #[test]
    fn write_refuses_a_value_that_does_not_fit() {
        let mut bytes = [0u8; 3];
        assert!(!place(1, Endianness::Big).write(&mut bytes, 256));
        assert_eq!(bytes, [0, 0, 0]);
    }

    #[test]
    fn write_refuses_a_field_outside_the_message() {
        let mut bytes = [0u8; 2];
        assert!(!place(2, Endianness::Big).write(&mut bytes, 1));
    }

    #[test]
    fn max_value_of_eight_bytes_is_u64_max() {
        assert_eq!(place(8, Endianness::Big).max_value(), u64::MAX);
        assert_eq!(place(1, Endianness::Big).max_value(), 255);
    }
}
