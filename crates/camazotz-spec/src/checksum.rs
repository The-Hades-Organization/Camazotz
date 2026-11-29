//! Cálculo dos checksums e CRCs descritos por uma [`ChecksumRule`]: o detector (inferência) e o recálculo (simulador)
//! usam o mesmo código, então o que se acha é o que se escreve.

use crate::field::{ChecksumAlgorithm, ChecksumPosition, ChecksumRule, CrcParams, Endianness};

impl CrcParams {
    /// CRC-16 de polinômio 0x8005, valor inicial 0xFFFF, entrada e saída refletidas, sem xor final.
    pub const CRC16_MODBUS: Self = Self::new16(0x8005, 0xFFFF, true, 0);
    /// CRC-16 de polinômio 0x8005, valor inicial 0, entrada e saída refletidas, sem xor final.
    pub const CRC16_ARC: Self = Self::new16(0x8005, 0, true, 0);
    /// CRC-16 de polinômio 0x1021, valor inicial 0xFFFF, sem reflexão, sem xor final.
    pub const CRC16_CCITT_FALSE: Self = Self::new16(0x1021, 0xFFFF, false, 0);
    /// CRC-16 de polinômio 0x1021, valor inicial 0, sem reflexão, sem xor final.
    pub const CRC16_XMODEM: Self = Self::new16(0x1021, 0, false, 0);
    /// CRC-16 de polinômio 0x1021, valor inicial 0xFFFF, entrada e saída refletidas, xor final 0xFFFF.
    pub const CRC16_X25: Self = Self::new16(0x1021, 0xFFFF, true, 0xFFFF);
    /// CRC-16 de polinômio 0x1021, valor inicial 0, entrada e saída refletidas, sem xor final.
    pub const CRC16_KERMIT: Self = Self::new16(0x1021, 0, true, 0);
    /// CRC-32 de polinômio 0x04C11DB7, valor inicial e xor final 0xFFFFFFFF, entrada e saída refletidas.
    pub const CRC32_IEEE: Self = Self::new32(0x04C1_1DB7);
    /// CRC-32 de polinômio 0x1EDC6F41, valor inicial e xor final 0xFFFFFFFF, entrada e saída refletidas.
    pub const CRC32_CASTAGNOLI: Self = Self::new32(0x1EDC_6F41);

    const fn new16(poly: u32, init: u32, reflect: bool, xor_out: u32) -> Self {
        Self {
            width: 16,
            poly,
            init,
            reflect_in: reflect,
            reflect_out: reflect,
            xor_out,
        }
    }

    const fn new32(poly: u32) -> Self {
        Self {
            width: 32,
            poly,
            init: 0xFFFF_FFFF,
            reflect_in: true,
            reflect_out: true,
            xor_out: 0xFFFF_FFFF,
        }
    }

    /// O CRC de `data`, bit a bit (as mensagens são curtas; uma tabela não paga o código).
    pub fn compute(&self, data: &[u8]) -> u32 {
        let width = u32::from(self.width);
        let mask = if width >= 32 { u32::MAX } else { (1u32 << width) - 1 };
        let top = 1u32 << (width - 1);
        let mut crc = self.init & mask;
        for byte in data {
            let byte = if self.reflect_in { byte.reverse_bits() } else { *byte };
            crc ^= u32::from(byte) << (width - 8);
            for _ in 0..8 {
                let shifted = crc << 1;
                crc = (if crc & top != 0 { shifted ^ self.poly } else { shifted }) & mask;
            }
        }
        if self.reflect_out {
            crc = crc.reverse_bits() >> (32 - width);
        }
        (crc ^ self.xor_out) & mask
    }
}

impl ChecksumAlgorithm {
    /// O valor do algoritmo sobre `data`, já na largura do campo.
    pub fn compute(&self, data: &[u8]) -> u64 {
        match *self {
            Self::Sum { bits } => sum(data) & modulus_mask(bits),
            Self::TwosComplementSum { bits } => sum(data).wrapping_neg() & modulus_mask(bits),
            Self::Xor => u64::from(data.iter().fold(0u8, |acc, byte| acc ^ byte)),
            Self::Crc(params) => u64::from(params.compute(data)),
        }
    }
}

fn sum(data: &[u8]) -> u64 {
    data.iter().fold(0u64, |acc, byte| acc.wrapping_add(u64::from(*byte)))
}

fn modulus_mask(bits: u8) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }
}

/// Escreve `value` em `width` bytes, na ordem dada.
pub fn encode_value(value: u64, width: usize, endianness: Endianness) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..width)
        .map(|index| {
            u32::try_from(index * 8)
                .ok()
                .and_then(|shift| value.checked_shr(shift))
                .unwrap_or(0) as u8
        })
        .collect();
    if endianness == Endianness::Big {
        bytes.reverse();
    }
    bytes
}

impl ChecksumRule {
    /// Onde o campo de `width` bytes fica numa mensagem de `length` bytes; `fixed_offset` é o `offset` do campo na
    /// especificação. `None` quando a mensagem não comporta o campo depois do começo da faixa.
    pub fn field_start(&self, length: usize, width: usize, fixed_offset: usize) -> Option<usize> {
        let start = match self.position {
            ChecksumPosition::End => length.checked_sub(width)?,
            ChecksumPosition::Fixed => fixed_offset,
        };
        (start >= self.start && start.checked_add(width)? <= length).then_some(start)
    }

    /// Os bytes que o campo deve conter na mensagem `message`, sem o campo ainda preenchido (o conteúdo atual dele
    /// não entra na conta). `None` quando a mensagem não comporta a regra.
    pub fn expected(&self, message: &[u8], width: usize, fixed_offset: usize) -> Option<Vec<u8>> {
        let field = self.field_start(message.len(), width, fixed_offset)?;
        let value = self.algorithm.compute(message.get(self.start..field)?);
        Some(encode_value(value, width, self.endianness))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entrada padrão do catálogo de CRC: os nove caracteres ASCII `123456789`.
    const CHECK: &[u8] = b"123456789";

    #[test]
    fn crc16_variants_match_the_catalog_check_values() {
        assert_eq!(CrcParams::CRC16_MODBUS.compute(CHECK), 0x4B37);
        assert_eq!(CrcParams::CRC16_ARC.compute(CHECK), 0xBB3D);
        assert_eq!(CrcParams::CRC16_CCITT_FALSE.compute(CHECK), 0x29B1);
        assert_eq!(CrcParams::CRC16_XMODEM.compute(CHECK), 0x31C3);
        assert_eq!(CrcParams::CRC16_X25.compute(CHECK), 0x906E);
        assert_eq!(CrcParams::CRC16_KERMIT.compute(CHECK), 0x2189);
    }

    #[test]
    fn crc32_variants_match_the_catalog_check_values() {
        assert_eq!(CrcParams::CRC32_IEEE.compute(CHECK), 0xCBF4_3926);
        assert_eq!(CrcParams::CRC32_CASTAGNOLI.compute(CHECK), 0xE306_9283);
    }

    #[test]
    fn sums_and_xor_follow_their_definitions() {
        let data = [0xF0, 0x20, 0x01];
        assert_eq!(ChecksumAlgorithm::Sum { bits: 8 }.compute(&data), 0x11);
        assert_eq!(ChecksumAlgorithm::Sum { bits: 16 }.compute(&data), 0x111);
        assert_eq!(ChecksumAlgorithm::TwosComplementSum { bits: 8 }.compute(&data), 0xEF);
        assert_eq!(ChecksumAlgorithm::Xor.compute(&data), 0xD1);
    }

    #[test]
    fn the_twos_complement_sum_makes_the_whole_message_add_up_to_zero() {
        let data = [9, 200, 77];
        let check = ChecksumAlgorithm::TwosComplementSum { bits: 8 }.compute(&data);
        let total: u64 = data.iter().map(|byte| u64::from(*byte)).sum::<u64>() + check;
        assert_eq!(total & 0xFF, 0);
    }

    #[test]
    fn values_are_written_in_the_requested_byte_order() {
        assert_eq!(encode_value(0x1234, 2, Endianness::Big), [0x12, 0x34]);
        assert_eq!(encode_value(0x1234, 2, Endianness::Little), [0x34, 0x12]);
    }

    #[test]
    fn a_rule_at_the_end_covers_everything_before_the_field() {
        let rule = ChecksumRule {
            algorithm: ChecksumAlgorithm::Sum { bits: 8 },
            start: 1,
            position: ChecksumPosition::End,
            endianness: Endianness::Big,
        };
        assert_eq!(rule.expected(&[0xFF, 1, 2, 3, 0], 1, 0), Some(vec![6]));
        assert_eq!(
            rule.field_start(1, 1, 0),
            None,
            "the field would sit inside the skipped header"
        );
    }
}
