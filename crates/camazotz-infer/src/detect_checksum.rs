//! Detector de checksum: os últimos bytes (ou um campo de posição fixa) de cada mensagem do tipo são a soma, o XOR ou
//! o CRC dos bytes anteriores.
//!
//! Diferente dos outros detectores, este olha o tipo inteiro e não um campo: o checksum pode cair dentro de uma região
//! que a divisão em campos não separou (o último campo de um corpo variável, por exemplo), e só a regra dá a fronteira
//! certa. O detector devolve a regra e a largura; a montagem da especificação corta o campo para ele existir exato.
//!
//! Testa, para cada posição candidata, início de faixa e algoritmo do catálogo, se o valor bate em TODAS as mensagens.
//! Aceita só com faixas cobertas distintas em número suficiente: mensagens iguais batem com qualquer coisa que
//! acerte uma vez, e a coincidência por acaso fica improvável só com várias faixas diferentes.

#[cfg(test)]
use camazotz_spec::encode_value;
use camazotz_spec::{ChecksumAlgorithm, ChecksumPosition, ChecksumRule, CrcParams, Endianness};

/// Larguras testadas para o campo, em bytes.
const WIDTHS: [usize; 3] = [1, 2, 4];

/// Maior deslocamento aceito para um checksum em posição fixa.
const MAX_FIXED_OFFSET: usize = 64;

/// Maior início de faixa coberta (cabeçalho que o checksum não cobre).
const MAX_START: usize = 16;

/// Mínimo de faixas cobertas distintas para a regra valer como evidência.
const MIN_DISTINCT_RANGES: usize = 8;

/// Teto da confiança: o catálogo é finito, mas a regra pode ser uma variante parecida que coincide na captura.
const MAX_CONFIDENCE: f32 = 0.99;

/// Um checksum achado num tipo de mensagem.
#[derive(Debug, Clone, PartialEq)]
pub struct ChecksumFinding {
    pub rule: ChecksumRule,
    /// Largura do campo, em bytes.
    pub width: usize,
    /// Deslocamento do campo quando a posição é fixa; sem uso na posição `End`.
    pub offset: usize,
    pub confidence: f32,
    pub evidence: Vec<String>,
    /// Índices de mensagem de até [`MAX_EVIDENCE`] mensagens que sustentam a regra.
    pub messages: Vec<usize>,
}

const MAX_EVIDENCE: usize = crate::detect::MAX_EVIDENCE_MESSAGES;

/// Algoritmos do catálogo para um campo de `width` bytes, na ordem de preferência.
fn algorithms(width: usize) -> Vec<ChecksumAlgorithm> {
    match width {
        1 => vec![
            ChecksumAlgorithm::Sum { bits: 8 },
            ChecksumAlgorithm::Xor,
            ChecksumAlgorithm::TwosComplementSum { bits: 8 },
        ],
        2 => vec![
            ChecksumAlgorithm::Crc(CrcParams::CRC16_MODBUS),
            ChecksumAlgorithm::Crc(CrcParams::CRC16_ARC),
            ChecksumAlgorithm::Crc(CrcParams::CRC16_CCITT_FALSE),
            ChecksumAlgorithm::Crc(CrcParams::CRC16_XMODEM),
            ChecksumAlgorithm::Crc(CrcParams::CRC16_X25),
            ChecksumAlgorithm::Crc(CrcParams::CRC16_KERMIT),
            ChecksumAlgorithm::Sum { bits: 16 },
            ChecksumAlgorithm::TwosComplementSum { bits: 16 },
        ],
        4 => vec![
            ChecksumAlgorithm::Crc(CrcParams::CRC32_IEEE),
            ChecksumAlgorithm::Crc(CrcParams::CRC32_CASTAGNOLI),
        ],
        _ => Vec::new(),
    }
}

/// Nome do algoritmo para a evidência.
pub(crate) fn algorithm_name(algorithm: &ChecksumAlgorithm) -> String {
    match algorithm {
        ChecksumAlgorithm::Sum { bits } => format!("sum-{bits}"),
        ChecksumAlgorithm::TwosComplementSum { bits } => format!("two's complement sum-{bits}"),
        ChecksumAlgorithm::Xor => "xor".to_string(),
        ChecksumAlgorithm::Crc(params) => [
            (CrcParams::CRC16_MODBUS, "CRC-16/MODBUS"),
            (CrcParams::CRC16_ARC, "CRC-16/ARC"),
            (CrcParams::CRC16_CCITT_FALSE, "CRC-16/CCITT-FALSE"),
            (CrcParams::CRC16_XMODEM, "CRC-16/XMODEM"),
            (CrcParams::CRC16_X25, "CRC-16/X-25"),
            (CrcParams::CRC16_KERMIT, "CRC-16/KERMIT"),
            (CrcParams::CRC32_IEEE, "CRC-32/IEEE"),
            (CrcParams::CRC32_CASTAGNOLI, "CRC-32C"),
        ]
        .into_iter()
        .find(|(known, _)| known == params)
        .map_or_else(|| format!("CRC-{}", params.width), |(_, name)| name.to_string()),
    }
}

/// A regra vale em todas as mensagens? Devolve quantas faixas cobertas distintas ela viu.
fn holds(messages: &[(usize, &[u8])], rule: &ChecksumRule, width: usize, offset: usize) -> Option<usize> {
    let mut ranges: Vec<&[u8]> = Vec::new();
    for (_, bytes) in messages {
        let field = rule.field_start(bytes.len(), width, offset)?;
        if rule.expected(bytes, width, offset)? != bytes[field..field + width] {
            return None;
        }
        ranges.push(&bytes[rule.start..field]);
    }
    ranges.sort_unstable();
    ranges.dedup();
    Some(ranges.len())
}

/// Procura um checksum que valha em todas as mensagens de um tipo (índice de mensagem, bytes).
pub(crate) fn detect(messages: &[(usize, &[u8])]) -> Option<ChecksumFinding> {
    if messages.len() < MIN_DISTINCT_RANGES {
        return None;
    }
    let shortest = messages.iter().map(|(_, bytes)| bytes.len()).min()?;
    // `End` primeiro: com mensagens do mesmo tamanho a posição fixa coincide com ela, e `End` é a regra mais geral.
    let mut positions: Vec<(ChecksumPosition, usize)> = vec![(ChecksumPosition::End, 0)];
    positions.extend((0..=MAX_FIXED_OFFSET).map(|offset| (ChecksumPosition::Fixed, offset)));
    for (position, offset) in positions {
        for width in WIDTHS {
            if position == ChecksumPosition::Fixed && offset + width > shortest {
                continue;
            }
            for start in 0..=MAX_START.min(shortest.saturating_sub(width)) {
                if position == ChecksumPosition::Fixed && start > offset {
                    break;
                }
                for algorithm in algorithms(width) {
                    let orders: &[Endianness] = if width == 1 {
                        &[Endianness::Big]
                    } else {
                        &[Endianness::Big, Endianness::Little]
                    };
                    for endianness in orders {
                        let rule = ChecksumRule {
                            algorithm,
                            start,
                            position,
                            endianness: *endianness,
                        };
                        let Some(distinct) = holds(messages, &rule, width, offset) else {
                            continue;
                        };
                        if distinct < MIN_DISTINCT_RANGES {
                            continue;
                        }
                        return Some(finding(messages, rule, width, offset, distinct));
                    }
                }
            }
        }
    }
    None
}

fn finding(
    messages: &[(usize, &[u8])],
    rule: ChecksumRule,
    width: usize,
    offset: usize,
    distinct: usize,
) -> ChecksumFinding {
    let bits = (8 * width * distinct) as f32 / 16.0;
    let confidence = (1.0 - 2f32.powf(-bits)).min(MAX_CONFIDENCE);
    let place = match rule.position {
        ChecksumPosition::End => "the last".to_string(),
        ChecksumPosition::Fixed => format!("the field at offset {offset}, with"),
    };
    let evidence = vec![format!(
        "{} over the bytes from {} up to the field equals {place} {width} byte(s) ({:?}) in all {} message(s), {distinct} \
         distinct covered range(s)",
        algorithm_name(&rule.algorithm),
        rule.start,
        rule.endianness,
        messages.len(),
    )];
    let step = messages.len().div_ceil(MAX_EVIDENCE).max(1);
    ChecksumFinding {
        rule,
        width,
        offset,
        confidence,
        evidence,
        messages: messages.iter().step_by(step).map(|(index, _)| *index).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::testing::noise;

    /// Mensagens `A5 | len | corpo variável | checksum`, com `header` bytes fixos antes do corpo.
    fn framed(count: usize, algorithm: ChecksumAlgorithm, endianness: Endianness, header: usize) -> Vec<Vec<u8>> {
        let mut next = noise(5);
        (0..count)
            .map(|index| {
                let mut message: Vec<u8> = [0xA5, 0x01, 0x02, 0x03].into_iter().cycle().take(header).collect();
                message.extend((0..3 + index % 5).map(|_| next() as u8));
                let width = algorithm.width();
                let value = algorithm.compute(&message[header..]);
                message.extend(encode_value(value, width, endianness));
                message
            })
            .collect()
    }

    fn refs(messages: &[Vec<u8>]) -> Vec<(usize, &[u8])> {
        messages.iter().enumerate().map(|(i, m)| (i, m.as_slice())).collect()
    }

    #[test]
    fn given_each_catalog_algorithm_at_the_end_when_detecting_then_it_is_found() {
        let cases = [
            (ChecksumAlgorithm::Sum { bits: 8 }, Endianness::Big),
            (ChecksumAlgorithm::Xor, Endianness::Big),
            (ChecksumAlgorithm::TwosComplementSum { bits: 8 }, Endianness::Big),
            (ChecksumAlgorithm::Sum { bits: 16 }, Endianness::Little),
            (ChecksumAlgorithm::Crc(CrcParams::CRC16_MODBUS), Endianness::Little),
            (ChecksumAlgorithm::Crc(CrcParams::CRC16_CCITT_FALSE), Endianness::Big),
            (ChecksumAlgorithm::Crc(CrcParams::CRC16_X25), Endianness::Little),
            (ChecksumAlgorithm::Crc(CrcParams::CRC32_IEEE), Endianness::Big),
            (ChecksumAlgorithm::Crc(CrcParams::CRC32_CASTAGNOLI), Endianness::Little),
        ];
        for (algorithm, endianness) in cases {
            let messages = framed(20, algorithm, endianness, 2);
            let found = detect(&refs(&messages)).unwrap_or_else(|| panic!("{algorithm:?} não achado"));
            assert_eq!(found.rule.algorithm, algorithm);
            assert_eq!(found.rule.endianness, endianness);
            assert_eq!(found.rule.position, ChecksumPosition::End);
            assert_eq!(found.rule.start, 2, "a faixa começa depois do cabeçalho");
            assert_eq!(found.width, algorithm.width());
            assert!(found.confidence > 0.9);
        }
    }

    #[test]
    fn given_a_checksum_at_a_fixed_offset_when_detecting_then_the_position_is_fixed() {
        // Mensagens de mesmo tamanho com um byte de cauda depois do checksum.
        let mut next = noise(9);
        let messages: Vec<Vec<u8>> = (0..16)
            .map(|_| {
                let mut message: Vec<u8> = (0..6).map(|_| next() as u8).collect();
                let crc = CrcParams::CRC16_ARC.compute(&message[..]) as u16;
                message.extend(crc.to_be_bytes());
                message.push(0x0D);
                message
            })
            .collect();
        let found = detect(&refs(&messages)).expect("checksum");
        assert_eq!(found.rule.position, ChecksumPosition::Fixed);
        assert_eq!((found.offset, found.width, found.rule.start), (6, 2, 0));
    }

    #[test]
    fn given_random_trailing_bytes_when_detecting_then_nothing_is_found() {
        let mut next = noise(21);
        let messages: Vec<Vec<u8>> = (0..40)
            .map(|index| (0..8 + index % 6).map(|_| next() as u8).collect())
            .collect();
        assert_eq!(detect(&refs(&messages)), None);
    }

    #[test]
    fn given_too_few_messages_when_detecting_then_nothing_is_found() {
        let messages = framed(
            5,
            ChecksumAlgorithm::Crc(CrcParams::CRC16_MODBUS),
            Endianness::Little,
            2,
        );
        assert_eq!(detect(&refs(&messages)), None);
    }

    #[test]
    fn given_identical_messages_when_detecting_then_nothing_is_found() {
        let one = framed(
            1,
            ChecksumAlgorithm::Crc(CrcParams::CRC16_MODBUS),
            Endianness::Little,
            2,
        )
        .remove(0);
        let messages = vec![one; 20];
        assert_eq!(detect(&refs(&messages)), None);
    }

    #[test]
    fn given_one_message_with_a_wrong_checksum_when_detecting_then_the_rule_is_rejected() {
        let mut messages = framed(
            20,
            ChecksumAlgorithm::Crc(CrcParams::CRC16_MODBUS),
            Endianness::Little,
            2,
        );
        let last = messages[7].len() - 1;
        messages[7][last] ^= 0x01;
        assert_eq!(detect(&refs(&messages)), None);
    }
}
