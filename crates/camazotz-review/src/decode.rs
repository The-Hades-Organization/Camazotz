//! Valor decodificado de um campo, conforme a classe.

use camazotz_spec::{Endianness, Field, SemanticClass};

/// Texto do valor do campo na mensagem: número (decimal e hexadecimal) até 8 bytes, texto para `string`, hexadecimal
/// no resto.
pub fn decode_field(field: &Field, bytes: &[u8]) -> String {
    let Some(raw) = bytes.get(field.offset..field.offset + field.width) else {
        return "(outside the message)".to_owned();
    };
    if raw.is_empty() {
        return "(empty)".to_owned();
    }
    match &field.semantics {
        SemanticClass::String { .. }
        | SemanticClass::Timestamp
        | SemanticClass::Volatile
        | SemanticClass::Variants { .. }
            if raw.iter().all(|byte| byte.is_ascii_graphic() || *byte == b' ') =>
        {
            format!("\"{}\"", String::from_utf8_lossy(raw))
        }
        _ if raw.len() <= 8 => {
            let fold = |acc: u64, byte: &u8| (acc << 8) | u64::from(*byte);
            let number = match field.endianness {
                Endianness::Big => raw.iter().fold(0, fold),
                Endianness::Little => raw.iter().rev().fold(0, fold),
            };
            format!("{number} (0x{number:0width$x})", width = raw.len() * 2)
        }
        _ => hex(raw),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use camazotz_spec::Confidence;

    use super::*;

    fn field(offset: usize, width: usize, endianness: Endianness, semantics: SemanticClass) -> Field {
        Field {
            name: "f".to_owned(),
            offset,
            width,
            endianness,
            semantics,
            confidence: Confidence::new(1.0).expect("valid"),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from: None,
        }
    }

    #[test]
    fn a_number_is_shown_in_decimal_and_hex_by_endianness() {
        let big = field(1, 2, Endianness::Big, SemanticClass::Counter);
        let little = field(1, 2, Endianness::Little, SemanticClass::Counter);
        assert_eq!(decode_field(&big, &[0, 1, 2]), "258 (0x0102)");
        assert_eq!(decode_field(&little, &[0, 1, 2]), "513 (0x0201)");
    }

    #[test]
    fn text_is_quoted_and_wide_values_are_hex() {
        let text = field(0, 2, Endianness::Big, SemanticClass::Volatile);
        assert_eq!(decode_field(&text, b"ok"), "\"ok\"");
        let wide = field(0, 9, Endianness::Big, SemanticClass::Unknown);
        assert_eq!(decode_field(&wide, &[1; 9]), "010101010101010101");
        assert_eq!(decode_field(&wide, &[1; 3]), "(outside the message)");
    }
}
