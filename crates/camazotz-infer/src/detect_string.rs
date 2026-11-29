//! Detector de string: os bytes do campo são texto ASCII ou UTF-8 imprimível em todas as mensagens.
//!
//! O texto pode ter terminador (um ou mais zeros no fim) e pode ser precedido por um campo de tamanho de 1 ou 2 bytes
//! que diz o comprimento dele; as duas coisas entram na evidência. Largura de 1 ou 2 bytes fixos não é texto aqui:
//! dois bytes imprimíveis aparecem por acaso com frequência demais.

use camazotz_spec::{SemanticClass, StringEncoding};

use crate::detect::{Candidate, FieldSamples};

/// Menor comprimento (sem o terminador) que o texto mais longo precisa ter.
const MIN_TEXT_LEN: usize = 3;

/// Mínimo de amostras: um texto de uma mensagem só pode ser acaso.
const MIN_SAMPLES: usize = 2;

/// Bytes de texto para a confiança chegar à metade.
const HALF_CONFIDENCE_BYTES: f32 = 4.0;

/// Bytes de controle aceitos em texto: tabulação, quebra de linha e retorno de carro.
fn is_text_byte(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7e | b'\t' | b'\n' | b'\r')
}

/// O texto sem o terminador, se o resto dos bytes é todo zero.
fn strip_terminator(bytes: &[u8]) -> (&[u8], bool) {
    let end = bytes.iter().rposition(|byte| *byte != 0).map_or(0, |last| last + 1);
    (&bytes[..end], end < bytes.len())
}

pub(crate) fn detect(field: &FieldSamples<'_>) -> Option<Candidate> {
    if field.samples.len() < MIN_SAMPLES || (!field.variable && field.width < MIN_TEXT_LEN) {
        return None;
    }
    let mut longest = 0;
    let mut total = 0;
    let mut terminated = 0;
    let mut non_ascii = false;
    let mut prefixed = 0;
    for sample in &field.samples {
        let (text, was_terminated) = strip_terminator(sample.bytes);
        let ascii = text.iter().all(|byte| is_text_byte(*byte));
        if !ascii {
            // UTF-8 imprimível com bytes fora do ASCII: nenhum caractere de controle.
            let valid = std::str::from_utf8(text).is_ok_and(|decoded| {
                decoded
                    .chars()
                    .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
            });
            if !valid {
                return None;
            }
            non_ascii = true;
        }
        longest = longest.max(text.len());
        total += text.len();
        terminated += usize::from(was_terminated);
        prefixed += usize::from(
            sample
                .prefix
                .is_some_and(|prefix| prefix == sample.bytes.len() as u64 || prefix == text.len() as u64),
        );
    }
    if longest < MIN_TEXT_LEN {
        return None;
    }
    let count = field.samples.len();
    let mut evidence = vec![format!(
        "printable {} text in all {count} message(s), up to {longest} byte(s)",
        if non_ascii { "UTF-8" } else { "ASCII" }
    )];
    if terminated == count {
        evidence.push("terminated by zero bytes".to_string());
    }
    if prefixed == count {
        evidence.push("preceded by a field that holds its length".to_string());
    }
    Some(Candidate {
        semantics: SemanticClass::String {
            encoding: if non_ascii {
                StringEncoding::Utf8
            } else {
                StringEncoding::Ascii
            },
        },
        confidence: 1.0 - 0.5f32.powf(total as f32 / HALF_CONFIDENCE_BYTES),
        evidence,
        messages: field.evidence_messages(),
        rule: None,
        weak: false,
    })
}

#[cfg(test)]
mod tests {
    use camazotz_spec::Endianness;

    use super::*;
    use crate::detect::testing::{build, noise};

    fn texts(items: &[&str]) -> Vec<Vec<u8>> {
        items.iter().map(|item| item.as_bytes().to_vec()).collect()
    }

    #[test]
    fn given_printable_ascii_of_varying_length_when_detecting_then_the_field_is_an_ascii_string() {
        let bytes = texts(&["alpha/one", "beta", "gamma/two/three", "delta"]);
        let lens = vec![20; 4];
        let field = build(&bytes, &lens, &[0; 4], Endianness::Big);
        let found = detect(&field).expect("string");
        assert_eq!(
            found.semantics,
            SemanticClass::String {
                encoding: StringEncoding::Ascii
            }
        );
    }

    #[test]
    fn given_text_with_a_zero_terminator_when_detecting_then_the_terminator_is_noted() {
        let bytes = vec![b"abcd\0\0".to_vec(), b"efgh\0\0".to_vec(), b"ijkl\0\0".to_vec()];
        let field = build(&bytes, &[10; 3], &[0; 3], Endianness::Big);
        let found = detect(&field).expect("string");
        assert!(found.evidence.iter().any(|note| note.contains("terminated")));
    }

    #[test]
    fn given_text_with_non_ascii_letters_when_detecting_then_the_encoding_is_utf8() {
        let bytes = texts(&["água fria", "coração", "ação rápida"]);
        let field = build(&bytes, &[20; 3], &[0; 3], Endianness::Big);
        let found = detect(&field).expect("string");
        assert_eq!(
            found.semantics,
            SemanticClass::String {
                encoding: StringEncoding::Utf8
            }
        );
    }

    #[test]
    fn given_random_bytes_when_detecting_then_the_field_is_not_a_string() {
        let mut next = noise(13);
        let bytes: Vec<Vec<u8>> = (0..20).map(|_| (0..6).map(|_| next()).collect()).collect();
        let field = build(&bytes, &[12; 20], &[0; 20], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_a_two_byte_printable_field_when_detecting_then_the_field_is_not_a_string() {
        let bytes = vec![b"ab".to_vec(), b"cd".to_vec(), b"ef".to_vec()];
        let field = build(&bytes, &[8; 3], &[0; 3], Endianness::Big);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_a_single_message_when_detecting_then_the_field_is_not_a_string() {
        let bytes = texts(&["hello"]);
        let field = build(&bytes, &[9], &[0], Endianness::Big);
        assert!(detect(&field).is_none());
    }
}
