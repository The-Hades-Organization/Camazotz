//! Enquadramento por marcadores de início e de fim, para protocolos em que o tamanho não dá a posição do fim (campo
//! de tamanho em posição que muda com a largura do cabeçalho) ou nem existe.

use crate::plan::Frame;

/// Menor mensagem que ainda indica texto delimitado: binário curto (opcode e um valor) tem início e fim iguais por
/// acaso com frequência.
const MIN_TEXT_SAMPLE: usize = 6;

/// Fração mínima, em quartos, de bytes de texto (ASCII imprimível ou NUL) no corpo da mensagem.
const TEXT_QUARTERS: usize = 3;

fn is_mostly_text(bytes: &[u8]) -> bool {
    let text = bytes.iter().filter(|byte| matches!(byte, 0x00 | 0x20..=0x7e)).count();
    text * 4 >= bytes.len() * TEXT_QUARTERS
}

/// Par de bytes que abre e fecha cada mensagem do tipo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Delimiters {
    pub(crate) start: u8,
    pub(crate) end: u8,
}

impl Delimiters {
    /// Os marcadores comuns a todas as amostras, quando nenhum deles aparece no meio de uma mensagem: só então o
    /// primeiro `end` encerra a mensagem sem risco de cortá-la.
    pub(crate) fn derive(samples: &[&[u8]]) -> Option<Self> {
        let first = samples.first()?;
        let candidate = Self {
            start: *first.first()?,
            end: *first.last()?,
        };
        let fits = |sample: &&[u8]| match sample {
            [start, interior @ .., end] if sample.len() >= MIN_TEXT_SAMPLE && is_mostly_text(interior) => {
                *start == candidate.start
                    && *end == candidate.end
                    && !interior.contains(&candidate.start)
                    && !interior.contains(&candidate.end)
            }
            _ => false,
        };
        (candidate.start != candidate.end && samples.iter().all(fits)).then_some(candidate)
    }

    /// Os dois marcadores são bytes de controle ASCII, o que separa texto delimitado de um binário que por acaso
    /// começa e termina igual em todas as amostras.
    pub(crate) fn is_control_pair(&self) -> bool {
        self.start < 0x20 && self.end < 0x20
    }

    /// Fim da mensagem no início de `buffer`. Um novo marcador de início antes do fim mostra que o fim se perdeu: a
    /// mensagem truncada termina ali, e o resto continua sendo a seguinte.
    pub(crate) fn frame(&self, buffer: &[u8]) -> Frame {
        if buffer.first() != Some(&self.start) {
            return Frame::Unrecognized;
        }
        match buffer[1..]
            .iter()
            .position(|byte| *byte == self.end || *byte == self.start)
        {
            None => Frame::Incomplete,
            Some(at) if buffer[1 + at] == self.end => Frame::Complete(at + 2),
            Some(at) => Frame::Complete(at + 1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: &[u8] = b"\x01abc\x00def\x04";

    #[test]
    fn derives_the_markers_shared_by_every_sample() {
        let other: &[u8] = b"\x01zz\x00zz\x04";
        assert_eq!(
            Delimiters::derive(&[FRAME, other]),
            Some(Delimiters { start: 1, end: 4 })
        );
    }

    #[test]
    fn a_marker_inside_a_sample_gives_no_delimiters() {
        assert_eq!(Delimiters::derive(&[b"\x01a\x04b\x04"]), None);
        assert_eq!(Delimiters::derive(&[b"\x01a\x01b\x04"]), None);
    }

    #[test]
    fn samples_with_different_markers_give_no_delimiters() {
        assert_eq!(Delimiters::derive(&[FRAME, b"\x02a\x04"]), None);
        assert_eq!(Delimiters::derive(&[]), None);
        assert_eq!(Delimiters::derive(&[b"\x01"]), None);
    }

    #[test]
    fn short_binary_samples_give_no_delimiters() {
        assert_eq!(Delimiters::derive(&[b"\x03\x00\x05", b"\x03\x01\x05"]), None);
        assert_eq!(Delimiters::derive(&[b"\x01\xff\xfe\xfd\xfc\x04"]), None);
    }

    #[test]
    fn frames_up_to_the_first_end_marker() {
        let both = [FRAME, FRAME].concat();
        let delimiters = Delimiters { start: 1, end: 4 };
        assert_eq!(delimiters.frame(&both), Frame::Complete(FRAME.len()));
        assert_eq!(delimiters.frame(&FRAME[..FRAME.len() - 1]), Frame::Incomplete);
    }

    #[test]
    fn a_new_start_before_the_end_closes_the_truncated_message() {
        let delimiters = Delimiters { start: 1, end: 4 };
        assert_eq!(delimiters.frame(b"\x01ab\x01cd\x04"), Frame::Complete(3));
    }

    #[test]
    fn only_control_bytes_count_as_a_marker_pair() {
        assert!(Delimiters { start: 1, end: 4 }.is_control_pair());
        assert!(!Delimiters { start: b'{', end: b'}' }.is_control_pair());
    }

    #[test]
    fn bytes_before_the_start_marker_are_not_a_frame() {
        let delimiters = Delimiters { start: 1, end: 4 };
        assert_eq!(delimiters.frame(b"zz\x01a\x04"), Frame::Unrecognized);
    }
}
