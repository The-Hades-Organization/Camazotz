//! Enquadramento por marcadores de início e de fim, para protocolos em que o tamanho não dá a posição do fim (campo
//! de tamanho em posição que muda com a largura do cabeçalho) ou nem existe.

use crate::plan::Frame;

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
            [start, interior @ .., end] => {
                *start == candidate.start
                    && *end == candidate.end
                    && !interior.contains(&candidate.start)
                    && !interior.contains(&candidate.end)
            }
            _ => false,
        };
        (candidate.start != candidate.end && samples.iter().all(fits)).then_some(candidate)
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
        let other: &[u8] = b"\x01z\x04";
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
    fn bytes_before_the_start_marker_are_not_a_frame() {
        let delimiters = Delimiters { start: 1, end: 4 };
        assert_eq!(delimiters.frame(b"zz\x01a\x04"), Frame::Unrecognized);
    }
}
