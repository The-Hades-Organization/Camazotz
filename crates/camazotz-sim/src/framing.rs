//! Enquadramento por marcadores de início e de fim, para protocolos em que o tamanho não dá a posição do fim (campo
//! de tamanho em posição que muda com a largura do cabeçalho) ou nem existe.

use camazotz_spec::{ChunkedBody, FIRST_STATUS_BYTE, StatusFraming, chunked_body, is_chunked_value};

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

/// Maior bloco de cabeçalhos aceito antes de dar a mensagem por inválida.
const MAX_HEAD_BYTES: usize = 8 * 1024;
const HEAD_END: &[u8] = b"\r\n\r\n";
/// Maior mensagem aceita (cabeçalhos mais corpo): o mesmo teto da inferência, para um tamanho declarado absurdo não
/// prender a conexão esperando bytes que não vêm.
const MAX_MESSAGE_BYTES: usize = 1 << 20;
/// Dígitos de um tamanho declarado, como na inferência.
const MAX_LENGTH_DIGITS: usize = 9;

/// Fim da mensagem no início de `buffer` para texto com bloco de cabeçalhos: linha inicial, cabeçalhos terminados por
/// CRLF, linha vazia e corpo. O corpo vem em pedaços se o cabeçalho `transfer_header` termina em `chunked`; senão tem o
/// tamanho decimal do cabeçalho `length_header`; sem nenhum dos dois na mensagem é vazio. Os nomes são comparados sem
/// diferenciar maiúsculas.
pub(crate) fn header_block_frame(buffer: &[u8], length_header: Option<&str>, transfer_header: Option<&str>) -> Frame {
    // Byte alto não abre linha inicial: sem isso um fluxo binário esperaria por uma linha vazia que não vem.
    if buffer.first().is_some_and(|byte| *byte >= FIRST_STATUS_BYTE) {
        return Frame::Unrecognized;
    }
    let window = &buffer[..buffer.len().min(MAX_HEAD_BYTES + HEAD_END.len())];
    let Some(end) = window.windows(HEAD_END.len()).position(|bytes| bytes == HEAD_END) else {
        return if buffer.len() > MAX_HEAD_BYTES {
            Frame::Unrecognized
        } else {
            Frame::Incomplete
        };
    };
    let head = &buffer[..end];
    let declared = match length_header {
        Some(name) => match declared_length(head, name) {
            Ok(length) => length.unwrap_or(0),
            Err(()) => return Frame::Unrecognized,
        },
        None => 0,
    };
    let head_bytes = end + HEAD_END.len();
    let body = if transfer_header.is_some_and(|name| header_values(head, name).any(is_chunked_value)) {
        match chunked_body(&buffer[head_bytes..], MAX_MESSAGE_BYTES - head_bytes) {
            ChunkedBody::Incomplete => return Frame::Incomplete,
            ChunkedBody::Invalid => return Frame::Unrecognized,
            ChunkedBody::Complete(length) => length,
        }
    } else {
        declared
    };
    let total = head_bytes + body;
    if total > MAX_MESSAGE_BYTES {
        return Frame::Unrecognized;
    }
    if buffer.len() >= total {
        Frame::Complete(total)
    } else {
        Frame::Incomplete
    }
}

/// Fim da mensagem no início de `buffer` no enquadramento por byte de status.
///
/// O bloco vai até o status de fim; os demais status levam o número de bytes de dados da regra ou, sem regra, os dados
/// que já chegaram. Um status novo antes do fim encerra ali a mensagem truncada.
pub(crate) fn status_byte_frame(buffer: &[u8], framing: &StatusFraming) -> Frame {
    let Some(&status) = buffer.first() else {
        return Frame::Incomplete;
    };
    if status < FIRST_STATUS_BYTE {
        return Frame::Unrecognized;
    }
    let next = buffer[1..]
        .iter()
        .position(|byte| *byte >= FIRST_STATUS_BYTE)
        .map(|at| at + 1);
    if let Some(block) = framing.block.filter(|block| block.start == status) {
        return match next {
            Some(at) if buffer[at] == block.end => Frame::Complete(at + 1),
            Some(at) => Frame::Complete(at),
            None if buffer.len() > MAX_MESSAGE_BYTES => Frame::Unrecognized,
            None => Frame::Incomplete,
        };
    }
    let available = next.unwrap_or(buffer.len());
    match framing.data_bytes_of(status) {
        Some(count) if available > count => Frame::Complete(count + 1),
        Some(_) if next.is_none() => Frame::Incomplete,
        _ => Frame::Complete(available),
    }
}

/// Os valores de cada linha do cabeçalho `name` no bloco, sem espaços nas pontas.
fn header_values<'a>(head: &'a [u8], name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    head.split(|byte| *byte == b'\n').skip(1).filter_map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|byte| *byte == b':')?;
        line[..colon]
            .eq_ignore_ascii_case(name.as_bytes())
            .then(|| line[colon + 1..].trim_ascii())
    })
}

/// O valor decimal do cabeçalho `name` no bloco (a última ocorrência, como na inferência); `Ok(None)` se ele não
/// aparece, `Err` se o valor não é só dígitos decimais.
fn declared_length(head: &[u8], name: &str) -> Result<Option<usize>, ()> {
    let mut declared = None;
    for value in header_values(head, name) {
        if value.is_empty() || value.len() > MAX_LENGTH_DIGITS || !value.iter().all(u8::is_ascii_digit) {
            return Err(());
        }
        let length = value
            .iter()
            .fold(0usize, |total, digit| total * 10 + usize::from(digit - b'0'));
        declared = Some(length);
    }
    Ok(declared)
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

    fn status_rules() -> StatusFraming {
        StatusFraming {
            block: Some(camazotz_spec::StatusBlock { start: 0xF0, end: 0xF7 }),
            data_bytes: vec![camazotz_spec::StatusDataBytes {
                from: 0x90,
                to: 0x9F,
                count: 2,
            }],
        }
    }

    #[test]
    fn a_status_with_a_rule_waits_for_its_data_bytes() {
        let rules = status_rules();
        assert_eq!(status_byte_frame(&[0x91, 1], &rules), Frame::Incomplete);
        assert_eq!(status_byte_frame(&[0x91, 1, 2, 0x92], &rules), Frame::Complete(3));
        assert_eq!(status_byte_frame(&[0x91, 1, 0x92, 3, 4], &rules), Frame::Complete(2));
    }

    #[test]
    fn a_block_ends_at_its_end_status() {
        let rules = status_rules();
        assert_eq!(status_byte_frame(&[0xF0, 1, 2, 3], &rules), Frame::Incomplete);
        assert_eq!(status_byte_frame(&[0xF0, 1, 2, 0xF7, 0x90], &rules), Frame::Complete(4));
        assert_eq!(status_byte_frame(&[0xF0, 1, 0x90, 2, 3], &rules), Frame::Complete(2));
    }

    #[test]
    fn a_status_without_a_rule_takes_what_arrived() {
        let rules = status_rules();
        assert_eq!(status_byte_frame(&[0xB0, 1, 2, 3], &rules), Frame::Complete(4));
        assert_eq!(status_byte_frame(&[0xB0, 1, 0x90], &rules), Frame::Complete(2));
    }

    #[test]
    fn a_data_byte_does_not_open_a_status_message() {
        assert_eq!(status_byte_frame(&[0x10, 1], &status_rules()), Frame::Unrecognized);
        assert_eq!(status_byte_frame(&[], &status_rules()), Frame::Incomplete);
    }

    #[test]
    fn a_status_byte_is_not_the_start_of_a_header_block() {
        assert_eq!(header_block_frame(&[0x90, 1, 2], None, None), Frame::Unrecognized);
    }

    const HEADERS: &[u8] = b"READ /a HTX/1.0\r\nSeq: 1\r\nBody-Length: 4\r\n\r\nabcd";

    #[test]
    fn a_header_block_frames_the_declared_body() {
        let both = [HEADERS, HEADERS].concat();
        assert_eq!(
            header_block_frame(&both, Some("body-length"), None),
            Frame::Complete(HEADERS.len())
        );
    }

    #[test]
    fn a_short_body_is_incomplete() {
        assert_eq!(
            header_block_frame(&HEADERS[..HEADERS.len() - 1], Some("Body-Length"), None),
            Frame::Incomplete
        );
        assert_eq!(
            header_block_frame(b"READ /a HTX/1.0\r\nSeq: 1\r\n", Some("Body-Length"), None),
            Frame::Incomplete
        );
    }

    #[test]
    fn a_message_without_the_length_header_has_no_body() {
        let bare = b"PING /p HTX/1.0\r\nSeq: 2\r\n\r\nREAD";
        assert_eq!(
            header_block_frame(bare, Some("Body-Length"), None),
            Frame::Complete(bare.len() - 4)
        );
        assert_eq!(header_block_frame(bare, None, None), Frame::Complete(bare.len() - 4));
    }

    #[test]
    fn a_length_that_is_not_a_number_is_not_a_frame() {
        let broken = b"READ /a HTX/1.0\r\nBody-Length: x\r\n\r\n";
        assert_eq!(
            header_block_frame(broken, Some("Body-Length"), None),
            Frame::Unrecognized
        );
    }

    #[test]
    fn a_huge_declared_size_is_not_waited_for() {
        let request = b"PUT /x X/1\r\nBody-Length: 999999999\r\n\r\nab";
        assert_eq!(
            header_block_frame(request, Some("Body-Length"), None),
            Frame::Unrecognized
        );
    }

    #[test]
    fn a_signed_or_long_size_is_not_a_length() {
        for value in ["+5", "-1", "0000000000005", "5x"] {
            let request = format!("PUT /x X/1\r\nBody-Length: {value}\r\n\r\nabcde");
            assert_eq!(
                header_block_frame(request.as_bytes(), Some("Body-Length"), None),
                Frame::Unrecognized,
                "{value}"
            );
        }
    }

    #[test]
    fn the_last_repeated_length_header_wins() {
        let request = b"PUT /x X/1\r\nBody-Length: 9\r\nBody-Length: 2\r\n\r\nab";
        assert_eq!(
            header_block_frame(request, Some("Body-Length"), None),
            Frame::Complete(request.len())
        );
    }

    const CHUNKED: &[u8] = b"X/1 200 OK\r\nBody-Coding: chunked\r\n\r\n3\r\nabc\r\n0\r\nCheck: 1\r\n\r\n";

    #[test]
    fn a_chunked_body_is_framed_up_to_the_last_empty_line() {
        let both = [CHUNKED, CHUNKED].concat();
        assert_eq!(
            header_block_frame(&both, Some("Body-Length"), Some("body-coding")),
            Frame::Complete(CHUNKED.len())
        );
        assert_eq!(
            header_block_frame(&CHUNKED[..CHUNKED.len() - 2], None, Some("Body-Coding")),
            Frame::Incomplete
        );
    }

    #[test]
    fn a_broken_chunk_is_not_a_frame() {
        let broken = b"X/1 200 OK\r\nBody-Coding: chunked\r\n\r\nzz\r\n";
        assert_eq!(
            header_block_frame(broken, None, Some("Body-Coding")),
            Frame::Unrecognized
        );
    }
}
