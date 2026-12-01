//! Detector de mensagens em texto com bloco de cabeçalhos: uma linha inicial, linhas `Nome: valor` terminadas por CRLF,
//! uma linha vazia e um corpo. O tamanho do corpo vem de um cabeçalho de valor decimal; sem esse cabeçalho o corpo é
//! vazio. O nome do cabeçalho de tamanho sai dos dados, nunca do código.

use std::collections::{BTreeMap, BTreeSet};

use camazotz_spec::{Spec, SpecError, StreamFraming, StreamFramings};

use crate::framing::{
    Decision, Framing, HeaderBlock, MAX_MESSAGE_BYTES, MAX_REMAINDER_SHARE, MIN_MESSAGES, Split, confidence_from_count,
    is_printable,
};

/// Fim do bloco de cabeçalhos: a linha vazia depois do último cabeçalho.
const HEAD_END: &[u8] = b"\r\n\r\n";
const LINE_END: &[u8] = b"\r\n";

/// Tamanho máximo do bloco de cabeçalhos; um bloco maior que isso não é cabeçalho, é texto corrido.
const MAX_HEAD_BYTES: usize = 8 * 1024;

/// Quantos nomes de cabeçalho numérico se testam como cabeçalho de tamanho.
const MAX_CANDIDATES: usize = 32;

/// Maior número de dígitos de um tamanho: nove cabem em `usize` e passam de `MAX_MESSAGE_BYTES`.
const MAX_LENGTH_DIGITS: usize = 9;

/// Mensagens com corpo que o cabeçalho de tamanho precisa explicar para valer como evidência.
const MIN_BODIES: usize = 2;

/// Quadros intercalados necessários para um byte valer como marcador deles.
const MIN_FRAMES: usize = 2;

/// Cabeçalho de um quadro intercalado: marcador, canal (1 byte) e tamanho do conteúdo (16 bits, ordem de rede).
const FRAME_HEAD_BYTES: usize = 4;

/// O que a leitura do início de uma mensagem encontrou.
enum Head {
    /// Faltam bytes para fechar o bloco de cabeçalhos.
    Incomplete,
    /// O que está ali não é um bloco de cabeçalhos válido, ou o tamanho declarado é impossível.
    Invalid,
    /// Bloco fechado: `total` é o tamanho da mensagem inteira, corpo incluído.
    Complete { total: usize },
}

/// Nome e valor de uma linha de cabeçalho; `None` se a linha não tem a forma `Nome: valor`.
fn header_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|byte| *byte == b':')?;
    let (name, rest) = line.split_at(colon);
    let valid_name = !name.is_empty()
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    valid_name.then(|| (name, rest[1..].trim_ascii()))
}

/// Valor decimal sem sinal e sem espaços de um cabeçalho de tamanho.
fn decimal(value: &[u8]) -> Option<usize> {
    if value.is_empty() || value.len() > MAX_LENGTH_DIGITS || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(
        value
            .iter()
            .fold(0usize, |total, digit| total * 10 + usize::from(digit - b'0')),
    )
}

/// As linhas do bloco, separadas por CRLF; `None` se sobra um CR ou um LF solto.
fn crlf_lines(block: &[u8]) -> Option<Vec<&[u8]>> {
    let mut lines = Vec::new();
    let mut from = 0;
    while let Some(at) = block[from..]
        .windows(LINE_END.len())
        .position(|bytes| bytes == LINE_END)
    {
        lines.push(&block[from..from + at]);
        from += at + LINE_END.len();
    }
    lines.push(&block[from..]);
    lines
        .iter()
        .all(|line| !line.contains(&b'\r') && !line.contains(&b'\n'))
        .then_some(lines)
}

/// Lê o bloco de cabeçalhos da mensagem que começa em `start`.
///
/// Só aceita texto legível, com cada linha depois da primeira no formato `Nome: valor`: é o que impede um tamanho
/// errado de passar, porque a mensagem seguinte começaria no meio do corpo e não teria esse formato.
fn read_head(data: &[u8], start: usize, length_header: Option<&[u8]>) -> Head {
    let window = &data[start..data.len().min(start + MAX_HEAD_BYTES + HEAD_END.len())];
    let Some(at) = window.windows(HEAD_END.len()).position(|bytes| bytes == HEAD_END) else {
        return if data.len() - start > MAX_HEAD_BYTES {
            Head::Invalid
        } else if window.iter().all(|byte| is_printable(*byte)) {
            Head::Incomplete
        } else {
            Head::Invalid
        };
    };
    let block = &window[..at];
    if !block.iter().all(|byte| is_printable(*byte)) {
        return Head::Invalid;
    }
    let Some(lines) = crlf_lines(block) else {
        return Head::Invalid;
    };
    let mut declared = None;
    for (index, line) in lines.into_iter().enumerate() {
        if index == 0 {
            // Linha inicial vazia ou começada por espaço não abre mensagem: é o resto de um corpo mal medido.
            if line.is_empty() || matches!(line[0], b' ' | b'\t') {
                return Head::Invalid;
            }
            continue;
        }
        let Some((name, value)) = header_line(line) else {
            return Head::Invalid;
        };
        if length_header.is_some_and(|wanted| name.eq_ignore_ascii_case(wanted)) {
            match decimal(value) {
                Some(length) => declared = Some(length),
                None => return Head::Invalid,
            }
        }
    }
    let total = at + HEAD_END.len() + declared.unwrap_or(0);
    if total > MAX_MESSAGE_BYTES {
        return Head::Invalid;
    }
    Head::Complete { total }
}

/// Lê o quadro intercalado no início de `data`.
fn read_frame(data: &[u8]) -> Head {
    let Some(&[_, _, high, low]) = data.first_chunk::<FRAME_HEAD_BYTES>() else {
        return Head::Incomplete;
    };
    Head::Complete {
        total: FRAME_HEAD_BYTES + usize::from(u16::from_be_bytes([high, low])),
    }
}

/// Aplica o bloco de cabeçalhos ao fluxo, a partir do byte 0.
pub(crate) fn split(data: &[u8], header: &HeaderBlock) -> Split {
    let length_header = header.length_header.as_deref();
    let mut messages = Vec::new();
    let mut position = 0;
    while position < data.len() {
        let head = if header.interleaved == Some(data[position]) {
            read_frame(&data[position..])
        } else {
            read_head(data, position, length_header)
        };
        match head {
            Head::Incomplete => break,
            Head::Invalid => return Split::finish(messages, position, data.len(), true),
            Head::Complete { total } if position + total > data.len() => break,
            Head::Complete { total } => {
                messages.push(position..position + total);
                position += total;
            }
        }
    }
    Split::finish(messages, position, data.len(), false)
}

/// Nomes de cabeçalho cujo valor é sempre decimal, do mais frequente ao menos: candidatos a cabeçalho de tamanho.
fn candidates(streams: &[&[u8]]) -> Vec<Vec<u8>> {
    // `None` marca um nome que já apareceu com valor não decimal.
    let mut seen: BTreeMap<Vec<u8>, Option<usize>> = BTreeMap::new();
    for stream in streams {
        for line in stream.split(|byte| *byte == b'\n') {
            let line = line
                .strip_suffix(LINE_END)
                .or_else(|| line.strip_suffix(b"\r"))
                .unwrap_or(line);
            let Some((name, value)) = header_line(line) else {
                continue;
            };
            let entry = seen.entry(name.to_vec()).or_insert(Some(0));
            *entry = match (*entry, decimal(value)) {
                (Some(count), Some(_)) => Some(count + 1),
                _ => None,
            };
        }
    }
    let mut numeric: Vec<(Vec<u8>, usize)> = seen
        .into_iter()
        .filter_map(|(name, count)| count.map(|count| (name, count)))
        .collect();
    numeric.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    numeric.into_iter().take(MAX_CANDIDATES).map(|(name, _)| name).collect()
}

/// Resultado de aplicar um cabeçalho de tamanho candidato aos fluxos.
struct Fit {
    header: HeaderBlock,
    messages: usize,
    /// Mensagens que são quadros intercalados, contadas também em `messages`.
    frames: usize,
    /// Blocos sem nenhuma linha de cabeçalho.
    bare_heads: usize,
    with_body: usize,
    remainder_bytes: usize,
    partial_streams: usize,
    /// Primeiras palavras distintas das linhas iniciais: cortes errados dão uma palavra nova a cada mensagem.
    start_words: BTreeSet<Vec<u8>>,
}

fn fit(streams: &[&[u8]], header: HeaderBlock) -> Option<Fit> {
    let mut fit = Fit {
        header,
        messages: 0,
        frames: 0,
        bare_heads: 0,
        with_body: 0,
        remainder_bytes: 0,
        partial_streams: 0,
        start_words: BTreeSet::new(),
    };
    for stream in streams {
        let parts = split(stream, &fit.header);
        if parts.violated {
            return None;
        }
        if !parts.remainder.is_empty() {
            fit.partial_streams += 1;
            fit.remainder_bytes += parts.remainder.len();
        }
        for range in &parts.messages {
            if fit.header.interleaved == Some(stream[range.start]) {
                fit.frames += 1;
                continue;
            }
            let head = stream[range.clone()]
                .windows(HEAD_END.len())
                .position(|bytes| bytes == HEAD_END)
                .map_or(range.len(), |at| at + HEAD_END.len());
            if range.len() > head {
                fit.with_body += 1;
            }
            let block = &stream[range.start..range.start + head.saturating_sub(HEAD_END.len())];
            if !block.windows(LINE_END.len()).any(|bytes| bytes == LINE_END) {
                fit.bare_heads += 1;
            }
            let word = stream[range.clone()]
                .split(|byte| matches!(byte, b' ' | b'\r'))
                .next()
                .unwrap_or_default();
            fit.start_words.insert(word.to_vec());
        }
        fit.messages += parts.messages.len();
    }
    Some(fit)
}

/// Bytes que podem abrir um quadro intercalado: o que está onde a leitura só de blocos deixa de valer. Letras, dígitos
/// e espaço abrem linha inicial ou corpo mal medido, não quadro.
fn markers(streams: &[&[u8]], length_header: Option<&[u8]>) -> BTreeSet<u8> {
    let header = HeaderBlock {
        length_header: length_header.map(<[u8]>::to_vec),
        interleaved: None,
    };
    streams
        .iter()
        .filter_map(|stream| {
            let parts = split(stream, &header);
            stream.get(parts.remainder.start).copied()
        })
        .filter(|byte| !byte.is_ascii_alphanumeric() && !byte.is_ascii_whitespace() && *byte != 0)
        .collect()
}

/// As leituras de um cabeçalho de tamanho (ou nenhum) que explicam os fluxos, com e sem quadros intercalados.
fn readings(streams: &[&[u8]], length_header: Option<Vec<u8>>, total: usize) -> Vec<Fit> {
    let interleaved = markers(streams, length_header.as_deref()).into_iter().map(Some);
    std::iter::once(None)
        .chain(interleaved)
        .filter_map(|interleaved| {
            fit(
                streams,
                HeaderBlock {
                    length_header: length_header.clone(),
                    interleaved,
                },
            )
        })
        .filter(|fit| {
            let heads = fit.messages - fit.frames;
            let sized = match fit.header.length_header {
                // Cortes errados dão uma primeira palavra nova a cada mensagem.
                Some(_) => fit.with_body >= MIN_BODIES && fit.start_words.len() * 2 <= heads,
                // Sem tamanho não há corte a errar, mas linhas soltas separadas por linha vazia não são mensagens.
                None => fit.bare_heads == 0,
            };
            sized
                && heads >= MIN_MESSAGES
                && (fit.header.interleaved.is_none() || fit.frames >= MIN_FRAMES)
                && fit.remainder_bytes as f32 <= MAX_REMAINDER_SHARE * total as f32
        })
        .collect()
}

/// Propõe um bloco de cabeçalhos, ou `None` sem evidência suficiente.
pub(crate) fn detect(streams: &[&[u8]]) -> Option<Decision> {
    let total: usize = streams.iter().map(|stream| stream.len()).sum();
    let mut valid: Vec<Fit> = candidates(streams)
        .into_iter()
        .flat_map(|name| readings(streams, Some(name), total))
        .collect();
    if valid.is_empty() {
        valid = readings(streams, None, total);
    }
    // Fecha melhor quem deixa menos bytes soltos; depois quem explica mais corpos.
    valid.sort_by(|a, b| {
        a.remainder_bytes
            .cmp(&b.remainder_bytes)
            .then_with(|| b.with_body.cmp(&a.with_body))
            .then_with(|| a.header.length_header.cmp(&b.header.length_header))
    });
    let fit = valid.first()?;
    let name = fit
        .header
        .length_header
        .as_deref()
        .map(|name| String::from_utf8_lossy(name).into_owned());
    let mut confidence = confidence_from_count(fit.messages);
    let mut evidence =
        vec!["header block: a start line, `Name: value` lines ended by CRLF and an empty line".to_string()];
    evidence.push(match &name {
        Some(name) => format!(
            "body size read from the `{name}` header: {} message(s) with a body whose declared size reaches the next \
             header block exactly, {} without the header (empty body)",
            fit.with_body,
            fit.messages - fit.frames - fit.with_body
        ),
        None => "no message has a body: every block ends at its empty line".to_string(),
    });
    if let Some(marker) = fit.header.interleaved {
        evidence.push(format!(
            "{} binary frame(s) interleaved between blocks: marker 0x{marker:02x}, 1-byte channel, 16-bit size",
            fit.frames
        ));
    }
    evidence.push(format!(
        "{} messages parsed with no violation across {} flow(s)",
        fit.messages,
        streams.len()
    ));
    if fit.partial_streams > 0 {
        confidence *= 0.9;
        evidence.push(format!(
            "{} flow(s) end inside a message (capture cut)",
            fit.partial_streams
        ));
    }
    let equivalents = valid[1..]
        .iter()
        .filter(|other| other.messages == fit.messages && other.with_body == fit.with_body)
        .count();
    if let Some(name) = name.filter(|_| equivalents > 0) {
        evidence.push(format!(
            "{equivalents} other numeric header(s) give the same boundaries; `{name}` was kept"
        ));
    }
    Some(Decision {
        framing: Framing::HeaderBlock(fit.header.clone()),
        confidence,
        evidence,
    })
}

/// Declara na especificação o enquadramento (bloco de cabeçalhos ou byte de status) de cada sentido em que a inferência
/// o escolheu.
/// Spec sem nenhum sentido assim sai igual.
pub fn with_framing(
    mut spec: Spec,
    to_device: Option<&Framing>,
    from_device: Option<&Framing>,
) -> Result<Spec, SpecError> {
    let framings = StreamFramings {
        to_device: to_device.and_then(declared),
        from_device: from_device.and_then(declared),
    };
    if framings.is_empty() {
        return Ok(spec);
    }
    spec.framing = Some(framings);
    spec.validate()?;
    Ok(spec)
}

fn declared(framing: &Framing) -> Option<StreamFraming> {
    match framing {
        Framing::HeaderBlock(block) => {
            let length_header = block
                .length_header
                .as_ref()
                .map(|name| String::from_utf8_lossy(name).into_owned());
            Some(match block.interleaved {
                Some(marker) => StreamFraming::InterleavedHeaderBlock { length_header, marker },
                None => StreamFraming::HeaderBlock { length_header },
            })
        }
        Framing::StatusByte(status) => Some(StreamFraming::StatusByte(status.clone())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(start: &str, size_header: Option<&str>, body: &str) -> Vec<u8> {
        let mut text = format!("{start}\r\nSeq: 7\r\n");
        if let Some(name) = size_header {
            text.push_str(&format!("{name}: {}\r\n", body.len()));
        }
        text.push_str("\r\n");
        text.push_str(body);
        text.into_bytes()
    }

    fn stream() -> Vec<u8> {
        let mut data = Vec::new();
        for round in 0..6 {
            data.extend(message(&format!("GET /a{round} X/1"), None, ""));
            data.extend(message("PUT /b X/1", Some("Body-Size"), &"x".repeat(5 + round * 3)));
            data.extend(message("X/1 200 OK", Some("Body-Size"), "{\"k\":1}\n\nmore"));
        }
        data
    }

    fn header(name: &str) -> HeaderBlock {
        HeaderBlock {
            length_header: Some(name.as_bytes().to_vec()),
            interleaved: None,
        }
    }

    #[test]
    fn given_a_stream_when_splitting_then_each_message_ends_where_its_body_does() {
        let data = stream();
        let parts = split(&data, &header("Body-Size"));
        assert!(!parts.violated);
        assert_eq!(parts.messages.len(), 18);
        assert!(parts.remainder.is_empty());
        assert!(data[parts.messages[2].clone()].ends_with(b"more"));
    }

    #[test]
    fn given_a_body_with_a_blank_line_when_splitting_then_the_declared_size_wins() {
        let data = stream();
        let parts = split(&data, &header("Body-Size"));
        assert_eq!(parts.messages.last().map(|range| range.end), Some(data.len()));
    }

    #[test]
    fn given_the_wrong_header_name_when_splitting_then_the_stream_is_violated() {
        let parts = split(&stream(), &header("Seq"));
        assert!(parts.violated);
    }

    #[test]
    fn given_a_body_cut_by_the_capture_when_splitting_then_it_stays_in_the_remainder() {
        let data = stream();
        let cut = &data[..data.len() - 4];
        let parts = split(cut, &header("Body-Size"));
        assert!(!parts.violated);
        assert_eq!(parts.messages.len(), 17);
        assert_eq!(parts.remainder.end, cut.len());
    }

    #[test]
    fn given_a_lowercase_header_when_splitting_then_the_name_matches_ignoring_case() {
        let data = b"GET / X/1\r\nbody-size: 3\r\n\r\nabcGET / X/1\r\n\r\n";
        let parts = split(data, &header("Body-Size"));
        assert_eq!(parts.messages, vec![0..data.len() - 13, data.len() - 13..data.len()]);
    }

    #[test]
    fn given_a_non_decimal_length_when_splitting_then_the_stream_is_violated() {
        let data = b"GET / X/1\r\nBody-Size: 3x\r\n\r\nabc";
        assert!(split(data, &header("Body-Size")).violated);
    }

    #[test]
    fn given_an_empty_stream_when_splitting_then_there_is_nothing() {
        let parts = split(b"", &header("Body-Size"));
        assert!(parts.messages.is_empty() && !parts.violated);
    }

    #[test]
    fn given_two_flows_when_detecting_then_the_length_header_comes_from_the_data() {
        let first = stream();
        let second = stream();
        let decision = detect(&[&first, &second]).expect("a header block is detected");
        assert_eq!(decision.framing, Framing::HeaderBlock(header("Body-Size")));
        assert!(decision.confidence >= 0.9, "{}", decision.confidence);
    }

    #[test]
    fn given_another_header_name_when_detecting_then_that_name_is_found() {
        let renamed = String::from_utf8(stream())
            .unwrap()
            .replace("Body-Size", "Payload-Bytes");
        let decision = detect(&[renamed.as_bytes()]).expect("a header block is detected");
        assert_eq!(decision.framing, Framing::HeaderBlock(header("Payload-Bytes")));
    }

    #[test]
    fn given_headers_without_any_body_when_detecting_then_blocks_end_at_the_empty_line() {
        let mut data = Vec::new();
        for round in 0..8 {
            data.extend(message(&format!("GET /a{round} X/1"), None, ""));
        }
        let decision = detect(&[&data]).expect("a bodiless header block is detected");
        let bodiless = HeaderBlock {
            length_header: None,
            interleaved: None,
        };
        assert_eq!(decision.framing, Framing::HeaderBlock(bodiless));
    }

    #[test]
    fn given_lines_separated_by_empty_lines_when_detecting_then_nothing_is_proposed() {
        let data = "one line of text\r\n\r\n".repeat(10);
        assert!(detect(&[data.as_bytes()]).is_none());
    }

    fn interleaved_stream() -> Vec<u8> {
        let mut data = Vec::new();
        for round in 0..6u8 {
            data.extend(message(
                "X/1 200 OK",
                Some("Body-Size"),
                &"b".repeat(3 + usize::from(round)),
            ));
            data.extend([b'$', round % 2, 0, 5, 0, 0xff, 13, 10, round]);
        }
        data
    }

    #[test]
    fn given_binary_frames_between_blocks_when_detecting_then_the_marker_comes_from_the_data() {
        let data = interleaved_stream();
        let decision = detect(&[&data]).expect("a header block with frames is detected");
        let expected = HeaderBlock {
            interleaved: Some(b'$'),
            ..header("Body-Size")
        };
        assert_eq!(decision.framing, Framing::HeaderBlock(expected.clone()));
        let parts = split(&data, &expected);
        assert_eq!(parts.messages.len(), 12);
        assert!(parts.remainder.is_empty() && !parts.violated);
    }

    #[test]
    fn given_a_frame_cut_by_the_capture_when_splitting_then_it_stays_in_the_remainder() {
        let data = interleaved_stream();
        let framing = HeaderBlock {
            interleaved: Some(b'$'),
            ..header("Body-Size")
        };
        for cut in [2, 7] {
            let parts = split(&data[..data.len() - cut], &framing);
            assert!(!parts.violated);
            assert_eq!(parts.messages.len(), 11);
        }
    }

    #[test]
    fn given_binary_data_when_detecting_then_nothing_is_proposed() {
        let data: Vec<u8> = (0..4000u32).map(|n| (n * 7 % 251) as u8).collect();
        assert!(detect(&[&data]).is_none());
    }

    #[test]
    fn given_lines_without_blank_line_when_detecting_then_nothing_is_proposed() {
        let data = "READ /a\r\nSize: 3\r\n".repeat(10);
        assert!(detect(&[data.as_bytes()]).is_none());
    }
}
