//! Enquadramento por bloco de cabeçalhos contra fluxos sintéticos montados aqui: linha inicial, cabeçalhos CRLF, linha
//! vazia e corpo com o tamanho decimal de um cabeçalho.

use camazotz_infer::{Framing, HeaderBlock, detect_stream_framing, split};

const LENGTH_HEADER: &[u8] = b"Content-Size";

fn request(index: usize, body: &str) -> Vec<u8> {
    let mut message = format!(
        "WRITE /things/{index} XP/2.0\r\nSeq: {index}\r\nHost: unit-{}\r\n",
        index % 3
    )
    .into_bytes();
    if !body.is_empty() {
        message.extend(format!("Content-Size: {}\r\n", body.len()).bytes());
    }
    message.extend(b"\r\n");
    message.extend(body.bytes());
    message
}

/// Metade dos pedidos leva corpo de tamanho variável (com `\n` dentro), metade não leva.
fn stream(count: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|index| {
            let body = if index % 2 == 0 {
                format!("line one\nline two\n{}", "x".repeat(index % 7))
            } else {
                String::new()
            };
            request(index, &body)
        })
        .collect()
}

#[test]
fn given_headers_and_sized_bodies_when_detecting_then_the_length_header_comes_from_the_data() {
    let data = stream(20);
    let decision = detect_stream_framing(&[&data]);
    assert_eq!(
        decision.framing,
        Framing::HeaderBlock(HeaderBlock {
            length_header: Some(LENGTH_HEADER.to_vec()),
            transfer_header: None,
            interleaved: None,
        }),
        "{decision:?}"
    );
    assert!(decision.confidence >= 0.6, "{decision:?}");
    assert!(!decision.evidence.is_empty());
}

#[test]
fn given_the_detected_framing_when_splitting_then_every_message_has_its_exact_bounds() {
    let data = stream(20);
    let decision = detect_stream_framing(&[&data]);
    let parts = split(&decision.framing, &data);
    assert_eq!(parts.messages.len(), 20, "{decision:?}");
    assert!(parts.remainder.is_empty());
    assert_eq!(
        &data[parts.messages[0].clone()],
        request(0, "line one\nline two\n").as_slice()
    );
    assert_eq!(&data[parts.messages[1].clone()], request(1, "").as_slice());
}

#[test]
fn given_a_stream_cut_inside_a_body_when_splitting_then_the_tail_stays_as_remainder() {
    let mut data = stream(12);
    let full = data.len();
    data.truncate(full - 1);
    let decision = detect_stream_framing(&[&data]);
    let parts = split(&decision.framing, &data);
    assert_eq!(parts.messages.len(), 11);
    assert!(!parts.remainder.is_empty());
}

#[test]
fn given_headers_without_any_sized_body_when_detecting_then_no_length_header_is_declared() {
    let data: Vec<u8> = (0..12).flat_map(|index| request(index, "")).collect();
    let decision = detect_stream_framing(&[&data]);
    let bodiless = HeaderBlock {
        length_header: None,
        transfer_header: None,
        interleaved: None,
    };
    assert_eq!(decision.framing, Framing::HeaderBlock(bodiless), "{decision:?}");
}

#[test]
fn given_plain_lines_when_detecting_then_the_header_block_is_not_chosen() {
    let data: Vec<u8> = (0..30)
        .flat_map(|index| format!("status {index} ok\n").into_bytes())
        .collect();
    let decision = detect_stream_framing(&[&data]);
    assert!(!matches!(decision.framing, Framing::HeaderBlock(_)), "{decision:?}");
}

#[test]
fn given_a_length_that_disagrees_with_the_bytes_when_detecting_then_the_header_is_not_trusted() {
    let data: Vec<u8> = (0..12)
        .flat_map(|index| {
            let mut message = request(index, "payload-bytes");
            // Declara de um a cinco bytes a mais do que o corpo tem, variando: a mensagem seguinte começaria no meio dela.
            let at = message
                .windows(2)
                .position(|pair| pair == b"13")
                .expect("declared size");
            message[at..at + 2].copy_from_slice(format!("{}", 14 + index % 5).as_bytes());
            message
        })
        .collect();
    let decision = detect_stream_framing(&[&data]);
    assert!(
        !matches!(
            &decision.framing,
            Framing::HeaderBlock(HeaderBlock {
                length_header: Some(_),
                ..
            })
        ),
        "{decision:?}"
    );
}
