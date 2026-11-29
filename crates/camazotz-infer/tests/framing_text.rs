//! Enquadramento de protocolos texto/híbridos contra fluxos sintéticos montados aqui: início `0x01`, id em ASCII,
//! campos de cabeçalho separados por `0x00`, caminho textual, tamanho decimal ASCII, corpo, data/hora e fim `0x04`.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{AsciiLength, Flow, Framing, LengthAnchor, analyze, detect_stream_framing, split};

/// Uma mensagem do formato híbrido; `body` varia de tamanho entre as mensagens.
fn hybrid_message(index: usize, body: &str) -> Vec<u8> {
    let mut message = vec![0x01];
    message.extend(format!("{:06}", 100 + index).bytes());
    message.push(0);
    // Endereço:porta efêmera de largura variável, como no tráfego real de um cliente que disca.
    message.extend(format!("10.0.0.7:{}", 40000 + index * 37).bytes());
    message.push(0);
    message.extend(b"/Resource/Sub");
    message.push(0);
    message.extend(format!("{:05}", body.len()).bytes());
    message.extend(body.bytes());
    message.extend(b"29/11/2026");
    message.extend(b"12:30:45");
    message.push(0x04);
    message
}

fn hybrid_stream(count: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|index| {
            hybrid_message(
                index,
                &format!("{{\"item\":{index},\"note\":\"{}\"}}", "x".repeat(index % 9)),
            )
        })
        .collect()
}

fn flow(data: Vec<u8>) -> Flow {
    Flow::stream(SessionId(0), Direction::ToDevice, data)
}

#[test]
fn given_a_hybrid_stream_with_many_internal_zeros_when_detecting_then_the_message_boundaries_are_exact() {
    let data = hybrid_stream(20);
    let decision = detect_stream_framing(&[&data]);
    let parts = split(&decision.framing, &data);
    assert_eq!(parts.messages.len(), 20, "{decision:?}");
    assert!(parts.remainder.is_empty());
    assert!(decision.confidence >= 0.6);
    assert_ne!(decision.framing, Framing::Delimiter { delimiter: vec![0] });
}

#[test]
fn given_a_hybrid_stream_when_detecting_then_the_ascii_length_field_is_found_with_evidence() {
    let data = hybrid_stream(20);
    let decision = detect_stream_framing(&[&data]);
    let Framing::AsciiLength(AsciiLength {
        anchor,
        digits,
        trailer,
    }) = decision.framing
    else {
        panic!("expected an ASCII length, got {decision:?}");
    };
    assert_eq!(anchor, LengthAnchor::AfterSeparator { byte: 0, count: 3 });
    assert_eq!(digits, 5);
    // Data (10), hora (8) e o byte de fim.
    assert_eq!(trailer, 19);
    assert!(
        decision
            .evidence
            .iter()
            .any(|line| line.contains("ASCII decimal length")),
        "{decision:?}"
    );
}

#[test]
fn given_a_hybrid_stream_when_detecting_then_the_equivalent_end_delimiter_is_recorded_as_an_alternative() {
    let data = hybrid_stream(20);
    let decision = detect_stream_framing(&[&data]);
    assert!(
        decision
            .evidence
            .iter()
            .any(|line| line.contains("same boundaries") && line.contains("Delimiter")),
        "{decision:?}"
    );
}

#[test]
fn given_a_hybrid_stream_when_analysing_then_every_message_starts_with_the_start_byte_and_ends_with_the_end_byte() {
    let data = hybrid_stream(12);
    let analysis = &analyze(&[flow(data.clone())])[0];
    assert_eq!(analysis.messages.len(), 12);
    for range in &analysis.messages {
        assert_eq!(data[range.start], 0x01);
        assert_eq!(data[range.end - 1], 0x04);
    }
}

#[test]
fn given_a_body_that_contains_the_end_byte_when_detecting_then_the_length_field_still_cuts_exactly() {
    let data: Vec<u8> = (0..16)
        .flat_map(|index| hybrid_message(index, &format!("a\u{4}b{}", "y".repeat(index % 5))))
        .collect();
    let decision = detect_stream_framing(&[&data]);
    assert!(matches!(decision.framing, Framing::AsciiLength(_)), "{decision:?}");
    assert_eq!(split(&decision.framing, &data).messages.len(), 16);
}

#[test]
fn given_paired_delimiters_without_a_length_field_when_detecting_then_the_end_byte_beats_the_internal_zero() {
    // Início 0x01, campos separados por 0x00, fim 0x04; nenhum tamanho no meio.
    let data: Vec<u8> = (0..20)
        .flat_map(|index| {
            let mut message = vec![0x01];
            message.extend(format!("id{index}").bytes());
            message.push(0);
            message.extend(format!("field-{}", "z".repeat(index % 7)).bytes());
            message.push(0);
            message.extend(b"tail");
            message.push(0x04);
            message
        })
        .collect();
    let decision = detect_stream_framing(&[&data]);
    assert_eq!(
        decision.framing,
        Framing::Delimiter { delimiter: vec![0x04] },
        "{decision:?}"
    );
    assert!(
        decision.evidence.iter().any(|line| line.contains("start with byte 01")),
        "{decision:?}"
    );
}

#[test]
fn given_a_length_field_after_a_fixed_offset_when_detecting_then_a_fixed_anchor_is_found() {
    let data: Vec<u8> = (0..16)
        .flat_map(|index| {
            let body = "b".repeat(3 + index % 6);
            format!("MSG{}{:05}{}", index % 3, body.len(), body).into_bytes()
        })
        .collect();
    let decision = detect_stream_framing(&[&data]);
    assert_eq!(
        decision.framing,
        Framing::AsciiLength(AsciiLength {
            anchor: LengthAnchor::Fixed { offset: 4 },
            digits: 5,
            trailer: 0,
        }),
        "{decision:?}"
    );
}

#[test]
fn given_a_truncated_last_message_when_detecting_then_the_confidence_drops_and_the_remainder_is_kept() {
    let mut data = hybrid_stream(20);
    data.truncate(data.len() - 12);
    let decision = detect_stream_framing(&[&data]);
    assert!(matches!(decision.framing, Framing::AsciiLength(_)), "{decision:?}");
    assert!(
        decision.evidence.iter().any(|line| line.contains("capture cut")),
        "{decision:?}"
    );
    assert_eq!(split(&decision.framing, &data).messages.len(), 19);
}

#[test]
fn given_digits_that_do_not_match_the_body_sizes_when_detecting_then_no_ascii_length_is_proposed() {
    // O "tamanho" de 5 dígitos é um contador sem relação com o corpo.
    let data: Vec<u8> = (0..20)
        .flat_map(|index| format!("\u{1}{:05}hello world {}\u{4}", index * 7 + 1, "q".repeat(index % 4)).into_bytes())
        .collect();
    let decision = detect_stream_framing(&[&data]);
    assert!(!matches!(decision.framing, Framing::AsciiLength(_)), "{decision:?}");
}

#[test]
fn given_plain_text_lines_with_numbers_when_detecting_then_no_ascii_length_is_proposed() {
    let data: Vec<u8> = (0..20)
        .flat_map(|n| format!("temperature {n:05} ok\n").into_bytes())
        .collect();
    let decision = detect_stream_framing(&[&data]);
    assert!(!matches!(decision.framing, Framing::AsciiLength(_)), "{decision:?}");
}

#[test]
fn given_too_few_messages_when_detecting_then_neither_pair_nor_ascii_length_is_proposed() {
    let data = hybrid_stream(2);
    let decision = detect_stream_framing(&[&data]);
    assert_eq!(decision.framing, Framing::None, "{decision:?}");
}

#[test]
fn given_a_start_byte_that_changes_when_detecting_then_a_rare_byte_is_not_taken_as_a_pair_delimiter() {
    // 0x04 aparece a cada tantos bytes, mas o que vem depois dele nunca é igual.
    let data: Vec<u8> = (0..30u8)
        .flat_map(|n| vec![b'a' + n % 20, b'x', n, 0x04, 0x30 + n % 7])
        .collect();
    let decision = detect_stream_framing(&[&data]);
    assert_ne!(
        decision.framing,
        Framing::Delimiter { delimiter: vec![0x04] },
        "{decision:?}"
    );
}
