//! Etapa de mensagens contra dados sintéticos gerados aqui, inclusive onde nenhum enquadramento deve ser detectado.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{
    ContentKind, Endianness, Flow, Framing, LengthCounts, LengthEncoding, LengthPrefix, WINDOW_BYTES, analyze,
    classify, detect_stream_framing, find_high_entropy, shannon_entropy,
};

/// Gerador xorshift: bytes pseudoaleatórios reproduzíveis, sem dependência.
fn noise(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed | 1;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

fn stream_flow(data: Vec<u8>) -> Flow {
    Flow::stream(SessionId(0), Direction::ToDevice, data)
}

/// Quadro com magic fixo, tipo e tamanho de 2 bytes little-endian contando o quadro inteiro.
fn le_whole_frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let total = (4 + payload.len()) as u16;
    let mut frame = vec![0xCA, 0xFE];
    frame.extend_from_slice(&total.to_le_bytes());
    frame.push(kind);
    frame.extend_from_slice(payload);
    // O tipo faz parte do corpo: o tamanho já o conta porque o total inclui tudo.
    let total = frame.len() as u16;
    frame[2..4].copy_from_slice(&total.to_le_bytes());
    frame
}

fn frames_stream(count: usize) -> Vec<u8> {
    let mut data = Vec::new();
    for index in 0..count {
        let payload = noise(index as u64 + 7, 3 + (index * 5) % 11);
        data.extend(le_whole_frame((index % 3) as u8, &payload));
    }
    data
}

#[test]
fn given_little_endian_whole_message_lengths_when_detecting_then_the_prefix_is_found_with_evidence() {
    let flow = stream_flow(frames_stream(24));
    let analysis = &analyze(&[flow])[0];
    assert_eq!(
        analysis.framing.framing,
        Framing::LengthPrefix(LengthPrefix {
            offset: 2,
            encoding: LengthEncoding::Fixed {
                width: 2,
                endianness: Endianness::Little
            },
            counts: LengthCounts::WholeMessage,
        })
    );
    assert_eq!(analysis.messages.len(), 24);
    assert!(analysis.remainder.is_empty());
    assert!(analysis.framing.evidence.iter().any(|line| line.contains("offset 2")));
}

#[test]
fn given_a_four_byte_big_endian_prefix_at_offset_0_when_detecting_then_it_counts_the_bytes_after_the_field() {
    let mut data = Vec::new();
    for index in 0..20u32 {
        let body_len = 4 + (index as usize * 3) % 9;
        data.extend_from_slice(&(body_len as u32).to_be_bytes());
        data.push(0x7F); // tipo sempre igual: dá regularidade ao cabeçalho
        data.extend(noise(u64::from(index) + 100, body_len - 1));
    }
    let analysis = &analyze(&[stream_flow(data)])[0];
    assert_eq!(
        analysis.framing.framing,
        Framing::LengthPrefix(LengthPrefix {
            offset: 0,
            encoding: LengthEncoding::Fixed {
                width: 4,
                endianness: Endianness::Big
            },
            counts: LengthCounts::BytesAfterField,
        })
    );
}

#[test]
fn given_lines_ended_by_line_feed_when_detecting_then_the_delimiter_is_found_and_the_flow_is_text() {
    let data: Vec<u8> = (0..12).flat_map(|n| format!("GET item {n}\n").into_bytes()).collect();
    let analysis = &analyze(&[stream_flow(data)])[0];
    assert_eq!(
        analysis.framing.framing,
        Framing::Delimiter {
            delimiter: b"\n".to_vec()
        }
    );
    assert_eq!(analysis.messages.len(), 12);
    assert_eq!(analysis.content.kind, ContentKind::Text);
}

#[test]
fn given_lines_ended_by_crlf_when_detecting_then_the_two_byte_delimiter_wins_over_line_feed() {
    let data: Vec<u8> = (0..12).flat_map(|n| format!("PING {n}\r\n").into_bytes()).collect();
    let analysis = &analyze(&[stream_flow(data)])[0];
    assert_eq!(
        analysis.framing.framing,
        Framing::Delimiter {
            delimiter: b"\r\n".to_vec()
        }
    );
}

#[test]
fn given_records_ended_by_a_nul_byte_with_binary_content_when_detecting_then_the_delimiter_is_found() {
    // Registros que começam sempre por 0xA5 e terminam em 0x00; o miolo nunca tem zero.
    let mut data = Vec::new();
    for index in 0..16u8 {
        data.extend_from_slice(&[0xA5, 0x80 | index, 0xF0, 0x01 + index, 0x00]);
    }
    let analysis = &analyze(&[stream_flow(data)])[0];
    assert_eq!(analysis.framing.framing, Framing::Delimiter { delimiter: vec![0] });
    assert_eq!(analysis.content.kind, ContentKind::Binary);
}

#[test]
fn given_equal_sized_records_when_detecting_then_the_fixed_size_is_found() {
    let mut data = Vec::new();
    for index in 0..20u8 {
        data.push(0xAA); // marca de início, igual em todos
        data.push(index);
        data.extend(noise(u64::from(index) + 1, 6));
    }
    let analysis = &analyze(&[stream_flow(data)])[0];
    assert_eq!(analysis.framing.framing, Framing::FixedSize { size: 8 });
    assert_eq!(analysis.messages.len(), 20);
}

#[test]
fn given_random_bytes_when_detecting_then_no_framing_is_reported_and_the_flow_stays_unseparated() {
    for seed in 1..=8u64 {
        let analysis = &analyze(&[stream_flow(noise(seed, 4096))])[0];
        assert_eq!(
            analysis.framing.framing,
            Framing::None,
            "seed {seed}: {:?}",
            analysis.framing
        );
        assert!(analysis.messages.is_empty());
        assert!(analysis.warnings.iter().any(|warning| warning.contains("no framing")));
    }
}

#[test]
fn given_a_single_frame_when_detecting_then_the_evidence_is_too_thin_for_a_length_prefix() {
    let decision = detect_stream_framing(&[&le_whole_frame(1, b"only one message here")]);
    assert_eq!(decision.framing, Framing::None);
}

#[test]
fn given_prose_without_terminators_when_detecting_then_no_framing_is_reported() {
    let text = "a stream of words with no line ends at all ".repeat(40);
    let decision = detect_stream_framing(&[text.as_bytes()]);
    assert_eq!(decision.framing, Framing::None);
}

#[test]
fn given_an_empty_flow_when_analysing_then_there_are_no_messages_and_the_content_is_empty() {
    let analysis = &analyze(&[stream_flow(Vec::new())])[0];
    assert_eq!(analysis.framing.framing, Framing::None);
    assert!(analysis.messages.is_empty());
    assert_eq!(analysis.content.kind, ContentKind::Empty);
}

#[test]
fn given_a_capture_cut_inside_the_last_frame_when_detecting_then_the_remainder_is_kept_and_confidence_drops() {
    let whole = frames_stream(24);
    let mut cut = whole.clone();
    cut.truncate(cut.len() - 3);
    let complete = analyze(&[stream_flow(whole)]).remove(0);
    let partial = analyze(&[stream_flow(cut)]).remove(0);
    assert_eq!(partial.messages.len(), 23, "{:?}", partial.framing);
    assert!(!partial.remainder.is_empty());
    assert!(partial.framing.confidence < complete.framing.confidence);
}

#[test]
fn given_two_connections_when_one_alone_is_too_short_then_together_they_reach_a_decision() {
    let short = |from: usize| -> Vec<u8> {
        (from..from + 2)
            .flat_map(|n| le_whole_frame(1, &noise(n as u64, 5 + n)))
            .collect()
    };
    let alone = detect_stream_framing(&[&short(0)]);
    assert_eq!(alone.framing, Framing::None);
    let (a, b, c) = (short(0), short(2), short(4));
    let together = detect_stream_framing(&[&a, &b, &c]);
    assert!(matches!(together.framing, Framing::LengthPrefix(_)), "{together:?}");
}

#[test]
fn given_udp_datagrams_when_analysing_then_each_datagram_is_a_message_whatever_its_content() {
    let flow = Flow::datagrams(SessionId(3), Direction::FromDevice, &[b"abc", b"", b"hello world"]);
    let analysis = &analyze(&[flow])[0];
    assert_eq!(analysis.framing.framing, Framing::Datagram);
    assert_eq!(analysis.messages, vec![0..3, 3..3, 3..14]);
}

#[test]
fn given_a_flow_that_ends_at_a_gap_when_analysing_then_a_warning_says_only_the_start_was_used() {
    let mut flow = stream_flow(frames_stream(24));
    flow.ends_at_gap = true;
    let analysis = &analyze(&[flow])[0];
    assert!(
        analysis
            .warnings
            .iter()
            .any(|warning| warning.contains("missing bytes"))
    );
}

#[test]
fn given_a_message_with_an_encrypted_body_when_analysing_then_the_span_is_flagged_inside_that_message_only() {
    // Cabeçalho com tipo fixo e tamanho de 2 bytes big-endian; a 5ª mensagem leva 600 bytes aleatórios.
    let mut data = Vec::new();
    for index in 0..10usize {
        let body = if index == 4 {
            noise(9, 600)
        } else {
            format!("status ok {index}").into_bytes()
        };
        data.push(0x01);
        data.extend_from_slice(&(body.len() as u16).to_be_bytes());
        data.extend(body);
    }
    let analysis = &analyze(&[stream_flow(data)])[0];
    assert_eq!(analysis.messages.len(), 10);
    assert_eq!(analysis.high_entropy.len(), 1);
    let span = &analysis.high_entropy[0];
    assert!(span.bits_per_byte > 7.0);
    let message = &analysis.messages[4];
    assert!(span.range.start >= message.start && span.range.end <= message.end);
    assert!(
        analysis
            .warnings
            .iter()
            .any(|warning| warning.contains("encrypted or compressed"))
    );
}

#[test]
fn given_plain_text_and_short_random_messages_when_scanning_entropy_then_nothing_is_flagged() {
    let text = "plain readable words repeat ".repeat(60).into_bytes();
    assert!(find_high_entropy(&text, std::slice::from_ref(&(0..text.len()))).is_empty());
    let short = noise(5, WINDOW_BYTES - 1);
    assert!(find_high_entropy(&short, std::slice::from_ref(&(0..short.len()))).is_empty());
}

#[test]
fn given_known_byte_distributions_when_measuring_then_entropy_matches_the_theory() {
    assert_eq!(shannon_entropy(&[]), 0.0);
    assert_eq!(shannon_entropy(&[7; 100]), 0.0);
    let two_values: Vec<u8> = (0..100).map(|n| (n % 2) as u8).collect();
    assert!((shannon_entropy(&two_values) - 1.0).abs() < 1e-9);
    let all_values: Vec<u8> = (0..=255u8).collect();
    assert!((shannon_entropy(&all_values) - 8.0).abs() < 1e-9);
}

#[test]
fn given_text_binary_and_invalid_utf8_when_classifying_then_the_kind_follows_the_readable_share() {
    assert_eq!(
        classify(b"hello, readable world\r\nsecond line\r\n").kind,
        ContentKind::Text
    );
    assert_eq!(
        classify("acentuação válida em UTF-8\n".as_bytes()).kind,
        ContentKind::Text
    );
    assert_eq!(
        classify(&[0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0x80, 0x81]).kind,
        ContentKind::Binary
    );
    assert_eq!(
        classify(b"mostly text but with a NUL\0 inside").kind,
        ContentKind::Binary
    );
}

#[test]
fn given_more_bytes_when_classifying_then_confidence_does_not_drop() {
    let short = classify(b"ok\n");
    let long = classify(&b"ok\n".repeat(100));
    assert_eq!(short.kind, long.kind);
    assert!(long.confidence > short.confidence);
}
