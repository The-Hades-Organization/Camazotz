//! Competição de enquadramento num protocolo híbrido (início 0x01, fim 0x04, tamanho decimal ASCII em posição
//! variável) contra fluxos sintéticos montados aqui, com corpos de 50 B a 10 KB e blocos de leitura partidos.

use std::net::SocketAddr;
use std::sync::Arc;

use camazotz_capture::{Content, Direction, Message, SessionId, SessionInfo, Timestamp, Transport};
use camazotz_infer::{AsciiLength, Flow, Framing, LengthAnchor, analyze, detect_stream_framing, split};

/// Gerador congruencial simples: o teste não depende de acaso fora do controle.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize
    }
}

const PATHS: [&str; 6] = [
    "/api/v1/device/status",
    "/api/v1/device/config/network/interfaces",
    "/api/v1/telemetry/upload",
    "/api/v1/session/keepalive",
    "/api/v1/device/firmware/check",
    "/api/v1/device/log/rotate",
];

fn json_body(rng: &mut Lcg, size: usize) -> String {
    let mut body = String::from("{\"values\":[");
    while body.len() + 2 < size {
        body.push_str(&format!("{},", rng.next() % 1000));
    }
    body.push_str("0]}");
    body
}

// `is_multiple_of` exige Rust 1.90 e o MSRV do workspace é 1.88.
#[allow(clippy::manual_is_multiple_of)]
/// Mensagem do dispositivo para o servidor: token extra (serial), campos de largura variável e tamanho ASCII.
fn device_message(rng: &mut Lcg, index: usize, body_size: usize, with_length: bool) -> Vec<u8> {
    let mut message = vec![0x01];
    message.extend(format!("{:06}", 100_000 + index).bytes());
    message.push(0);
    message.extend(format!("SN{:08X}", 0xA0B0_0000u32 + 7 * index as u32).bytes());
    message.push(0);
    message.extend(
        format!(
            "::ffff:10.0.{}.{}:{}",
            rng.next() % 200,
            1 + rng.next() % 250,
            40000 + rng.next() % 20000
        )
        .bytes(),
    );
    message.push(0);
    if index % 3 == 0 {
        message.push(b'0');
    }
    message.push(0);
    message.extend(PATHS[index % PATHS.len()].bytes());
    message.push(0);
    let body = json_body(rng, body_size);
    if with_length {
        message.extend(format!("{:05}", body.len()).bytes());
    }
    message.extend(body.bytes());
    message.extend(format!("29/11/2026 12:{:02}:{:02}", index / 60 % 60, index % 60).bytes());
    message.push(0x04);
    message
}

/// O fluxo concatenado e o fim de cada mensagem dentro dele.
fn device_stream(count: usize, with_length: bool) -> (Vec<u8>, Vec<usize>) {
    let mut rng = Lcg(7);
    let mut data = Vec::new();
    let mut ends = Vec::new();
    for index in 0..count {
        let size = [50, 200, 900, 3000, 10_000, 120][rng.next() % 6];
        data.extend(device_message(&mut rng, index, size, with_length));
        ends.push(data.len());
    }
    (data, ends)
}

fn end_offsets(framing: &Framing, data: &[u8]) -> Vec<usize> {
    split(framing, data).messages.iter().map(|range| range.end).collect()
}

#[test]
fn given_a_device_stream_with_variable_headers_when_detecting_then_every_message_is_cut_exactly() {
    let (data, ends) = device_stream(93, true);
    let decision = detect_stream_framing(&[&data]);
    assert!(decision.confidence >= 0.6, "{decision:?}");
    assert_eq!(end_offsets(&decision.framing, &data), ends, "{decision:?}");
    assert!(!matches!(decision.framing, Framing::LengthPrefix(_)), "{decision:?}");
}

#[test]
fn given_a_length_field_after_a_variable_header_when_detecting_then_it_is_anchored_on_the_digit_token() {
    let (data, _) = device_stream(93, true);
    let decision = detect_stream_framing(&[&data]);
    let Framing::AsciiLength(AsciiLength { anchor, digits, .. }) = decision.framing else {
        panic!("expected an ASCII length, got {decision:?}");
    };
    assert_eq!(anchor, LengthAnchor::DigitToken { byte: 0 });
    assert_eq!(digits, 5);
    assert!(
        decision
            .evidence
            .iter()
            .any(|line| line.contains("Delimiter { delimiter: [4] }")),
        "the equivalent pair must be recorded: {decision:?}"
    );
}

#[test]
fn given_a_start_end_pair_that_cuts_every_frame_when_detecting_then_it_beats_a_coincident_one_byte_prefix() {
    // Sem campo de tamanho: um prefixo de 1 byte lendo o texto "fecha" o fluxo em pedaços de qualquer jeito.
    let (data, ends) = device_stream(93, false);
    let decision = detect_stream_framing(&[&data]);
    assert_eq!(
        decision.framing,
        Framing::Delimiter { delimiter: vec![0x04] },
        "{decision:?}"
    );
    assert_eq!(end_offsets(&decision.framing, &data), ends);
    assert!(decision.confidence >= 0.6, "{decision:?}");
    assert!(
        decision.evidence.iter().any(|line| line.contains("start with byte 01")),
        "{decision:?}"
    );
}

#[test]
fn given_a_coincident_reading_with_other_boundaries_when_the_pair_wins_then_the_evidence_records_it_as_set_aside() {
    let (data, _) = device_stream(93, false);
    let decision = detect_stream_framing(&[&data]);
    let recorded = decision
        .evidence
        .iter()
        .any(|line| line.contains("set aside") && line.contains("share no start and end markers"));
    assert!(recorded, "{decision:?}");
}

#[test]
fn given_unframed_text_when_detecting_then_a_one_byte_length_prefix_is_not_proposed() {
    let mut rng = Lcg(11);
    let data: Vec<u8> = (0..120)
        .flat_map(|_| {
            let size = 40 + rng.next() % 200;
            json_body(&mut rng, size).into_bytes()
        })
        .collect();
    let decision = detect_stream_framing(&[&data]);
    assert!(!matches!(decision.framing, Framing::LengthPrefix(_)), "{decision:?}");
}

#[test]
fn given_a_real_one_byte_length_prefix_when_detecting_then_it_is_still_found() {
    // Dois bytes de tipo constante e um tamanho de 1 byte, com corpos binários de 3 a 40 bytes.
    let mut rng = Lcg(5);
    let mut ends = Vec::new();
    let mut data = Vec::new();
    for index in 0..60usize {
        let body = 3 + rng.next() % 38;
        data.extend([0xA5, 0x5A, (body + 4) as u8, (index % 2) as u8]);
        data.extend((0..body).map(|_| (rng.next() % 256) as u8));
        ends.push(data.len());
    }
    let decision = detect_stream_framing(&[&data]);
    assert!(matches!(decision.framing, Framing::LengthPrefix(_)), "{decision:?}");
    assert_eq!(end_offsets(&decision.framing, &data), ends);
}

fn chunk(data: &[u8], sizes: &mut impl FnMut() -> usize) -> Vec<Message> {
    let device: SocketAddr = "10.0.0.7:40000".parse().expect("valid address");
    let peer: SocketAddr = "10.0.0.9:9000".parse().expect("valid address");
    let session = Arc::new(SessionInfo {
        id: SessionId(0),
        transport: Transport::Tcp,
        device,
        peer,
    });
    let mut messages = Vec::new();
    let mut position = 0;
    while position < data.len() {
        let end = (position + sizes()).min(data.len());
        messages.push(Message {
            timestamp: Timestamp {
                seconds: 1_700_000_000 + messages.len() as u64,
                nanos: 0,
            },
            session: Arc::clone(&session),
            direction: Direction::FromDevice,
            content: Content::Data(data[position..end].to_vec()),
        });
        position = end;
    }
    messages
}

fn analysed_ends(messages: Vec<Message>) -> (Vec<usize>, Framing) {
    let flows = Flow::collect(messages.into_iter().map(Ok), 4 << 20).expect("flows");
    let analysis = &analyze(&flows)[0];
    (
        analysis.messages.iter().map(|range| range.end).collect(),
        analysis.framing.framing.clone(),
    )
}

#[test]
fn given_messages_split_over_many_reads_when_analysing_then_the_cut_equals_the_one_of_the_whole_stream() {
    for with_length in [true, false] {
        let (data, ends) = device_stream(40, with_length);
        let mut rng = Lcg(3);
        // Blocos de 1 a 1460 bytes: mensagens grandes partidas, e blocos que juntam o fim de uma com o início da outra.
        let (chunked, _) = analysed_ends(chunk(&data, &mut || 1 + rng.next() % 1460));
        let (whole, _) = analysed_ends(chunk(&data, &mut || data.len()));
        assert_eq!(whole, ends, "with_length={with_length}");
        assert_eq!(chunked, ends, "with_length={with_length}");
    }
}

#[test]
fn given_reads_that_end_exactly_on_message_boundaries_when_analysing_then_the_cut_is_the_same() {
    let (data, ends) = device_stream(40, true);
    let mut boundaries = ends.iter().scan(0usize, |previous, end| {
        let size = end - *previous;
        *previous = *end;
        Some(size)
    });
    let (cut, _) = analysed_ends(chunk(&data, &mut || boundaries.next().unwrap_or(1)));
    assert_eq!(cut, ends);
}
