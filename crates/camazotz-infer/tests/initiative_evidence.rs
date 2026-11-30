//! Iniciativa do dispositivo decidida com a ordem de chegada e os instantes da captura, sobre conversas sintéticas:
//! o que vem logo depois de uma mensagem do cliente é resposta, e o ritmo periódico precisa valer sem o cliente.

use camazotz_capture::{Direction, SessionId, Transport};
use camazotz_infer::{
    Flow, InitiativeEvidence, analyze, build_spec_with_evidence, detect_fields, infer_fields, infer_types,
};
use camazotz_spec::{DeviceRole, InitiativeBasis, MessageRole, Protocol, Spec, Transport as SpecTransport};

const MS: u64 = 1_000_000;
const REQUESTS: u64 = 12;

fn datagram_flow(direction: Direction, messages: &[Vec<u8>]) -> Flow {
    let mut data = Vec::new();
    let mut datagrams = Vec::new();
    for message in messages {
        datagrams.push(data.len()..data.len() + message.len());
        data.extend_from_slice(message);
    }
    Flow {
        session: SessionId(0),
        direction,
        transport: Transport::Udp,
        data,
        datagrams,
        ends_at_gap: false,
        truncated: false,
    }
}

fn body(seed: u64) -> Vec<u8> {
    (0..6).map(|i| ((seed * 31 + i * 17) % 251) as u8).collect()
}

/// Um acontecimento da captura: quando (ms), de quem e qual mensagem do sentido (índice em ordem).
struct Event {
    at_ms: u64,
    from_client: bool,
}

/// Monta a captura: mensagens do cliente (opcodes 1 e 2) e do dispositivo (`device_opcode` por evento, `0x90` para a
/// espontânea e `0x80 | opcode` para a que responde), com a ordem de chegada e os instantes derivados dos eventos.
struct Capture {
    flows: Vec<Flow>,
    arrival: Vec<usize>,
    times: Vec<Option<u64>>,
}

fn capture(mut events: Vec<(Event, u8)>) -> Capture {
    events.sort_by_key(|(event, _)| event.at_ms);
    let (mut requests, mut responses) = (Vec::new(), Vec::new());
    let (mut request_times, mut response_times) = (Vec::new(), Vec::new());
    // Índice de mensagem: primeiro todas as do cliente (fluxo 0), depois as do dispositivo (fluxo 1).
    let client_total = events.iter().filter(|(event, _)| event.from_client).count();
    let mut order = Vec::new();
    for (position, (event, opcode)) in events.iter().enumerate() {
        let payload = [vec![*opcode], body(position as u64)].concat();
        if event.from_client {
            order.push(requests.len());
            requests.push(payload);
            request_times.push(Some(event.at_ms * MS));
        } else {
            order.push(client_total + responses.len());
            responses.push(payload);
            response_times.push(Some(event.at_ms * MS));
        }
    }
    let mut times = request_times;
    times.extend(response_times);
    Capture {
        flows: vec![
            datagram_flow(Direction::ToDevice, &requests),
            datagram_flow(Direction::FromDevice, &responses),
        ],
        arrival: order,
        times,
    }
}

fn spec_of(capture: &Capture, with_evidence: bool) -> Spec {
    let analyses = analyze(&capture.flows);
    let types = infer_types(&capture.flows, &analyses);
    let fields = infer_fields(&capture.flows, &analyses, &types);
    let detections = detect_fields(&capture.flows, &types, &fields);
    let protocol = Protocol {
        name: "synthetic-evidence".to_string(),
        transport: SpecTransport::Udp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    };
    let evidence = if with_evidence {
        InitiativeEvidence {
            arrival: Some(&capture.arrival),
            times_ns: &capture.times,
        }
    } else {
        InitiativeEvidence::default()
    };
    build_spec_with_evidence(protocol, &types, &fields, &detections, None, evidence).expect("especificação válida")
}

fn marked(spec: &Spec) -> Vec<(String, InitiativeBasis)> {
    spec.messages
        .iter()
        .filter(|message| message.role == MessageRole::Response)
        .filter_map(|message| Some((message.id.clone(), message.initiative.as_ref()?.basis)))
        .collect()
}

fn request(at_ms: u64, opcode: u8) -> (Event, u8) {
    (
        Event {
            at_ms,
            from_client: true,
        },
        opcode,
    )
}

fn device(at_ms: u64, opcode: u8) -> (Event, u8) {
    (
        Event {
            at_ms,
            from_client: false,
        },
        opcode,
    )
}

/// Pedido a cada `period_ms`; o dispositivo responde 30 ms depois com um tipo que o pareamento não liga (0x90).
fn client_driven(period_ms: u64) -> Capture {
    let mut events = Vec::new();
    for index in 0..REQUESTS {
        let at = index * period_ms;
        events.push(request(at, 1 + (index % 2) as u8));
        events.push(device(at + 30, 0x90));
    }
    capture(events)
}

#[test]
fn given_replies_that_follow_each_request_then_they_are_not_initiative() {
    let capture = client_driven(400);
    assert_eq!(marked(&spec_of(&capture, true)), vec![]);
}

#[test]
fn given_the_same_replies_without_arrival_order_then_they_are_marked_as_before() {
    // Sem a ordem de chegada não há como saber quem veio depois de quem: vale o pareamento, como na v0.2.1.
    let capture = client_driven(402);
    assert_eq!(
        marked(&spec_of(&capture, false)),
        vec![("from_device.t01".to_string(), InitiativeBasis::UnsolicitedRepeated)]
    );
}

#[test]
fn given_regular_intervals_imposed_by_the_client_then_the_reply_type_is_not_periodic() {
    let capture = client_driven(402);
    let spec = spec_of(&capture, true);
    assert!(
        marked(&spec)
            .iter()
            .all(|(_, basis)| *basis != InitiativeBasis::UnsolicitedRepeated)
    );
}

#[test]
fn given_a_fixed_period_message_between_requests_then_it_stays_spontaneous() {
    let mut events = Vec::new();
    for index in 0..REQUESTS {
        events.push(request(index * 250, 1 + (index % 2) as u8));
        events.push(device(index * 250 + 30, 0x80 | (1 + (index % 2) as u8)));
    }
    for beat in 0..6 {
        events.push(device(110 + beat * 500, 0x90));
    }
    let marks = marked(&spec_of(&capture(events), true));
    assert_eq!(marks.len(), 1, "{marks:?}");
    assert_eq!(marks[0].1, InitiativeBasis::UnsolicitedRepeated);
}

#[test]
fn given_unsolicited_messages_at_irregular_intervals_then_no_rhythm_is_claimed() {
    let mut events = Vec::new();
    for index in 0..REQUESTS {
        events.push(request(index * 80, 1 + (index % 2) as u8));
        events.push(device(index * 80 + 30, 0x80 | (1 + (index % 2) as u8)));
    }
    // Depois dos pedidos: sem cliente no meio, só os intervalos irregulares do dispositivo.
    for at in [2_000, 2_090, 2_200, 5_000, 5_100, 9_000, 9_050, 14_000] {
        events.push(device(at, 0x90));
    }
    let spec = spec_of(&capture(events), true);
    let marks = marked(&spec);
    assert!(
        marks
            .iter()
            .all(|(_, basis)| *basis != InitiativeBasis::UnsolicitedRepeated),
        "{marks:?}"
    );
}
