//! Valores de opcode respondidos, sobre uma conversa sintética em que o primeiro nibble do byte inicial é o tipo e o
//! resto são flags: as publicações com a flag 0x2 recebem confirmação, as sem a flag não, mas o dispositivo manda um
//! aviso espontâneo (0xE0) depois de algumas das sem confirmação. O aviso não responde ao pedido.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{Flow, analyze, build_spec, detect_fields, infer_fields, infer_types, with_answered_opcodes};
use camazotz_spec::{DeviceRole, Protocol, Spec, Transport as SpecTransport};

const SESSIONS: u64 = 3;
const ROUNDS: u64 = 12;

const CONNECT: u8 = 0x10;
const CONNACK: u8 = 0x20;
const PUBLISH_FLAGS: [u8; 4] = [0x30, 0x31, 0x32, 0x33];
const PUBLISH_ACK: u8 = 0x40;
const EVENT: u8 = 0xE0;

/// Corpo de tamanho próprio de cada tipo (o primeiro nibble do byte inicial): o opcode explica o tamanho da mensagem.
fn message(first: u8, seed: u64) -> Vec<u8> {
    let length = match first >> 4 {
        0x1 => 9,
        0x2 => 3,
        0x3 => 6,
        0x4 => 2,
        _ => 12,
    };
    let body = (0..length).map(|i| ((seed * 31 + i * 17) % 251) as u8);
    std::iter::once(first).chain(body).collect()
}

/// Um evento da conversa: (sessão, sentido, mensagem).
type Event = (u64, Direction, Vec<u8>);

fn conversation() -> Vec<Event> {
    let mut events = Vec::new();
    for session in 0..SESSIONS {
        events.push((session, Direction::ToDevice, message(CONNECT, session)));
        events.push((session, Direction::FromDevice, message(CONNACK, session + 50)));
        for round in 0..ROUNDS {
            let flags = PUBLISH_FLAGS[(round % 4) as usize];
            let seed = session * 100 + round;
            events.push((session, Direction::ToDevice, message(flags, seed)));
            let acknowledged = flags & 0x02 != 0;
            if acknowledged {
                events.push((session, Direction::FromDevice, message(PUBLISH_ACK, seed)));
            } else if round % 4 == 1 {
                // Aviso espontâneo logo depois de uma publicação que ninguém confirma.
                events.push((session, Direction::FromDevice, message(EVENT, seed + 7)));
            }
        }
    }
    events
}

/// Os fluxos (um por sessão e sentido) e a ordem de chegada como índices de mensagem de `TypeAnalysis`.
fn flows_and_arrival(events: &[Event]) -> (Vec<Flow>, Vec<(u64, Direction, usize)>) {
    let mut flows = Vec::new();
    let mut position = Vec::new();
    for session in 0..SESSIONS {
        for direction in [Direction::ToDevice, Direction::FromDevice] {
            let mut count = 0;
            let datagrams: Vec<&[u8]> = events
                .iter()
                .filter(|event| event.0 == session && event.1 == direction)
                .map(|event| event.2.as_slice())
                .collect();
            for (index, event) in events.iter().enumerate() {
                if event.0 == session && event.1 == direction {
                    position.push((index, flows.len(), count));
                    count += 1;
                }
            }
            flows.push(Flow::datagrams(SessionId(session), direction, &datagrams));
        }
    }
    let mut by_event: Vec<(u64, Direction, usize)> = Vec::new();
    for (index, event) in events.iter().enumerate() {
        let (_, flow, nth) = position.iter().find(|(at, _, _)| *at == index).copied().unwrap();
        by_event.push((event.0, event.1, flow * 10_000 + nth));
    }
    (flows, by_event)
}

fn spec_with_answered() -> Spec {
    let events = conversation();
    let (flows, keys) = flows_and_arrival(&events);
    let analyses = analyze(&flows);
    let types = infer_types(&flows, &analyses);
    let arrival: Vec<usize> = keys
        .iter()
        .map(|(_, _, key)| {
            let (flow, nth) = (key / 10_000, key % 10_000);
            let mut seen = 0;
            types
                .messages
                .iter()
                .position(|message| {
                    let hit = message.flow == flow && seen == nth;
                    seen += usize::from(message.flow == flow);
                    hit
                })
                .expect("message of the flow")
        })
        .collect();
    let fields = infer_fields(&flows, &analyses, &types);
    let detections = detect_fields(&flows, &types, &fields);
    let protocol = Protocol {
        name: "synthetic-answered".to_string(),
        transport: SpecTransport::Udp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    };
    let spec = build_spec(protocol, &types, &fields, &detections).expect("valid specification");
    with_answered_opcodes(spec, &flows, &types, Some(&arrival)).expect("valid specification")
}

#[test]
fn given_a_spontaneous_device_message_after_an_unacknowledged_publish_then_only_the_acknowledged_flags_are_answered() {
    let spec = spec_with_answered();
    let publish = spec
        .messages
        .iter()
        .find(|message| {
            message
                .opcode
                .is_some_and(|opcode| opcode.mask.is_some() && opcode.value >> 4 == 3)
        })
        .unwrap_or_else(|| {
            panic!(
                "no masked publish type: {:?}",
                spec.messages.iter().map(|m| &m.id).collect::<Vec<_>>()
            )
        });
    let mut answered = publish.answered_opcodes.clone();
    answered.sort_unstable();
    assert_eq!(answered, vec![0x32, 0x33]);
}
