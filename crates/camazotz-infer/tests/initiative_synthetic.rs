//! Iniciativa do dispositivo na especificação inferida, sobre uma conversa sintética: pedidos 0x01/0x02 respondidos
//! por 0x81/0x82 e uma mensagem 0x90 que o dispositivo manda sem pedido. A mensagem 0x90 é o único tipo de resposta
//! sem pedido ligado, e só ela deve sair marcada.

use camazotz_capture::{Direction, SessionId, Transport};
use camazotz_infer::{Flow, infer_spec};
use camazotz_spec::{DeviceRole, InitiativeBasis, MessageRole, Protocol, Spec, Transport as SpecTransport};

const SESSIONS: u64 = 3;
const EXCHANGES: u64 = 12;

fn datagram_flow(session: u64, direction: Direction, messages: &[Vec<u8>]) -> Flow {
    let mut data = Vec::new();
    let mut datagrams = Vec::new();
    for message in messages {
        datagrams.push(data.len()..data.len() + message.len());
        data.extend_from_slice(message);
    }
    Flow {
        session: SessionId(session),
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

/// `unsolicited` mensagens 0x90 por sessão, depois das respostas.
fn flows(unsolicited: u64) -> Vec<Flow> {
    let mut flows = Vec::new();
    for session in 0..SESSIONS {
        let mut requests = Vec::new();
        let mut responses = Vec::new();
        for exchange in 0..EXCHANGES {
            let opcode = 1 + (exchange % 2) as u8;
            let seed = session * 100 + exchange;
            requests.push([vec![opcode], body(seed)].concat());
            responses.push([vec![0x80 | opcode], body(seed)].concat());
        }
        for beat in 0..unsolicited {
            responses.push([vec![0x90], body(session * 7 + beat)].concat());
        }
        flows.push(datagram_flow(session, Direction::ToDevice, &requests));
        flows.push(datagram_flow(session, Direction::FromDevice, &responses));
    }
    flows
}

fn spec(unsolicited: u64) -> Spec {
    let protocol = Protocol {
        name: "synthetic-initiative".to_string(),
        transport: SpecTransport::Udp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    };
    infer_spec(protocol, &flows(unsolicited)).expect("especificação válida")
}

/// Os tipos de resposta marcados: (tem pedido ligado, base da iniciativa).
fn marked_responses(spec: &Spec) -> Vec<(bool, InitiativeBasis)> {
    spec.messages
        .iter()
        .filter(|message| message.role == MessageRole::Response)
        .filter_map(|message| {
            let initiative = message.initiative.as_ref()?;
            Some((message.responds_to.is_some(), initiative.basis))
        })
        .collect()
}

#[test]
fn given_a_device_message_that_repeats_without_a_request_then_only_its_type_is_marked() {
    assert_eq!(
        marked_responses(&spec(2)),
        vec![(false, InitiativeBasis::UnsolicitedRepeated)]
    );
}

#[test]
fn given_the_marked_type_then_the_evidence_lists_one_message_per_unsolicited_occurrence() {
    let spec = spec(2);
    let heartbeat = spec
        .messages
        .iter()
        .find(|message| message.initiative.is_some())
        .expect("um tipo marcado");
    assert_eq!(
        heartbeat.initiative.as_ref().unwrap().evidence.len(),
        2 * SESSIONS as usize
    );
}

#[test]
fn given_only_answered_responses_then_nothing_is_marked() {
    assert!(spec(0).messages.iter().all(|message| message.initiative.is_none()));
}
