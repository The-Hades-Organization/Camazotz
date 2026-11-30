//! Detector de texto volátil sobre uma conversa sintética de pedido e resposta em texto; eco e timestamp têm testes
//! unitários próprios e o eco é exercido de ponta a ponta no corpus Modbus (`detect_corpus`): o agrupamento em tipos
//! a montante separa as respostas sintéticas pelos dígitos da data, então elas não chegam a ser pareadas aqui.

use camazotz_capture::{Direction, SessionId, Transport};
use camazotz_infer::{Flow, infer_spec};
use camazotz_spec::{DeviceRole, MessageRole, Protocol, SemanticClass, Spec, Transport as SpecTransport};

const SESSIONS: u64 = 6;
const EXCHANGES: u64 = 24;

/// Um fluxo UDP com uma mensagem por datagrama.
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

/// Pedido: marca, id de 6 dígitos, endereço:porta do cliente (fixo por sessão) e um parâmetro. Resposta: marca, o
/// mesmo id, data e hora. Tudo de largura fixa e separado por espaços, para a divisão em campos ser previsível.
fn flows() -> Vec<Flow> {
    let mut flows = Vec::new();
    for session in 0..SESSIONS {
        let port = 50_000 + session * 137;
        let mut requests = Vec::new();
        let mut responses = Vec::new();
        for exchange in 0..EXCHANGES {
            // Ids fora de ordem: um id que cresce seria lido como contador (ver a ordem de resolução em `detect.rs`).
            let id = 100_000 + ((exchange * 37 + session * 91 + 13) * 7_919) % 899_999;
            requests.push(format!("REQ {id:06} 10.0.0.7:{port}").into_bytes());
            let (hour, minute) = (exchange % 24, (session * 11 + exchange * 5) % 60);
            responses.push(format!("RSP {id:06} {:02}/03/2025 {hour:02}:{minute:02}:15", 1 + exchange).into_bytes());
        }
        flows.push(datagram_flow(session, Direction::ToDevice, &requests));
        flows.push(datagram_flow(session, Direction::FromDevice, &responses));
    }
    flows
}

fn spec() -> Spec {
    let protocol = Protocol {
        name: "synthetic-text".to_string(),
        transport: SpecTransport::Udp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    };
    infer_spec(protocol, &flows()).expect("especificação válida")
}

fn fields_of(spec: &Spec, role: MessageRole) -> Vec<&camazotz_spec::Field> {
    spec.messages
        .iter()
        .filter(|message| message.role == role)
        .flat_map(|message| &message.fields)
        .collect()
}

#[test]
fn given_a_client_address_stable_per_session_when_inferring_then_the_request_field_is_volatile() {
    let spec = spec();
    assert!(
        fields_of(&spec, MessageRole::Request)
            .iter()
            .any(|field| field.semantics == SemanticClass::Volatile)
    );
}

#[test]
fn given_the_inferred_specification_when_round_tripping_through_json_then_it_comes_back_equal() {
    let spec = spec();
    let back = Spec::from_json(&spec.to_json().expect("serializar")).expect("ler de volta");
    assert_eq!(back, spec);
}
