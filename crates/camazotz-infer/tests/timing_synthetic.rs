//! Modelo de tempo inferido de uma conversa sintética com horários: pedidos 0x01/0x02 a cada 100 ms, respostas 30 ms
//! depois e uma mensagem 0x90 do dispositivo a cada 1000 ms.

use camazotz_capture::{Direction, SessionId, Transport};
use camazotz_infer::{Flow, analyze, infer_spec, infer_types, with_timing};
use camazotz_spec::{DeviceRole, Protocol, Transport as SpecTransport};

const EXCHANGES: u64 = 12;
const BEATS: u64 = 6;
const MS: u64 = 1_000_000;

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

fn flows() -> Vec<Flow> {
    let mut requests = Vec::new();
    let mut responses = Vec::new();
    for exchange in 0..EXCHANGES {
        let opcode = 1 + (exchange % 2) as u8;
        requests.push([vec![opcode], body(exchange)].concat());
        responses.push([vec![0x80 | opcode], body(exchange)].concat());
    }
    for beat in 0..BEATS {
        responses.push([vec![0x90], body(100 + beat)].concat());
    }
    vec![
        datagram_flow(0, Direction::ToDevice, &requests),
        datagram_flow(0, Direction::FromDevice, &responses),
    ]
}

/// Horário por mensagem, na ordem dos fluxos: pedidos, respostas, mensagens do dispositivo.
fn times() -> Vec<Option<u64>> {
    let mut times: Vec<Option<u64>> = (0..EXCHANGES).map(|i| Some(i * 100 * MS)).collect();
    times.extend((0..EXCHANGES).map(|i| Some(i * 100 * MS + 30 * MS)));
    times.extend((0..BEATS).map(|i| Some(5_000 * MS + i * 1_000 * MS)));
    times
}

fn protocol() -> Protocol {
    Protocol {
        name: "synthetic-timing".to_string(),
        transport: SpecTransport::Udp,
        device_role: DeviceRole::Server,
        port: Some(9000),
        decryption: None,
    }
}

#[test]
fn given_timed_messages_then_the_periodic_type_gets_its_interval_and_responses_their_delay() {
    let flows = flows();
    let analyses = analyze(&flows);
    let types = infer_types(&flows, &analyses);
    let spec = infer_spec(protocol(), &flows).unwrap();
    let spec = with_timing(spec, &types, &times(), &[]).unwrap();
    let timing = spec.timing.expect("modelo de tempo");

    let interval = timing
        .types
        .iter()
        .filter_map(|t| t.interval)
        .find(|i| i.mean_ms > 500.0)
        .expect("intervalo medido");
    assert!((interval.mean_ms - 1000.0).abs() < 1.0, "{interval:?}");
    assert!(interval.stddev_ms < 1.0, "{interval:?}");
    assert_eq!(interval.samples, BEATS as u32 - 1);

    let response = timing
        .types
        .iter()
        .find_map(|t| t.response_time)
        .expect("tempo de resposta");
    assert!((response.mean_ms - 30.0).abs() < 1.0, "{response:?}");
}

#[test]
fn given_no_timestamps_then_there_is_no_timing_model() {
    let flows = flows();
    let analyses = analyze(&flows);
    let types = infer_types(&flows, &analyses);
    let spec = infer_spec(protocol(), &flows).unwrap();
    let untimed = vec![None; times().len()];
    assert!(with_timing(spec, &types, &untimed, &[]).unwrap().timing.is_none());
}
