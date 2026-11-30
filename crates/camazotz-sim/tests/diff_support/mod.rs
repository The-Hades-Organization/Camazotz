//! Protocolo sintético e servidores de teste para `diff` e aceitação: pedidos de 2 bytes (`0xAC`, operação) e
//! respostas de 6 bytes (`0xCA`, tipo, tamanho, contador, e dois bytes que variam por tipo).
#![allow(dead_code)] // cada arquivo de teste usa só uma parte dos auxiliares

use std::net::SocketAddr;
use std::time::Duration;

use camazotz_sim::{LinkOptions, ResponseFraming, Target};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, MessageType, Opcode, Protocol, SemanticClass,
    Spec, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

pub const OP_STATUS: u8 = 1;
pub const OP_ACK: u8 = 2;
pub const OP_UNKNOWN: u8 = 9;

fn field(name: &str, offset: usize, semantics: SemanticClass) -> Field {
    Field {
        name: name.to_string(),
        offset,
        width: 1,
        endianness: Endianness::Big,
        semantics,
        confidence: Confidence::new(1.0).expect("valid confidence"),
        evidence: vec![0],
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn opcode(value: u8) -> Opcode {
    Opcode {
        offset: 1,
        width: 1,
        endianness: Endianness::Big,
        mask: None,
        value: u64::from(value),
    }
}

fn constant(value: u8) -> SemanticClass {
    SemanticClass::Constant { value: vec![value] }
}

fn response_type(id: &str, kind: u8, tail: [Field; 2]) -> MessageType {
    let [first, second] = tail;
    MessageType {
        id: id.to_string(),
        opcode: Some(opcode(kind)),
        type_key: None,
        direction: Direction::DeviceToClient,
        role: MessageRole::Response,
        responds_to: Some(format!("{id}-request")),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![
            field("magic", 0, constant(0xCA)),
            field(
                "kind",
                1,
                SemanticClass::Enumeration {
                    values: vec![u64::from(kind)],
                },
            ),
            field("length", 2, SemanticClass::Size),
            field("seq", 3, SemanticClass::Counter),
            first,
            second,
        ],
    }
}

fn request_type(id: &str, op: u8) -> MessageType {
    MessageType {
        id: id.to_string(),
        opcode: Some(opcode(op)),
        type_key: None,
        direction: Direction::ClientToDevice,
        role: MessageRole::Request,
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: vec![
            field("magic", 0, constant(0xAC)),
            field(
                "op",
                1,
                SemanticClass::Enumeration {
                    values: vec![u64::from(op)],
                },
            ),
        ],
    }
}

pub fn spec_with(transport: Transport, device_role: DeviceRole) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_string(),
        transport,
        device_role,
        port: None,
        decryption: None,
    });
    spec.messages = vec![
        request_type("status-response-request", OP_STATUS),
        request_type("ack-response-request", OP_ACK),
        response_type(
            "status-response",
            OP_STATUS,
            [
                field("mode", 4, SemanticClass::Enumeration { values: vec![0, 1] }),
                field("tag", 5, SemanticClass::Unknown),
            ],
        ),
        response_type(
            "ack-response",
            OP_ACK,
            [field("code", 4, constant(0)), field("pad", 5, SemanticClass::Unknown)],
        ),
    ];
    spec
}

pub fn spec() -> Spec {
    spec_with(Transport::Tcp, DeviceRole::Server)
}

pub fn request(op: u8) -> Vec<u8> {
    vec![0xAC, op]
}

/// Resposta correta de um tipo, com o contador dado.
pub fn status_response(seq: u8, mode: u8, tag: u8) -> Vec<u8> {
    vec![0xCA, OP_STATUS, 6, seq, mode, tag]
}

pub fn ack_response(seq: u8) -> Vec<u8> {
    vec![0xCA, OP_ACK, 6, seq, 0, 0]
}

/// Como o servidor de teste responde; o padrão é o comportamento fiel à especificação.
#[derive(Debug, Clone, Copy)]
pub struct Behavior {
    pub mode: u8,
    pub tag: u8,
    pub frozen_counter: bool,
    pub bad_ack_size: bool,
    /// Fecha a conexão depois desta quantidade de respostas.
    pub close_after: Option<usize>,
}

impl Default for Behavior {
    fn default() -> Self {
        Self {
            mode: 1,
            tag: 0xAA,
            frozen_counter: false,
            bad_ack_size: false,
            close_after: None,
        }
    }
}

fn answer(behavior: &Behavior, op: u8, seq: u8) -> Option<Vec<u8>> {
    let seq = if behavior.frozen_counter { 0 } else { seq };
    match op {
        OP_STATUS => Some(status_response(seq, behavior.mode, behavior.tag)),
        OP_ACK => {
            let mut response = ack_response(seq);
            if behavior.bad_ack_size {
                response[2] = 9;
            }
            Some(response)
        }
        _ => None,
    }
}

/// Servidor TCP em loopback: uma sessão por conexão, contador por conexão, sem resposta a operação desconhecida.
pub async fn spawn_tcp_server(behavior: Behavior) -> Target {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let address = listener.local_addr().expect("local address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut seq = 0u8;
                let mut answered = 0usize;
                let mut buffer = [0u8; 2];
                while stream.read_exact(&mut buffer).await.is_ok() {
                    let Some(response) = answer(&behavior, buffer[1], seq) else {
                        continue;
                    };
                    seq = seq.wrapping_add(1);
                    if stream.write_all(&response).await.is_err() {
                        return;
                    }
                    answered += 1;
                    if behavior.close_after == Some(answered) {
                        return;
                    }
                }
            });
        }
    });
    Target {
        address,
        transport: Transport::Tcp,
    }
}

/// Servidor UDP em loopback com a mesma lógica de resposta.
pub async fn spawn_udp_server(behavior: Behavior) -> Target {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind loopback");
    let address: SocketAddr = socket.local_addr().expect("local address");
    tokio::spawn(async move {
        let mut seq = 0u8;
        let mut buffer = [0u8; 16];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            if length < 2 {
                continue;
            }
            if let Some(response) = answer(&behavior, buffer[1], seq) {
                seq = seq.wrapping_add(1);
                if socket.send_to(&response, peer).await.is_err() {
                    return;
                }
            }
        }
    });
    Target {
        address,
        transport: Transport::Udp,
    }
}

pub fn tcp_options() -> LinkOptions {
    // Tamanho fixo (todas as respostas têm 6 bytes): o enquadramento não pode depender do campo de tamanho, que os
    // servidores divergentes corrompem de propósito; senão o passo seguinte dessincroniza.
    let mut options = LinkOptions::new(ResponseFraming::FixedSize { size: 6 });
    options.response_timeout = Duration::from_millis(300);
    options
}

pub fn udp_options() -> LinkOptions {
    let mut options = LinkOptions::new(ResponseFraming::Datagram);
    options.response_timeout = Duration::from_millis(300);
    options
}
