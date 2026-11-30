//! Spec com constante de largura 1 e valor gravado de 4 bytes (campo de largura aberta cujas amostras eram iguais):
//! o simulador responde ao pedido gravado em vez de deixá-lo sem resposta.

use std::time::Duration;

use camazotz_sim::{Options, Plan, RecordedMessage, Recording, SessionLog, Simulator};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, MessageType, Opcode, Protocol, SemanticClass,
    Spec, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
const REQUEST: [u8; 6] = [0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0x07];
const RESPONSE: [u8; 3] = [0x81, 0x00, 0x09];

fn opcode(value: u64) -> Opcode {
    Opcode {
        offset: 0,
        width: 1,
        endianness: Endianness::Big,
        mask: None,
        value,
    }
}

fn wide_constant() -> Field {
    Field {
        name: "tag".to_owned(),
        offset: 1,
        width: 1,
        endianness: Endianness::Big,
        semantics: SemanticClass::Constant {
            value: vec![0xaa, 0xbb, 0xcc, 0xdd],
        },
        confidence: Confidence::new(1.0).unwrap(),
        evidence: Vec::new(),
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn message(id: &str, op: u64, request: Option<&str>, fields: Vec<Field>) -> MessageType {
    let is_request = request.is_none();
    MessageType {
        id: id.to_owned(),
        opcode: Some(opcode(op)),
        type_key: None,
        direction: if is_request {
            Direction::ClientToDevice
        } else {
            Direction::DeviceToClient
        },
        role: if is_request {
            MessageRole::Request
        } else {
            MessageRole::Response
        },
        responds_to: request.map(str::to_owned),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields,
    }
}

fn recorded(direction: Direction, bytes: &[u8]) -> RecordedMessage {
    RecordedMessage {
        direction,
        bytes: bytes.to_vec(),
    }
}

#[tokio::test]
async fn given_a_constant_longer_than_its_width_when_the_recorded_request_arrives_then_it_is_answered() {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = vec![
        message("query", 0x01, None, vec![wide_constant()]),
        message("answer", 0x81, Some("query"), Vec::new()),
    ];
    let recording = Recording::new(vec![
        recorded(Direction::ClientToDevice, &REQUEST),
        recorded(Direction::DeviceToClient, &RESPONSE),
    ])
    .unwrap();
    let plan = Plan::build(spec, &recording).unwrap();
    let log = SessionLog::new(Box::new(std::io::sink()), Box::new(std::time::SystemTime::now));
    let simulator = Simulator::new(plan, log, Options::default());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        simulator
            .serve_tcp(listener, async {
                stopped.await.ok();
            })
            .await
    });
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&REQUEST).await.unwrap();
    let mut answer = [0u8; RESPONSE.len()];
    timeout(WAIT, client.read_exact(&mut answer)).await.unwrap().unwrap();
    assert_eq!(answer, RESPONSE);
    stop.send(()).unwrap();
    timeout(WAIT, task).await.unwrap().unwrap().unwrap();
}
