//! Combinação das unidades da onda 2: estado (N2), armazenamento (N3), identidade, tempo/eventos (N4) e a montagem
//! (tamanho e checksum) numa sessão sintética, com duas instâncias de identidades e armazenamentos distintos.
//!
//! Respostas: `[op:1][tamanho:1][corpo][xor:1]`. Pedidos: `hello` 0x01, `auth` 0x02, `set` 0x03 + valor:2, `get`
//! 0x04. Mensagem espontânea: `keepalive` 0x91. Máquina: hello -> auth -> laço (set/get).

use std::time::{Duration, Instant};

use camazotz_sim::{
    DeviceStore, Fleet, FleetConfig, Identity, Options, Plan, RecordedMessage, Recording, SessionLog, SimError,
    StatePolicy, TimingMode,
};
use camazotz_spec::{
    AccessKind, ChecksumAlgorithm, ChecksumPosition, ChecksumRule, Confidence, DataAccess, DataLink, DataModel,
    DataRef, DataTarget, DeviceRole, Direction, DurationStats, Endianness, Field, FieldRule, Initiative,
    InitiativeBasis, MessageRole, MessageType, Opcode, Protocol, SemanticClass, SensitiveKind, SensitiveMark, SizeRule,
    SizeSpan, Spec, State, StateMachine, StateTag, StringEncoding, TimingModel, Transition, TransitionTag, Transport,
    TypeTiming,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
const RECORDED_SERIAL: &[u8] = b"ORIG0001";
const KEEPALIVE_MS: f64 = 40.0;

fn xor(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0, |acc, byte| acc ^ byte)
}

/// `[op][tamanho][corpo][xor]` com o tamanho e o xor corretos.
fn frame(op: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![op, u8::try_from(body.len() + 3).unwrap()];
    bytes.extend_from_slice(body);
    bytes.push(xor(&bytes));
    bytes
}

fn field(name: &str, offset: usize, width: usize, semantics: SemanticClass, rule: Option<FieldRule>) -> Field {
    Field {
        name: name.to_owned(),
        offset,
        width,
        endianness: Endianness::Big,
        semantics,
        confidence: Confidence::new(1.0).unwrap(),
        evidence: Vec::new(),
        rule,
        delimiter: None,
        width_from: None,
    }
}

fn size() -> Field {
    let rule = SizeRule {
        span: SizeSpan::WholeMessage,
        scale: 1,
        delta: 0,
    };
    field("size", 1, 1, SemanticClass::Size, Some(FieldRule::Size(rule)))
}

fn crc(offset: usize) -> Field {
    let rule = ChecksumRule {
        algorithm: ChecksumAlgorithm::Xor,
        start: 0,
        position: ChecksumPosition::End,
        endianness: Endianness::Big,
    };
    field(
        "xor",
        offset,
        1,
        SemanticClass::Checksum,
        Some(FieldRule::Checksum(rule)),
    )
}

fn message(id: &str, op: u64, request: Option<&str>, fields: Vec<Field>) -> MessageType {
    let is_request = request.is_none() && op < 0x80;
    MessageType {
        id: id.to_owned(),
        opcode: Some(Opcode {
            offset: 0,
            width: 1,
            endianness: Endianness::Big,
            mask: None,
            value: op,
        }),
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

fn transition(from: &str, to: &str, message_type: &str, tag: TransitionTag) -> Transition {
    Transition {
        from: from.to_owned(),
        to: to.to_owned(),
        message_type: message_type.to_owned(),
        direction: if message_type.ends_with("request") {
            Direction::ClientToDevice
        } else {
            Direction::DeviceToClient
        },
        count: 1,
        evidence: Vec::new(),
        tags: vec![tag],
    }
}

fn spec() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    let text = SemanticClass::String {
        encoding: StringEncoding::Ascii,
    };
    let mut keepalive = message("keepalive", 0x91, None, vec![size(), crc(2)]);
    keepalive.initiative = Some(Initiative {
        basis: InitiativeBasis::UnsolicitedRepeated,
        evidence: Vec::new(),
    });
    spec.messages = vec![
        message("hello-request", 0x01, None, Vec::new()),
        message(
            "hello-response",
            0x81,
            Some("hello-request"),
            vec![size(), field("serial", 2, 8, text, None), crc(10)],
        ),
        message("auth-request", 0x02, None, Vec::new()),
        message("auth-response", 0x82, Some("auth-request"), vec![size(), crc(2)]),
        message(
            "set-request",
            0x03,
            None,
            vec![field("value", 1, 2, SemanticClass::Unknown, None)],
        ),
        message("set-response", 0x83, Some("set-request"), vec![size(), crc(2)]),
        message("get-request", 0x04, None, Vec::new()),
        message(
            "get-response",
            0x84,
            Some("get-request"),
            vec![size(), field("value", 2, 2, SemanticClass::Unknown, None), crc(4)],
        ),
        keepalive,
    ];
    spec.sensitive = vec![SensitiveMark {
        message: "hello-response".to_owned(),
        field: "serial".to_owned(),
        kind: SensitiveKind::Serial,
        path: None,
    }];
    let state = |id: &str, tags| State {
        id: id.to_owned(),
        tags,
        ends: 0,
    };
    spec.states = Some(StateMachine {
        initial: "s0".to_owned(),
        k: 2,
        sessions: 3,
        confidence: Confidence::new(1.0).unwrap(),
        states: vec![
            state("s0", vec![StateTag::Handshake]),
            state("s1", vec![StateTag::Handshake]),
            state("s2", vec![StateTag::Handshake]),
            state("s3", vec![]),
            state("s4", vec![StateTag::Loop]),
            state("s5", vec![StateTag::Loop]),
            state("s6", vec![StateTag::Loop]),
        ],
        transitions: vec![
            transition("s0", "s1", "hello-request", TransitionTag::Handshake),
            transition("s1", "s2", "hello-response", TransitionTag::Handshake),
            transition("s2", "s3", "auth-request", TransitionTag::Authentication),
            transition("s3", "s4", "auth-response", TransitionTag::Authentication),
            transition("s4", "s5", "set-request", TransitionTag::Loop),
            transition("s5", "s4", "set-response", TransitionTag::Loop),
            transition("s4", "s6", "get-request", TransitionTag::Loop),
            transition("s6", "s4", "get-response", TransitionTag::Loop),
        ],
        notes: Vec::new(),
    });
    spec.data = Some(DataModel {
        access: vec![DataAccess {
            message: "set-request".to_owned(),
            kind: AccessKind::Write,
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
        }],
        links: vec![DataLink {
            write: DataRef {
                message: "set-request".to_owned(),
                target: DataTarget::Field { index: 0 },
            },
            read: DataRef {
                message: "get-response".to_owned(),
                target: DataTarget::Field { index: 1 },
            },
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
        }],
    });
    let stats = DurationStats {
        samples: 10,
        mean_ms: KEEPALIVE_MS,
        stddev_ms: 0.0,
        min_ms: KEEPALIVE_MS,
        max_ms: KEEPALIVE_MS,
    };
    spec.timing = Some(TimingModel {
        types: vec![TypeTiming {
            message: "keepalive".to_owned(),
            interval: Some(stats),
            response_time: None,
        }],
        idle_timeout: None,
        reconnect_delay: None,
    });
    spec
}

fn recorded(direction: Direction, bytes: Vec<u8>) -> RecordedMessage {
    RecordedMessage { direction, bytes }
}

fn recording() -> Recording {
    let pairs: [(Vec<u8>, Vec<u8>); 4] = [
        (vec![0x01], frame(0x81, RECORDED_SERIAL)),
        (vec![0x02], frame(0x82, &[])),
        (vec![0x03, 0x00, 0x10], frame(0x83, &[])),
        (vec![0x04], frame(0x84, &[0x00, 0x10])),
    ];
    let mut messages = vec![recorded(Direction::DeviceToClient, frame(0x91, &[]))];
    for (request, response) in pairs {
        messages.push(recorded(Direction::ClientToDevice, request));
        messages.push(recorded(Direction::DeviceToClient, response));
    }
    Recording::new(messages).unwrap()
}

fn plan() -> Plan {
    Plan::build(spec(), &recording())
        .unwrap()
        .with_state_policy(StatePolicy::Strict)
}

#[derive(Clone, Default)]
struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn identity(serial: &str, index: usize) -> Identity {
    Identity::explicit(Some(serial), None, 7, index).unwrap()
}

fn fleet(seed: u64) -> Fleet {
    let config = FleetConfig {
        identities: vec![identity("FICT0001", 0), identity("FICT0002", 1)],
        allow_captured_identity: false,
        options: Options {
            timing: TimingMode::Recorded,
            seed: Some(seed),
            ..Options::default()
        },
        events: None,
    };
    let log = SessionLog::with_system_clock(Box::new(Sink::default()));
    // Armazenamento próprio por instância; o estado da conversa já é por sessão.
    Fleet::with_setup(&plan(), &log, config, |_, plan| {
        plan.with_store(std::sync::Arc::new(DeviceStore::in_memory()))
    })
    .unwrap()
}

/// Cliente de uma instância: um leitor de quadros em tarefa própria separa o que o peer manda de forma espontânea.
struct Client {
    writer: tokio::net::tcp::OwnedWriteHalf,
    frames: mpsc::UnboundedReceiver<Vec<u8>>,
    keepalives: Vec<(Instant, Vec<u8>)>,
}

impl Client {
    async fn connect(address: std::net::SocketAddr) -> Self {
        let (mut reader, writer) = TcpStream::connect(address).await.unwrap().into_split();
        let (sender, frames) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 2];
                if reader.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut rest = vec![0u8; usize::from(head[1]).saturating_sub(2)];
                if reader.read_exact(&mut rest).await.is_err() {
                    return;
                }
                let mut bytes = head.to_vec();
                bytes.extend(rest);
                if sender.send(bytes).is_err() {
                    return;
                }
            }
        });
        Self {
            writer,
            frames,
            keepalives: Vec::new(),
        }
    }

    async fn send(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).await.unwrap();
    }

    /// A próxima mensagem que não é keepalive (os keepalives ficam guardados com o instante em que chegaram).
    async fn reply(&mut self) -> Vec<u8> {
        loop {
            let bytes = timeout(WAIT, self.frames.recv())
                .await
                .unwrap()
                .expect("conexão fechada");
            if bytes[0] == 0x91 {
                self.keepalives.push((Instant::now(), bytes));
            } else {
                return bytes;
            }
        }
    }

    /// Nada além de keepalives chega em `window`.
    async fn silent_for(&mut self, window: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + window;
        while let Ok(Some(bytes)) = tokio::time::timeout_at(deadline, self.frames.recv()).await {
            if bytes[0] != 0x91 {
                return false;
            }
            self.keepalives.push((Instant::now(), bytes));
        }
        true
    }
}

fn assert_well_formed(frame: &[u8]) {
    assert_eq!(usize::from(frame[1]), frame.len(), "tamanho: {frame:02x?}");
    assert_eq!(
        *frame.last().unwrap(),
        xor(&frame[..frame.len() - 1]),
        "xor: {frame:02x?}"
    );
}

async fn serve(
    fleet: Fleet,
) -> (
    Vec<std::net::SocketAddr>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), SimError>>,
) {
    let mut listeners = Vec::new();
    for _ in 0..fleet.len() {
        listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let addresses = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(async move {
        fleet
            .serve_tcp(listeners, async {
                stopped.await.ok();
            })
            .await
    });
    (addresses, stop, serving)
}

#[tokio::test]
async fn two_instances_run_the_whole_stack_with_their_own_identity_storage_and_state() {
    let (addresses, stop, serving) = serve(fleet(42)).await;
    let mut clients = vec![Client::connect(addresses[0]).await, Client::connect(addresses[1]).await];

    // Aperto de mão: cada instância responde com a própria identidade, tamanho e xor refeitos.
    let mut serials = Vec::new();
    for client in &mut clients {
        client.send(&[0x01]).await;
        let hello = client.reply().await;
        assert_well_formed(&hello);
        assert_eq!(hello[0], 0x81);
        assert_ne!(&hello[2..10], RECORDED_SERIAL, "serial gravado vazou");
        serials.push(hello[2..10].to_vec());
    }
    assert_ne!(serials[0], serials[1]);
    assert_eq!(serials[0], b"FICT0001");
    assert_eq!(serials[1], b"FICT0002");

    // Estado (strict): pedido do laço antes da autenticação não é respondido, e a sessão segue viva.
    for client in &mut clients {
        client.send(&[0x04]).await;
        assert!(
            client.silent_for(Duration::from_millis(150)).await,
            "respondeu fora de ordem"
        );
    }
    for client in &mut clients {
        client.send(&[0x02]).await;
        let auth = client.reply().await;
        assert_well_formed(&auth);
        assert_eq!(auth[0], 0x82);
    }

    // Armazenamento: cada instância devolve o valor que ela mesma recebeu, sem tocar na outra.
    let written = [[0x20, 0x01], [0x30, 0x02]];
    for (client, value) in clients.iter_mut().zip(written) {
        client.send(&[0x03, value[0], value[1]]).await;
        let ack = client.reply().await;
        assert_well_formed(&ack);
        assert_eq!(ack[0], 0x83);
    }
    for (client, value) in clients.iter_mut().zip(written) {
        client.send(&[0x04]).await;
        let read = client.reply().await;
        assert_well_formed(&read);
        assert_eq!(&read[2..4], value, "a leitura não devolveu o valor escrito");
    }

    // Tempo: o keepalive sai no ritmo medido, pelo mesmo caminho de montagem (tamanho e xor corretos).
    for client in &mut clients {
        assert!(client.silent_for(Duration::from_millis(400)).await);
        assert!(client.keepalives.len() >= 3, "keepalives: {}", client.keepalives.len());
        for (_, bytes) in &client.keepalives {
            assert_well_formed(bytes);
        }
        let gaps: Vec<_> = client.keepalives.windows(2).map(|pair| pair[1].0 - pair[0].0).collect();
        let mean = gaps.iter().sum::<Duration>() / u32::try_from(gaps.len()).unwrap();
        assert!(
            mean >= Duration::from_millis(15) && mean <= Duration::from_millis(200),
            "ritmo: {mean:?}"
        );
    }

    stop.send(()).unwrap();
    timeout(WAIT, serving).await.unwrap().unwrap().unwrap();
}
