//! Ganchos de comportamento (N5) em loopback TCP, sobre o protocolo binário sintético de leitura e escrita.
//!
//! Escrita `W | reg | valor:2` -> `A`; leitura `R | reg` -> `V | valor:2`.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use camazotz_sim::{
    Call, ConnectionUpgrade, DeviceStream, HookReply, Hooks, Options, Plan, RecordedMessage, Recording, Rejection,
    ReplyEdit, SessionClosed, SessionLog, SessionOpened, SimError, Simulator, StreamItem, StreamSource, UpgradeReply,
    UpgradedConnection, WriteDecision,
};
use camazotz_spec::{
    AccessKind, Confidence, DataAccess, DataLink, DataModel, DataRef, DataTarget, DeviceRole, Direction, Endianness,
    Field, MessageRole, MessageType, Protocol, SemanticClass, Spec, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

fn field(name: &str, offset: usize, width: usize, semantics: SemanticClass) -> Field {
    Field {
        name: name.to_owned(),
        offset,
        width,
        endianness: Endianness::Big,
        semantics,
        confidence: Confidence::new(1.0).unwrap(),
        evidence: Vec::new(),
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn constant(name: &str, bytes: &[u8]) -> Field {
    field(name, 0, bytes.len(), SemanticClass::Constant { value: bytes.to_vec() })
}

fn message(id: &str, role: MessageRole, responds_to: Option<&str>, fields: Vec<Field>) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode: None,
        direction: match role {
            MessageRole::Request => Direction::ClientToDevice,
            _ => Direction::DeviceToClient,
        },
        role,
        responds_to: responds_to.map(str::to_owned),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        type_key: None,
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields,
    }
}

fn spec_with(messages: Vec<MessageType>, links: Vec<(DataRef, DataRef)>) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = messages;
    spec.data = Some(DataModel {
        access: vec![DataAccess {
            message: "set".to_owned(),
            kind: AccessKind::Write,
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
        }],
        links: links
            .into_iter()
            .map(|(write, read)| DataLink {
                write,
                read,
                confidence: Confidence::new(1.0).unwrap(),
                evidence: Vec::new(),
            })
            .collect(),
    });
    spec
}

fn recording(pairs: &[(&[u8], &[u8])]) -> Recording {
    Recording::new(
        pairs
            .iter()
            .flat_map(|(request, response)| {
                [
                    RecordedMessage {
                        direction: Direction::ClientToDevice,
                        bytes: request.to_vec(),
                    },
                    RecordedMessage {
                        direction: Direction::DeviceToClient,
                        bytes: response.to_vec(),
                    },
                ]
            })
            .collect(),
    )
    .unwrap()
}

fn data_ref(message: &str, target: DataTarget) -> DataRef {
    DataRef {
        message: message.to_owned(),
        target,
    }
}

const WRITE_RECORDED: &[u8] = b"W\x01\x00\x10";
const READ: &[u8] = b"R\x01";
const VALUE_RECORDED: &[u8] = b"V\x00\x10";

fn binary_spec() -> Spec {
    spec_with(
        vec![
            message(
                "set",
                MessageRole::Request,
                None,
                vec![
                    constant("op", b"W"),
                    field("reg", 1, 1, SemanticClass::Unknown),
                    field("value", 2, 2, SemanticClass::Unknown),
                ],
            ),
            message("ack", MessageRole::Response, Some("set"), vec![constant("ack", b"A")]),
            message(
                "get",
                MessageRole::Request,
                None,
                vec![constant("op", b"R"), field("reg", 1, 1, SemanticClass::Unknown)],
            ),
            message(
                "val",
                MessageRole::Response,
                Some("get"),
                vec![constant("op", b"V"), field("value", 1, 2, SemanticClass::Unknown)],
            ),
        ],
        vec![(
            data_ref("set", DataTarget::Field { index: 2 }),
            data_ref("val", DataTarget::Field { index: 1 }),
        )],
    )
}

fn plan() -> Plan {
    Plan::build(
        binary_spec(),
        &recording(&[(WRITE_RECORDED, b"A"), (READ, VALUE_RECORDED)]),
    )
    .unwrap()
}

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SharedBuffer {
    fn entries(&self) -> Vec<serde_json::Value> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }
}

struct Running {
    address: std::net::SocketAddr,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), SimError>>,
    log: SharedBuffer,
}

impl Running {
    async fn stop(self) -> SharedBuffer {
        self.stop.send(()).unwrap();
        timeout(WAIT, self.task).await.unwrap().unwrap().unwrap();
        self.log
    }
}

async fn start(hooks: Option<Arc<dyn Hooks>>) -> Running {
    let log = SharedBuffer::default();
    let clock = Box::new(|| UNIX_EPOCH + Duration::from_secs(1_000_000_000));
    let session_log = SessionLog::new(Box::new(log.clone()), clock);
    let mut simulator = Simulator::new(plan(), session_log, Options::default());
    if let Some(hooks) = hooks {
        simulator = simulator.with_hooks(hooks);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        simulator
            .serve_tcp(listener, async {
                stopped.await.ok();
            })
            .await
    });
    Running {
        address,
        stop,
        task,
        log,
    }
}

async fn read_exactly(stream: &mut TcpStream, length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    timeout(WAIT, stream.read_exact(&mut bytes)).await.unwrap().unwrap();
    bytes
}

async fn ask(stream: &mut TcpStream, request: &[u8], response_length: usize) -> Vec<u8> {
    stream.write_all(request).await.unwrap();
    read_exactly(stream, response_length).await
}

#[derive(Default)]
struct Probe {
    opened: AtomicU64,
    closed: AtomicU64,
}

impl Hooks for Probe {
    fn session_opened(&self, _opened: SessionOpened) {
        self.opened.fetch_add(1, Ordering::SeqCst);
    }

    fn session_closed(&self, _closed: SessionClosed<'_>) {
        self.closed.fetch_add(1, Ordering::SeqCst);
    }
}

struct Scripted {
    mode: &'static str,
}

impl Hooks for Scripted {
    fn on_write(&self, call: &Call<'_>) -> WriteDecision {
        if self.mode == "reject" && call.request_field("value") == Some(&[0xff, 0xff][..]) {
            return WriteDecision::Reject(Rejection::with_reply("value out of range", "ack", b"N".to_vec()));
        }
        WriteDecision::Accept
    }

    fn before_respond(&self, call: &Call<'_>, edit: &mut ReplyEdit) {
        match self.mode {
            "set" if call.message_type == "val" => {
                // O gancho vê o rascunho do simulador e troca o campo.
                assert_eq!(call.draft_field("value"), Some(&VALUE_RECORDED[1..]));
                edit.set_field("value", vec![0x12, 0x34]);
            }
            "suppress" if call.message_type == "val" => {
                edit.suppress();
            }
            "replace" if call.message_type == "val" => {
                edit.replace_all(b"V\x00\x01".to_vec());
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn without_hooks_the_reply_is_the_simulator_own_and_stays_at_its_level() {
    let server = start(None).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    assert_eq!(ask(&mut client, READ, 3).await, VALUE_RECORDED);
    let log = server.stop().await;
    assert!(log.entries().iter().all(|entry| entry["level"] != "behavior"));
}

#[tokio::test]
async fn before_respond_swaps_a_field_and_the_log_marks_behavior_and_origin() {
    let server = start(Some(Arc::new(Scripted { mode: "set" }))).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    assert_eq!(ask(&mut client, READ, 3).await, b"V\x12\x34");
    let log = server.stop().await;
    let sent = log
        .entries()
        .into_iter()
        .find(|entry| entry["event"] == "sent")
        .unwrap();
    assert_eq!(sent["level"], "behavior");
    assert!(sent.to_string().contains("hook: before_respond"), "{sent}");
}

#[tokio::test]
async fn replace_all_sends_exactly_what_the_hook_built() {
    let server = start(Some(Arc::new(Scripted { mode: "replace" }))).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    assert_eq!(ask(&mut client, READ, 3).await, b"V\x00\x01");
    server.stop().await;
}

#[tokio::test]
async fn suppress_sends_nothing_and_the_session_goes_on() {
    let server = start(Some(Arc::new(Scripted { mode: "suppress" }))).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    client.write_all(READ).await.unwrap();
    // Nada chega para a leitura suprimida; a escrita seguinte ainda é respondida.
    assert_eq!(ask(&mut client, WRITE_RECORDED, 1).await, b"A");
    server.stop().await;
}

#[tokio::test]
async fn on_write_reject_keeps_the_value_out_of_the_store_and_sends_the_hook_reply() {
    let server = start(Some(Arc::new(Scripted { mode: "reject" }))).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    assert_eq!(ask(&mut client, b"W\x01\xff\xff", 1).await, b"N");
    // O valor recusado não foi guardado: a leitura devolve o gravado.
    assert_eq!(ask(&mut client, READ, 3).await, VALUE_RECORDED);
    // Uma escrita aceita continua valendo.
    assert_eq!(ask(&mut client, b"W\x01\x00\x42", 1).await, b"A");
    assert_eq!(ask(&mut client, READ, 3).await, b"V\x00\x42");
    let log = server.stop().await;
    assert!(
        log.entries()
            .iter()
            .any(|entry| entry["event"] == "refused" && entry.to_string().contains("value out of range"))
    );
}

#[tokio::test]
async fn session_opened_and_closed_are_called_once_per_connection() {
    let probe = Arc::new(Probe::default());
    let server = start(Some(probe.clone())).await;
    for _ in 0..2 {
        let mut client = TcpStream::connect(server.address).await.unwrap();
        assert_eq!(ask(&mut client, READ, 3).await, VALUE_RECORDED);
    }
    timeout(WAIT, async {
        while probe.closed.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    server.stop().await;
    assert_eq!(probe.opened.load(Ordering::SeqCst), 2);
    assert_eq!(probe.closed.load(Ordering::SeqCst), 2);
}

/// Responde o que a especificação não conhece e segura a leitura conhecida (long-poll).
struct LongPoll {
    hold: Duration,
}

impl Hooks for LongPoll {
    fn answer_unknown(&self, call: &Call<'_>) -> Option<HookReply> {
        // Simulador de um dispositivo só: sem instância.
        assert_eq!(call.instance, None);
        (call.request.first() == Some(&b'Q')).then(|| HookReply::new("pong", b"P".to_vec()).after(self.hold))
    }

    fn before_respond(&self, call: &Call<'_>, edit: &mut ReplyEdit) {
        if call.message_type == "val" {
            edit.delay(self.hold);
        }
    }
}

#[tokio::test]
async fn answer_unknown_replies_to_a_request_outside_the_spec_after_the_hook_delay() {
    let hold = Duration::from_millis(300);
    let server = start(Some(Arc::new(LongPoll { hold }))).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    let asked = tokio::time::Instant::now();
    assert_eq!(ask(&mut client, b"Q", 1).await, b"P");
    assert!(asked.elapsed() >= hold, "answered after {:?}", asked.elapsed());
    // A leitura conhecida também espera o que o gancho pediu.
    let asked = tokio::time::Instant::now();
    assert_eq!(ask(&mut client, READ, 3).await, VALUE_RECORDED);
    assert!(asked.elapsed() >= hold, "answered after {:?}", asked.elapsed());
    drop(client);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let log = server.stop().await;
    let entries = log.entries();
    let sent = entries
        .iter()
        .find(|entry| entry["event"] == "sent" && entry["message_type"] == "pong")
        .unwrap();
    assert_eq!(sent["level"], "behavior");
    assert!(sent.to_string().contains("hook: answer_unknown"), "{sent}");
    // O pedido respondido pelo gancho não conta como sem resposta.
    assert!(
        entries
            .iter()
            .all(|entry| entry["fallback_reason"] != "unknown_request")
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry["event"] == "summary" && entry.to_string().contains("unknown_requests=0"))
    );
}

#[tokio::test]
async fn without_answer_unknown_a_request_outside_the_spec_stays_unanswered() {
    let server = start(Some(Arc::new(Probe::default()))).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    client.write_all(b"Q").await.unwrap();
    // A sessão continua: a leitura seguinte é respondida, e o pedido sem resposta fica no log.
    assert_eq!(ask(&mut client, READ, 3).await, VALUE_RECORDED);
    let log = server.stop().await;
    assert!(
        log.entries()
            .iter()
            .any(|entry| entry["fallback_reason"] == "unknown_request")
    );
}

/// Fonte sintética: `S | n`, um pedaço a cada `every`, até `limit` pedaços (sem limite, para sempre).
struct Counter {
    sent: u8,
    every: Duration,
    limit: Option<u8>,
}

impl StreamSource for Counter {
    fn next_item(&mut self) -> Option<StreamItem> {
        if self.limit.is_some_and(|limit| self.sent >= limit) {
            return None;
        }
        self.sent = self.sent.wrapping_add(1);
        Some(StreamItem::new(self.every, vec![b'S', self.sent]))
    }
}

/// A leitura conhecida liga o fluxo; o pedido `X`, que a especificação não conhece, o desliga com a resposta `K`.
struct Streamer {
    every: Duration,
    limit: Option<u8>,
}

impl Hooks for Streamer {
    fn before_respond(&self, call: &Call<'_>, edit: &mut ReplyEdit) {
        if call.message_type == "val" {
            let source = Counter {
                sent: 0,
                every: self.every,
                limit: self.limit,
            };
            edit.start_stream(DeviceStream::new("counter", source));
        }
    }

    fn answer_unknown(&self, call: &Call<'_>) -> Option<HookReply> {
        (call.request.first() == Some(&b'X')).then(|| HookReply::new("stopped", b"K".to_vec()).stopping_stream())
    }
}

/// Um simulador com o log à mão, para pedir os contadores de `--stats`.
async fn start_with_stats(hooks: Arc<dyn Hooks>) -> (Running, SessionLog) {
    let log = SharedBuffer::default();
    let clock = Box::new(|| UNIX_EPOCH + Duration::from_secs(1_000_000_000));
    let session_log = SessionLog::new(Box::new(log.clone()), clock);
    let stats = session_log.handle();
    let simulator = Simulator::new(plan(), session_log, Options::default()).with_hooks(hooks);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        simulator
            .serve_tcp(listener, async {
                stopped.await.ok();
            })
            .await
    });
    (
        Running {
            address,
            stop,
            task,
            log,
        },
        stats,
    )
}

/// Lê uma mensagem do fluxo misto: `S | n` (pedaço), `V | valor:2` (resposta) ou `K` (fim).
async fn next_message(stream: &mut TcpStream) -> Vec<u8> {
    let head = read_exactly(stream, 1).await;
    let rest = match head[0] {
        b'S' => 1,
        b'V' => 2,
        _ => 0,
    };
    [head, read_exactly(stream, rest).await].concat()
}

#[tokio::test]
async fn a_hook_stream_runs_interleaved_with_replies_until_the_hook_stops_it() {
    let every = Duration::from_millis(20);
    let (server, stats) = start_with_stats(Arc::new(Streamer { every, limit: None })).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    // A resposta sai antes do primeiro pedaço.
    assert_eq!(ask(&mut client, READ, 3).await, VALUE_RECORDED);
    let started = tokio::time::Instant::now();
    for n in 1..=5u8 {
        assert_eq!(next_message(&mut client).await, [b'S', n]);
    }
    // Cinco pedaços a cada 20 ms: o ritmo é o da fonte, não uma rajada.
    assert!(started.elapsed() >= every * 4, "five items in {:?}", started.elapsed());
    // Um pedido no meio do fluxo é respondido; a resposta dele liga um fluxo novo, que toma o lugar do anterior.
    client.write_all(READ).await.unwrap();
    let mut after_reply: Option<u8> = None;
    while after_reply.is_none_or(|count| count < 3) {
        let message = next_message(&mut client).await;
        match (message[0], after_reply) {
            (b'V', None) => after_reply = Some(0),
            (b'S', None) => {}
            (b'S', Some(count)) => {
                assert_eq!(message[1], count + 1, "the new stream starts over");
                after_reply = Some(count + 1);
            }
            (other, _) => panic!("unexpected byte {other}"),
        }
    }
    client.write_all(b"X").await.unwrap();
    while next_message(&mut client).await != b"K" {}
    // Depois do `K`, nada mais sai.
    let mut byte = [0u8; 1];
    assert!(
        timeout(every * 5, client.read(&mut byte)).await.is_err(),
        "the stream kept going after it was stopped"
    );
    stats.stats(Duration::from_secs(1)).unwrap();
    drop(client);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let entries = server.stop().await.entries();
    let notes: Vec<String> = entries
        .iter()
        .filter(|entry| entry["event"] == "hook" && entry["message_type"] == "counter")
        .map(|entry| entry["detail"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        notes,
        [
            "stream started",
            "stream ended: replaced by a new stream",
            "stream started",
            "stream ended: stopped by a hook"
        ]
    );
    // Pedaço não vira linha de log: só conta.
    assert!(
        entries
            .iter()
            .all(|entry| entry["message_type"] != "counter" || entry["event"] == "hook")
    );
    let counted = entries.iter().find(|entry| entry["event"] == "stats").unwrap();
    let streamed = counted["stats"]["streamed"].as_u64().unwrap();
    assert!(streamed >= 8, "{counted}");
    assert_eq!(counted["stats"]["streamed_by_type"]["counter"].as_u64(), Some(streamed));
    assert_eq!(counted["stats"]["streamed_bytes"].as_u64(), Some(streamed * 2));
}

#[tokio::test]
async fn a_hook_stream_that_ends_by_itself_is_logged_and_the_session_goes_on() {
    let every = Duration::from_millis(10);
    let (server, _stats) = start_with_stats(Arc::new(Streamer { every, limit: Some(3) })).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    assert_eq!(ask(&mut client, READ, 3).await, VALUE_RECORDED);
    for n in 1..=3u8 {
        assert_eq!(next_message(&mut client).await, [b'S', n]);
    }
    // A fonte acabou; a sessão continua atendendo.
    tokio::time::sleep(every * 3).await;
    client.write_all(b"X").await.unwrap();
    assert_eq!(next_message(&mut client).await, b"K");
    drop(client);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let entries = server.stop().await.entries();
    assert!(
        entries
            .iter()
            .any(|entry| { entry["event"] == "hook" && entry["detail"] == "stream ended: the stream source ended" })
    );
}

/// Protocolo sintético depois da troca: mensagens de dois bytes; `E x` ecoa `x`, `C _` fecha com `Z`, o resto é
/// ignorado. Byte solto espera o par.
struct Echo;

impl UpgradedConnection for Echo {
    fn on_bytes(&mut self, input: &mut Vec<u8>) -> UpgradeReply {
        let mut out = Vec::new();
        while input.len() >= 2 {
            let message: Vec<u8> = input.drain(..2).collect();
            match message[0] {
                b'E' => out.push(message[1]),
                b'C' => {
                    out.push(b'Z');
                    return UpgradeReply::close(out);
                }
                _ => {}
            }
        }
        UpgradeReply::send(out)
    }
}

/// O pedido `U`, que a especificação não conhece, responde `G` e troca a conexão para [`Echo`]; com `stream`, liga
/// também o fluxo de dois pedaços.
struct Upgrader {
    stream: bool,
}

impl Hooks for Upgrader {
    fn answer_unknown(&self, call: &Call<'_>) -> Option<HookReply> {
        if call.request.first() != Some(&b'U') {
            return None;
        }
        let mut reply = HookReply::new("upgraded", b"G".to_vec()).upgrading(ConnectionUpgrade::new("echo", Echo));
        if self.stream {
            let source = Counter {
                sent: 0,
                every: Duration::from_millis(10),
                limit: Some(2),
            };
            reply = reply.with_stream(DeviceStream::new("counter", source));
        }
        Some(reply)
    }
}

fn upgrade_notes(entries: &[serde_json::Value]) -> Vec<String> {
    entries
        .iter()
        .filter(|entry| entry["event"] == "hook" && entry["message_type"] == "echo")
        .map(|entry| entry["detail"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn an_upgraded_connection_hands_the_peer_bytes_to_the_hook_until_it_closes() {
    let server = start(Some(Arc::new(Upgrader { stream: false }))).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    assert_eq!(ask(&mut client, b"U", 1).await, b"G");
    // Uma leitura que a especificação conhece já não é enquadrada por ela: vai para o tratador, que a ignora.
    client.write_all(READ).await.unwrap();
    // Mensagem partida em duas escritas: o tratador espera o resto.
    client.write_all(b"E").await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(ask(&mut client, b"a", 1).await, b"a");
    // Várias mensagens numa escrita, a última fecha.
    client.write_all(b"EbCx").await.unwrap();
    assert_eq!(read_exactly(&mut client, 2).await, b"bZ");
    let mut rest = Vec::new();
    timeout(WAIT, client.read_to_end(&mut rest)).await.unwrap().unwrap();
    assert!(rest.is_empty(), "bytes after the close: {rest:?}");
    let entries = server.stop().await.entries();
    assert_eq!(
        upgrade_notes(&entries),
        ["connection upgraded", "upgraded connection ended: closed by the hook"]
    );
    // Só o pedido que trocou o protocolo entra no log como recebido.
    let received = entries.iter().filter(|entry| entry["event"] == "received").count();
    assert_eq!(received, 1, "{entries:?}");
}

#[tokio::test]
async fn an_upgraded_connection_runs_with_a_device_stream_and_ends_when_the_peer_leaves() {
    let server = start(Some(Arc::new(Upgrader { stream: true }))).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    assert_eq!(ask(&mut client, b"U", 1).await, b"G");
    for n in 1..=2u8 {
        assert_eq!(read_exactly(&mut client, 2).await, [b'S', n]);
    }
    assert_eq!(ask(&mut client, b"Eq", 1).await, b"q");
    drop(client);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let entries = server.stop().await.entries();
    assert_eq!(
        upgrade_notes(&entries),
        [
            "connection upgraded",
            "upgraded connection ended: the peer closed the connection"
        ]
    );
    assert!(!entries.iter().any(|entry| entry["event"] == "error"), "{entries:?}");
}
