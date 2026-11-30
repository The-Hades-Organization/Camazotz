//! N2: o simulador segue a máquina de estados da especificação.
//!
//! Protocolo sintético: aperto de mão (`hello`), autenticação (`auth`), polling (`poll`) e fechamento (`close`), cada
//! um com pedido (0x0n) e resposta (0x8n).

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use camazotz_sim::{DeviationKind, Options, Plan, RecordedMessage, Recording, SessionLog, Simulator, StatePolicy};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, FidelityLevel, MessageRole, MessageType, Opcode, Protocol, Spec,
    State, StateMachine, StateTag, Transition, TransitionTag, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

const HELLO: [u8; 1] = [0x01];
const AUTH: [u8; 1] = [0x02];
const POLL: [u8; 1] = [0x03];
const CLOSE: [u8; 1] = [0x04];
const STATUS: [u8; 1] = [0x05];

fn message(id: &str, op: u64, request: Option<&str>) -> MessageType {
    let is_request = request.is_none();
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
        fields: Vec::new(),
    }
}

fn transition(from: &str, to: &str, message_type: &str, tags: Vec<TransitionTag>) -> Transition {
    let direction = if message_type.ends_with("request") {
        Direction::ClientToDevice
    } else {
        Direction::DeviceToClient
    };
    Transition {
        from: from.to_owned(),
        to: to.to_owned(),
        message_type: message_type.to_owned(),
        direction,
        count: 1,
        evidence: Vec::new(),
        tags,
    }
}

fn state(id: &str, tags: Vec<StateTag>) -> State {
    State {
        id: id.to_owned(),
        tags,
        ends: 0,
    }
}

fn machine(states: Vec<State>, transitions: Vec<Transition>) -> StateMachine {
    StateMachine {
        initial: "s0".to_owned(),
        k: 2,
        sessions: 3,
        confidence: Confidence::new(1.0).unwrap(),
        states,
        transitions,
        notes: Vec::new(),
    }
}

fn base_spec() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = vec![
        message("hello-request", 0x01, None),
        message("hello-response", 0x81, Some("hello-request")),
        message("auth-request", 0x02, None),
        message("auth-response", 0x82, Some("auth-request")),
        message("poll-request", 0x03, None),
        message("poll-response", 0x83, Some("poll-request")),
        message("close-request", 0x04, None),
        message("close-response", 0x84, Some("close-request")),
        message("status-request", 0x05, None),
        message("status-response", 0x85, Some("status-request")),
    ];
    spec
}

/// handshake -> autenticação -> laço de polling -> fechamento. Com `shortcut`, o estado depois do aperto de mão
/// também aceita `poll`, como se a autenticação pudesse ser pulada.
fn session_spec(shortcut: bool) -> Spec {
    let mut spec = base_spec();
    let mut transitions = vec![
        transition("s0", "s1", "hello-request", vec![TransitionTag::Handshake]),
        transition("s1", "s2", "hello-response", vec![TransitionTag::Handshake]),
        transition("s2", "s3", "auth-request", vec![TransitionTag::Authentication]),
        transition("s3", "s4", "auth-response", vec![TransitionTag::Authentication]),
        transition("s4", "s5", "poll-request", vec![TransitionTag::Loop]),
        transition("s5", "s4", "poll-response", vec![TransitionTag::Loop]),
        transition("s4", "s6", "close-request", vec![TransitionTag::Closing]),
        transition("s6", "s7", "close-response", vec![TransitionTag::Closing]),
    ];
    if shortcut {
        transitions.push(transition("s2", "s5", "poll-request", vec![TransitionTag::Loop]));
    }
    spec.states = Some(machine(
        vec![
            state("s0", vec![StateTag::Handshake]),
            state("s1", vec![StateTag::Handshake]),
            state("s2", vec![StateTag::Handshake]),
            state("s3", vec![]),
            state("s4", vec![StateTag::Loop]),
            state("s5", vec![StateTag::Loop]),
            state("s6", vec![]),
            state("s7", vec![StateTag::End]),
        ],
        transitions,
    ));
    spec
}

fn recorded(direction: Direction, bytes: &[u8]) -> RecordedMessage {
    RecordedMessage {
        direction,
        bytes: bytes.to_vec(),
    }
}

fn exchange(request: &[u8], response: &[u8]) -> [RecordedMessage; 2] {
    [
        recorded(Direction::ClientToDevice, request),
        recorded(Direction::DeviceToClient, response),
    ]
}

fn session_recording() -> Recording {
    let messages: Vec<_> = [
        exchange(&HELLO, &[0x81]),
        exchange(&AUTH, &[0x82]),
        exchange(&POLL, &[0x83]),
        exchange(&POLL, &[0x83]),
        exchange(&CLOSE, &[0x84]),
    ]
    .into_iter()
    .flatten()
    .collect();
    Recording::new(messages).unwrap()
}

fn plan(policy: StatePolicy, shortcut: bool) -> Plan {
    Plan::build(session_spec(shortcut), &session_recording())
        .unwrap()
        .with_state_policy(policy)
}

fn answer(plan: &Plan, state: &mut camazotz_sim::SessionState, request: &[u8]) -> camazotz_sim::PlanReply {
    plan.respond(state, request)
}

fn bytes_of(reply: &camazotz_sim::PlanReply) -> Option<Vec<u8>> {
    reply.response.as_ref().map(|response| response.bytes.clone())
}

#[test]
fn given_an_in_order_session_when_it_runs_then_every_request_is_answered_and_the_state_follows() {
    let plan = plan(StatePolicy::Strict, false);
    let mut state = plan.new_session();
    assert_eq!(state.conversation_state(), Some("s0"));

    for (request, response, after) in [
        (HELLO, 0x81, "s2"),
        (AUTH, 0x82, "s4"),
        (POLL, 0x83, "s4"),
        (POLL, 0x83, "s4"),
        (CLOSE, 0x84, "s7"),
    ] {
        let reply = answer(&plan, &mut state, &request);
        assert_eq!(bytes_of(&reply), Some(vec![response]));
        assert_eq!(state.conversation_state(), Some(after));
        assert_eq!(reply.trace.unwrap().deviation, None);
    }
    assert_eq!(state.state_deviations(), 0);
}

#[test]
fn given_a_poll_before_authentication_when_lenient_then_it_is_answered_by_replay_and_the_deviation_is_recorded() {
    let plan = plan(StatePolicy::Lenient, false);
    let mut state = plan.new_session();

    let reply = answer(&plan, &mut state, &POLL);

    assert_eq!(bytes_of(&reply), Some(vec![0x83]));
    let trace = reply.trace.unwrap();
    assert_eq!(trace.deviation, Some(DeviationKind::UnexpectedType));
    assert_eq!((trace.before.as_str(), trace.after.as_str()), ("s0", "s0"));
    assert!(!trace.refused);
    assert_eq!(state.state_deviations(), 1);
    // A conversa segue de onde estava: o aperto de mão ainda é aceito.
    let reply = answer(&plan, &mut state, &HELLO);
    assert_eq!(reply.trace.unwrap().deviation, None);
    assert_eq!(state.conversation_state(), Some("s2"));
}

#[test]
fn given_a_poll_before_authentication_when_strict_then_nothing_is_answered_and_the_state_stays() {
    let plan = plan(StatePolicy::Strict, false);
    let mut state = plan.new_session();

    let reply = answer(&plan, &mut state, &POLL);

    assert_eq!(reply.response, None);
    let trace = reply.trace.unwrap();
    assert!(trace.refused);
    assert_eq!(trace.deviation, Some(DeviationKind::UnexpectedType));
    assert_eq!(state.conversation_state(), Some("s0"));
    assert_eq!(
        state.unknown_requests(),
        0,
        "a refusal is not a request without a recording"
    );
    assert_eq!(bytes_of(&answer(&plan, &mut state, &HELLO)), Some(vec![0x81]));
}

#[test]
fn given_a_machine_that_lets_the_loop_start_before_authentication_when_strict_then_the_loop_stays_closed() {
    let strict = plan(StatePolicy::Strict, true);
    let mut state = strict.new_session();
    answer(&strict, &mut state, &HELLO);

    let reply = answer(&strict, &mut state, &POLL);

    assert_eq!(reply.response, None);
    assert_eq!(reply.trace.unwrap().deviation, Some(DeviationKind::SetupIncomplete));
    assert_eq!(state.conversation_state(), Some("s2"));

    let lenient = plan(StatePolicy::Lenient, true);
    let mut state = lenient.new_session();
    answer(&lenient, &mut state, &HELLO);
    let reply = answer(&lenient, &mut state, &POLL);
    assert_eq!(bytes_of(&reply), Some(vec![0x83]));
    assert_eq!(reply.trace.unwrap().deviation, Some(DeviationKind::SetupIncomplete));
}

#[test]
fn given_a_reconnection_when_a_new_session_starts_then_it_is_back_in_the_initial_state() {
    let plan = plan(StatePolicy::Strict, false);
    let mut first = plan.new_session();
    answer(&plan, &mut first, &HELLO);
    answer(&plan, &mut first, &AUTH);
    assert_eq!(first.conversation_state(), Some("s4"));

    let mut second = plan.new_session();

    assert_eq!(second.conversation_state(), Some("s0"));
    assert_eq!(answer(&plan, &mut second, &POLL).response, None);
}

#[test]
fn given_a_spec_without_states_when_requests_arrive_then_nothing_changes() {
    let plan = Plan::build(base_spec(), &session_recording()).unwrap();
    let mut state = plan.new_session();

    let reply = answer(&plan, &mut state, &POLL);

    assert_eq!(bytes_of(&reply), Some(vec![0x83]));
    assert_eq!(reply.trace, None);
    assert_eq!(state.conversation_state(), None);
}

/// Dois `status` idênticos que a gravação respondeu diferente, um em cada ponto da conversa.
fn status_plan() -> Plan {
    let mut spec = base_spec();
    spec.states = Some(machine(
        (0..5).map(|index| state(&format!("s{index}"), vec![])).collect(),
        vec![
            transition("s0", "s1", "status-request", vec![]),
            transition("s1", "s2", "status-response", vec![]),
            transition("s2", "s3", "status-request", vec![]),
            transition("s3", "s4", "status-response", vec![]),
        ],
    ));
    let messages: Vec<_> = [exchange(&STATUS, &[0x85, 0x01]), exchange(&STATUS, &[0x85, 0x02])]
        .into_iter()
        .flatten()
        .collect();
    Plan::build(spec, &Recording::new(messages).unwrap()).unwrap()
}

#[test]
fn given_identical_requests_recorded_at_two_points_when_replayed_then_each_gets_the_response_of_its_state() {
    let plan = status_plan();
    let mut state = plan.new_session();

    let first = answer(&plan, &mut state, &STATUS);
    let second = answer(&plan, &mut state, &STATUS);

    assert_eq!(bytes_of(&first), Some(vec![0x85, 0x01]));
    assert_eq!(bytes_of(&second), Some(vec![0x85, 0x02]));
    for reply in [first, second] {
        assert_eq!(reply.response.unwrap().fidelity.level, FidelityLevel::ConversationState);
        assert!(reply.trace.unwrap().state_dependent);
    }
}

#[test]
fn given_a_request_that_state_does_not_decide_when_answered_then_the_level_stays_below_n2() {
    let plan = plan(StatePolicy::Lenient, false);
    let mut state = plan.new_session();

    let reply = answer(&plan, &mut state, &HELLO);

    assert!(reply.response.unwrap().fidelity.level < FidelityLevel::ConversationState);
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

async fn run_session(policy: StatePolicy, requests: &[&[u8]]) -> Vec<serde_json::Value> {
    let buffer = SharedBuffer::default();
    let clock = Box::new(|| UNIX_EPOCH + Duration::from_secs(1_000_000_000));
    let simulator = Simulator::new(
        plan(policy, false),
        SessionLog::new(Box::new(buffer.clone()), clock),
        Options::default(),
    );
    let (mut peer, device) = tokio::io::duplex(1024);
    let running = tokio::spawn(async move { simulator.run_stream(1, device).await });
    for request in requests {
        peer.write_all(request).await.unwrap();
        // Uma resposta (strict recusa: sem resposta) ou um curto silêncio.
        let mut byte = [0u8; 1];
        let _ = timeout(Duration::from_millis(200), peer.read_exact(&mut byte)).await;
    }
    drop(peer);
    timeout(WAIT, running).await.unwrap().unwrap().unwrap();
    buffer.entries()
}

#[tokio::test]
async fn given_a_strict_session_with_an_out_of_order_request_when_logged_then_the_state_and_the_deviation_show() {
    let entries = run_session(StatePolicy::Strict, &[&POLL, &HELLO, &AUTH, &POLL]).await;

    let refused = &entries[0];
    assert_eq!(refused["event"], "refused");
    assert_eq!(refused["message_type"], "poll-request");
    assert_eq!(refused["state_before"], "s0");
    assert_eq!(refused["state_after"], "s0");
    assert_eq!(refused["state_deviation"], "unexpected_type");
    assert!(refused.get("level").is_none());

    let hello_sent = entries
        .iter()
        .find(|entry| entry["message_type"] == "hello-response")
        .unwrap();
    assert_eq!(hello_sent["event"], "sent");
    assert_eq!(hello_sent["state_before"], "s1");
    assert_eq!(hello_sent["state_after"], "s2");

    let summary = entries.last().unwrap();
    assert_eq!(summary["event"], "summary");
    assert_eq!(summary["detail"], "final_state=s4 state_deviations=1");
}

#[tokio::test]
async fn given_a_lenient_session_with_an_out_of_order_request_when_logged_then_it_is_answered_and_flagged() {
    let entries = run_session(StatePolicy::Lenient, &[&POLL]).await;

    assert_eq!(entries[0]["event"], "received");
    assert_eq!(entries[0]["state_deviation"], "unexpected_type");
    assert_eq!(entries[1]["event"], "sent");
    assert_eq!(entries[1]["message_type"], "poll-response");
    assert_eq!(entries.last().unwrap()["detail"], "final_state=s0 state_deviations=1");
}

#[test]
fn given_a_target_that_accepts_a_request_the_other_refuses_when_compared_then_the_state_divergence_is_reported() {
    use camazotz_sim::{Reply, Verdict, compare_replies_to};

    let spec = session_spec(false);
    let requests = vec![HELLO.to_vec(), POLL.to_vec(), AUTH.to_vec()];
    let reference = [
        Reply::Message(vec![0x81]),
        Reply::Message(vec![0x83]),
        Reply::Message(vec![0x82]),
    ];
    let candidate = [Reply::Message(vec![0x81]), Reply::Silent, Reply::Message(vec![0x82])];

    let report = compare_replies_to(&spec, &requests, &reference, &candidate);

    assert_eq!(report.state_divergences.len(), 1);
    let divergence = &report.state_divergences[0];
    assert_eq!(divergence.exchange, 1);
    assert_eq!(divergence.message_type, "poll-request");
    assert_eq!(divergence.reference, Verdict::Accepted);
    assert_eq!(divergence.candidate, Verdict::Refused);
    assert!(!divergence.expected_by_machine);
}

#[test]
fn given_two_targets_that_walk_the_same_path_when_compared_then_there_is_no_state_divergence() {
    use camazotz_sim::{Reply, compare_replies_to};

    let spec = session_spec(false);
    let requests = vec![HELLO.to_vec(), AUTH.to_vec(), POLL.to_vec()];
    let replies = [
        Reply::Message(vec![0x81]),
        Reply::Message(vec![0x82]),
        Reply::Message(vec![0x83]),
    ];

    let report = compare_replies_to(&spec, &requests, &replies, &replies);

    assert!(report.state_divergences.is_empty());
}
