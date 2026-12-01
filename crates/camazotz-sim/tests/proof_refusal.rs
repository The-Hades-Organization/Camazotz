//! Pedido com prova de senha errada recebe a recusa e não muda nada na sessão.

use camazotz_sim::{Plan, RecordedMessage, Recording, StatePolicy};
use camazotz_spec::{
    Confidence, DeviceRole, Direction, Endianness, MessageRole, MessageType, Opcode, Protocol, Spec, State,
    StateMachine, Transition, Transport,
};
use sha2::{Digest, Sha256};

const SECRET: &str = "fictitious-secret";

fn message(id: &str, op: u64, request: Option<&str>) -> MessageType {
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
        direction: match request {
            None => Direction::ClientToDevice,
            Some(_) => Direction::DeviceToClient,
        },
        role: match request {
            None => MessageRole::Request,
            Some(_) => MessageRole::Response,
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

/// `login` leva de `s0` a `s2`; só em `s2` o `read` é esperado.
fn spec() -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = vec![
        message("login-request", 0x4c, None),
        message("login-response", 0x6c, Some("login-request")),
        message("read-request", 0x52, None),
        message("read-response", 0x72, Some("read-request")),
    ];
    let transition = |from: &str, to: &str, message_type: &str| Transition {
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
        tags: Vec::new(),
    };
    spec.states = Some(StateMachine {
        initial: "s0".to_owned(),
        k: 2,
        sessions: 3,
        confidence: Confidence::new(1.0).unwrap(),
        states: ["s0", "s1", "s2", "s3"]
            .map(|id| State {
                id: id.to_owned(),
                tags: Vec::new(),
                ends: 0,
            })
            .to_vec(),
        transitions: vec![
            transition("s0", "s1", "login-request"),
            transition("s1", "s2", "login-response"),
            transition("s2", "s3", "read-request"),
            transition("s3", "s2", "read-response"),
        ],
        notes: Vec::new(),
    });
    spec
}

fn login(nonce: u8, secret: &str) -> Vec<u8> {
    let proof: String = Sha256::digest(format!("{nonce:08}{secret}"))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("L {{\"nonce\": \"{nonce:08}\", \"proof\": \"{proof}\"}}").into_bytes()
}

fn plan() -> Plan {
    let messages = [
        (login(1, "wrong"), &b"l denied\n"[..]),
        (login(2, SECRET), &b"l welcome\n"[..]),
        (login(3, SECRET), &b"l welcome\n"[..]),
        (b"R".to_vec(), &b"r data\n"[..]),
    ]
    .into_iter()
    .flat_map(|(request, response)| {
        [
            RecordedMessage {
                direction: Direction::ClientToDevice,
                bytes: request,
            },
            RecordedMessage {
                direction: Direction::DeviceToClient,
                bytes: response.to_vec(),
            },
        ]
    })
    .collect();
    Plan::build(spec(), &Recording::new(messages).unwrap())
        .unwrap()
        .with_password(SECRET.as_bytes())
        .unwrap()
        .with_state_policy(StatePolicy::Strict)
}

#[test]
fn given_a_wrong_login_when_strict_then_it_is_refused_and_the_session_does_not_advance() {
    let plan = plan();
    let mut state = plan.new_session();

    let refused = plan.respond(&mut state, &login(9, "wrong")).response.unwrap();

    assert_eq!(refused.bytes, b"l denied\n");
    assert_eq!(state.conversation_state(), Some("s0"));
    assert_eq!(state.state_deviations(), 0);
    assert_eq!(plan.respond(&mut state, b"R").response, None);

    let accepted = plan.respond(&mut state, &login(2, SECRET)).response.unwrap();
    assert_eq!(accepted.bytes, b"l welcome\n");
    assert!(plan.respond(&mut state, b"R").response.is_some());
}
