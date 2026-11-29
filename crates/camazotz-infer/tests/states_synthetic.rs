//! Máquina de estados da conversa contra sessões sintéticas: aperto de mão, autenticação, polling e encerramento.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{Flow, StatesOptions, TypeAnalysis, analyze, infer_states, infer_types};
use camazotz_spec::{StateMachine, StateTag, TransitionTag};

const HELLO: u8 = 0x01;
const AUTH: u8 = 0x02;
const POLL: u8 = 0x03;
const CLOSE: u8 = 0x04;

/// Bytes pseudoaleatórios reproduzíveis (splitmix64), sem dependência.
fn noise(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed;
    (0..length)
        .map(|_| {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut mixed = state;
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (mixed ^ (mixed >> 31)) as u8
        })
        .collect()
}

/// Mensagem sintética: contador, opcode e corpo cujo tamanho depende do opcode.
fn message(counter: u8, opcode: u8, seed: u64) -> Vec<u8> {
    let body = match opcode {
        HELLO => 4,
        AUTH => 9,
        POLL => 6,
        _ => 2,
    };
    let mut data = vec![counter, opcode];
    data.extend(noise(seed, body));
    data
}

/// Uma sessão por entrada de `polls`: hello, auth, `polls[i]` polls e close.
fn sessions(polls: &[usize]) -> Vec<Flow> {
    let mut seed = 1;
    polls
        .iter()
        .enumerate()
        .map(|(session, count)| {
            let mut opcodes = vec![HELLO, AUTH];
            opcodes.extend(std::iter::repeat_n(POLL, *count));
            opcodes.push(CLOSE);
            let datagrams: Vec<Vec<u8>> = opcodes
                .iter()
                .enumerate()
                .map(|(index, opcode)| {
                    seed += 1;
                    message(index as u8, *opcode, seed)
                })
                .collect();
            let refs: Vec<&[u8]> = datagrams.iter().map(Vec::as_slice).collect();
            Flow::datagrams(SessionId(session as u64), Direction::ToDevice, &refs)
        })
        .collect()
}

fn types_of(flows: &[Flow]) -> TypeAnalysis {
    infer_types(flows, &analyze(flows))
}

fn machine(polls: &[usize], options: StatesOptions) -> StateMachine {
    let flows = sessions(polls);
    infer_states(&types_of(&flows), None, options).expect("há sessões com tipos conhecidos")
}

#[test]
fn given_sessions_with_handshake_polling_and_close_when_inferring_then_roles_are_tagged() {
    let machine = machine(&[4, 6, 5, 7, 3, 8], StatesOptions::default());

    assert_eq!(machine.initial, "s0");
    assert_eq!(machine.sessions, 6);
    assert!(
        machine
            .transitions
            .iter()
            .any(|t| t.tags.contains(&TransitionTag::Handshake))
    );
    assert!(
        machine
            .transitions
            .iter()
            .any(|t| t.tags.contains(&TransitionTag::Loop))
    );
    assert!(
        machine
            .transitions
            .iter()
            .any(|t| t.tags.contains(&TransitionTag::Closing))
    );
    assert!(machine.states.iter().any(|s| s.tags.contains(&StateTag::Loop)));
    let ended: u64 = machine.states.iter().map(|s| s.ends).sum();
    assert_eq!(ended, 6, "toda sessão termina em algum estado");
}

#[test]
fn given_a_once_per_session_message_before_the_loop_when_inferring_then_it_is_the_authentication() {
    let machine = machine(&[4, 6, 5, 7, 3, 8], StatesOptions::default());

    let auth: Vec<_> = machine
        .transitions
        .iter()
        .filter(|t| t.tags.contains(&TransitionTag::Authentication))
        .collect();
    assert_eq!(auth.len(), 1, "{auth:?}");
    assert_eq!(auth[0].count, 6);
}

#[test]
fn given_the_inferred_machine_when_walking_it_then_the_query_api_reaches_an_end_state() {
    let machine = machine(&[4, 6, 5, 7], StatesOptions::default());

    // Anda sempre pela primeira transição permitida; o autômato é determinístico, então `next` concorda com `accepts`.
    let mut state = machine.initial.clone();
    for _ in 0..machine.states.len() * 4 {
        if machine
            .states
            .iter()
            .any(|s| s.id == state && s.tags.contains(&StateTag::End))
        {
            return;
        }
        let allowed: Vec<&str> = machine.allowed(&state).collect();
        assert!(!allowed.is_empty(), "o estado {state} não tem saída e não é final");
        for kind in &allowed {
            assert!(machine.accepts(&state, kind));
        }
        state = machine
            .next(&state, allowed[allowed.len() - 1])
            .expect("próximo estado")
            .to_string();
    }
    panic!("nenhum estado final alcançado, parou em {state}");
}

#[test]
fn given_a_single_session_when_inferring_then_the_machine_is_a_line_with_a_low_confidence_note() {
    let flows = sessions(&[3]);
    let machine = infer_states(&types_of(&flows), None, StatesOptions::default()).expect("máquina");

    assert_eq!(machine.sessions, 1);
    assert!(!machine.notes.is_empty(), "uma sessão só deve vir com ressalva");
    assert!(machine.confidence.get() < 0.6, "{}", machine.confidence.get());
}

#[test]
fn given_a_single_message_when_inferring_then_there_is_one_transition_and_two_states() {
    let datagram = message(0, HELLO, 7);
    let flows = vec![Flow::datagrams(
        SessionId(0),
        Direction::ToDevice,
        &[datagram.as_slice()],
    )];
    let machine = infer_states(&types_of(&flows), None, StatesOptions::default()).expect("máquina");

    assert_eq!(machine.transitions.len(), 1);
    assert_eq!(machine.states.len(), 2);
}

#[test]
fn given_the_same_input_when_inferring_twice_then_the_machines_are_identical() {
    let first = machine(&[4, 6, 5, 7], StatesOptions::default());
    let second = machine(&[4, 6, 5, 7], StatesOptions::default());
    assert_eq!(first, second);
}

#[test]
fn given_a_larger_k_when_inferring_then_the_machine_has_at_least_as_many_states() {
    let polls = [4, 6, 5, 7, 3, 8];
    let small = machine(&polls, StatesOptions::new(1).expect("k"));
    let large = machine(&polls, StatesOptions::new(4).expect("k"));

    assert_eq!(small.k, 1);
    assert_eq!(large.k, 4);
    assert!(large.states.len() >= small.states.len());
}

#[test]
fn given_a_k_out_of_range_when_building_the_options_then_it_is_rejected() {
    assert!(StatesOptions::new(0).is_err());
    assert!(StatesOptions::new(camazotz_infer::MAX_K + 1).is_err());
}

#[test]
fn given_no_known_message_types_when_inferring_then_there_is_no_machine() {
    let flows: Vec<Flow> = Vec::new();
    assert!(infer_states(&types_of(&flows), None, StatesOptions::default()).is_none());
}
