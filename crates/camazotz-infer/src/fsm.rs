//! Máquina de estados da conversa: sequências de tipos de mensagem por sessão, autômato por k-tails e as marcas de
//! papel (aperto de mão, laço estável, autenticação, fechamento).

use std::collections::{BTreeMap, BTreeSet};

use camazotz_capture::{Direction, SessionId};
use camazotz_spec::{
    Confidence, Direction as SpecDirection, MessageRole, State, StateMachine, StateTag, Transition, TransitionTag,
};

use crate::ktails::{self, Automaton, Step, Trace};
use crate::message_types::TypeAnalysis;

pub use crate::ktails::MAX_K;

/// `k` padrão: caudas de dois símbolos separam o aperto de mão do laço sem fundir estados que se comportam diferente.
pub const DEFAULT_K: usize = 2;

/// Teto de mensagens lidas por sessão; o que passa disso não entra e a sessão deixa de contar como terminada.
const MAX_EVENTS_PER_SESSION: usize = 20_000;

/// Fator da confiança quando a ordem entre os sentidos foi reconstruída em vez de vir da captura.
const RECONSTRUCTED_ORDER_FACTOR: f64 = 0.8;

/// Fator da confiança da marca de autenticação sobre a do autômato: é uma heurística sobre as sequências.
const AUTHENTICATION_FACTOR: f64 = 0.8;

/// Abaixo deste número de sessões o autômato leva a ressalva de poucas sessões.
const FEW_SESSIONS: usize = 3;

/// Opções da inferência dos estados.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatesOptions {
    k: usize,
}

impl StatesOptions {
    /// `k` entre 1 e [`MAX_K`].
    pub fn new(k: usize) -> Result<Self, String> {
        if (1..=MAX_K).contains(&k) {
            Ok(Self { k })
        } else {
            Err(format!("k must be between 1 and {MAX_K}, got {k}"))
        }
    }

    pub fn k(self) -> usize {
        self.k
    }
}

impl Default for StatesOptions {
    fn default() -> Self {
        Self { k: DEFAULT_K }
    }
}

/// Ordem de chegada reconstruída quando só se tem os fluxos por sentido: dentro de cada sessão as mensagens dos dois
/// sentidos se alternam, começando pelo sentido que abriu a conversa. É o mesmo pressuposto do pareamento por ordem.
pub fn alternating_order(types: &TypeAnalysis) -> Vec<usize> {
    let mut sessions: BTreeMap<SessionId, (Direction, Vec<usize>, Vec<usize>)> = BTreeMap::new();
    for (index, message) in types.messages.iter().enumerate() {
        let entry = sessions
            .entry(message.session)
            .or_insert_with(|| (message.direction, Vec::new(), Vec::new()));
        if message.direction == entry.0 {
            entry.1.push(index);
        } else {
            entry.2.push(index);
        }
    }
    let mut order = Vec::with_capacity(types.messages.len());
    for (_, opening, answering) in sessions.into_values() {
        let (mut opening, mut answering) = (opening.into_iter(), answering.into_iter());
        loop {
            let pair = (opening.next(), answering.next());
            if pair == (None, None) {
                break;
            }
            order.extend(pair.0);
            order.extend(pair.1);
        }
    }
    order
}

fn spec_direction(direction: Direction) -> SpecDirection {
    match direction {
        Direction::ToDevice => SpecDirection::ClientToDevice,
        Direction::FromDevice => SpecDirection::DeviceToClient,
    }
}

/// As sessões como sequências de tipos, na ordem de chegada. `order` lista os índices de mensagem na ordem em que
/// chegaram; mensagem sem tipo (ruído) fica de fora.
fn traces(types: &TypeAnalysis, order: &[usize]) -> (Vec<Trace>, usize) {
    let mut type_of: Vec<Option<u32>> = vec![None; types.messages.len()];
    for (position, kind) in types.types.iter().enumerate() {
        for message in &kind.messages {
            if let Some(slot) = type_of.get_mut(*message) {
                *slot = u32::try_from(position).ok();
            }
        }
    }
    let mut slot_of: BTreeMap<SessionId, usize> = BTreeMap::new();
    let mut traces: Vec<Trace> = Vec::new();
    let mut cut = 0;
    for message in order {
        let (Some(info), Some(Some(symbol))) = (types.messages.get(*message), type_of.get(*message)) else {
            continue;
        };
        let next = traces.len();
        let slot = *slot_of.entry(info.session).or_insert(next);
        if slot == next {
            traces.push(Trace {
                steps: Vec::new(),
                ended: true,
            });
        }
        let trace = &mut traces[slot];
        if trace.steps.len() >= MAX_EVENTS_PER_SESSION {
            if trace.ended {
                trace.ended = false;
                cut += 1;
            }
            continue;
        }
        trace.steps.push(Step {
            symbol: *symbol,
            message: *message,
        });
    }
    (traces, cut)
}

/// Componentes fortemente conexos (Tarjan, sem recursão): o componente de cada estado e se ele tem laço (mais de um
/// estado, ou uma transição para si mesmo).
fn components(automaton: &Automaton) -> (Vec<usize>, Vec<bool>) {
    let count = automaton.states();
    let mut successors: Vec<Vec<usize>> = vec![Vec::new(); count];
    for edge in &automaton.edges {
        successors[edge.from].push(edge.to);
    }
    let mut index_of: Vec<Option<usize>> = vec![None; count];
    let mut lowlink = vec![0usize; count];
    let mut on_stack = vec![false; count];
    let mut component = vec![usize::MAX; count];
    let mut stack: Vec<usize> = Vec::new();
    let mut next_index = 0;
    let mut next_component = 0;
    for start in 0..count {
        if index_of[start].is_some() {
            continue;
        }
        let mut work: Vec<(usize, usize)> = vec![(start, 0)];
        while let Some((node, child)) = work.pop() {
            if child == 0 {
                index_of[node] = Some(next_index);
                lowlink[node] = next_index;
                next_index += 1;
                stack.push(node);
                on_stack[node] = true;
            }
            if let Some(&target) = successors[node].get(child) {
                work.push((node, child + 1));
                match index_of[target] {
                    None => work.push((target, 0)),
                    Some(found) if on_stack[target] => lowlink[node] = lowlink[node].min(found),
                    Some(_) => {}
                }
                continue;
            }
            if Some(lowlink[node]) == index_of[node] {
                while let Some(member) = stack.pop() {
                    on_stack[member] = false;
                    component[member] = next_component;
                    if member == node {
                        break;
                    }
                }
                next_component += 1;
            }
            if let Some((parent, _)) = work.last() {
                lowlink[*parent] = lowlink[*parent].min(lowlink[node]);
            }
        }
    }
    let mut size = vec![0usize; next_component];
    for id in &component {
        size[*id] += 1;
    }
    let mut cyclic: Vec<bool> = size.iter().map(|members| *members > 1).collect();
    for edge in &automaton.edges {
        if edge.from == edge.to {
            cyclic[component[edge.from]] = true;
        }
    }
    (component, cyclic)
}

/// Transições que ficam dentro de um laço, e os estados que as ligam.
struct Loops {
    edge: Vec<bool>,
    state: Vec<bool>,
}

fn loops(automaton: &Automaton) -> Loops {
    let (component, cyclic) = components(automaton);
    let edge: Vec<bool> = automaton
        .edges
        .iter()
        .map(|edge| component[edge.from] == component[edge.to] && cyclic[component[edge.from]])
        .collect();
    let mut state = vec![false; automaton.states()];
    for (position, edge_of) in automaton.edges.iter().enumerate() {
        if edge[position] {
            state[edge_of.from] = true;
            state[edge_of.to] = true;
        }
    }
    Loops { edge, state }
}

/// Transições do aperto de mão: o prefixo comum a todas as sessões, até onde o laço estável começa. Com uma sessão só,
/// o prefixo é a sessão inteira, então só vale se um laço marca onde o aperto de mão acaba.
fn handshake(automaton: &Automaton, traces: &[Trace], loops: &Loops) -> Vec<usize> {
    let Some(first) = traces.first() else {
        return Vec::new();
    };
    let common = (0..first.steps.len())
        .take_while(|position| {
            traces
                .iter()
                .all(|trace| trace.steps.get(*position).map(|step| step.symbol) == Some(first.steps[*position].symbol))
        })
        .count();
    let mut found = Vec::new();
    let mut state = 0;
    let mut reached_loop = false;
    for step in &first.steps[..common] {
        let Some(edge) = automaton.edge_from(state, step.symbol) else {
            break;
        };
        if loops.edge[edge] || loops.state[state] {
            reached_loop = true;
            break;
        }
        found.push(edge);
        state = automaton.edges[edge].to;
    }
    if traces.len() < 2 && !reached_loop {
        return Vec::new();
    }
    found
}

/// O tipo de autenticação: um pedido que ocorre uma vez em cada sessão, não abre a conversa e precede toda mensagem
/// dos laços. Pede ao menos duas sessões: uma só não mostra o que "sempre" acontece.
fn authentication(types: &TypeAnalysis, traces: &[Trace], loop_symbols: &BTreeSet<u32>) -> Option<u32> {
    if traces.len() < 2 || loop_symbols.is_empty() {
        return None;
    }
    let first = traces.first()?;
    let mut candidates: Vec<(usize, u32)> = Vec::new();
    for step in &first.steps {
        let symbol = step.symbol;
        let is_request = types
            .types
            .get(usize::try_from(symbol).ok()?)
            .is_some_and(|kind| kind.role == MessageRole::Request);
        if !is_request || loop_symbols.contains(&symbol) || candidates.iter().any(|(_, known)| *known == symbol) {
            continue;
        }
        let qualifies = traces.iter().all(|trace| {
            let mut positions = trace
                .steps
                .iter()
                .enumerate()
                .filter(|(_, step)| step.symbol == symbol)
                .map(|(position, _)| position);
            let (Some(position), None) = (positions.next(), positions.next()) else {
                return false;
            };
            let in_loop: Vec<usize> = trace
                .steps
                .iter()
                .enumerate()
                .filter(|(_, step)| loop_symbols.contains(&step.symbol))
                .map(|(position, _)| position)
                .collect();
            position > 0 && !in_loop.is_empty() && in_loop.iter().all(|later| *later > position)
        });
        if qualifies {
            let position = first.steps.iter().position(|other| other.symbol == symbol)?;
            candidates.push((position, symbol));
        }
    }
    candidates.into_iter().min().map(|(_, symbol)| symbol)
}

fn confidence_of(sessions: usize, reconstructed: bool) -> f64 {
    let base = 1.0 - 0.5f64.powf(sessions as f64 / 3.0);
    let factor = if reconstructed { RECONSTRUCTED_ORDER_FACTOR } else { 1.0 };
    // Duas casas: o JSON volta idêntico (um f64 longo pode perder 1 ulp na leitura).
    ((base * factor * 100.0).round() / 100.0).clamp(0.0, 1.0)
}

/// Infere a máquina de estados da conversa. `arrival` lista os índices de mensagem de `types` na ordem em que
/// chegaram; sem ele a ordem entre os sentidos é reconstruída por alternância ([`alternating_order`]) e a confiança
/// cai. `None` quando nenhuma sessão tem mensagem de tipo conhecido.
pub fn infer_states(types: &TypeAnalysis, arrival: Option<&[usize]>, options: StatesOptions) -> Option<StateMachine> {
    let reconstructed = arrival.is_none();
    let order: Vec<usize> = match arrival {
        Some(order) => order.to_vec(),
        None => alternating_order(types),
    };
    let (traces, cut) = traces(types, &order);
    if traces.is_empty() {
        return None;
    }
    let sessions = traces.len();
    let automaton = ktails::learn(&traces, options.k());
    let loops = loops(&automaton);
    let handshake_edges = handshake(&automaton, &traces, &loops);
    let loop_symbols: BTreeSet<u32> = automaton
        .edges
        .iter()
        .zip(&loops.edge)
        .filter(|(_, in_loop)| **in_loop)
        .map(|(edge, _)| edge.symbol)
        .collect();
    let gate = authentication(types, &traces, &loop_symbols);
    let mut has_exit = vec![false; automaton.states()];
    for edge in &automaton.edges {
        has_exit[edge.from] = true;
    }

    let mut handshake_states = vec![false; automaton.states()];
    for edge in &handshake_edges {
        handshake_states[automaton.edges[*edge].from] = true;
    }
    let states: Vec<State> = (0..automaton.states())
        .map(|state| {
            let mut tags = Vec::new();
            if handshake_states[state] {
                tags.push(StateTag::Handshake);
            }
            if loops.state[state] {
                tags.push(StateTag::Loop);
            }
            if automaton.ends[state] > 0 {
                tags.push(StateTag::End);
            }
            State {
                id: format!("s{state}"),
                tags,
                ends: automaton.ends[state],
            }
        })
        .collect();

    let mut transitions = Vec::with_capacity(automaton.edges.len());
    for (position, edge) in automaton.edges.iter().enumerate() {
        let kind = types.types.get(usize::try_from(edge.symbol).ok()?)?;
        let mut tags = Vec::new();
        if handshake_edges.contains(&position) {
            tags.push(TransitionTag::Handshake);
        }
        if loops.edge[position] {
            tags.push(TransitionTag::Loop);
        }
        if gate == Some(edge.symbol) {
            tags.push(TransitionTag::Authentication);
        }
        if !has_exit[edge.to] && automaton.ends[edge.to] > 0 {
            tags.push(TransitionTag::Closing);
        }
        transitions.push(Transition {
            from: format!("s{}", edge.from),
            to: format!("s{}", edge.to),
            message_type: kind.id.clone(),
            direction: spec_direction(kind.direction),
            count: edge.count,
            evidence: edge.evidence.clone(),
            tags,
        });
    }

    let confidence = confidence_of(sessions, reconstructed);
    let mut notes = Vec::new();
    if sessions == 1 {
        notes.push("a single session: the automaton generalises only from the repetition inside it".to_string());
    } else if sessions < FEW_SESSIONS {
        notes.push(format!("only {sessions} sessions support the automaton"));
    }
    if traces.iter().map(|trace| trace.steps.len()).sum::<usize>() == 1 {
        notes.push("a single message: there is no conversation to generalise".to_string());
    }
    if reconstructed {
        notes.push(
            "the order between the two directions was reconstructed by alternation, not read from the capture"
                .to_string(),
        );
    }
    if cut > 0 {
        notes.push(format!(
            "{cut} session(s) were cut at {MAX_EVENTS_PER_SESSION} messages and do not count as ended"
        ));
    }
    if gate.is_some() {
        notes.push(format!(
            "authentication is a heuristic over the sequences; its confidence is {:.2}",
            confidence * AUTHENTICATION_FACTOR
        ));
    }
    Some(StateMachine {
        initial: "s0".to_string(),
        k: options.k(),
        sessions,
        confidence: Confidence::new(confidence).ok()?,
        states,
        transitions,
        notes,
    })
}
