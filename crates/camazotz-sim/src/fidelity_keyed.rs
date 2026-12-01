//! Métrica `request_keyed`: o simulador responde ao pedido certo? Os pedidos gravados são reapresentados em ordem
//! embaralhada (semente fixa) e cada resposta do simulador é comparada com a resposta gravada para aquele mesmo pedido.
//! Quem escolhe a resposta pela ordem da conversa e não pelo conteúdo do pedido acerta na ordem gravada e erra aqui.

use std::collections::BTreeMap;

use camazotz_spec::{JsonClass, Spec};

use crate::diff_compare::{Comparer, Divergence};
use crate::fidelity::{KeyedType, RequestKeyed, Score, UNMATCHED_TYPE};
use crate::fidelity_measure::{Exchange, MeasureOptions};
use crate::fidelity_rhythm::Driver;
use crate::plan::Plan;

/// Gerador de números pseudoaleatórios (splitmix64): curto, determinístico e sem dependência.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// A ordem em que as trocas são reapresentadas: Fisher-Yates com a semente. Mais de uma troca nunca fica na ordem
/// gravada, para a medida sempre exercitar a troca de ordem.
fn shuffled_order(count: usize, seed: u64) -> Vec<usize> {
    let mut order: Vec<usize> = (0..count).collect();
    let mut random = SplitMix64(seed);
    for position in (1..count).rev() {
        let other = (random.next() % (position as u64 + 1)) as usize;
        order.swap(position, other);
    }
    if count > 1 && order.iter().enumerate().all(|(position, index)| position == *index) {
        order.reverse();
    }
    order
}

/// Pontua, por tipo de pedido e no total, as respostas do simulador na ordem embaralhada. Trocas sem resposta gravada
/// não entram. `None` quando nenhuma troca tem resposta gravada.
pub(crate) fn measure_request_keyed(
    plan: &Plan,
    exchanges: &[Exchange],
    options: MeasureOptions,
) -> Option<RequestKeyed> {
    let answered = exchanges.iter().filter(|exchange| exchange.response.is_some()).count();
    if answered == 0 {
        return None;
    }
    let spec = plan.spec();
    let mut comparer = Comparer::new(spec).skipping_timestamps();
    let mut driver = Driver::new(plan, options);
    let mut by_type: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    // Os instantes seguem em ordem crescente (o relógio virtual só avança); cada pedido embaralhado leva o instante
    // da posição em que foi reapresentado.
    for (position, index) in shuffled_order(exchanges.len(), options.shuffle_seed)
        .into_iter()
        .enumerate()
    {
        let exchange = &exchanges[index];
        let reply = driver.request(exchanges[position].at, &exchange.request);
        let Some(recorded) = exchange.response.as_deref() else {
            continue;
        };
        let simulated = reply.response.as_ref().map(|response| response.bytes.as_slice());
        let comparison = comparer.compare(index, Some(&exchange.request), Some(recorded), simulated);
        let right =
            simulated == Some(recorded) || (simulated.is_some() && only_counter_bodies(spec, &comparison.divergences));
        let name = reply.request_type.unwrap_or_else(|| UNMATCHED_TYPE.to_string());
        let (applicable, passed) = by_type.entry(name).or_default();
        *applicable += 1;
        *passed += usize::from(right);
    }
    let applicable = by_type.values().map(|(applicable, _)| applicable).sum();
    let passed = by_type.values().map(|(_, passed)| passed).sum();
    Some(RequestKeyed {
        seed: options.shuffle_seed,
        total: Score::of(applicable, passed),
        by_type: by_type
            .into_iter()
            .map(|(message_type, (applicable, passed))| KeyedType {
                message_type,
                score: Score::of(applicable, passed),
            })
            .collect(),
    })
}

/// Vale como acerto quando não há divergência, ou quando as únicas são corpos JSON que só diferem em caminhos de
/// contador: o contador anda com a ordem da conversa, e embaralhada ela não é a gravada.
fn only_counter_bodies(spec: &Spec, divergences: &[Divergence]) -> bool {
    divergences.iter().all(|divergence| {
        let (Some(reference), Some(candidate)) = (&divergence.reference, &divergence.candidate) else {
            return false;
        };
        let Some(body) = spec
            .bodies
            .iter()
            .find(|body| Some(&body.message) == divergence.message_type.as_ref())
        else {
            return false;
        };
        let is_body = spec
            .messages
            .iter()
            .find(|message| message.id == body.message)
            .and_then(|message| message.fields.get(body.field))
            .is_some_and(|field| field.name == divergence.field);
        let counters: Vec<&str> = body
            .schema
            .json_fields()
            .iter()
            .filter(|field| matches!(field.semantics, JsonClass::Counter { .. }))
            .map(|field| field.path.as_str())
            .collect();
        let (Some(left), Some(right)) = (from_hex(reference), from_hex(candidate)) else {
            return false;
        };
        is_body && !counters.is_empty() && equal_without(&left, &right, &counters)
    })
}

/// Os dois corpos JSON são iguais depois de tirar os caminhos dados (`$.a.b`, só por objetos).
fn equal_without(left: &[u8], right: &[u8], paths: &[&str]) -> bool {
    let (Ok(mut left), Ok(mut right)) = (
        serde_json::from_slice::<serde_json::Value>(left),
        serde_json::from_slice::<serde_json::Value>(right),
    ) else {
        return false;
    };
    for path in paths {
        remove_path(&mut left, path);
        remove_path(&mut right, path);
    }
    left == right
}

fn remove_path(value: &mut serde_json::Value, path: &str) {
    let mut keys: Vec<&str> = path
        .trim_start_matches('$')
        .split('.')
        .filter(|key| !key.is_empty())
        .collect();
    let Some(last) = keys.pop() else { return };
    let mut node = value;
    for key in keys {
        let Some(next) = node.get_mut(key) else { return };
        node = next;
    }
    if let Some(object) = node.as_object_mut() {
        object.remove(last);
    }
}

// `is_multiple_of` exige Rust 1.90 e o MSRV do workspace é 1.88.
#[allow(clippy::manual_is_multiple_of)]
fn from_hex(text: &str) -> Option<Vec<u8>> {
    (text.len() % 2 == 0)
        .then(|| {
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
                .collect()
        })
        .flatten()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use camazotz_spec::{
        Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, MessageType, Opcode, Protocol,
        SemanticClass, Spec, Transport,
    };

    use super::*;
    use crate::recording::{RecordedMessage, Recording};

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

    /// Protocolo mínimo: pedido `[0xAC, 1]`, resposta `[0xCA, 1, corpo]` com o corpo livre.
    fn spec() -> Spec {
        let opcode = Opcode {
            offset: 1,
            width: 1,
            endianness: Endianness::Big,
            mask: None,
            value: 1,
        };
        let message = |id: &str, direction, role, magic: u8, responds_to: Option<&str>, extra: Vec<Field>| {
            let mut fields = vec![
                field("magic", 0, SemanticClass::Constant { value: vec![magic] }),
                field("op", 1, SemanticClass::Enumeration { values: vec![1] }),
            ];
            fields.extend(extra);
            MessageType {
                id: id.to_string(),
                opcode: Some(opcode),
                type_key: None,
                direction,
                role,
                responds_to: responds_to.map(str::to_string),
                responds_to_also: Vec::new(),
                answered_opcodes: Vec::new(),
                fidelity: None,
                segmentation: None,
                initiative: None,
                fields,
            }
        };
        let mut spec = Spec::new(Protocol {
            name: "target-01".to_string(),
            transport: Transport::Tcp,
            device_role: DeviceRole::Server,
            port: None,
            decryption: None,
        });
        spec.messages = vec![
            message(
                "ping",
                Direction::ClientToDevice,
                MessageRole::Request,
                0xAC,
                None,
                vec![],
            ),
            message(
                "pong",
                Direction::DeviceToClient,
                MessageRole::Response,
                0xCA,
                Some("ping"),
                vec![field("body", 2, SemanticClass::Unknown)],
            ),
        ];
        spec
    }

    fn exchange(index: u8, body: u8) -> Exchange {
        Exchange {
            at: Duration::from_millis(u64::from(index) * 10),
            session: 0,
            request: vec![0xAC, 1],
            response: Some(vec![0xCA, 1, body]),
        }
    }

    /// O plano é montado com respostas de corpo 7; as trocas medidas trazem o corpo dado.
    fn measure(bodies: &[u8]) -> RequestKeyed {
        let learned = Recording::new(vec![
            RecordedMessage {
                direction: Direction::ClientToDevice,
                bytes: vec![0xAC, 1],
            },
            RecordedMessage {
                direction: Direction::DeviceToClient,
                bytes: vec![0xCA, 1, 7],
            },
        ])
        .expect("valid recording");
        let plan = Plan::build(spec(), &learned).expect("plan");
        let exchanges: Vec<Exchange> = bodies
            .iter()
            .zip(0u8..)
            .map(|(body, index)| exchange(index, *body))
            .collect();
        measure_request_keyed(&plan, &exchanges, MeasureOptions::default()).expect("measured")
    }

    #[test]
    fn given_every_recorded_answer_matches_the_simulator_when_measuring_then_all_are_right() {
        let keyed = measure(&[7, 7, 7, 7]);
        assert_eq!((keyed.total.applicable, keyed.total.passed), (4, 4));
        assert_eq!(keyed.total.percent, Some(100.0));
    }

    #[test]
    fn given_every_recorded_answer_differs_from_the_simulator_when_measuring_then_none_is_right() {
        let keyed = measure(&[1, 2, 3, 4]);
        assert_eq!((keyed.total.applicable, keyed.total.passed), (4, 0));
        assert_eq!(keyed.total.percent, Some(0.0));
        assert_eq!(keyed.by_type.len(), 1);
    }

    #[test]
    fn given_no_recorded_answers_when_measuring_then_the_metric_is_absent() {
        let learned = Recording::new(vec![
            RecordedMessage {
                direction: Direction::ClientToDevice,
                bytes: vec![0xAC, 1],
            },
            RecordedMessage {
                direction: Direction::DeviceToClient,
                bytes: vec![0xCA, 1, 7],
            },
        ])
        .expect("valid recording");
        let plan = Plan::build(spec(), &learned).expect("plan");
        let unanswered = [Exchange {
            at: Duration::ZERO,
            session: 0,
            request: vec![0xAC, 1],
            response: None,
        }];
        assert!(measure_request_keyed(&plan, &unanswered, MeasureOptions::default()).is_none());
    }

    #[test]
    fn given_the_same_seed_when_shuffling_then_the_order_repeats() {
        assert_eq!(shuffled_order(20, 7), shuffled_order(20, 7));
    }

    #[test]
    fn given_many_exchanges_when_shuffling_then_every_one_appears_once_and_the_order_changes() {
        let order = shuffled_order(20, 7);
        let mut sorted = order.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..20).collect::<Vec<_>>());
        assert_ne!(order, (0..20).collect::<Vec<_>>());
    }

    #[test]
    fn given_zero_or_one_exchange_when_shuffling_then_the_order_is_trivial() {
        assert!(shuffled_order(0, 1).is_empty());
        assert_eq!(shuffled_order(1, 1), vec![0]);
    }

    #[test]
    fn given_two_exchanges_when_shuffling_then_they_always_swap() {
        assert_eq!(shuffled_order(2, 123), vec![1, 0]);
    }

    #[test]
    fn given_bodies_that_differ_only_in_a_counter_when_comparing_then_they_are_equal() {
        let left = br#"{"state":"busy","uptime":1024}"#;
        let right = br#"{"state":"busy","uptime":1041}"#;
        assert!(equal_without(left, right, &["$.uptime"]));
    }

    #[test]
    fn given_bodies_that_differ_in_another_path_when_comparing_then_they_are_different() {
        let left = br#"{"state":"busy","uptime":1024}"#;
        let right = br#"{"state":"idle","uptime":1024}"#;
        assert!(!equal_without(left, right, &["$.uptime"]));
    }

    #[test]
    fn given_hex_text_when_decoding_then_the_bytes_come_back_and_bad_text_is_refused() {
        assert_eq!(from_hex("7b7d"), Some(b"{}".to_vec()));
        assert_eq!(from_hex("7b7"), None);
        assert_eq!(from_hex("zz"), None);
    }
}
