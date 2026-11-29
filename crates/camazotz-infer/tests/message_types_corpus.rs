//! Etapa de tipos contra o corpus público: o gabarito (`truth.json`) diz o tipo e os campos de cada mensagem.

use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Direction, Options};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, Flow, InferredType, PairingMethod, TypeAnalysis, analyze, infer_types};
use camazotz_spec::MessageRole;
use serde_json::Value;

/// Parcela máxima das mensagens que pode ficar sem tipo (ruído, valores raros).
const MAX_UNASSIGNED_SHARE: f64 = 0.1;

fn corpus_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(name)
}

struct Corpus {
    analysis: TypeAnalysis,
    /// Mensagem do gabarito de cada índice de mensagem da análise.
    truth: Vec<Value>,
}

impl Corpus {
    fn load(name: &str) -> Self {
        let capture = Capture::open(corpus_dir(name).join("capture.pcap")).expect("abrir a captura do corpus");
        let messages = capture
            .messages(Options::new(DeviceRole::Server))
            .expect("iniciar a leitura");
        let flows = Flow::collect(messages, DEFAULT_MAX_FLOW_BYTES).expect("ler as mensagens");
        let analysis = infer_types(&flows, &analyze(&flows));

        let text = std::fs::read_to_string(corpus_dir(name).join("truth.json")).expect("ler o gabarito");
        let document: Value = serde_json::from_str(&text).expect("o gabarito é JSON");
        let all = document["messages"].as_array().expect("lista de mensagens");
        // Na ordem dos fluxos, as mensagens de cada (conexão, sentido) aparecem como no gabarito.
        let mut truth = Vec::new();
        for flow in &flows {
            let from_device = flow.direction == Direction::FromDevice;
            truth.extend(all.iter().filter(|message| {
                message["stream"].as_u64() == Some(flow.session.0)
                    && (message["direction"] == "server_to_client") == from_device
            }));
        }
        let truth: Vec<Value> = truth.into_iter().cloned().collect();
        assert_eq!(
            truth.len(),
            analysis.messages.len(),
            "mensagens do gabarito e da análise"
        );
        Self { analysis, truth }
    }

    fn field(&self, index: usize, name: &str) -> u64 {
        self.truth[index]["fields"]
            .as_array()
            .expect("campos")
            .iter()
            .find(|field| field["name"] == name)
            .unwrap_or_else(|| panic!("campo {name} na mensagem {index}"))["value"]
            .as_u64()
            .expect("valor numérico")
    }

    fn types_toward(&self, direction: Direction) -> Vec<&InferredType> {
        self.analysis
            .types
            .iter()
            .filter(|kind| kind.direction == direction)
            .collect()
    }

    fn assert_few_unassigned(&self) {
        let share = self.analysis.unassigned.len() as f64 / self.analysis.messages.len() as f64;
        assert!(
            share <= MAX_UNASSIGNED_SHARE,
            "sem tipo: {:?}",
            self.analysis.unassigned
        );
    }

    fn assert_every_message_has_one_type_or_none(&self) {
        let mut seen = vec![false; self.analysis.messages.len()];
        for kind in &self.analysis.types {
            for index in &kind.messages {
                assert!(!seen[*index], "mensagem {index} em dois tipos");
                seen[*index] = true;
            }
        }
        for index in &self.analysis.unassigned {
            assert!(!seen[*index], "mensagem {index} com tipo e sem tipo");
        }
    }
}

#[test]
fn given_the_modbus_capture_when_inferring_then_the_function_code_is_the_opcode_in_both_directions() {
    let corpus = Corpus::load("modbus");

    assert_eq!(corpus.analysis.opcodes.len(), 2);
    for decision in &corpus.analysis.opcodes {
        // O código de função é o byte 7 do quadro (depois do cabeçalho MBAP de 7 bytes).
        assert_eq!((decision.field.offset, decision.field.width), (7, 1), "{decision:?}");
        assert_eq!(decision.field.mask, None);
        assert!(decision.confidence > 0.6, "{decision:?}");
        assert!(!decision.evidence.is_empty());
    }
    for kind in corpus.analysis.types.iter() {
        let opcode = kind.opcode.expect("todo tipo do Modbus tem opcode");
        for index in &kind.messages {
            assert_eq!(corpus.field(*index, "function_code"), opcode.value, "{}", kind.id);
        }
    }
    corpus.assert_few_unassigned();
    corpus.assert_every_message_has_one_type_or_none();
}

#[test]
fn given_the_modbus_capture_when_inferring_then_requests_and_responses_are_paired_by_the_transaction_id() {
    let corpus = Corpus::load("modbus");

    assert_eq!(corpus.analysis.request_direction, Some(Direction::ToDevice));
    let pairing = corpus.analysis.pairing.as_ref().expect("pareamento");
    assert!(
        matches!(pairing.method, PairingMethod::Echo { offset: 0, width: 2 }),
        "{pairing:?}"
    );
    assert!(pairing.confidence > 0.8, "{pairing:?}");

    for response in corpus.types_toward(Direction::FromDevice) {
        assert_eq!(response.role, MessageRole::Response);
        let opcode = response.opcode.expect("opcode").value;
        let Some(link) = &response.responds_to else {
            continue;
        };
        let request = corpus
            .analysis
            .types
            .iter()
            .find(|kind| kind.id == link.request_type)
            .expect("o tipo de pedido existe");
        // A resposta normal repete o código de função; a de exceção o repete com o bit alto ligado.
        assert_eq!(request.opcode.expect("opcode").value, opcode & 0x7F, "{}", response.id);
        for (request_index, response_index) in &link.pairs {
            assert_eq!(
                corpus.field(*request_index, "mbap.transaction_id"),
                corpus.field(*response_index, "mbap.transaction_id")
            );
        }
    }
    // Todo código de função frequente tem a resposta ligada ao seu pedido.
    let linked = corpus
        .types_toward(Direction::FromDevice)
        .iter()
        .filter(|kind| kind.responds_to.is_some())
        .count();
    assert!(linked >= 8, "{linked} respostas ligadas");
    for kind in corpus.types_toward(Direction::ToDevice) {
        assert_eq!(kind.role, MessageRole::Request);
        assert!(kind.responds_to.is_none());
    }
}

#[test]
fn given_the_mqtt_capture_when_inferring_then_the_packet_type_is_the_opcode_and_flags_that_change_the_format_are_kept()
{
    let corpus = Corpus::load("mqtt");

    assert_eq!(corpus.analysis.opcodes.len(), 2);
    for decision in &corpus.analysis.opcodes {
        assert_eq!((decision.field.offset, decision.field.width), (0, 1), "{decision:?}");
        assert!(!decision.evidence.is_empty());
    }
    // O servidor só varia o tipo do pacote (nibble alto); no cliente o QoS do PUBLISH muda o formato e fica no tipo.
    let masked = corpus
        .analysis
        .opcodes
        .iter()
        .filter(|d| d.field.mask == Some(0xF0))
        .count();
    assert!(masked >= 1, "a direction keeps the high-nibble mask");
    for kind in &corpus.analysis.types {
        let opcode = kind.opcode.expect("todo tipo do MQTT tem opcode");
        let mask = opcode.field.mask.unwrap_or(0xFF);
        for index in &kind.messages {
            assert_eq!(
                corpus.field(*index, "fixed_header.type_and_flags") & mask,
                opcode.value,
                "{}",
                kind.id
            );
        }
    }
    // Do cliente: CONNECT, PUBLISH (um tipo por combinação de flags: 0x30, 0x32, 0x33), PUBACK, SUBSCRIBE, PINGREQ,
    // DISCONNECT. Do servidor: CONNACK, PUBLISH, PUBACK,
    // SUBACK, PINGRESP.
    assert_eq!(corpus.types_toward(Direction::ToDevice).len(), 8);
    assert_eq!(corpus.types_toward(Direction::FromDevice).len(), 5);
    corpus.assert_few_unassigned();
    corpus.assert_every_message_has_one_type_or_none();
}

#[test]
fn given_the_mqtt_capture_when_pairing_then_the_client_opens_the_conversation_and_links_point_to_requests() {
    let corpus = Corpus::load("mqtt");

    assert_eq!(corpus.analysis.request_direction, Some(Direction::ToDevice));
    assert!(corpus.analysis.pairing.is_some());
    for kind in &corpus.analysis.types {
        let expected = if kind.direction == Direction::ToDevice {
            MessageRole::Request
        } else {
            MessageRole::Response
        };
        assert_eq!(kind.role, expected, "{}", kind.id);
        if let Some(link) = &kind.responds_to {
            let target = corpus
                .analysis
                .types
                .iter()
                .find(|other| other.id == link.request_type)
                .expect("o tipo de pedido existe");
            assert_eq!(target.role, MessageRole::Request);
            assert!(link.confidence > 0.0 && link.confidence <= 1.0);
        }
    }
}

#[test]
fn given_the_dns_capture_when_inferring_then_queries_and_responses_are_kept_apart_and_paired_by_the_id() {
    let corpus = Corpus::load("dns");

    assert_eq!(corpus.analysis.request_direction, Some(Direction::ToDevice));
    for kind in &corpus.analysis.types {
        let expected = if kind.direction == Direction::ToDevice {
            MessageRole::Request
        } else {
            MessageRole::Response
        };
        assert_eq!(kind.role, expected, "{}", kind.id);
        for index in &kind.messages {
            // O bit QR (alto do campo de flags) distingue pergunta (0) de resposta (1).
            let response_bit = corpus.field(*index, "flags") & 0x8000 != 0;
            assert_eq!(response_bit, kind.direction == Direction::FromDevice, "{}", kind.id);
        }
    }

    // As perguntas não têm campo de opcode: o tipo vem da estrutura e é um só.
    let queries = corpus.types_toward(Direction::ToDevice);
    assert_eq!(queries.len(), 1, "{queries:?}");
    assert_eq!(queries[0].opcode, None);
    assert!(
        corpus
            .analysis
            .opcodes
            .iter()
            .all(|decision| decision.direction != Direction::ToDevice),
        "{:?}",
        corpus.analysis.opcodes
    );
    assert!(!corpus.types_toward(Direction::FromDevice).is_empty());

    let pairing = corpus.analysis.pairing.as_ref().expect("pareamento");
    assert_eq!(
        pairing.method,
        PairingMethod::Echo { offset: 0, width: 2 },
        "{pairing:?}"
    );
    assert!(pairing.confidence > 0.8, "{pairing:?}");
    for response in corpus.types_toward(Direction::FromDevice) {
        let link = response.responds_to.as_ref().expect("resposta ligada à pergunta");
        assert_eq!(link.request_type, queries[0].id);
        for (request_index, response_index) in &link.pairs {
            assert_eq!(corpus.field(*request_index, "id"), corpus.field(*response_index, "id"));
        }
    }
    corpus.assert_few_unassigned();
    corpus.assert_every_message_has_one_type_or_none();
}
