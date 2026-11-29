//! Detectores contra o corpus público: a classe de cada campo inferido contra a classe esperada pelo gabarito
//! (`truth.json`).
//!
//! O gabarito diz nome, posição, tipo de dado e valor de cada campo, não a classe semântica. A classe esperada sai do
//! nome do campo na especificação pública do protocolo (tamanho, contador, enumeração) e dos valores (constante: o
//! mesmo valor em todas as mensagens do tipo; string: tipo `ascii`). Um campo de tamanho cujo comprimento não varia no
//! tipo é constante, porque nenhum detector distingue as duas coisas. Campos sem classe esperada (endereços, dados
//! livres) entram na taxa de classe inventada: quantos receberam uma classe que não deviam.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Direction, Options};
use camazotz_infer::{
    DEFAULT_MAX_FLOW_BYTES, DetectionAnalysis, FieldAnalysis, Flow, analyze, class_name, detect_fields, infer_fields,
    infer_types,
};
use camazotz_spec::SemanticClass;
use serde_json::Value;

fn corpus_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(name)
}

/// Campos de tamanho nos três protocolos do corpus (ver as especificações públicas).
fn is_size_name(name: &str) -> bool {
    matches!(name, "mbap.length" | "byte_count" | "fixed_header.remaining_length")
        || name.ends_with("_length")
        || name.ends_with("rdlength")
}

/// Contadores de sessão: identificador de transação e identificador de pacote crescem a cada pedido.
fn is_counter_name(name: &str) -> bool {
    matches!(name, "mbap.transaction_id" | "packet_id")
}

/// Campos de poucos valores definidos pela especificação do protocolo.
fn is_enumeration_name(name: &str) -> bool {
    matches!(
        name,
        "flags"
            | "question[0].qtype"
            | "question[0].qclass"
            | "answer[0].type"
            | "answer[0].class"
            | "return_code"
            | "granted_qos"
            | "requested_qos"
            | "connect_flags"
            | "exception_code"
            | "fixed_header.type_and_flags"
            | "mbap.unit_id"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Expected {
    Constant,
    Size,
    Counter,
    /// Identificador de sessão repetido da requisição na resposta: o simulador copia, não recalcula.
    Echo,
    Enumeration,
    String,
    Other,
}

impl Expected {
    fn label(self) -> &'static str {
        match self {
            Self::Constant => "constant",
            Self::Size => "size",
            Self::Counter => "counter",
            Self::Echo => "echo",
            Self::Enumeration => "enumeration",
            Self::String => "string",
            Self::Other => "other",
        }
    }
}

struct Corpus {
    fields: FieldAnalysis,
    detections: DetectionAnalysis,
    truth: Vec<Value>,
}

impl Corpus {
    fn load(name: &str) -> Self {
        let capture = Capture::open(corpus_dir(name).join("capture.pcap")).expect("abrir a captura do corpus");
        let messages = capture
            .messages(Options::new(DeviceRole::Server))
            .expect("iniciar a leitura");
        let flows = Flow::collect(messages, DEFAULT_MAX_FLOW_BYTES).expect("ler as mensagens");
        let analyses = analyze(&flows);
        let types = infer_types(&flows, &analyses);
        let fields = infer_fields(&flows, &analyses, &types);
        let detections = detect_fields(&flows, &types, &fields);

        let text = std::fs::read_to_string(corpus_dir(name).join("truth.json")).expect("ler o gabarito");
        let document: Value = serde_json::from_str(&text).expect("o gabarito é JSON");
        let all = document["messages"].as_array().expect("lista de mensagens");
        let mut truth = Vec::new();
        for flow in &flows {
            let from_device = flow.direction == Direction::FromDevice;
            truth.extend(all.iter().filter(|message| {
                message["stream"].as_u64() == Some(flow.session.0)
                    && (message["direction"] == "server_to_client") == from_device
            }));
        }
        let truth: Vec<Value> = truth.into_iter().cloned().collect();
        assert_eq!(truth.len(), types.messages.len(), "mensagens do gabarito e da análise");
        Self {
            fields,
            detections,
            truth,
        }
    }

    /// O campo do gabarito que começa em `offset` na mensagem.
    fn truth_field(&self, message: usize, offset: usize) -> Option<&Value> {
        self.truth[message]["fields"]
            .as_array()?
            .iter()
            .find(|field| field["offset"].as_u64() == Some(offset as u64))
    }

    /// Classe esperada do campo de gabarito `name` no tipo cujas mensagens são `members`.
    fn expected(&self, members: &[usize], name: &str) -> Expected {
        let mut values = BTreeSet::new();
        let mut lengths = BTreeSet::new();
        let mut ascii = false;
        for message in members {
            lengths.insert(self.truth[*message]["payload_length"].as_u64());
            for field in self.truth[*message]["fields"].as_array().expect("campos") {
                if field["name"] == name {
                    values.insert(field["value"].to_string());
                    ascii |= field["kind"] == "ascii";
                }
            }
        }
        if is_size_name(name) && lengths.len() > 1 {
            Expected::Size
        } else if values.len() == 1 {
            Expected::Constant
        } else if ascii {
            Expected::String
        } else if is_counter_name(name) {
            // Na resposta o identificador repete o do pedido pareado (eco); só no pedido ele é o contador.
            if self.truth[members[0]]["direction"] == "server_to_client" {
                Expected::Echo
            } else {
                Expected::Counter
            }
        } else if is_enumeration_name(name) {
            Expected::Enumeration
        } else {
            Expected::Other
        }
    }

    /// Para cada campo inferido: a classe esperada (se o gabarito tem um campo único nessa posição) e a detectada.
    fn pairs(&self) -> Vec<(String, usize, Expected, String)> {
        let mut pairs = Vec::new();
        for (kind, detection) in self.fields.types.iter().zip(&self.detections.types) {
            for (index, found) in detection.fields.iter().enumerate() {
                let names: BTreeSet<String> = kind
                    .members
                    .iter()
                    .filter_map(|message| {
                        let start = kind.starts(*message)?[index];
                        self.truth_field(*message, start)
                            .map(|field| field["name"].as_str().expect("nome").to_string())
                    })
                    .collect();
                if names.len() != 1 {
                    continue;
                }
                let name = names.into_iter().next().expect("um nome");
                pairs.push((
                    kind.type_id.clone(),
                    index,
                    self.expected(&kind.members, &name),
                    class_name(&found.semantics).to_string(),
                ));
            }
        }
        pairs
    }
}

struct Score {
    right: usize,
    total: usize,
    claimed_on_other: usize,
    other: usize,
}

fn score(name: &str) -> Score {
    let corpus = Corpus::load(name);
    let mut per_class: BTreeMap<Expected, (usize, usize)> = BTreeMap::new();
    let (mut claimed_on_other, mut other) = (0, 0);
    for (_, _, expected, found) in corpus.pairs() {
        if expected == Expected::Other {
            other += 1;
            claimed_on_other += usize::from(matches!(found.as_str(), "counter" | "size" | "string"));
            continue;
        }
        let entry = per_class.entry(expected).or_default();
        entry.1 += 1;
        entry.0 += usize::from(found == expected.label());
    }
    let (right, total) = per_class.values().fold((0, 0), |sum, (r, t)| (sum.0 + r, sum.1 + t));
    for (class, (r, t)) in &per_class {
        eprintln!("{name}: {:<12} {r}/{t}", class.label());
    }
    eprintln!(
        "{name}: classes right {right}/{total} ({:.1}%), counter/size/string claimed on {claimed_on_other} of {other} free field(s)",
        100.0 * right as f64 / total as f64
    );
    Score {
        right,
        total,
        claimed_on_other,
        other,
    }
}

fn assert_score(name: &str, min_right: f64, max_claimed: f64) {
    let result = score(name);
    let rate = result.right as f64 / result.total as f64;
    assert!(rate >= min_right, "{name}: classes certas {rate:.3}");
    let claimed = result.claimed_on_other as f64 / result.other.max(1) as f64;
    assert!(claimed <= max_claimed, "{name}: classe inventada {claimed:.3}");
}

fn field_class<'a>(corpus: &'a Corpus, type_id: &str, index: usize) -> &'a SemanticClass {
    let detection = corpus
        .detections
        .types
        .iter()
        .find(|found| found.type_id == type_id)
        .expect("tipo");
    &detection.fields[index].semantics
}

#[test]
fn given_the_modbus_capture_when_detecting_then_most_fields_get_the_class_of_the_truth() {
    assert_score("modbus", 0.8, 0.2);
}

#[test]
fn given_the_mqtt_capture_when_detecting_then_most_fields_get_the_class_of_the_truth() {
    assert_score("mqtt", 0.6, 0.2);
}

#[test]
fn given_the_dns_capture_when_detecting_then_most_fields_get_the_class_of_the_truth() {
    assert_score("dns", 0.4, 0.3);
}

#[test]
fn given_the_modbus_header_when_detecting_then_the_protocol_id_is_constant_and_the_transaction_id_a_counter_in_requests_and_an_echo_in_responses()
 {
    let corpus = Corpus::load("modbus");
    let mut checked = 0;
    for kind in corpus.fields.types.iter().filter(|kind| kind.members.len() >= 8) {
        // Cabeçalho MBAP: transação (0), protocolo (1), tamanho (2), unidade (3), função (4).
        assert_eq!(
            field_class(&corpus, &kind.type_id, 1),
            &SemanticClass::Constant { value: vec![0, 0] },
            "{}",
            kind.type_id
        );
        // Pedido: contador. Resposta: eco do identificador do pedido pareado.
        let expected = if kind.type_id.starts_with("from_device") {
            SemanticClass::Echo
        } else {
            SemanticClass::Counter
        };
        assert_eq!(field_class(&corpus, &kind.type_id, 0), &expected, "{}", kind.type_id);
        checked += 1;
    }
    assert!(checked >= 8, "tipos com mensagens suficientes: {checked}");
}

#[test]
fn given_the_modbus_responses_with_varying_data_when_detecting_then_the_mbap_length_is_a_size() {
    let corpus = Corpus::load("modbus");
    // Resposta de leitura de registradores: o length do cabeçalho MBAP é o campo 2. O byte_count (campo 5) não entra:
    // neste tipo o corpus só tem um comprimento, então ele não se distingue de uma constante.
    assert_eq!(field_class(&corpus, "from_device.op_0x03", 2), &SemanticClass::Size);
}

#[test]
fn given_the_mqtt_capture_when_detecting_then_the_client_id_text_is_a_string() {
    let corpus = Corpus::load("mqtt");
    let strings = corpus
        .detections
        .types
        .iter()
        .flat_map(|kind| &kind.fields)
        .filter(|field| matches!(field.semantics, SemanticClass::String { .. }))
        .count();
    assert!(strings >= 3, "campos de texto detectados: {strings}");
}

#[test]
fn given_every_corpus_when_detecting_then_each_field_has_a_confidence_in_range_and_evidence() {
    for name in ["modbus", "mqtt", "dns"] {
        let corpus = Corpus::load(name);
        for kind in &corpus.detections.types {
            for field in &kind.fields {
                assert!((0.0..=1.0).contains(&field.confidence), "{name}");
                assert!(!field.evidence.is_empty(), "{name}: campo sem evidência");
                if field.semantics != SemanticClass::Unknown {
                    assert!(!field.messages.is_empty(), "{name}: classe sem mensagens de evidência");
                }
            }
        }
    }
}
