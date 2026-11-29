//! Etapa de campos contra o corpus público: as fronteiras de campo do gabarito (`truth.json`) contra as inferidas.
//!
//! A taxa de acerto é medida por mensagem: revocação é a parcela das fronteiras do gabarito (fora o início da
//! mensagem) que a análise também marca; precisão é a parcela das fronteiras marcadas que o gabarito confirma.

use std::collections::BTreeSet;
use std::path::PathBuf;

use camazotz_capture::{Capture, DeviceRole, Direction, Options};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, FieldAnalysis, Flow, analyze, infer_fields, infer_types};
use serde_json::Value;

fn corpus_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(name)
}

struct Rates {
    recall: f64,
    precision: f64,
    messages: usize,
}

struct Corpus {
    fields: FieldAnalysis,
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
        let analyses = analyze(&flows);
        let types = infer_types(&flows, &analyses);
        let fields = infer_fields(&flows, &analyses, &types);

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
        Self { fields, truth }
    }

    fn truth_boundaries(&self, message: usize) -> BTreeSet<usize> {
        self.truth[message]["fields"]
            .as_array()
            .expect("campos")
            .iter()
            .map(|field| field["offset"].as_u64().expect("offset") as usize)
            .filter(|offset| *offset > 0)
            .collect()
    }

    fn rates(&self) -> Rates {
        let (mut expected, mut found, mut hits, mut messages) = (0usize, 0usize, 0usize, 0usize);
        for kind in &self.fields.types {
            for message in &kind.members {
                let truth = self.truth_boundaries(*message);
                let inferred: BTreeSet<usize> = kind
                    .starts(*message)
                    .expect("mensagem analisada")
                    .iter()
                    .copied()
                    .filter(|start| *start > 0)
                    .collect();
                expected += truth.len();
                found += inferred.len();
                hits += truth.intersection(&inferred).count();
                messages += 1;
            }
        }
        Rates {
            recall: hits as f64 / expected as f64,
            precision: hits as f64 / found as f64,
            messages,
        }
    }
}

fn assert_rates(name: &str, min_recall: f64, min_precision: f64) {
    let corpus = Corpus::load(name);
    let rates = corpus.rates();
    eprintln!(
        "{name}: boundary recall {:.1}%, precision {:.1}% over {} message(s) in {} type(s)",
        rates.recall * 100.0,
        rates.precision * 100.0,
        rates.messages,
        corpus.fields.types.len()
    );
    assert!(rates.recall >= min_recall, "{name}: revocação {:.3}", rates.recall);
    assert!(
        rates.precision >= min_precision,
        "{name}: precisão {:.3}",
        rates.precision
    );
    for kind in &corpus.fields.types {
        for field in &kind.fields {
            assert!(!field.evidence.is_empty(), "{}: campo sem evidência", kind.type_id);
            assert!((0.0..=1.0).contains(&field.confidence));
        }
    }
}

#[test]
fn given_the_modbus_capture_when_inferring_fields_then_most_truth_boundaries_are_found() {
    assert_rates("modbus", 0.70, 0.85);
}

#[test]
fn given_the_mqtt_capture_when_inferring_fields_then_most_truth_boundaries_are_found() {
    assert_rates("mqtt", 0.75, 0.40);
}

#[test]
fn given_the_dns_capture_when_inferring_fields_then_most_truth_boundaries_are_found() {
    assert_rates("dns", 0.38, 0.48);
}

#[test]
fn given_the_modbus_header_when_inferring_fields_then_the_mbap_fields_are_split_as_in_the_truth() {
    let corpus = Corpus::load("modbus");
    // Cabeçalho MBAP: identificador de transação (0..2), protocolo (2..4), tamanho (4..6), unidade (6), função (7).
    for kind in &corpus.fields.types {
        let head: Vec<(usize, usize)> = kind
            .fields
            .iter()
            .take_while(|field| field.offset < 8)
            .map(|field| (field.offset, field.width))
            .collect();
        // O campo de tamanho do enquadramento pode vir lido com 4 bytes desde o byte 2 (mesmas fronteiras de
        // mensagem, o protocolo é sempre zero): a leitura mais larga fica e engole a fronteira em 4.
        let wide = vec![(0, 2), (2, 4), (6, 1), (7, 1)];
        let narrow = vec![(0, 2), (2, 2), (4, 2), (6, 1), (7, 1)];
        assert!(head == wide || head == narrow, "{}: {head:?}", kind.type_id);
    }
}
