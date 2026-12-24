//! Ponta a ponta sobre o corpus sintético `tlvrandid`: o formato do `tlvwrite` com id aleatório quase sempre de 4 bytes,
//! em cinco gravações de seeds diferentes. O pareamento e o eco não podem depender do valor sorteado.

mod tlv_ops;

use serde_json::Value;

const PROTOCOL: &str = "tlvrandid";
const RECORDINGS: [(&str, &str); 5] = [
    ("capture.pcap", "truth.json"),
    ("capture-b.pcap", "truth-b.json"),
    ("capture-c.pcap", "truth-c.json"),
    ("capture-d.pcap", "truth-d.json"),
    ("capture-e.pcap", "truth-e.json"),
];

/// Os tipos de resposta que não copiam o id do pedido.
fn responses_without_echo(spec: &Value) -> Vec<&str> {
    let echoes = |id: &str| {
        spec["structures"]
            .as_array()
            .expect("structures")
            .iter()
            .filter(|structure| structure["message"] == id)
            .flat_map(|structure| structure["nodes"].as_array().expect("nodes"))
            .any(|node| node["path"] == "/30/a2/02" && node["request_path"].is_string())
    };
    spec["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .map(|message| message["id"].as_str().expect("message id"))
        .filter(|id| id.starts_with("from_device") && !echoes(id))
        .collect()
}

#[test]
fn given_the_committed_corpus_when_checking_then_it_matches_its_ground_truth() {
    tlv_ops::assert_corpus_matches_truth(PROTOCOL);
}

#[test]
fn given_five_seeds_when_inferring_then_every_request_is_answered_and_every_response_echoes() {
    for (capture, _) in RECORDINGS {
        let (_, spec) = tlv_ops::inferred_spec(PROTOCOL, capture);
        tlv_ops::assert_every_request_is_echoed(capture, &spec);
        let silent = responses_without_echo(&spec);
        assert!(silent.is_empty(), "{capture}: no echo in {silent:?}");
    }
}

#[test]
fn given_new_ids_and_written_values_when_simulating_each_seed_then_every_request_is_answered() {
    for (capture, truth) in RECORDINGS {
        let wrong = tlv_ops::wrong_answers(PROTOCOL, capture, truth);
        assert!(wrong.is_empty(), "{capture}: {} wrong: {wrong:?}", wrong.len());
    }
}
