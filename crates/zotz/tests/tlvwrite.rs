//! Ponta a ponta sobre o corpus sintético `tlvwrite`: leitura simples, leitura em bloco e escrita sob o mesmo envelope,
//! com id aleatório de 1 a 4 bytes e todas as respostas no mesmo bloco de operação. Duas gravações de seeds diferentes.

mod tlv_ops;

const PROTOCOL: &str = "tlvwrite";
const RECORDINGS: [(&str, &str); 2] = [("capture.pcap", "truth.json"), ("capture-b.pcap", "truth-b.json")];

#[test]
fn given_the_committed_corpus_when_checking_then_it_matches_its_ground_truth() {
    tlv_ops::assert_corpus_matches_truth(PROTOCOL);
}

#[test]
fn given_a_rare_write_request_when_inferring_then_a_response_answers_it_and_echoes_its_id() {
    for (capture, _) in RECORDINGS {
        let (_, spec) = tlv_ops::inferred_spec(PROTOCOL, capture);
        tlv_ops::assert_every_request_is_echoed(capture, &spec);
    }
}

#[test]
fn given_new_ids_and_written_values_when_simulating_the_first_recording_then_every_request_is_answered() {
    let (capture, truth) = RECORDINGS[0];
    let wrong = tlv_ops::wrong_answers(PROTOCOL, capture, truth);
    assert!(wrong.is_empty(), "{} wrong: {wrong:?}", wrong.len());
}

#[test]
fn given_new_ids_and_written_values_when_simulating_the_second_recording_then_every_request_is_answered() {
    let (capture, truth) = RECORDINGS[1];
    let wrong = tlv_ops::wrong_answers(PROTOCOL, capture, truth);
    assert!(wrong.is_empty(), "{} wrong: {wrong:?}", wrong.len());
}
