//! Detector de eco: o campo da resposta é igual a um campo do pedido pareado, em todos os pares.
//!
//! O par (campo da resposta, campo do pedido) vai na regra; o tipo do pedido é o `responds_to` do tipo da resposta.
//! Um valor que não muda nunca é coincidência provável (e já é constante), então o eco exige valores distintos.

use camazotz_spec::{EchoRule, SemanticClass};

use crate::detect::{Candidate, DetectedRule, FieldSamples, RequestField};
use crate::framing::confidence_from_count;

/// Mínimo de pares (resposta, pedido) comparados.
const MIN_PAIRS: usize = 3;

/// Mínimo de pares quando o campo é largo: dois valores distintos de `WIDE_BYTES` ou mais, iguais ao do pedido nos dois
/// pares, não são acaso. Um tipo visto só duas vezes ainda mostra o eco do identificador de transação.
const MIN_PAIRS_WIDE: usize = 2;

/// Largura, em bytes, a partir da qual dois pares bastam.
const WIDE_BYTES: usize = 4;

/// Parcela mínima das amostras que têm pedido pareado.
const MIN_COVERAGE: f32 = 0.8;

/// Valores distintos mínimos entre os pares: um valor único pode ser acaso.
const MIN_DISTINCT: usize = 2;

/// Fração mínima dos pares comparáveis que precisam casar quando o pareamento tem divergências: respostas fora de
/// ordem trocam pares vizinhos sem que o campo deixe de ser eco.
const MIN_MATCH_SHARE: f32 = 0.9;

/// Mínimo de pares comparáveis para tolerar divergência; abaixo disso um par trocado é indistinguível de acaso, e
/// todos os pares precisam casar.
const MIN_PAIRS_TO_TOLERATE: usize = 20;

/// Quantos pares iguais o campo do pedido tem, se os pares comparáveis são iguais (ou quase todos, com amostra
/// suficiente para a divergência ser reordenação e não acaso).
fn matches_all(field: &FieldSamples<'_>, source: &RequestField<'_>) -> Option<(usize, usize)> {
    let mut paired = 0;
    let mut comparable = 0;
    let mut distinct = std::collections::BTreeSet::new();
    for (sample, request) in field.samples.iter().zip(&source.values) {
        let Some(request) = request else {
            continue;
        };
        comparable += 1;
        if *request == sample.bytes {
            paired += 1;
            distinct.insert(*request);
        }
    }
    let tolerated = comparable >= MIN_PAIRS_TO_TOLERATE && paired as f32 >= MIN_MATCH_SHARE * comparable as f32;
    (paired == comparable || tolerated).then_some((paired, distinct.len()))
}

fn is_endpoint_column(field: &FieldSamples<'_>) -> bool {
    field.samples.iter().all(|sample| {
        let end = sample
            .bytes
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |last| last + 1);
        std::str::from_utf8(&sample.bytes[..end]).is_ok_and(crate::detect_volatile::is_endpoint)
    })
}

pub(crate) fn detect(field: &FieldSamples<'_>) -> Option<Candidate> {
    let mut best: Option<(usize, usize, usize)> = None;
    for source in &field.request_fields {
        let Some((paired, distinct)) = matches_all(field, source) else {
            continue;
        };
        // Um endereço:porta de cliente repetido igual no pedido e na resposta tem um valor só, e um par basta (o
        // handshake aparece uma vez): a forma de endpoint, com porta, não é acaso.
        let endpoint = is_endpoint_column(field);
        let min_pairs = match (endpoint, field.width >= WIDE_BYTES) {
            (true, _) => 1,
            (false, true) => MIN_PAIRS_WIDE,
            (false, false) => MIN_PAIRS,
        };
        let min_distinct = if endpoint { 1 } else { MIN_DISTINCT };
        if paired < min_pairs || distinct < min_distinct || (paired as f32) < MIN_COVERAGE * field.samples.len() as f32
        {
            continue;
        }
        // Em empate de variedade, o campo do pedido que aparece primeiro.
        if best.is_none_or(|(_, _, kept)| distinct > kept) {
            best = Some((source.index, paired, distinct));
        }
    }
    let (request_field, paired, distinct) = best?;
    Some(Candidate {
        semantics: SemanticClass::Echo,
        confidence: confidence_from_count(paired),
        evidence: vec![format!(
            "equal to request field {request_field} in all {paired} paired message(s), {distinct} distinct value(s)"
        )],
        messages: field.evidence_messages(),
        rule: Some(DetectedRule::Echo(EchoRule { request_field })),
        weak: false,
    })
}

#[cfg(test)]
mod tests {
    use camazotz_spec::Endianness;

    use super::*;
    use crate::detect::testing::build;

    fn ids(items: &[&str]) -> Vec<Vec<u8>> {
        items.iter().map(|item| item.as_bytes().to_vec()).collect()
    }

    fn with_requests<'a>(
        mut field: FieldSamples<'a>,
        index: usize,
        requests: &'a [Option<Vec<u8>>],
    ) -> FieldSamples<'a> {
        field.request_fields.push(RequestField {
            index,
            values: requests.iter().map(|value| value.as_deref()).collect(),
        });
        field
    }

    fn some(items: &[&str]) -> Vec<Option<Vec<u8>>> {
        items.iter().map(|item| Some(item.as_bytes().to_vec())).collect()
    }

    #[test]
    fn given_a_field_equal_to_the_paired_request_field_when_detecting_then_it_is_an_echo_of_that_field() {
        let bytes = ids(&["000101", "000102", "000103", "000104"]);
        let requests = some(&["000101", "000102", "000103", "000104"]);
        let field = with_requests(build(&bytes, &[20; 4], &[0; 4], Endianness::Big), 3, &requests);
        let found = detect(&field).expect("echo");
        assert_eq!(found.semantics, SemanticClass::Echo);
        assert_eq!(found.rule, Some(DetectedRule::Echo(EchoRule { request_field: 3 })));
    }

    #[test]
    fn given_an_endpoint_equal_to_the_request_in_a_single_pair_when_detecting_then_it_is_an_echo() {
        let bytes = ids(&["10.0.0.7:5000"]);
        let requests = some(&["10.0.0.7:5000"]);
        let field = with_requests(build(&bytes, &[20], &[0], Endianness::Big), 3, &requests);
        assert_eq!(detect(&field).expect("echo").semantics, SemanticClass::Echo);
    }

    #[test]
    fn given_a_non_endpoint_equal_to_the_request_in_a_single_pair_when_detecting_then_it_is_not_an_echo() {
        let bytes = ids(&["12:30"]);
        let requests = some(&["12:30"]);
        let field = with_requests(build(&bytes, &[20], &[0], Endianness::Big), 3, &requests);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_two_request_fields_when_one_matches_then_the_rule_names_the_matching_one() {
        let bytes = ids(&["aa11", "bb22", "cc33"]);
        let other = some(&["zz00", "zz01", "zz02"]);
        let same = some(&["aa11", "bb22", "cc33"]);
        let field = with_requests(build(&bytes, &[9; 3], &[0; 3], Endianness::Big), 0, &other);
        let field = with_requests(field, 5, &same);
        let found = detect(&field).expect("echo");
        assert_eq!(found.rule, Some(DetectedRule::Echo(EchoRule { request_field: 5 })));
    }

    #[test]
    fn given_one_pair_that_differs_when_detecting_then_the_field_is_not_an_echo() {
        let bytes = ids(&["000101", "000102", "000103", "000104"]);
        let requests = some(&["000101", "000102", "000999", "000104"]);
        let field = with_requests(build(&bytes, &[20; 4], &[0; 4], Endianness::Big), 1, &requests);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_the_same_value_in_every_pair_when_detecting_then_the_field_is_not_an_echo() {
        let bytes = ids(&["OK", "OK", "OK", "OK"]);
        let requests = some(&["OK", "OK", "OK", "OK"]);
        let field = with_requests(build(&bytes, &[8; 4], &[0; 4], Endianness::Big), 1, &requests);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_only_two_pairs_of_a_narrow_field_when_detecting_then_the_field_is_not_an_echo() {
        let bytes = ids(&["01", "02"]);
        let requests = some(&["01", "02"]);
        let field = with_requests(build(&bytes, &[2; 2], &[0; 2], Endianness::Big), 1, &requests);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_only_two_pairs_of_a_wide_field_when_detecting_then_the_field_is_an_echo() {
        let bytes = ids(&["000501", "000502"]);
        let requests = some(&["000501", "000502"]);
        let field = with_requests(build(&bytes, &[8; 2], &[0; 2], Endianness::Big), 1, &requests);
        assert_eq!(detect(&field).expect("echo").semantics, SemanticClass::Echo);
    }

    #[test]
    fn given_most_messages_without_a_paired_request_when_detecting_then_the_field_is_not_an_echo() {
        let bytes = ids(&["0001", "0002", "0003", "0004", "0005"]);
        let requests = vec![
            Some(b"0001".to_vec()),
            Some(b"0002".to_vec()),
            Some(b"0003".to_vec()),
            None,
            None,
        ];
        let field = with_requests(build(&bytes, &[8; 5], &[0; 5], Endianness::Big), 1, &requests);
        assert!(detect(&field).is_none());
    }

    /// `total` ids de 6 dígitos nas respostas e, nos pedidos, os mesmos com `swapped` pares vizinhos trocados.
    fn reordered(total: usize, swapped: usize) -> (Vec<Vec<u8>>, Vec<Option<Vec<u8>>>) {
        let responses: Vec<String> = (0..total).map(|n| format!("{:06}", 100 + n)).collect();
        let mut requests = responses.clone();
        for pair in 0..swapped {
            requests.swap(pair * 2, pair * 2 + 1);
        }
        let bytes = responses.iter().map(|item| item.as_bytes().to_vec()).collect();
        let requests = requests.iter().map(|item| Some(item.as_bytes().to_vec())).collect();
        (bytes, requests)
    }

    #[test]
    fn given_a_few_swapped_pairs_in_a_large_sample_when_detecting_then_the_field_is_still_an_echo() {
        let (bytes, requests) = reordered(40, 2);
        let field = with_requests(build(&bytes, &[8; 40], &[0; 40], Endianness::Big), 1, &requests);
        assert_eq!(detect(&field).expect("echo").semantics, SemanticClass::Echo);
    }

    #[test]
    fn given_many_swapped_pairs_when_detecting_then_the_field_is_not_an_echo() {
        let (bytes, requests) = reordered(40, 10);
        let field = with_requests(build(&bytes, &[8; 40], &[0; 40], Endianness::Big), 1, &requests);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_a_swapped_pair_in_a_small_sample_when_detecting_then_the_field_is_not_an_echo() {
        let (bytes, requests) = reordered(10, 1);
        let field = with_requests(build(&bytes, &[8; 10], &[0; 10], Endianness::Big), 1, &requests);
        assert!(detect(&field).is_none());
    }

    #[test]
    fn given_no_request_fields_when_detecting_then_the_field_is_not_an_echo() {
        let bytes = ids(&["0001", "0002", "0003"]);
        let field = build(&bytes, &[8; 3], &[0; 3], Endianness::Big);
        assert!(detect(&field).is_none());
    }
}
