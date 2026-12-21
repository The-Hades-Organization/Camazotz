//! Escolha da troca gravada pelos campos seletores do pedido: os valores deles restringem os candidatos antes de
//! qualquer outro critério, e dentro do mesmo seletor as gravações se alternam por sessão.

use std::collections::HashMap;
use std::ops::Range;

use camazotz_spec::{MessageBody, MessageType, SelectorSource, SemanticClass, Spec};

/// Motivo registrado no log quando o seletor decidiu a troca.
pub(crate) const SELECTOR: &str = "selector";

/// Motivo registrado quando o pedido trouxe tokens nunca vistos e a troca de mesmo seletor mais parecida respondeu.
pub(crate) const SELECTOR_NEAREST: &str = "selector_nearest";

/// Motivo registrado quando o tipo não tem seletor aplicável e nenhuma troca tem o mesmo conteúdo: respondeu a troca do
/// mesmo tipo com mais tokens iguais ao pedido (o caminho do recurso é um deles), ignorando corpo e campos dinâmicos.
pub(crate) const NEAREST: &str = "nearest";

/// Teto de tokens comparados por pedido: a entrada vem da rede e a comparação é quadrática.
const MAX_TOKENS: usize = 64;

/// Teto de tokens por pedido na parecença: o custo fica linear no tamanho, e pedido maior que isso é cortado.
const MAX_SIMILARITY_TOKENS: usize = 2048;

/// Rótulo da escolha pela troca de pedido mais parecido, quando nenhuma tem o cabeçalho igual.
pub(crate) const SIMILAR: &str = "similar";

/// Rótulo da escolha pelo casamento frouxo: a troca do tipo mais parecida, abaixo da parecença mínima.
pub(crate) const LOOSE: &str = "loose";

/// A prova de senha do pedido não confere: a resposta é a recusa gravada.
pub(crate) const PROOF_REFUSED: &str = "proof_refused";

/// Os valores dos campos seletores de um pedido, na ordem da spec.
pub(crate) type SelectorValues = Vec<Vec<u8>>;

#[derive(Debug, Clone)]
struct TypeSelectorPlan {
    sources: Vec<SelectorSource>,
    body: Option<MessageBody>,
}

/// Os seletores de cada tipo de mensagem da spec (posição = índice em `Spec::messages`).
#[derive(Debug, Clone, Default)]
pub(crate) struct SelectorPlans {
    by_type: Vec<Option<TypeSelectorPlan>>,
}

impl SelectorPlans {
    pub(crate) fn build(spec: &Spec) -> Self {
        let by_type = spec
            .messages
            .iter()
            .map(|message| {
                let entry = spec.selectors.iter().find(|entry| entry.message == message.id)?;
                Some(TypeSelectorPlan {
                    sources: entry.selectors.iter().map(|selector| selector.source.clone()).collect(),
                    body: spec.bodies.iter().find(|body| body.message == message.id).cloned(),
                })
            })
            .collect();
        Self { by_type }
    }

    /// Os valores dos seletores em `request`. `None` quando o tipo não tem seletor ou o pedido não traz algum campo:
    /// nos dois casos a escolha segue o critério anterior.
    pub(crate) fn values(&self, kind: usize, ty: &MessageType, request: &[u8]) -> Option<SelectorValues> {
        let plan = self.by_type.get(kind)?.as_ref()?;
        plan.sources
            .iter()
            .map(|source| source.read(ty, plan.body.as_ref(), request))
            .collect()
    }
}

/// Quantas vezes cada seletor já respondeu na sessão, para alternar entre as gravações do mesmo valor.
#[derive(Debug, Clone, Default)]
pub(crate) struct Turns(HashMap<(usize, SelectorValues), usize>);

impl Turns {
    /// A posição (entre `count` gravações) que responde agora; a seguinte responde da próxima vez.
    pub(crate) fn next(&mut self, kind: usize, values: &SelectorValues, count: usize) -> usize {
        let turn = self.0.entry((kind, values.clone())).or_default();
        let position = *turn % count.max(1);
        *turn = turn.saturating_add(1);
        position
    }
}

/// Quantos tokens (divididos pelo separador do tipo) os dois pedidos têm em comum. Sem separador conhecido, o pedido
/// inteiro é um token só.
pub(crate) fn shared_tokens(ty: &MessageType, first: &[u8], second: &[u8]) -> usize {
    let Some(separator) = token_separator(ty) else {
        return usize::from(first == second);
    };
    let mut remaining: Vec<&[u8]> = first.split(|byte| *byte == separator).take(MAX_TOKENS).collect();
    second
        .split(|byte| *byte == separator)
        .take(MAX_TOKENS)
        .filter(|token| match remaining.iter().position(|left| left == token) {
            Some(at) => {
                remaining.swap_remove(at);
                true
            }
            None => false,
        })
        .count()
}

/// Os trechos dos campos que [`shared_spans`] compara, com a largura que cada um tem em `bytes`: `None` no campo que
/// muda sozinho ou que não cabe. `None` quando a mensagem não cabe no layout. Calculado uma vez por mensagem gravada.
pub(crate) fn field_spans(ty: &MessageType, bytes: &[u8]) -> Option<Vec<Option<Range<usize>>>> {
    let layout = ty.resolved_layout(bytes)?;
    Some(
        layout
            .fields
            .iter()
            .map(|field| {
                let volatile = matches!(
                    field.semantics,
                    SemanticClass::Size
                        | SemanticClass::Counter
                        | SemanticClass::Timestamp
                        | SemanticClass::Checksum
                        | SemanticClass::SessionId
                        | SemanticClass::Volatile
                );
                let end = field.offset.checked_add(field.width)?;
                (!volatile && end <= bytes.len()).then_some(field.offset..end)
            })
            .collect(),
    )
}

/// Quantos campos (já com a largura de cada pedido) os dois pedidos têm iguais, sem contar os que mudam sozinhos
/// (tamanho, contador, horário, soma, sessão, valor volátil). O eco entra: o caminho do recurso é um campo ecoado e
/// é o que separa um recurso de outro; o identificador da transação, diferente a cada pedido, só não soma. Os trechos
/// vêm de [`field_spans`].
pub(crate) fn shared_spans(
    first: &[u8],
    left: &[Option<Range<usize>>],
    second: &[u8],
    right: &[Option<Range<usize>>],
) -> usize {
    left.iter()
        .zip(right)
        .filter(|(a, b)| match (a, b) {
            (Some(a), Some(b)) => first[a.clone()] == second[b.clone()],
            _ => false,
        })
        .count()
}

#[cfg(test)]
fn similarity(first: &[u8], second: &[u8]) -> f32 {
    bag_similarity(first, &TokenBag::of(first), second, &TokenBag::of(second))
}

/// Os tokens de uma mensagem como [`bag_similarity`] os conta: cada trecho distinto, em ordem de bytes, com quantas vezes
/// aparece, e o total. Montado uma vez por mensagem gravada, a comparação com o pedido é uma intercalação sem hash.
#[derive(Debug, Clone, Default)]
pub(crate) struct TokenBag {
    total: usize,
    counts: Vec<(Range<usize>, usize)>,
}

impl TokenBag {
    pub(crate) fn of(bytes: &[u8]) -> Self {
        let mut spans = similarity_spans(bytes);
        let total = spans.len();
        spans.sort_unstable_by(|a, b| bytes[a.clone()].cmp(&bytes[b.clone()]));
        let mut counts: Vec<(Range<usize>, usize)> = Vec::new();
        for span in spans {
            match counts.last_mut() {
                Some((last, count)) if bytes[last.clone()] == bytes[span.clone()] => *count += 1,
                _ => counts.push((span, 1)),
            }
        }
        Self { total, counts }
    }
}

/// Fração dos tokens (separados por espaço, fim de linha, `<`, `>`, aspas e `=`) do maior dos dois pedidos que os dois
/// têm em comum, contando repetições. `1.0` para pedidos iguais, `0.0` sem token em comum ou sem token algum.
/// Os tokens de cada mensagem vêm de [`TokenBag::of`].
pub(crate) fn bag_similarity(first: &[u8], left: &TokenBag, second: &[u8], right: &TokenBag) -> f32 {
    let largest = left.total.max(right.total);
    if largest == 0 {
        return 0.0;
    }
    let (mut l, mut r, mut shared) = (0, 0, 0);
    while let (Some((a, a_count)), Some((b, b_count))) = (left.counts.get(l), right.counts.get(r)) {
        match first[a.clone()].cmp(&second[b.clone()]) {
            std::cmp::Ordering::Less => l += 1,
            std::cmp::Ordering::Greater => r += 1,
            std::cmp::Ordering::Equal => {
                shared += a_count.min(b_count);
                l += 1;
                r += 1;
            }
        }
    }
    shared as f32 / largest as f32
}

fn similarity_spans(bytes: &[u8]) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    let mut start = 0;
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(byte, b' ' | b'\r' | b'\n' | b'<' | b'>' | b'"' | b'=') {
            if index > start {
                spans.push(start..index);
                if spans.len() == MAX_SIMILARITY_TOKENS {
                    return spans;
                }
            }
            start = index + 1;
        }
    }
    if bytes.len() > start {
        spans.push(start..bytes.len());
    }
    spans
}

fn token_separator(ty: &MessageType) -> Option<u8> {
    ty.type_key
        .as_ref()
        .map(|key| key.separator)
        .or_else(|| ty.fields.iter().find_map(|field| field.delimiter))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(type_key: Option<camazotz_spec::TypeKey>) -> MessageType {
        MessageType {
            id: "request".to_owned(),
            opcode: None,
            type_key,
            direction: camazotz_spec::Direction::ClientToDevice,
            role: camazotz_spec::MessageRole::Request,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields: Vec::new(),
        }
    }

    fn text_type(separator: u8) -> MessageType {
        message(Some(camazotz_spec::TypeKey {
            index: 0,
            separator,
            value: String::new(),
        }))
    }

    #[test]
    fn given_requests_with_a_common_prefix_when_counting_then_only_equal_tokens_count() {
        let ty = text_type(b' ');
        assert_eq!(shared_tokens(&ty, b"GET /a x", b"GET /a y z"), 2);
    }

    #[test]
    fn given_a_repeated_token_when_counting_then_it_is_used_once_per_occurrence() {
        let ty = text_type(b' ');
        assert_eq!(shared_tokens(&ty, b"a a b", b"a b b"), 2);
    }

    #[test]
    fn given_no_separator_when_counting_then_equal_requests_share_one_token() {
        let ty = message(None);
        assert_eq!(shared_tokens(&ty, b"abc", b"abc"), 1);
        assert_eq!(shared_tokens(&ty, b"abc", b"abd"), 0);
    }

    #[test]
    fn given_equal_requests_when_scoring_similarity_then_it_is_one() {
        assert!((similarity(b"POST /a HTTP/1.1\r\nX: 1", b"POST /a HTTP/1.1\r\nX: 1") - 1.0).abs() < f32::EPSILON);
    }

    #[test]
    fn given_repeated_tokens_when_scoring_similarity_then_each_repeat_matches_once() {
        let score = similarity(b"a a b x", b"a b b");
        assert!((score - 0.5).abs() < f32::EPSILON);
    }

    #[test]
    fn given_requests_that_differ_in_one_token_when_scoring_similarity_then_the_rest_counts() {
        let score = similarity(b"a b c d", b"a b c e");
        assert!((score - 0.75).abs() < f32::EPSILON);
    }

    #[test]
    fn given_no_common_token_or_no_token_when_scoring_similarity_then_it_is_zero() {
        assert!(similarity(b"a b", b"c d").abs() < f32::EPSILON);
        assert!(similarity(b"  ", b"\r\n").abs() < f32::EPSILON);
    }

    #[test]
    fn given_the_same_values_when_taking_turns_then_the_position_rotates() {
        let mut turns = Turns::default();
        let values = vec![b"/a".to_vec()];
        let picked: Vec<usize> = (0..5).map(|_| turns.next(0, &values, 3)).collect();
        assert_eq!(picked, [0, 1, 2, 0, 1]);
    }

    #[test]
    fn given_other_values_when_taking_turns_then_each_value_rotates_alone() {
        let mut turns = Turns::default();
        let (a, b) = (vec![b"/a".to_vec()], vec![b"/b".to_vec()]);
        assert_eq!(turns.next(0, &a, 2), 0);
        assert_eq!(turns.next(0, &b, 2), 0);
        assert_eq!(turns.next(0, &a, 2), 1);
    }
}
