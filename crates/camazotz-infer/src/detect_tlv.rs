//! Detector de estrutura TLV: lê a região de cada mensagem como uma sequência de blocos tag-comprimento-valor, com
//! blocos dentro de blocos, e descreve a árvore por caminho.
//!
//! Seis codificações candidatas (tag de 1 byte ou base 128; comprimento curto/longo, de 1 byte ou de 2 bytes big
//! endian). A candidata vale quando consome a região exatamente em 95% das mensagens e em pelo menos 3. Um valor é
//! construído quando fecha como sequência de blocos em todas as mensagens em que a tag aparece, até a profundidade 8.
//! Entre as candidatas que valem, ganha a que consome mais mensagens; entre as que consomem o mesmo tanto, a que deixa
//! menos bytes de folha sem explicação, depois a árvore mais funda, depois a ordem da lista (curto/longo primeiro).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use camazotz_capture::SessionId;
use camazotz_spec::{
    Endianness, IdentifierEncoding, LengthForm, NodeClass, SemanticClass, StringEncoding, TagForm, base128_tag_width,
};

use crate::detect::{self, Candidate, FieldSamples, Sample};
use crate::framing::confidence_from_count;
use crate::{detect_constant, detect_counter, detect_enumeration, detect_string, detect_volatile};

/// Maior profundidade de aninhamento lida.
pub(crate) const MAX_DEPTH: usize = 8;

/// Teto de nós por mensagem; passou dele a mensagem fica plana.
pub(crate) const MAX_NODES: usize = 4096;

/// Fração mínima das mensagens que a codificação precisa consumir por inteiro.
const MIN_HOLD_SHARE: f32 = 0.95;

/// Mínimo de mensagens que a codificação precisa consumir.
const MIN_HOLD_MESSAGES: usize = 3;

/// Maior largura do comprimento longo.
const MAX_LONG_LENGTH: usize = 4;

/// Mínimo de pares pedido/resposta que concordam para a folha ser eco.
const MIN_ECHO_PAIRS: usize = 3;

/// Fração dos pares com a folha que precisa concordar.
const MIN_ECHO_SHARE: f32 = 0.95;

/// Os valores de uma folha que são enumeração: poucos, cada um recorrente.
const MAX_ENUM_VALUES: usize = 8;

/// Um caminho: as tags (em bytes) de cada nível, da raiz ao nó.
pub(crate) type Path = Vec<Vec<u8>>;

/// A codificação de um bloco.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Encoding {
    pub tag: TagForm,
    pub length: LengthForm,
}

/// As candidatas, em ordem de preferência no desempate.
pub(crate) fn candidates() -> [Encoding; 6] {
    let tags = [
        TagForm::Fixed {
            width: 1,
            endianness: None,
        },
        TagForm::Base128,
    ];
    let lengths = [
        LengthForm::ShortLong,
        LengthForm::Fixed {
            width: 1,
            endianness: None,
        },
        LengthForm::Fixed {
            width: 2,
            endianness: Some(Endianness::Big),
        },
    ];
    let mut all = [Encoding {
        tag: tags[0],
        length: lengths[0],
    }; 6];
    let mut at = 0;
    for tag in tags {
        for length in lengths {
            all[at] = Encoding { tag, length };
            at += 1;
        }
    }
    all
}

/// Um bloco lido: a tag, o valor e, quando o valor fecha como sequência de blocos, os filhos.
#[derive(Debug)]
pub(crate) struct Node<'a> {
    pub tag: &'a [u8],
    pub value: &'a [u8],
    pub children: Option<Vec<Node<'a>>>,
}

#[derive(Default)]
struct Budget {
    nodes: usize,
    overflow: bool,
}

fn read_tag(bytes: &[u8], at: usize, form: TagForm) -> Option<usize> {
    match form {
        TagForm::Fixed { width, .. } => (at + width <= bytes.len()).then_some(width),
        TagForm::Base128 => base128_tag_width(bytes.get(at..)?),
    }
}

/// O comprimento em `bytes[at..]`: (bytes que ele ocupa, tamanho do valor).
fn read_length(bytes: &[u8], at: usize, form: LengthForm) -> Option<(usize, usize)> {
    let first = *bytes.get(at)?;
    let read = |count: usize, little: bool| -> Option<usize> {
        let field = bytes.get(at..at + count)?;
        let mut value = 0usize;
        if little {
            for byte in field.iter().rev() {
                value = value.checked_mul(256)?.checked_add(usize::from(*byte))?;
            }
        } else {
            for byte in field {
                value = value.checked_mul(256)?.checked_add(usize::from(*byte))?;
            }
        }
        Some(value)
    };
    match form {
        LengthForm::ShortLong => {
            if first < 0x80 {
                return Some((1, usize::from(first)));
            }
            let count = usize::from(first - 0x80);
            // `0x80` sozinho é o comprimento indefinido: fora do escopo.
            if count == 0 || count > MAX_LONG_LENGTH {
                return None;
            }
            let size = {
                let field = bytes.get(at + 1..at + 1 + count)?;
                field.iter().try_fold(0usize, |acc, byte| {
                    acc.checked_mul(256)?.checked_add(usize::from(*byte))
                })?
            };
            Some((1 + count, size))
        }
        LengthForm::Fixed { width, endianness } => Some((width, read(width, endianness == Some(Endianness::Little))?)),
    }
}

fn parse_sequence<'a>(bytes: &'a [u8], encoding: Encoding, depth: usize, budget: &mut Budget) -> Option<Vec<Node<'a>>> {
    let mut nodes = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        budget.nodes += 1;
        if budget.nodes > MAX_NODES {
            budget.overflow = true;
            return None;
        }
        let tag_width = read_tag(bytes, at, encoding.tag)?;
        let (length_width, size) = read_length(bytes, at + tag_width, encoding.length)?;
        let start = at + tag_width + length_width;
        let end = start.checked_add(size)?;
        if end > bytes.len() {
            return None;
        }
        let value = &bytes[start..end];
        let children = if depth < MAX_DEPTH && !value.is_empty() {
            let inner = parse_sequence(value, encoding, depth + 1, budget);
            if budget.overflow {
                return None;
            }
            inner
        } else {
            None
        };
        nodes.push(Node {
            tag: &bytes[at..at + tag_width],
            value,
            children,
        });
        at = end;
    }
    Some(nodes)
}

/// Lê a região inteira. `Err(())` quando passou do teto de nós; `Ok(None)` quando não fecha exatamente.
pub(crate) fn parse_region(region: &[u8], encoding: Encoding) -> Result<Option<Vec<Node<'_>>>, ()> {
    if region.is_empty() {
        return Ok(None);
    }
    let mut budget = Budget::default();
    let parsed = parse_sequence(region, encoding, 1, &mut budget);
    if budget.overflow { Err(()) } else { Ok(parsed) }
}

#[derive(Default, Debug, Clone)]
struct Stats {
    occurrences: usize,
    parsed: usize,
    empty: usize,
    parents_with: usize,
    max_per_parent: usize,
}

fn tally(nodes: &[Node<'_>], path: &mut Path, stats: &mut BTreeMap<Path, Stats>) {
    let mut per_parent: BTreeMap<&[u8], usize> = BTreeMap::new();
    for node in nodes {
        *per_parent.entry(node.tag).or_default() += 1;
        path.push(node.tag.to_vec());
        let entry = stats.entry(path.clone()).or_default();
        entry.occurrences += 1;
        match &node.children {
            Some(children) => {
                entry.parsed += 1;
                tally(children, path, stats);
            }
            None if node.value.is_empty() => entry.empty += 1,
            None => {}
        }
        path.pop();
    }
    for (tag, count) in per_parent {
        path.push(tag.to_vec());
        let entry = stats.entry(path.clone()).or_default();
        entry.parents_with += 1;
        entry.max_per_parent = entry.max_per_parent.max(count);
        path.pop();
    }
}

/// Um valor de folha numa mensagem.
#[derive(Debug, Clone)]
pub(crate) struct Leaf {
    pub message: usize,
    /// Posição entre os irmãos de mesma tag no pai (0 é o primeiro).
    pub occurrence: usize,
    pub value: Vec<u8>,
}

/// O que a leitura de uma codificação achou nas mensagens.
#[derive(Debug, Clone)]
pub(crate) struct Fitted {
    pub encoding: Encoding,
    /// Mensagens (índices de mensagem) que a codificação consumiu por inteiro.
    pub members: Vec<usize>,
    pub constructed: BTreeSet<Path>,
    /// Quantas vezes cada nó aparece por pai: `(parents_with, parents_total, max_per_parent)`.
    pub shape: BTreeMap<Path, (usize, usize, usize)>,
    pub leaves: BTreeMap<Path, Vec<Leaf>>,
    pub depth: usize,
}

fn collect(nodes: &[Node<'_>], path: &mut Path, message: usize, fitted: &mut Fitted, stats: &BTreeMap<Path, Stats>) {
    let mut seen: BTreeMap<&[u8], usize> = BTreeMap::new();
    for node in nodes {
        let occurrence = {
            let count = seen.entry(node.tag).or_default();
            *count += 1;
            *count - 1
        };
        path.push(node.tag.to_vec());
        fitted.depth = fitted.depth.max(path.len());
        let state = &stats[&*path];
        let constructed = state.parsed > 0 && state.occurrences == state.parsed + state.empty;
        if constructed {
            fitted.constructed.insert(path.clone());
            if let Some(children) = &node.children {
                collect(children, path, message, fitted, stats);
            }
        } else {
            fitted.leaves.entry(path.clone()).or_default().push(Leaf {
                message,
                occurrence,
                value: node.value.to_vec(),
            });
        }
        path.pop();
    }
}

/// Lê as regiões com a codificação. `regions` traz o índice de mensagem e os bytes. `Err(())` no teto de nós;
/// `Ok(None)` quando a codificação não vale.
pub(crate) fn fit(regions: &[(usize, &[u8])], encoding: Encoding) -> Result<Option<Fitted>, ()> {
    let mut parsed = Vec::new();
    for (message, region) in regions {
        if let Some(nodes) = parse_region(region, encoding)? {
            parsed.push((*message, nodes));
        }
    }
    if parsed.len() < MIN_HOLD_MESSAGES || (parsed.len() as f32) < MIN_HOLD_SHARE * regions.len() as f32 {
        return Ok(None);
    }
    let mut stats: BTreeMap<Path, Stats> = BTreeMap::new();
    let mut top: BTreeMap<&[u8], (usize, usize)> = BTreeMap::new();
    for (_, nodes) in &parsed {
        tally(nodes, &mut Vec::new(), &mut stats);
        let mut per: BTreeMap<&[u8], usize> = BTreeMap::new();
        for node in nodes {
            *per.entry(node.tag).or_default() += 1;
        }
        for (tag, count) in per {
            let entry = top.entry(tag).or_default();
            entry.0 += 1;
            entry.1 = entry.1.max(count);
        }
    }
    let mut fitted = Fitted {
        encoding,
        members: parsed.iter().map(|(message, _)| *message).collect(),
        constructed: BTreeSet::new(),
        shape: BTreeMap::new(),
        leaves: BTreeMap::new(),
        depth: 0,
    };
    for (message, nodes) in &parsed {
        collect(nodes, &mut Vec::new(), *message, &mut fitted, &stats);
    }
    let reached: BTreeSet<Path> = fitted.constructed.iter().chain(fitted.leaves.keys()).cloned().collect();
    for path in reached {
        let state = &stats[&path];
        let total = if path.len() == 1 {
            parsed.len()
        } else {
            stats[&path[..path.len() - 1].to_vec()].occurrences
        };
        fitted
            .shape
            .insert(path, (state.parents_with, total, state.max_per_parent));
    }
    // Estrutura que não tem nada além de uma folha solta não descreve aninhamento nem sequência.
    if fitted.constructed.is_empty() && fitted.leaves.len() < 2 {
        return Ok(None);
    }
    Ok(Some(fitted))
}

/// Classe de uma folha, com a confiança, as mensagens que a sustentam e a faixa de comprimentos.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct LeafClass {
    pub class: NodeClass,
    pub confidence: f32,
    pub evidence: Vec<usize>,
    pub min: usize,
    pub max: usize,
}

/// Todo valor é base 128 válido (termina em byte abaixo de `0x80`, sem preenchimento) e algum usa mais de um byte.
fn is_identifier(values: &[&[u8]]) -> bool {
    // Qualquer sequência que termina em byte abaixo de `0x80` é uma lista de grupos de 7 bits completos.
    let valid = |value: &&[u8]| {
        value.last().is_some_and(|last| *last < 0x80) && value.first().is_some_and(|first| *first != 0x80)
    };
    values.iter().all(valid) && values.iter().any(|value| value.iter().any(|byte| *byte >= 0x80))
}

fn from_semantics(candidate: Candidate, samples: &[Leaf]) -> (NodeClass, f32, Vec<usize>) {
    let class = match candidate.semantics {
        SemanticClass::Constant { value } => NodeClass::Constant { value },
        SemanticClass::Counter => NodeClass::Counter,
        SemanticClass::String { encoding } => NodeClass::String { encoding },
        SemanticClass::Volatile => NodeClass::Volatile,
        SemanticClass::Enumeration { .. } => {
            let distinct: BTreeSet<Vec<u8>> = samples.iter().map(|leaf| leaf.value.clone()).collect();
            NodeClass::Enumeration {
                values: distinct.into_iter().collect(),
            }
        }
        _ => NodeClass::Unknown,
    };
    (class, candidate.confidence, candidate.messages)
}

/// Texto legível em ASCII ou UTF-8.
fn is_text(values: &[&[u8]]) -> bool {
    values
        .iter()
        .all(|value| !value.is_empty() && value.iter().all(|byte| (0x20..0x7f).contains(byte)))
}

/// Poucos valores distintos, cada um recorrente (aceita texto, que o detector numérico recusa).
fn enumeration_values(values: &[&[u8]]) -> Option<Vec<Vec<u8>>> {
    let mut counts: BTreeMap<&[u8], usize> = BTreeMap::new();
    for value in values {
        *counts.entry(value).or_default() += 1;
    }
    let recurring = counts.len() >= 2
        && counts.len() <= MAX_ENUM_VALUES
        && counts.values().all(|count| *count >= 2)
        && values.len() >= counts.len() * 3;
    recurring.then(|| counts.keys().map(|value| value.to_vec()).collect())
}

/// Classifica as amostras de uma folha com os detectores já existentes (constante, contador, texto, enumeração,
/// volátil) e com a regra de identificador. O eco é decidido à parte, contra o pedido.
pub(crate) fn classify(
    samples: &[Leaf],
    sessions: &dyn Fn(usize) -> SessionId,
    message_len: &dyn Fn(usize) -> usize,
    to_device: bool,
) -> LeafClass {
    let values: Vec<&[u8]> = samples.iter().map(|leaf| leaf.value.as_slice()).collect();
    let min = values.iter().map(|value| value.len()).min().unwrap_or(0);
    let max = values.iter().map(|value| value.len()).max().unwrap_or(0);
    let width = min.max(1);
    let built: Vec<Sample<'_>> = samples
        .iter()
        .map(|leaf| Sample {
            message: leaf.message,
            session: sessions(leaf.message),
            bytes: &leaf.value,
            end: leaf.value.len(),
            message_len: message_len(leaf.message),
            next_len: None,
            prefix: None,
        })
        .collect();
    let family = built
        .iter()
        .filter_map(|sample| {
            Some(detect::FamilyValue {
                message: sample.message,
                session: sample.session,
                value: sample.value(Endianness::Big)?,
            })
        })
        .collect();
    let field = FieldSamples {
        width,
        endianness: Endianness::Big,
        variable: min != max,
        samples: built,
        family,
        peer: Vec::new(),
        to_device: Some(to_device),
        request_of: None,
        request_fields: Vec::new(),
    };
    let constant = detect_constant::detect(&field).filter(|found| !found.weak);
    let (class, confidence, evidence) = if let Some(found) = constant {
        from_semantics(found, samples)
    } else if is_identifier(&values) {
        let confidence = confidence_from_count(values.len());
        (
            NodeClass::Identifier {
                encoding: IdentifierEncoding::Base128,
            },
            confidence,
            field.evidence_messages(),
        )
    } else if let Some(distinct) = enumeration_values(&values) {
        (
            NodeClass::Enumeration { values: distinct },
            confidence_from_count(values.len()),
            field.evidence_messages(),
        )
    } else {
        let found = detect::resolve(
            [
                detect_counter::detect(&field),
                detect_string::detect(&field),
                detect_enumeration::detect(&field),
                detect_volatile::detect(&field),
            ]
            .into_iter()
            .flatten()
            .collect(),
        );
        let candidate = Candidate {
            semantics: found.semantics,
            confidence: found.confidence,
            evidence: found.evidence,
            messages: found.messages,
            rule: None,
            weak: false,
        };
        let (class, confidence, evidence) = from_semantics(candidate, samples);
        // Texto que o detector numérico não pegou, mas é legível, ainda é texto.
        if class == NodeClass::Unknown && is_text(&values) && values.len() >= 3 {
            (
                NodeClass::String {
                    encoding: StringEncoding::Ascii,
                },
                confidence_from_count(values.len()),
                field.evidence_messages(),
            )
        } else {
            (class, confidence, evidence)
        }
    };
    LeafClass {
        class,
        confidence,
        evidence,
        min,
        max,
    }
}

/// Bytes de folha que nenhuma classe explicou, para o desempate entre codificações.
pub(crate) fn unexplained(
    fitted: &Fitted,
    sessions: &dyn Fn(usize) -> SessionId,
    message_len: &dyn Fn(usize) -> usize,
) -> usize {
    fitted
        .leaves
        .values()
        .filter(|samples| classify(samples, sessions, message_len, false).class == NodeClass::Unknown)
        .map(|samples| samples.iter().map(|leaf| leaf.value.len()).sum::<usize>())
        .sum()
}

/// Ordem entre codificações que valem, a menor ganha: mensagens consumidas, bytes sem explicação, profundidade.
type Rank = (Reverse<usize>, usize, Reverse<usize>);

/// A melhor codificação para as regiões, ou `None` (nenhuma vale, ou passou do teto de nós).
pub(crate) fn best_fit(
    regions: &[(usize, &[u8])],
    sessions: &dyn Fn(usize) -> SessionId,
    message_len: &dyn Fn(usize) -> usize,
) -> Option<Fitted> {
    let mut best: Option<(Rank, Fitted)> = None;
    for encoding in candidates() {
        let Ok(found) = fit(regions, encoding) else { continue };
        let Some(found) = found else { continue };
        let lost = unexplained(&found, sessions, message_len);
        let rank = (Reverse(found.members.len()), lost, Reverse(found.depth));
        if best.as_ref().is_none_or(|(current, _)| rank < *current) {
            best = Some((rank, found));
        }
    }
    best.map(|(_, found)| found)
}

/// Caminho do pedido que a folha da resposta repete, com as mensagens em que isso aconteceu.
pub(crate) struct EchoCandidate {
    pub path: Path,
    pub hits: Vec<usize>,
}

/// Se as folhas de resposta bastam para afirmar um eco. Vale sobre a união dos tipos de pedido ligados à resposta: um
/// tipo raro sozinho não chega ao mínimo e não pode vetar o eco dos demais.
pub(crate) fn echo_sample_holds<'a>(answered: impl Iterator<Item = &'a Leaf>) -> bool {
    let values: Vec<&[u8]> = answered
        .filter(|leaf| leaf.occurrence == 0)
        .map(|leaf| leaf.value.as_slice())
        .collect();
    values.len() >= MIN_ECHO_PAIRS && values.iter().collect::<BTreeSet<_>>().len() >= 2
}

/// Eco: a folha repete, na primeira ocorrência, o valor de uma folha do pedido pareado. `pairs` liga a mensagem de
/// resposta à de pedido. Devolve todos os caminhos do pedido que batem, sem mínimo de amostra: quem chama exige
/// `echo_sample_holds`.
pub(crate) fn echo_candidates(
    response: &[Leaf],
    request: &BTreeMap<Path, Vec<Leaf>>,
    pairs: &BTreeMap<usize, usize>,
) -> Vec<EchoCandidate> {
    let first_of = |samples: &[Leaf], message: usize| -> Option<Vec<u8>> {
        samples
            .iter()
            .find(|leaf| leaf.message == message && leaf.occurrence == 0)
            .map(|leaf| leaf.value.clone())
    };
    let answered: Vec<(usize, &[u8])> = response
        .iter()
        .filter(|leaf| leaf.occurrence == 0)
        .map(|leaf| (leaf.message, leaf.value.as_slice()))
        .collect();
    request
        .iter()
        .filter_map(|(path, samples)| {
            let hits: Vec<usize> = answered
                .iter()
                .filter(|(message, value)| {
                    let asked = pairs.get(message).and_then(|ask| first_of(samples, *ask));
                    asked.is_some_and(|asked| asked == *value)
                })
                .map(|(message, _)| *message)
                .collect();
            let holds = !hits.is_empty() && hits.len() as f32 >= MIN_ECHO_SHARE * answered.len() as f32;
            holds.then(|| EchoCandidate {
                path: path.clone(),
                hits,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT_LONG: Encoding = Encoding {
        tag: TagForm::Fixed {
            width: 1,
            endianness: None,
        },
        length: LengthForm::ShortLong,
    };

    fn block(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match value.len() {
            0..=127 => out.push(value.len() as u8),
            128..=255 => out.extend([0x81, value.len() as u8]),
            size => out.extend([0x82, (size >> 8) as u8, size as u8]),
        }
        out.extend_from_slice(value);
        out
    }

    fn nested(index: usize) -> Vec<u8> {
        let id = block(0x02, &[(index % 200) as u8]);
        let text = block(0x04, &vec![b'a' + (index % 5) as u8; 1 + index % 150]);
        let inner = [id, text].concat();
        block(0x30, &block(0xa0, &inner))
    }

    fn regions(messages: &[Vec<u8>]) -> Vec<(usize, &[u8])> {
        messages
            .iter()
            .enumerate()
            .map(|(index, bytes)| (index, bytes.as_slice()))
            .collect()
    }

    #[test]
    fn given_an_encoding_that_closes_more_messages_when_choosing_then_it_beats_one_that_explains_more_bytes() {
        // Em 97 de 100 mensagens a leitura "tag em base 128, comprimento de um byte" também fecha (a segunda tag
        // engole o comprimento) e deixa menos folha sem explicação; só a tag de um byte fecha as 100.
        let messages: Vec<Vec<u8>> = (0..100u8)
            .map(|index| match index {
                0..=96 => vec![0xa0, 0x02, 0x01, 0x07, 0x05, 0x00],
                _ => vec![0xa0, 0x02, 0x02, index - 96, 0x05, 0x00],
            })
            .collect();
        let chosen = best_fit(&regions(&messages), &|_| SessionId(0), &|_| 6).expect("holds");
        assert_eq!((chosen.encoding, chosen.members.len()), (SHORT_LONG, 100));
    }

    #[test]
    fn given_a_five_or_six_byte_tag_when_reading_base_128_then_only_five_bytes_are_accepted() {
        let five = [0x81, 0x81, 0x81, 0x81, 0x01, 0x00];
        let six = [0x81, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00];
        assert_eq!(read_tag(&five, 0, TagForm::Base128), Some(5));
        assert_eq!(read_tag(&six, 0, TagForm::Base128), None);
    }

    #[test]
    fn given_nested_short_and_long_blocks_when_fitting_then_the_tree_is_read() {
        let messages: Vec<Vec<u8>> = (0..20).map(nested).collect();
        let fitted = fit(&regions(&messages), SHORT_LONG).unwrap().expect("holds");
        assert!(fitted.constructed.contains(&vec![vec![0x30]]));
        assert!(fitted.constructed.contains(&vec![vec![0x30], vec![0xa0]]));
        assert!(fitted.leaves.contains_key(&vec![vec![0x30], vec![0xa0], vec![0x02]]));
        assert_eq!(fitted.depth, 3);
    }

    #[test]
    fn given_a_message_that_does_not_close_when_fitting_among_many_then_the_encoding_is_refused() {
        let mut messages: Vec<Vec<u8>> = (0..20).map(nested).collect();
        for message in messages.iter_mut().take(3) {
            message.pop();
        }
        assert!(fit(&regions(&messages), SHORT_LONG).unwrap().is_none());
    }

    #[test]
    fn given_one_broken_message_in_twenty_one_when_fitting_then_the_encoding_holds() {
        let mut messages: Vec<Vec<u8>> = (0..40).map(nested).collect();
        messages[7].pop();
        assert!(fit(&regions(&messages), SHORT_LONG).unwrap().is_some());
    }

    #[test]
    fn given_two_messages_when_fitting_then_the_encoding_does_not_hold() {
        let messages: Vec<Vec<u8>> = (0..2).map(nested).collect();
        assert!(fit(&regions(&messages), SHORT_LONG).unwrap().is_none());
    }

    #[test]
    fn given_a_fixed_two_byte_length_when_choosing_then_it_wins_over_short_long() {
        let wide = |index: usize| {
            let value = vec![index as u8; 3 + index];
            let mut inner = vec![0x02, 0x00, value.len() as u8];
            inner.extend(&value);
            let mut message = vec![0x30, 0x00, inner.len() as u8];
            message.extend(inner);
            message
        };
        let messages: Vec<Vec<u8>> = (0..12).map(wide).collect();
        let found = best_fit(&regions(&messages), &|_| SessionId(0), &|_| 10).expect("fit");
        assert_eq!(
            found.encoding.length,
            LengthForm::Fixed {
                width: 2,
                endianness: Some(Endianness::Big)
            }
        );
    }

    #[test]
    fn given_a_base_128_tag_when_fitting_then_a_two_byte_tag_is_read() {
        let message = |index: usize| {
            let mut inner = vec![0x81, 0x01, 0x01, index as u8];
            inner.extend([0x05, 0x01, 0x07]);
            let mut out = vec![0x30, inner.len() as u8];
            out.extend(inner);
            out
        };
        let messages: Vec<Vec<u8>> = (0..10).map(message).collect();
        let encoding = Encoding {
            tag: TagForm::Base128,
            length: LengthForm::ShortLong,
        };
        let fitted = fit(&regions(&messages), encoding).unwrap().expect("holds");
        assert!(fitted.leaves.contains_key(&vec![vec![0x30], vec![0x81, 0x01]]));
    }

    #[test]
    fn given_depth_beyond_the_cap_when_fitting_then_the_deepest_value_is_a_leaf() {
        let mut inner = block(0x02, &[1, 2, 3]);
        for _ in 0..(MAX_DEPTH + 2) {
            inner = block(0x30, &inner);
        }
        let messages: Vec<Vec<u8>> = (0..5).map(|_| inner.clone()).collect();
        let fitted = fit(&regions(&messages), SHORT_LONG).unwrap().expect("holds");
        assert!(fitted.depth <= MAX_DEPTH);
    }

    #[test]
    fn given_more_nodes_than_the_cap_when_fitting_then_the_type_stays_flat() {
        let flat: Vec<u8> = (0..MAX_NODES + 10).flat_map(|_| [0x02, 0x00]).collect();
        let messages: Vec<Vec<u8>> = (0..5).map(|_| flat.clone()).collect();
        assert!(fit(&regions(&messages), SHORT_LONG).is_err());
    }

    #[test]
    fn given_oids_with_continuation_bytes_when_classifying_then_the_leaf_is_an_identifier() {
        let values = [
            vec![0x2b, 0x06, 0x01],
            vec![0x2b, 0x86, 0x8d, 0x1f, 0x01],
            vec![0x2b, 0x06],
        ];
        let samples: Vec<Leaf> = values
            .iter()
            .enumerate()
            .map(|(message, value)| Leaf {
                message,
                occurrence: 0,
                value: value.clone(),
            })
            .collect();
        let class = classify(&samples, &|_| SessionId(0), &|_| 8, true);
        assert_eq!(
            class.class,
            NodeClass::Identifier {
                encoding: IdentifierEncoding::Base128
            }
        );
        assert!(!is_identifier(&[&[0x01, 0x02][..], &[0x03][..]]));
        assert!(!is_identifier(&[&[0x86, 0x8d][..]]));
    }

    #[test]
    fn given_a_leaf_that_repeats_the_request_value_when_looking_for_echo_then_the_request_path_is_found() {
        let leaf = |message: usize, value: u8| Leaf {
            message,
            occurrence: 0,
            value: vec![value, 7],
        };
        let request: BTreeMap<Path, Vec<Leaf>> = BTreeMap::from([(
            vec![vec![0x30], vec![0x02]],
            (0..6).map(|index| leaf(index, index as u8)).collect(),
        )]);
        let response: Vec<Leaf> = (0..6).map(|index| leaf(100 + index, index as u8)).collect();
        let pairs: BTreeMap<usize, usize> = (0..6).map(|index| (100 + index, index)).collect();
        let found = echo_candidates(&response, &request, &pairs);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, vec![vec![0x30], vec![0x02]]);
        assert!(echo_sample_holds(response.iter()));
    }

    #[test]
    fn given_fewer_pairs_than_the_minimum_when_looking_for_echo_then_the_path_is_still_a_candidate() {
        let leaf = |message: usize| Leaf {
            message,
            occurrence: 0,
            value: vec![9, 7],
        };
        let request: BTreeMap<Path, Vec<Leaf>> = BTreeMap::from([(vec![vec![0x30], vec![0x02]], vec![leaf(0)])]);
        let response = vec![leaf(100)];
        let pairs = BTreeMap::from([(100, 0)]);
        assert_eq!(echo_candidates(&response, &request, &pairs).len(), 1);
        assert!(!echo_sample_holds(response.iter()));
        assert!(echo_candidates(&[], &request, &pairs).is_empty());
    }
}
