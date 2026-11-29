//! Detector de opcode: a posição do cabeçalho cujo valor separa as mensagens em tipos.
//!
//! Um campo de tipo tem poucos valores frequentes e, sobretudo, *explica* outras propriedades das mensagens (o
//! tamanho, bytes estáveis do cabeçalho). Um campo com poucos valores que não explica nada (um identificador de
//! unidade, por exemplo) é descartado pelo ganho de informação, não pela cardinalidade.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use camazotz_spec::Endianness;

use crate::framing::confidence_from_count;

/// Quantos bytes do início da mensagem são candidatos a opcode e a alvo de explicação.
pub(crate) const MAX_OFFSET: usize = 32;

/// Até onde o opcode é procurado: o tipo fica no cabeçalho fixo. Mais adiante, no corpus, só há texto de carga (nomes
/// de DNS) cujos bytes "explicam" o tamanho por serem poucos valores repetidos, não por serem tipo.
const OPCODE_REACH: usize = 12;

/// Mínimo de mensagens do sentido para procurar um opcode: abaixo disso qualquer posição parece separar tipos.
pub(crate) const MIN_MESSAGES: usize = 6;

/// Ganho mínimo de informação (0 a 1) para aceitar um candidato.
pub(crate) const MIN_GAIN: f32 = 0.25;

/// Fração mínima das mensagens cujo valor é um dos valores frequentes; o resto é ruído.
const MIN_COVERAGE: f32 = 0.9;

/// Um candidato vale como o melhor se o ganho dele chega a esta fração do ganho máximo; entre os que valem, fica o
/// de menos valores (e o mais estreito).
const NEAR_BEST: f32 = 0.6;

/// Fração mínima das mensagens em que `tamanho - valor` é constante para o byte valer como contador de tamanho.
const LENGTH_LIKE_SHARE: f32 = 0.7;

/// Máscara do nibble alto de um byte (o tipo vem ali em protocolos com bits de flag no nibble baixo).
const HIGH_NIBBLE: u64 = 0xF0;

/// Entropia normalizada (0 a 1) a partir da qual a distribuição do campo é quase uniforme: bytes cifrados ou
/// comprimidos, não um código de tipo (que concentra as mensagens em poucos valores, de frequência desigual).
const MAX_UNIFORMITY: f64 = 0.85;

/// Mínimo de valores distintos para o campo poder ser lido como uniforme: dois ou três tipos de frequência igual
/// também têm entropia máxima, e nem por isso são ruído.
const MIN_UNIFORM_VALUES: usize = 8;

/// Onde está o opcode: `mask` ausente significa o valor inteiro do campo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpcodeField {
    pub offset: usize,
    pub width: usize,
    pub endianness: Endianness,
    pub mask: Option<u64>,
}

impl OpcodeField {
    fn range(&self) -> Range<usize> {
        self.offset..self.offset + self.width
    }

    fn overlaps(&self, other: &Range<usize>) -> bool {
        self.range().start < other.end && other.start < self.range().end
    }

    /// Quantos bits o valor do campo pode ter (a máscara conta só os bits acesos).
    fn value_bits(&self) -> u32 {
        self.mask
            .map_or(8 * self.width as u32, |mask| mask.count_ones())
            .min(u64::BITS)
    }

    /// Lê o valor (já com a máscara) ou `None` se a mensagem é curta demais.
    pub(crate) fn read(&self, message: &[u8]) -> Option<u64> {
        let bytes = message.get(self.range())?;
        let raw = match self.endianness {
            Endianness::Big => bytes.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)),
            Endianness::Little => bytes.iter().rev().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)),
        };
        Some(self.mask.map_or(raw, |mask| raw & mask))
    }
}

/// Todos os bytes do campo, nas mensagens que o têm, são ASCII imprimível: o campo é texto (dígitos de um
/// identificador), não um código binário de tipo.
pub(crate) fn is_textual(field: &OpcodeField, messages: &[&[u8]]) -> bool {
    let mut seen = false;
    for bytes in messages.iter().filter_map(|message| message.get(field.range())) {
        seen = true;
        if !bytes.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
            return false;
        }
    }
    seen
}

/// O melhor candidato, com os grupos que ele forma. Os índices são posições na fatia recebida.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Proposal {
    pub field: OpcodeField,
    /// Quanto o campo explica das outras propriedades (0 a 1).
    pub gain: f32,
    /// Fração das mensagens com valor frequente.
    pub coverage: f32,
    pub groups: BTreeMap<u64, Vec<usize>>,
    /// Mensagens sem o campo ou com valor raro.
    pub noise: Vec<usize>,
    /// Outras posições, sem sobreposição, que explicam quase tanto.
    pub alternatives: Vec<OpcodeField>,
    pub confidence: f32,
}

/// Uma propriedade que o opcode pode explicar: um byte estável do cabeçalho ou o tamanho da mensagem.
struct Target {
    span: Range<usize>,
    values: Vec<Option<u32>>,
}

fn max_distinct(messages: usize) -> usize {
    (messages / 4).max(4)
}

fn build_targets(messages: &[&[u8]]) -> Vec<Target> {
    let limit = max_distinct(messages.len());
    let mut targets = Vec::new();
    for position in 0..MAX_OFFSET {
        let values: Vec<Option<u32>> = messages
            .iter()
            .map(|message| message.get(position).map(|byte| u32::from(*byte)))
            .collect();
        push_if_stable(&mut targets, position..position + 1, values, messages.len(), limit);
    }
    let lengths: Vec<Option<u32>> = messages
        .iter()
        .map(|message| u32::try_from(message.len()).ok())
        .collect();
    // O tamanho tem mais valores distintos que um byte de cabeçalho (corpos variáveis) e é o sinal mais forte de tipo:
    // aceita até metade das mensagens. A correção de amostra pequena na entropia segura o ganho espúrio.
    push_if_stable(
        &mut targets,
        0..0,
        lengths,
        messages.len(),
        (messages.len() / 2).max(limit),
    );
    targets
}

fn push_if_stable(targets: &mut Vec<Target>, span: Range<usize>, values: Vec<Option<u32>>, total: usize, limit: usize) {
    let seen = values.iter().flatten().count();
    let distinct: BTreeSet<u32> = values.iter().flatten().copied().collect();
    if (seen as f32) >= MIN_COVERAGE * total as f32 && distinct.len() >= 2 && distinct.len() <= limit {
        targets.push(Target { span, values });
    }
}

/// Entropia de Shannon (bits) das contagens, com a correção de Miller-Madow para amostras pequenas.
fn entropy(counts: impl Iterator<Item = usize> + Clone, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    let plug_in: f64 = counts
        .clone()
        .filter(|count| *count > 0)
        .map(|count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum();
    let observed = counts.filter(|count| *count > 0).count();
    plug_in + (observed.saturating_sub(1)) as f64 / (2.0 * total * std::f64::consts::LN_2)
}

/// Ganho de informação do candidato sobre o alvo: `1 - H(alvo | valor) / H(alvo)`, só nas mensagens de valor
/// frequente. `None` se o alvo é constante nessas mensagens.
fn information_gain(values: &[Option<u64>], frequent: &BTreeSet<u64>, target: &Target) -> Option<f32> {
    let mut joint: BTreeMap<u64, BTreeMap<u32, usize>> = BTreeMap::new();
    let mut marginal: BTreeMap<u32, usize> = BTreeMap::new();
    let mut total = 0usize;
    for (value, observed) in values.iter().zip(&target.values) {
        let (Some(value), Some(observed)) = (value, observed) else {
            continue;
        };
        if !frequent.contains(value) {
            continue;
        }
        *joint.entry(*value).or_default().entry(*observed).or_default() += 1;
        *marginal.entry(*observed).or_default() += 1;
        total += 1;
    }
    let target_entropy = entropy(marginal.values().copied(), total);
    if marginal.len() < 2 || target_entropy <= f64::EPSILON {
        return None;
    }
    let conditional: f64 = joint
        .values()
        .map(|row| {
            let size: usize = row.values().sum();
            size as f64 / total as f64 * entropy(row.values().copied(), size)
        })
        .sum();
    Some((((target_entropy - conditional) / target_entropy).clamp(0.0, 1.0)) as f32)
}

fn candidate_fields() -> impl Iterator<Item = OpcodeField> {
    let shapes = [
        (1, Endianness::Big, None),
        (1, Endianness::Big, Some(HIGH_NIBBLE)),
        (2, Endianness::Big, None),
        (2, Endianness::Little, None),
    ];
    (0..OPCODE_REACH).flat_map(move |offset| {
        shapes.into_iter().map(move |(width, endianness, mask)| OpcodeField {
            offset,
            width,
            endianness,
            mask,
        })
    })
}

/// Avaliação de um candidato; `None` se ele não passa nos critérios de cardinalidade e cobertura.
fn evaluate(field: OpcodeField, messages: &[&[u8]], targets: &[Target]) -> Option<Proposal> {
    let values: Vec<Option<u64>> = messages.iter().map(|message| field.read(message)).collect();
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for value in values.iter().flatten() {
        *counts.entry(*value).or_default() += 1;
    }
    if is_near_uniform(&field, &counts) {
        return None;
    }
    let frequent: BTreeSet<u64> = counts
        .iter()
        .filter(|(_, count)| **count >= 2)
        .map(|(value, _)| *value)
        .collect();
    if frequent.len() < 2 || frequent.len() > max_distinct(messages.len()).min(64) {
        return None;
    }
    let mut groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    let mut noise = Vec::new();
    for (index, value) in values.iter().enumerate() {
        match value {
            Some(value) if frequent.contains(value) => groups.entry(*value).or_default().push(index),
            _ => noise.push(index),
        }
    }
    let coverage = 1.0 - noise.len() as f32 / messages.len() as f32;
    if coverage < MIN_COVERAGE {
        return None;
    }
    let gain = targets
        .iter()
        .filter(|target| !field.overlaps(&target.span))
        .filter_map(|target| information_gain(&values, &frequent, target))
        .fold(0.0f32, f32::max);
    Some(Proposal {
        field,
        gain,
        coverage,
        groups,
        noise,
        alternatives: Vec::new(),
        confidence: 0.0,
    })
}

/// O campo se espalha quase por igual por muitos valores: o jeito de um byte cifrado (ou de um hash, de um número
/// aleatório), que o ganho de informação pode confundir com tipo por acaso entre dezenas de alvos. A entropia dos
/// valores é medida contra o máximo possível: o menor entre os bits do campo e o log2 do número de mensagens.
fn is_near_uniform(field: &OpcodeField, counts: &BTreeMap<u64, usize>) -> bool {
    let total: usize = counts.values().sum();
    if counts.len() < MIN_UNIFORM_VALUES || total < 2 {
        return false;
    }
    let observed = entropy_plug_in(counts.values().copied(), total);
    let ceiling = f64::from(field.value_bits()).min((total as f64).log2());
    observed >= MAX_UNIFORMITY * ceiling
}

/// Entropia de Shannon (bits) sem correção.
fn entropy_plug_in(counts: impl Iterator<Item = usize>, total: usize) -> f64 {
    counts
        .filter(|count| *count > 0)
        .map(|count| {
            let probability = count as f64 / total as f64;
            -probability * probability.log2()
        })
        .sum()
}

fn confidence_of(proposal: &Proposal, messages: usize) -> f32 {
    let strength = ((proposal.gain - MIN_GAIN) / 0.5).clamp(0.0, 1.0);
    let per_type = messages / proposal.groups.len().max(1);
    let mut confidence = (0.5 + 0.5 * strength) * proposal.coverage * confidence_from_count(per_type);
    if !proposal.alternatives.is_empty() {
        // Outra posição explica quase tanto: a nota cai e a alternativa fica registrada.
        confidence *= 0.85;
    }
    confidence
}

/// Posições (um byte) que se comportam como contador de tamanho do corpo: `tamanho - valor` é quase constante e o
/// valor varia. Um contador explica o tamanho por construção, como o campo de tamanho do enquadramento, e não é tipo.
fn length_like_positions(messages: &[&[u8]]) -> Vec<Range<usize>> {
    (0..MAX_OFFSET)
        .filter(|position| {
            // delta (tamanho - valor) -> valores do byte que produzem esse delta, e quantas mensagens
            let mut deltas: BTreeMap<i64, (BTreeSet<u8>, usize)> = BTreeMap::new();
            let mut seen = 0usize;
            for message in messages {
                if let Some(byte) = message.get(*position) {
                    seen += 1;
                    let entry = deltas.entry(message.len() as i64 - i64::from(*byte)).or_default();
                    entry.0.insert(*byte);
                    entry.1 += 1;
                }
            }
            // O delta dominante cobre quase tudo e passa por vários valores: um opcode que casa por acaso com o
            // tamanho de dois tipos não vira contador.
            deltas
                .values()
                .max_by_key(|(_, count)| *count)
                .is_some_and(|(values, count)| values.len() > 2 && *count as f32 >= LENGTH_LIKE_SHARE * seen as f32)
        })
        .map(|position| position..position + 1)
        .collect()
}

/// Maior quantidade de bytes de comprimento na forma longa (`0x80 + n`, n de 1 a 4) que o detector reconhece.
const MAX_LONG_LENGTH_BYTES: usize = 4;

/// Faixa dos bytes de comprimento quando as mensagens são um bloco único `tag, comprimento, valor` cujo comprimento
/// (curto ou longo, como em BER) fecha a mensagem exatamente. A forma do comprimento muda com o tamanho da mensagem e
/// explica esse tamanho por construção: não é tipo. Cobre os bytes de comprimento; se a forma varia, tudo que vem depois deles. `None` quando menos de `LENGTH_LIKE_SHARE` das mensagens têm essa forma.
fn single_block_length_span(messages: &[&[u8]]) -> Option<Range<usize>> {
    let mut longest = 1usize;
    let mut shortest = usize::MAX;
    let mut fitting = 0usize;
    for message in messages {
        let Some(&first) = message.get(1) else { continue };
        let (header, size) = if first < 0x80 {
            (1, usize::from(first))
        } else {
            let count = usize::from(first - 0x80);
            if count == 0 || count > MAX_LONG_LENGTH_BYTES {
                continue;
            }
            let Some(bytes) = message.get(2..2 + count) else {
                continue;
            };
            (
                1 + count,
                bytes.iter().fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte)),
            )
        };
        if 1 + header + size == message.len() {
            fitting += 1;
            longest = longest.max(header);
            shortest = shortest.min(header);
        }
    }
    // Com formas de comprimento diferentes o conteúdo anda de uma mensagem para outra: nenhuma posição depois do
    // primeiro byte de comprimento tem sempre o mesmo significado, então nenhuma pode ser opcode.
    let end = if longest == shortest {
        1 + longest
    } else {
        MAX_OFFSET.max(OPCODE_REACH)
    };
    (fitting as f32 >= LENGTH_LIKE_SHARE * messages.len() as f32).then_some(1..end)
}

/// Procura o opcode de um conjunto de mensagens do mesmo sentido. `excluded` é a faixa do campo de tamanho do
/// enquadramento, que explica o tamanho por construção e não é um tipo.
pub(crate) fn detect(messages: &[&[u8]], excluded: &Range<usize>) -> Option<Proposal> {
    if messages.len() < MIN_MESSAGES {
        return None;
    }
    let targets = build_targets(messages);
    let mut counters = length_like_positions(messages);
    counters.extend(single_block_length_span(messages));
    let proposals: Vec<Proposal> = candidate_fields()
        .filter(|field| !field.overlaps(excluded) && !counters.iter().any(|counter| field.overlaps(counter)))
        .filter_map(|field| evaluate(field, messages, &targets))
        .filter(|proposal| proposal.gain >= MIN_GAIN)
        .collect();
    let best_gain = proposals.iter().map(|proposal| proposal.gain).fold(0.0f32, f32::max);
    let mut viable: Vec<&Proposal> = proposals
        .iter()
        .filter(|proposal| proposal.gain >= NEAR_BEST * best_gain)
        .collect();
    viable.sort_by_key(|proposal| {
        (
            proposal.groups.len(),
            proposal.noise.len(),
            proposal.field.mask.is_some(),
            proposal.field.width,
            proposal.field.offset,
        )
    });
    let chosen = (*viable.first()?).clone();
    let alternatives: Vec<OpcodeField> = viable
        .iter()
        .skip(1)
        .filter(|other| !other.field.overlaps(&chosen.field.range()))
        .map(|other| other.field)
        .collect();
    let mut proposal = Proposal { alternatives, ..chosen };
    proposal.confidence = confidence_of(&proposal, messages.len());
    Some(proposal)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mensagens em que o byte 8 vem de `byte_of` e o tamanho depende dele (o alvo que dá ganho de informação ao
    /// candidato): sem o filtro de uniformidade, o byte cifrado passaria por opcode.
    fn messages(count: usize, byte_of: impl Fn(usize) -> u8) -> Vec<Vec<u8>> {
        (0..count)
            .map(|n| {
                let byte = byte_of(n);
                let mut bytes = vec![0x20; 12 + usize::from(byte % 4) * 3];
                bytes[8] = byte;
                bytes
            })
            .collect()
    }

    fn refs(messages: &[Vec<u8>]) -> Vec<&[u8]> {
        messages.iter().map(Vec::as_slice).collect()
    }

    #[test]
    fn given_a_byte_spread_evenly_over_many_values_when_detecting_then_no_opcode_is_proposed() {
        // Byte cifrado: 64 mensagens, 64 valores distintos, distribuição uniforme.
        let encrypted = messages(64, |n| (n as u8).wrapping_mul(37).wrapping_add(11));

        assert!(detect(&refs(&encrypted), &(0..0)).is_none());
    }

    #[test]
    fn given_a_few_unequal_values_when_detecting_then_the_opcode_is_kept() {
        let values = *b"AAABBC"; // 65, 66, 67: tamanhos 15, 18, 21
        let typed = messages(60, |n| values[n % values.len()]);

        let proposal = detect(&refs(&typed), &(0..0)).expect("an opcode");

        assert_eq!(proposal.groups.len(), 3);
    }

    /// Datagramas `30 <comprimento> 02 01 01 ...` de dois tipos (`0x21` e `0x30` no primeiro byte), com corpos que
    /// cruzam 127 e 255 bytes: o comprimento muda de forma, e o primeiro byte é o único tipo.
    fn single_block_messages() -> Vec<Vec<u8>> {
        (0..60usize)
            .map(|n| {
                let body = vec![0x41; [10, 60, 140, 300][n % 4]];
                let mut message = vec![0x30];
                match body.len() {
                    size if size < 0x80 => message.push(size as u8),
                    size if size < 0x100 => message.extend([0x81, size as u8]),
                    size => message.extend([0x82, (size >> 8) as u8, size as u8]),
                }
                message.extend(body);
                // O tipo 0x21 tem corpos curtos e médios; o 0x30, corpos pequenos e grandes: o tipo explica o tamanho.
                if n % 2 == 0 {
                    message[0] = 0x21;
                }
                message
            })
            .collect()
    }

    #[test]
    fn given_a_block_whose_length_changes_form_when_detecting_then_the_type_is_not_the_length_byte() {
        let blocks = single_block_messages();

        let proposal = detect(&refs(&blocks), &(0..0)).expect("an opcode");

        assert_eq!(proposal.field.offset, 0);
        assert_eq!(proposal.groups.len(), 2);
    }

    #[test]
    fn given_messages_that_are_not_one_block_when_measuring_the_length_span_then_there_is_none() {
        let flat: Vec<Vec<u8>> = (0..10).map(|n| vec![0x10, n, 0x05, 0x01]).collect();

        assert!(single_block_length_span(&refs(&flat)).is_none());
    }

    #[test]
    fn given_a_distribution_when_measuring_uniformity_then_few_values_are_never_uniform() {
        let field = OpcodeField {
            offset: 8,
            width: 1,
            endianness: Endianness::Big,
            mask: None,
        };
        let two_equal: BTreeMap<u64, usize> = [(1, 10), (2, 10)].into();
        let spread: BTreeMap<u64, usize> = (0..32).map(|value| (value, 1)).collect();

        assert!(!is_near_uniform(&field, &two_equal));
        assert!(is_near_uniform(&field, &spread));
    }
}
