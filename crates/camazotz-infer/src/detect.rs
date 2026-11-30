//! Etapa de detectores: dá uma classe semântica a cada campo inferido pela etapa de campos.
//!
//! Cada detector é uma unidade isolada (`detect_constant`, `detect_echo`, `detect_timestamp`, `detect_size`,
//! `detect_counter`, `detect_volatile`, `detect_string`, `detect_enumeration`): recebe as amostras do campo e devolve
//! uma [`Candidate`] com confiança e evidência, ou nada.
//! Aqui ficam a montagem das amostras e a resolução de conflito entre detectores.
//!
//! Resolução de conflito, quando mais de um detector aceita o mesmo campo (a primeira classe da lista vence):
//! 1. constante: um valor só é a explicação mais exata e a que o simulador repete sem perda. Se a constante vem de
//!    menos de [`MIN_CONSTANT_SAMPLES`] mensagens, ela é fraca e cede a qualquer outra classe aceita. Uma data ou hora
//!    em texto vem antes dela: numa captura de um dia só a data é a mesma em todas as mensagens, e o simulador a
//!    repetiria em vez de usar a atual;
//! 2. eco: a igualdade, em todos os pares, com um campo do pedido pareado. Só existe em resposta (o pedido não tem
//!    pedido pareado). Vem antes de tamanho e contador porque o id de transação repetido na resposta também cresce, e
//!    o simulador copia o eco em vez de recalcular um contador; o contador fica entre as alternativas;
//! 3. timestamp textual: data ou hora em texto de formato conhecido e com números em faixa; vem antes do contador
//!    porque um relógio em texto também cresce;
//! 4. tamanho: a relação exata com o tamanho da mensagem em todas as amostras é difícil de acontecer por acaso;
//! 5. contador: a sequência crescente na sessão também é;
//! 6. volátil: texto que muda por sessão e se repete dentro dela, sem regra; é mais específico que a string;
//! 7. string: texto imprimível de 3 bytes ou mais;
//! 8. enumeração: o que sobra de poucos valores recorrentes (vale para larguras de 1 e 2 bytes, que não são texto).
//!
//! As classes que perdem ficam em [`FieldDetection::alternatives`], com a confiança, para o relatório. Nenhum
//! detector aceito: classe `Unknown`.

use std::collections::BTreeMap;

use camazotz_capture::SessionId;
pub(crate) use camazotz_spec::{CounterRule, FieldRule as DetectedRule, SizeRule, SizeSpan};
use camazotz_spec::{Endianness, SemanticClass};

use crate::detect_checksum::{self, ChecksumFinding};
use crate::detect_constant;
use crate::detect_counter;
use crate::detect_echo;
use crate::detect_enumeration;
use crate::detect_session;
use crate::detect_size;
use crate::detect_string;
use crate::detect_timestamp;
use crate::detect_variants;
use crate::detect_volatile;
use crate::fields::{FieldAnalysis, FieldLength, InferredField, TypeFields};
use crate::flow::Flow;
use crate::message_types::{Pairing, TypeAnalysis};
use crate::pair_by_value::pair_by_value;

/// Quantas mensagens citar como evidência de uma classe.
pub(crate) const MAX_EVIDENCE_MESSAGES: usize = 8;

/// Mínimo de mensagens para uma constante não ser fraca.
pub const MIN_CONSTANT_SAMPLES: usize = 2;

/// Maior largura lida como número.
pub(crate) const MAX_NUMERIC_WIDTH: usize = 8;

/// Um valor do campo numa mensagem, com o contexto de que os detectores precisam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sample<'a> {
    /// Índice de mensagem (de `TypeAnalysis::messages`).
    pub message: usize,
    pub session: SessionId,
    /// Os bytes do campo nesta mensagem.
    pub bytes: &'a [u8],
    /// Posição do fim do campo dentro da mensagem.
    pub end: usize,
    pub message_len: usize,
    /// Tamanho do campo seguinte nesta mensagem, se houver.
    pub next_len: Option<usize>,
    /// Valor numérico do campo anterior (se tem de 1 a 2 bytes): candidato a prefixo de tamanho.
    pub prefix: Option<u64>,
}

/// As amostras de um campo de um tipo, mais a sequência da família dele.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FieldSamples<'a> {
    pub width: usize,
    pub endianness: Endianness,
    pub variable: bool,
    /// Na ordem da captura.
    pub samples: Vec<Sample<'a>>,
    /// Valores de todos os campos de mesma posição, largura e ordem dos bytes nos tipos do mesmo sentido, na ordem da
    /// captura: um contador de sessão passa por mensagens de tipos diferentes, e cada tipo só vê parte dele.
    pub family: Vec<FamilyValue>,
    /// Valores da mesma coluna (posição, largura e ordem dos bytes) nos tipos do sentido oposto, na ordem da captura;
    /// vazio sem família. O detector de id de sessão confere se a outra ponta repete o valor.
    pub peer: Vec<FamilyValue>,
    /// O campo é de um tipo para o dispositivo; `None` quando o sentido do tipo não se sabe.
    pub to_device: Option<bool>,
    /// Pedido pareado de cada resposta (índices de mensagem), para saber quem atribuiu o valor.
    pub request_of: Option<&'a BTreeMap<usize, usize>>,
    /// Campos do pedido pareado, para o detector de eco; vazio em tipos que não são resposta.
    pub request_fields: Vec<RequestField<'a>>,
}

/// Um campo do tipo de pedido, com o valor dele no pedido pareado de cada amostra.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequestField<'a> {
    /// Posição do campo na lista de campos do tipo de pedido.
    pub index: usize,
    /// Alinhado com `FieldSamples::samples`; `None` quando a amostra não tem pedido pareado ou o campo não cabe nele.
    pub values: Vec<Option<&'a [u8]>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FamilyValue {
    pub message: usize,
    pub session: SessionId,
    pub value: u64,
}

impl Sample<'_> {
    /// O valor como número, se o campo tem até 8 bytes.
    pub(crate) fn value(&self, endianness: Endianness) -> Option<u64> {
        read_number(self.bytes, endianness)
    }
}

/// Menor largura em que um campo todo em dígitos ASCII é lido como decimal em texto, e não como binário (a mesma regra
/// do simulador).
pub(crate) const MIN_DECIMAL_TEXT_WIDTH: usize = 3;

/// Maior largura decimal que cabe em `u64`.
const MAX_DECIMAL_TEXT_WIDTH: usize = 19;

/// O campo é um número decimal em dígitos ASCII.
pub(crate) fn is_decimal_text(bytes: &[u8]) -> bool {
    (MIN_DECIMAL_TEXT_WIDTH..=MAX_DECIMAL_TEXT_WIDTH).contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_digit)
}

/// Lê o campo como inteiro sem sinal: decimal ASCII quando são só dígitos (3 a 19), senão binário de até 8 bytes.
pub(crate) fn read_number(bytes: &[u8], endianness: Endianness) -> Option<u64> {
    if is_decimal_text(bytes) {
        return bytes.iter().try_fold(0u64, |acc, byte| {
            acc.checked_mul(10)?.checked_add(u64::from(byte - b'0'))
        });
    }
    if bytes.is_empty() || bytes.len() > MAX_NUMERIC_WIDTH {
        return None;
    }
    let mut value = 0u64;
    match endianness {
        Endianness::Big => bytes.iter().for_each(|byte| value = (value << 8) | u64::from(*byte)),
        Endianness::Little => bytes
            .iter()
            .rev()
            .for_each(|byte| value = (value << 8) | u64::from(*byte)),
    }
    Some(value)
}

impl FieldSamples<'_> {
    /// Valores numéricos das amostras, em ordem; `None` se alguma amostra não é numérica.
    pub(crate) fn values(&self) -> Option<Vec<u64>> {
        self.samples
            .iter()
            .map(|sample| sample.value(self.endianness))
            .collect()
    }

    /// Índices de mensagem de até [`MAX_EVIDENCE_MESSAGES`] amostras, espalhados do começo ao fim.
    pub(crate) fn evidence_messages(&self) -> Vec<usize> {
        let step = self.samples.len().div_ceil(MAX_EVIDENCE_MESSAGES).max(1);
        self.samples.iter().step_by(step).map(|sample| sample.message).collect()
    }
}

/// O que um detector concluiu sobre um campo.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub semantics: SemanticClass,
    pub confidence: f32,
    pub evidence: Vec<String>,
    /// Índices de mensagem que sustentam a classe.
    pub messages: Vec<usize>,
    pub rule: Option<DetectedRule>,
    /// Constante vista em poucas mensagens: cede a qualquer outra classe aceita.
    pub weak: bool,
}

/// Classe que perdeu a resolução de conflito.
#[derive(Debug, Clone, PartialEq)]
pub struct Alternative {
    pub semantics: SemanticClass,
    pub confidence: f32,
}

/// A classe escolhida para um campo.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldDetection {
    pub semantics: SemanticClass,
    /// Zero quando a classe é `Unknown`.
    pub confidence: f32,
    pub evidence: Vec<String>,
    pub messages: Vec<usize>,
    pub rule: Option<DetectedRule>,
    /// Outras classes que também aceitaram o campo.
    pub alternatives: Vec<Alternative>,
}

/// As classes dos campos de um tipo, na ordem de `TypeFields::fields`.
#[derive(Debug, Clone, PartialEq)]
pub struct TypeDetections {
    pub type_id: String,
    pub fields: Vec<FieldDetection>,
    /// Checksum do tipo, achado sobre as mensagens inteiras; o campo exato sai na montagem da especificação.
    pub checksum: Option<ChecksumFinding>,
}

/// O que a etapa concluiu.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DetectionAnalysis {
    /// Na mesma ordem de `FieldAnalysis::types`.
    pub types: Vec<TypeDetections>,
    /// Respostas sem pedido pareado na etapa de tipos, ligadas pelo valor repetido: tipo da resposta → do pedido.
    pub linked: BTreeMap<String, String>,
}

/// Escolhe a classe de um campo entre os candidatos dos detectores.
pub(crate) fn resolve(mut candidates: Vec<Candidate>) -> FieldDetection {
    // A ordem de entrada já é a de prioridade; a constante fraca vai para o fim (ordenação estável).
    candidates.sort_by_key(|candidate| candidate.weak);
    let mut accepted = candidates.into_iter();
    let Some(winner) = accepted.next() else {
        return FieldDetection {
            semantics: SemanticClass::Unknown,
            confidence: 0.0,
            evidence: vec!["no detector accepted the field".to_string()],
            messages: Vec::new(),
            rule: None,
            alternatives: Vec::new(),
        };
    };
    let alternatives: Vec<Alternative> = accepted
        .map(|candidate| Alternative {
            semantics: candidate.semantics,
            confidence: candidate.confidence,
        })
        .collect();
    let mut evidence = winner.evidence;
    if !alternatives.is_empty() {
        let names: Vec<&str> = alternatives.iter().map(|alt| class_name(&alt.semantics)).collect();
        evidence.push(format!("also accepted by: {}; kept by priority", names.join(", ")));
    }
    FieldDetection {
        semantics: winner.semantics,
        confidence: winner.confidence,
        evidence,
        messages: winner.messages,
        rule: winner.rule,
        alternatives,
    }
}

/// Nome da classe, como no formato da especificação.
pub fn class_name(class: &SemanticClass) -> &'static str {
    match class {
        SemanticClass::Constant { .. } => "constant",
        SemanticClass::Size => "size",
        SemanticClass::Counter => "counter",
        SemanticClass::Enumeration { .. } => "enumeration",
        SemanticClass::Variants { .. } => "variants",
        SemanticClass::String { .. } => "string",
        SemanticClass::Echo => "echo",
        SemanticClass::Timestamp => "timestamp",
        SemanticClass::Volatile => "volatile",
        SemanticClass::Checksum => "checksum",
        SemanticClass::SessionId => "session_id",
        SemanticClass::Unknown => "unknown",
    }
}

/// Roda os detectores sobre as amostras de um campo, na ordem de prioridade.
pub(crate) fn detect_one(samples: &FieldSamples<'_>) -> FieldDetection {
    let candidates = [
        detect_timestamp::detect(samples),
        detect_session::detect(samples),
        detect_echo::detect(samples),
        detect_volatile::detect_endpoint(samples),
        detect_constant::detect(samples),
        detect_variants::detect(samples),
        detect_size::detect(samples),
        detect_counter::detect(samples),
        detect_volatile::detect_alnum_counter(samples),
        detect_volatile::detect(samples),
        detect_string::detect(samples),
        detect_enumeration::detect(samples),
    ];
    resolve(candidates.into_iter().flatten().collect())
}

/// Bytes de uma mensagem do tipo, por índice de mensagem.
pub(crate) fn message_bytes<'a>(flows: &'a [Flow], types: &TypeAnalysis, message: usize) -> &'a [u8] {
    let reference = &types.messages[message];
    &flows[reference.flow].data[reference.range.clone()]
}

/// Os bytes do campo `index` na mensagem `message` do tipo; `None` se o campo não cabe nela.
pub(crate) fn field_slice<'a>(
    flows: &'a [Flow],
    types: &TypeAnalysis,
    kind: &TypeFields,
    message: usize,
    index: usize,
) -> Option<&'a [u8]> {
    let starts = kind.starts(message)?;
    let field = kind.fields.get(index)?;
    let bytes = message_bytes(flows, types, message);
    let start = *starts.get(index)?;
    let end = match field.length {
        FieldLength::Fixed => start + field.width,
        FieldLength::Variable { .. } => starts.get(index + 1).copied().unwrap_or(bytes.len()),
    };
    (start < end && end <= bytes.len()).then(|| &bytes[start..end])
}

/// Os campos do pedido a que o tipo de resposta responde (`pairing`), com o valor de cada um no pedido pareado de cada
/// amostra. Vazio se o tipo não responde a nenhum pedido.
fn request_fields_of<'a>(
    flows: &'a [Flow],
    types: &TypeAnalysis,
    fields: &FieldAnalysis,
    pairing: Option<&Pairing>,
    samples: &[Sample<'_>],
) -> Vec<RequestField<'a>> {
    let Some(pairing) = pairing else {
        return Vec::new();
    };
    // Cada resposta com o pedido pareado e o tipo dele: com vários tipos de pedido o campo `index` é o de cada
    // pedido no seu próprio tipo, e só os campos que existem em todos eles podem ser eco.
    let mut request_of: BTreeMap<usize, (usize, &TypeFields)> = Default::default();
    let mut field_count = usize::MAX;
    for (request_type, pairs) in pairing.links() {
        let Some(request_kind) = fields.types.iter().find(|candidate| candidate.type_id == request_type) else {
            return Vec::new();
        };
        field_count = field_count.min(request_kind.fields.len());
        request_of.extend(
            pairs
                .iter()
                .map(|(request, response)| (*response, (*request, request_kind))),
        );
    }
    (0..field_count)
        .map(|index| RequestField {
            index,
            values: samples
                .iter()
                .map(|sample| {
                    let (request, request_kind) = request_of.get(&sample.message)?;
                    field_slice(flows, types, request_kind, *request, index)
                })
                .collect(),
        })
        .collect()
}

/// As amostras do campo `index` de um tipo; mensagens em que o campo não cabe ficam de fora.
fn samples_of<'a>(
    flows: &'a [Flow],
    types: &TypeAnalysis,
    kind: &TypeFields,
    index: usize,
    field: &InferredField,
    previous: Option<&InferredField>,
) -> Vec<Sample<'a>> {
    let mut samples = Vec::new();
    for message in &kind.members {
        let Some(starts) = kind.starts(*message) else {
            continue;
        };
        let bytes = message_bytes(flows, types, *message);
        let start = starts[index];
        let next_start = starts.get(index + 1).copied();
        let end = match field.length {
            FieldLength::Fixed => start + field.width,
            FieldLength::Variable { .. } => next_start.unwrap_or(bytes.len()),
        };
        // Token delimitado vazio é uma amostra (a forma sem o parâmetro); só um campo fixo que não cabe sai.
        let empty_token = start == end && field.delimiter.is_some();
        if (start >= end && !empty_token) || end > bytes.len() {
            continue;
        }
        let next_len = next_start.map(|next| {
            starts
                .get(index + 2)
                .copied()
                .unwrap_or(bytes.len())
                .saturating_sub(next)
        });
        let prefix = previous.filter(|field| field.width <= 2).and_then(|field| {
            let before = starts[index - 1];
            read_number(bytes.get(before..start)?, field.endianness)
        });
        samples.push(Sample {
            message: *message,
            session: types.messages[*message].session,
            bytes: &bytes[start..end],
            end,
            message_len: bytes.len(),
            next_len,
            prefix,
        });
    }
    samples
}

/// Detecta a classe semântica de cada campo, a partir das etapas de enquadramento, tipos e campos.
/// `flows` são os mesmos fluxos que alimentaram `infer_types` e `infer_fields`.
pub fn detect_fields(flows: &[Flow], types: &TypeAnalysis, fields: &FieldAnalysis) -> DetectionAnalysis {
    let mut result = DetectionAnalysis::default();
    let by_value = pair_by_value(flows, types, fields);
    result.linked = by_value
        .iter()
        .map(|(response, pairing)| (response.clone(), pairing.request_type.clone()))
        .collect();
    let mut pairings: BTreeMap<&str, &Pairing> = types
        .types
        .iter()
        .filter_map(|kind| Some((kind.id.as_str(), kind.responds_to.as_ref()?)))
        .collect();
    pairings.extend(by_value.iter().map(|(response, pairing)| (response.as_str(), pairing)));
    // Pedido pareado de cada resposta, em índices de mensagem.
    let request_of: BTreeMap<usize, usize> = pairings
        .values()
        .flat_map(|pairing| {
            pairing
                .links()
                .flat_map(|(_, pairs)| pairs.iter().map(|(request, response)| (*response, *request)))
        })
        .collect();
    // Valores de cada posição por sentido, para a sequência da família.
    let mut families: BTreeMap<(bool, usize, usize, bool), Vec<FamilyValue>> = Default::default();
    let mut per_type: Vec<Vec<Vec<Sample<'_>>>> = Vec::new();
    for kind in &fields.types {
        let direction_key = types
            .types
            .iter()
            .find(|candidate| candidate.id == kind.type_id)
            .map(|candidate| candidate.direction == camazotz_capture::Direction::ToDevice);
        let mut type_samples = Vec::new();
        for (index, field) in kind.fields.iter().enumerate() {
            let previous = index.checked_sub(1).map(|before| &kind.fields[before]);
            let samples = samples_of(flows, types, kind, index, field, previous);
            if let (Some(to_device), FieldLength::Fixed) = (direction_key, &field.length) {
                let key = (
                    to_device,
                    field.offset,
                    field.width,
                    field.endianness == Endianness::Big,
                );
                let family = families.entry(key).or_default();
                for sample in &samples {
                    if let Some(value) = sample.value(field.endianness) {
                        family.push(FamilyValue {
                            message: sample.message,
                            session: sample.session,
                            value,
                        });
                    }
                }
            }
            type_samples.push(samples);
        }
        per_type.push(type_samples);
    }
    for family in families.values_mut() {
        family.sort_by_key(|entry| entry.message);
    }
    for (kind, type_samples) in fields.types.iter().zip(per_type) {
        let direction_key = types
            .types
            .iter()
            .find(|candidate| candidate.id == kind.type_id)
            .map(|candidate| candidate.direction == camazotz_capture::Direction::ToDevice);
        let mut detections = Vec::new();
        for (field, samples) in kind.fields.iter().zip(type_samples) {
            let family = match (direction_key, &field.length) {
                (Some(to_device), FieldLength::Fixed) => families
                    .get(&(
                        to_device,
                        field.offset,
                        field.width,
                        field.endianness == Endianness::Big,
                    ))
                    .cloned()
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
            let peer = match (direction_key, &field.length) {
                (Some(to_device), FieldLength::Fixed) => families
                    .get(&(
                        !to_device,
                        field.offset,
                        field.width,
                        field.endianness == Endianness::Big,
                    ))
                    .cloned()
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
            let input = FieldSamples {
                peer,
                to_device: direction_key,
                request_of: Some(&request_of),
                width: field.width,
                endianness: field.endianness,
                variable: matches!(field.length, FieldLength::Variable { .. }),
                request_fields: request_fields_of(
                    flows,
                    types,
                    fields,
                    pairings.get(kind.type_id.as_str()).copied(),
                    &samples,
                ),
                samples,
                family,
            };
            detections.push(detect_one(&input));
        }
        result.types.push(TypeDetections {
            type_id: kind.type_id.clone(),
            fields: detections,
            checksum: detect_checksum::detect(
                &kind
                    .members
                    .iter()
                    .map(|message| (*message, message_bytes(flows, types, *message)))
                    .collect::<Vec<_>>(),
            ),
        });
    }
    result
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Amostras de campos numéricos de largura fixa, uma mensagem por valor, todas na mesma sessão. `message_len`
    /// é o tamanho da mensagem de cada amostra.
    pub(crate) fn numeric(width: usize, endianness: Endianness, values: &[(u64, usize)]) -> (Vec<Vec<u8>>, Vec<usize>) {
        let bytes = values
            .iter()
            .map(|(value, _)| {
                let mut buffer: Vec<u8> = (0..width).map(|shift| (value >> (8 * shift)) as u8).collect();
                if endianness == Endianness::Big {
                    buffer.reverse();
                }
                buffer
            })
            .collect();
        (bytes, values.iter().map(|(_, len)| *len).collect())
    }

    /// Monta as amostras a partir de bytes de campo e tamanhos de mensagem; o campo ocupa o início da mensagem.
    pub(crate) fn build<'a>(
        bytes: &'a [Vec<u8>],
        message_lens: &[usize],
        sessions: &[u64],
        endianness: Endianness,
    ) -> FieldSamples<'a> {
        let samples: Vec<Sample<'a>> = bytes
            .iter()
            .enumerate()
            .map(|(index, field)| Sample {
                message: index,
                session: SessionId(sessions[index]),
                bytes: field,
                end: field.len(),
                message_len: message_lens[index],
                next_len: None,
                prefix: None,
            })
            .collect();
        let width = bytes.first().map_or(1, Vec::len);
        let family = samples
            .iter()
            .filter_map(|sample| {
                Some(FamilyValue {
                    message: sample.message,
                    session: sample.session,
                    value: sample.value(endianness)?,
                })
            })
            .collect();
        FieldSamples {
            width,
            endianness,
            variable: bytes.iter().any(|field| field.len() != width),
            samples,
            family,
            peer: Vec::new(),
            to_device: None,
            request_of: None,
            request_fields: Vec::new(),
        }
    }

    /// Gerador xorshift: bytes pseudoaleatórios reproduzíveis, sem dependência.
    pub(crate) fn noise(seed: u64) -> impl FnMut() -> u8 {
        let mut state = seed | 1;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        }
    }
}
