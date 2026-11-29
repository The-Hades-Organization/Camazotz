//! Campos do corpo JSON: acha, em cada tipo de mensagem, o campo cujo conteúdo é um objeto ou lista JSON, lê o corpo
//! de cada mensagem por caminho e une os objetos observados num esquema (tipo, opcionalidade, faixa, tamanho). A classe
//! de cada caminho vem de `json_detect`.

use std::collections::BTreeMap;

use camazotz_capture::SessionId;
use camazotz_spec::{
    BodySchema, Confidence, JsonField, JsonType, LengthRange, MessageBody, NumericRange, scan_json_prefix,
};
use serde_json::Value;

use crate::fields::{FieldAnalysis, FieldLength, TypeFields};
use crate::flow::Flow;
use crate::json_detect::{self, PathSamples};
use crate::message_types::TypeAnalysis;

/// Fração mínima das mensagens do tipo cujo campo precisa ser um corpo JSON para ele valer como corpo.
const MIN_BODY_SHARE: f64 = 0.5;

/// Quantas mensagens de evidência cada caminho guarda.
const MAX_EVIDENCE: usize = 32;

/// Um valor de um caminho numa mensagem.
#[derive(Debug, Clone)]
pub(crate) struct Occurrence {
    pub message: usize,
    pub session: SessionId,
    /// Valor escalar; `None` em objeto e lista.
    pub value: Option<Value>,
    /// Itens de uma lista ou chaves de um objeto.
    pub items: usize,
    pub kind: JsonType,
}

/// O corpo lido de uma mensagem: os valores por caminho, na ordem de aparição.
#[derive(Debug, Default)]
pub(crate) struct ParsedBody {
    pub occurrences: Vec<(String, Occurrence)>,
}

impl ParsedBody {
    /// Valor escalar do caminho, quando ele aparece uma vez só (caminho sem `[]`).
    pub fn scalar(&self, path: &str) -> Option<&Value> {
        self.occurrences
            .iter()
            .find(|(candidate, _)| candidate == path)
            .and_then(|(_, occurrence)| occurrence.value.as_ref())
    }

    /// Itens da lista no caminho.
    pub fn items(&self, path: &str) -> Option<usize> {
        self.occurrences
            .iter()
            .find(|(candidate, occurrence)| candidate == path && occurrence.kind == JsonType::Array)
            .map(|(_, occurrence)| occurrence.items)
    }
}

/// Os bytes do campo `index` na mensagem `message` do tipo; `None` se o campo não cabe nela.
fn field_bytes<'a>(
    flows: &'a [Flow],
    types: &TypeAnalysis,
    kind: &TypeFields,
    message: usize,
    index: usize,
) -> Option<&'a [u8]> {
    let starts = kind.starts(message)?;
    let field = kind.fields.get(index)?;
    let reference = &types.messages[message];
    let bytes = &flows[reference.flow].data[reference.range.clone()];
    let start = *starts.get(index)?;
    let end = match field.length {
        FieldLength::Fixed => start + field.width,
        FieldLength::Variable { .. } => starts.get(index + 1).copied().unwrap_or(bytes.len()),
    };
    (start < end && end <= bytes.len()).then(|| &bytes[start..end])
}

/// Lê o corpo JSON de uma mensagem. Só valores escalares são decodificados (objeto e lista guardam a contagem).
pub(crate) fn parse_body(bytes: &[u8], message: usize, session: SessionId) -> Option<ParsedBody> {
    let scan = scan_json_prefix(bytes)?;
    let mut body = ParsedBody::default();
    for node in &scan.nodes {
        let scalar = !matches!(node.kind, JsonType::Object | JsonType::Array);
        let value = if scalar {
            Some(serde_json::from_slice::<Value>(&bytes[node.span.clone()]).ok()?)
        } else {
            None
        };
        body.occurrences.push((
            node.path.clone(),
            Occurrence {
                message,
                session,
                value,
                items: node.items,
                kind: node.kind,
            },
        ));
    }
    Some(body)
}

/// O campo do tipo que é o corpo JSON e o corpo lido de cada mensagem dele (as que o campo tem em forma de JSON).
struct TypeBodies {
    field: usize,
    bodies: BTreeMap<usize, ParsedBody>,
}

fn find_bodies(flows: &[Flow], types: &TypeAnalysis, kind: &TypeFields) -> Option<TypeBodies> {
    let mut best: Option<TypeBodies> = None;
    for index in 0..kind.fields.len() {
        let mut bodies = BTreeMap::new();
        for message in &kind.members {
            let Some(bytes) = field_bytes(flows, types, kind, *message, index) else {
                continue;
            };
            let session = types.messages[*message].session;
            if let Some(parsed) = parse_body(bytes, *message, session) {
                bodies.insert(*message, parsed);
            }
        }
        let better = best.as_ref().is_none_or(|current| bodies.len() > current.bodies.len());
        if better && !bodies.is_empty() {
            best = Some(TypeBodies { field: index, bodies });
        }
    }
    let found = best?;
    (found.bodies.len() as f64 >= kind.members.len() as f64 * MIN_BODY_SHARE).then_some(found)
}

fn merge_type(current: Option<JsonType>, next: JsonType) -> JsonType {
    match (current, next) {
        (None, next) => next,
        (Some(a), b) if a == b => a,
        (Some(JsonType::Integer), JsonType::Number) | (Some(JsonType::Number), JsonType::Integer) => JsonType::Number,
        _ => JsonType::Mixed,
    }
}

/// Faixa numérica e de tamanho de um caminho.
fn ranges(occurrences: &[&Occurrence]) -> (Option<NumericRange>, Option<LengthRange>) {
    let numbers: Vec<f64> = occurrences
        .iter()
        .filter_map(|occurrence| occurrence.value.as_ref()?.as_f64())
        .collect();
    let numeric = (!numbers.is_empty()).then(|| NumericRange {
        min: numbers.iter().copied().fold(f64::INFINITY, f64::min),
        max: numbers.iter().copied().fold(f64::NEG_INFINITY, f64::max),
    });
    let lengths: Vec<usize> = occurrences
        .iter()
        .filter_map(|occurrence| match &occurrence.value {
            Some(Value::String(text)) => Some(text.chars().count()),
            Some(_) => None,
            None => Some(occurrence.items),
        })
        .collect();
    let length = lengths
        .iter()
        .min()
        .zip(lengths.iter().max())
        .map(|(min, max)| LengthRange { min: *min, max: *max });
    (numeric, length)
}

/// O esquema de um tipo: um `JsonField` por caminho, na ordem em que o caminho apareceu pela primeira vez.
fn schema_of(found: &TypeBodies, request: Option<&RequestBodies<'_>>) -> Vec<JsonField> {
    let mut order: Vec<&str> = Vec::new();
    let mut by_path: BTreeMap<&str, Vec<&Occurrence>> = BTreeMap::new();
    for parsed in found.bodies.values() {
        for (path, occurrence) in &parsed.occurrences {
            if !by_path.contains_key(path.as_str()) {
                order.push(path);
            }
            by_path.entry(path).or_default().push(occurrence);
        }
    }
    let parsed_messages = found.bodies.len();
    let mut fields: Vec<JsonField> = order
        .into_iter()
        .map(|path| {
            let occurrences = &by_path[path];
            let json_type = occurrences
                .iter()
                .fold(None, |acc, occurrence| Some(merge_type(acc, occurrence.kind)))
                .unwrap_or(JsonType::Mixed);
            let present: std::collections::BTreeSet<usize> = occurrences.iter().map(|o| o.message).collect();
            let (range, length) = ranges(occurrences);
            let samples = PathSamples {
                path,
                occurrences,
                bodies: &found.bodies,
                request,
            };
            let verdict = json_detect::classify(&samples);
            let evidence: Vec<usize> = present.iter().copied().take(MAX_EVIDENCE).collect();
            // Quatro casas: o arquivo da especificação guarda o decimal curto, que volta idêntico na leitura.
            let confidence = (f64::from(
                verdict
                    .confidence
                    .min(crate::framing::confidence_from_count(present.len())),
            ) * CONFIDENCE_SCALE)
                .round()
                / CONFIDENCE_SCALE;
            JsonField {
                path: path.to_string(),
                json_type,
                optional: present.len() < parsed_messages,
                range,
                length,
                semantics: verdict.class,
                confidence: Confidence::new(confidence.clamp(0.0, 1.0)).unwrap_or_else(|_| {
                    // Nota fora de faixa não deveria sair do detector; o piso é a confiança mínima, não um chute.
                    Confidence::new(0.0).expect("zero é uma confiança válida")
                }),
                evidence,
            }
        })
        .collect();
    let bodies: Vec<&ParsedBody> = found.bodies.values().collect();
    crate::json_offset::link_offsets(&mut fields, &bodies);
    fields
}

const CONFIDENCE_SCALE: f64 = 10_000.0;

/// Os corpos do tipo de pedido ao qual um tipo de resposta responde, e os pares (pedido, resposta).
pub(crate) struct RequestBodies<'a> {
    pub bodies: &'a BTreeMap<usize, ParsedBody>,
    /// Resposta → pedido, como índices de mensagem.
    pub request_of: BTreeMap<usize, usize>,
}

/// Esquema JSON de cada tipo de mensagem cujo conteúdo traz um corpo JSON em mais da metade das mensagens. Tipos sem
/// caminho além da raiz (corpo `{}` sempre) ficam de fora: não há campo a descrever.
pub fn infer_json_bodies(flows: &[Flow], types: &TypeAnalysis, fields: &FieldAnalysis) -> Vec<MessageBody> {
    let located: BTreeMap<&str, TypeBodies> = fields
        .types
        .iter()
        .filter_map(|kind| Some((kind.type_id.as_str(), find_bodies(flows, types, kind)?)))
        .collect();
    let mut result = Vec::new();
    for kind in &types.types {
        let Some(found) = located.get(kind.id.as_str()) else {
            continue;
        };
        let request = kind.responds_to.as_ref().and_then(|pairing| {
            let request_bodies = located.get(pairing.request_type.as_str())?;
            Some(RequestBodies {
                bodies: &request_bodies.bodies,
                request_of: pairing
                    .pairs
                    .iter()
                    .map(|(request, response)| (*response, *request))
                    .collect(),
            })
        });
        let schema = schema_of(found, request.as_ref());
        if schema.iter().all(|field| field.path == "$") {
            continue;
        }
        result.push(MessageBody {
            message: kind.id.clone(),
            field: found.field,
            schema: BodySchema::Json { fields: schema },
        });
    }
    result
}
