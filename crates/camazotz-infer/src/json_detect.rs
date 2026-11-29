//! Classe de cada caminho do corpo JSON. Prioridade: constante, tamanho de lista, eco, timestamp, contador,
//! enumeração, volátil. Caminho com `[]` (itens de lista) só pode ser constante, enumeração, timestamp, volátil ou
//! desconhecido: contador, eco e tamanho de lista pedem um valor por mensagem.

use std::collections::{BTreeMap, BTreeSet};

use camazotz_spec::{JsonClass, JsonTimestampFormat, TimestampFormat};
use serde_json::Value;

use crate::detect_timestamp::format_of;
use crate::framing::confidence_from_count;
use crate::json_fields::{Occurrence, ParsedBody, RequestBodies};

/// Mínimo de amostras iguais para chamar um caminho de constante.
const MIN_CONSTANT_SAMPLES: usize = 2;

/// Mínimo de valores distintos para tamanho de lista e eco (com um só valor, o caminho é constante).
const MIN_DISTINCT: usize = 2;

/// Mínimo de amostras de uma sessão para o contador.
const MIN_COUNTER_SAMPLES: usize = 3;

/// Maior número de valores distintos de uma enumeração, e quantas vezes, em média, cada valor precisa aparecer.
const MAX_ENUM_DISTINCT: usize = 8;
const ENUM_REPEATS: usize = 3;

/// Faixa de epoch em segundos (2001 a 2096) e em milissegundos: separa um instante de um inteiro qualquer.
const EPOCH_SECONDS: std::ops::Range<f64> = 1.0e9..4.0e9;
const EPOCH_MILLIS: std::ops::Range<f64> = 1.0e12..4.0e12;

/// O que se sabe de um caminho: as ocorrências dele em cada mensagem do tipo e os corpos do pedido pareado.
pub(crate) struct PathSamples<'a> {
    pub path: &'a str,
    pub occurrences: &'a [&'a Occurrence],
    pub bodies: &'a BTreeMap<usize, ParsedBody>,
    pub request: Option<&'a RequestBodies<'a>>,
}

pub(crate) struct Verdict {
    pub class: JsonClass,
    pub confidence: f32,
}

fn verdict(class: JsonClass, samples: usize) -> Verdict {
    Verdict {
        class,
        confidence: confidence_from_count(samples),
    }
}

pub(crate) fn classify(samples: &PathSamples<'_>) -> Verdict {
    let values: Vec<&Occurrence> = samples
        .occurrences
        .iter()
        .copied()
        .filter(|occurrence| occurrence.value.is_some())
        .collect();
    if values.is_empty() {
        return verdict(JsonClass::Unknown, 0);
    }
    let wildcard = samples.path.contains("[]");
    let count = values.len();
    if let Some(value) = constant(&values) {
        return verdict(JsonClass::Constant { value }, count);
    }
    if !wildcard {
        if let Some(of) = list_length(samples, &values) {
            return verdict(JsonClass::ListLength { of }, count);
        }
        if let Some(request_path) = echo(samples, &values) {
            return verdict(JsonClass::Echo { request_path }, count);
        }
    }
    if let Some(format) = timestamp(&values) {
        return verdict(JsonClass::Timestamp { format }, count);
    }
    if !wildcard && let Some(step) = counter(&values) {
        return verdict(JsonClass::Counter { step }, count);
    }
    if let Some(found) = enumeration(&values) {
        return verdict(JsonClass::Enumeration { values: found }, count);
    }
    if volatile(&values) {
        return verdict(JsonClass::Volatile, count);
    }
    verdict(JsonClass::Unknown, count)
}

fn key(value: &Value) -> String {
    value.to_string()
}

fn distinct(values: &[&Occurrence]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for occurrence in values {
        if let Some(value) = &occurrence.value {
            *counts.entry(key(value)).or_default() += 1;
        }
    }
    counts
}

fn constant(values: &[&Occurrence]) -> Option<Value> {
    if values.len() < MIN_CONSTANT_SAMPLES {
        return None;
    }
    let first = values[0].value.as_ref()?;
    values
        .iter()
        .all(|occurrence| occurrence.value.as_ref() == Some(first))
        .then(|| first.clone())
}

/// Inteiro igual ao número de itens de uma lista do mesmo corpo, em todas as mensagens.
fn list_length(samples: &PathSamples<'_>, values: &[&Occurrence]) -> Option<String> {
    if distinct(values).len() < MIN_DISTINCT
        || values
            .iter()
            .any(|occurrence| occurrence.kind != camazotz_spec::JsonType::Integer)
    {
        return None;
    }
    let first = samples.bodies.get(&values[0].message)?;
    let candidates: Vec<&str> = first
        .occurrences
        .iter()
        .filter(|(path, occurrence)| occurrence.kind == camazotz_spec::JsonType::Array && !path.contains("[]"))
        .map(|(path, _)| path.as_str())
        .collect();
    candidates.into_iter().find_map(|list| {
        values
            .iter()
            .all(|occurrence| {
                let items = samples
                    .bodies
                    .get(&occurrence.message)
                    .and_then(|body| body.items(list));
                items.is_some_and(|items| occurrence.value.as_ref().and_then(Value::as_u64) == Some(items as u64))
            })
            .then(|| list.to_string())
    })
}

/// Valor igual ao de um caminho do corpo do pedido pareado, em todas as mensagens, com variação.
fn echo(samples: &PathSamples<'_>, values: &[&Occurrence]) -> Option<String> {
    let request = samples.request?;
    if distinct(values).len() < MIN_DISTINCT {
        return None;
    }
    let first_request = request.bodies.get(request.request_of.get(&values[0].message)?)?;
    let first_value = values[0].value.as_ref()?;
    let candidates = first_request
        .occurrences
        .iter()
        .filter(|(path, occurrence)| !path.contains("[]") && occurrence.value.as_ref() == Some(first_value));
    candidates.map(|(path, _)| path.as_str()).find_map(|candidate| {
        values
            .iter()
            .all(|occurrence| {
                let body = request
                    .request_of
                    .get(&occurrence.message)
                    .and_then(|message| request.bodies.get(message));
                body.and_then(|body| body.scalar(candidate)) == occurrence.value.as_ref()
            })
            .then(|| candidate.to_string())
    })
}

fn epoch_format(value: &Value) -> Option<JsonTimestampFormat> {
    let number = value.as_f64()?;
    if EPOCH_SECONDS.contains(&number) {
        Some(JsonTimestampFormat::EpochSeconds)
    } else if value.is_i64() || value.is_u64() {
        EPOCH_MILLIS
            .contains(&number)
            .then_some(JsonTimestampFormat::EpochMillis)
    } else {
        None
    }
}

fn text_format(text: &str) -> Option<JsonTimestampFormat> {
    Some(match format_of(text.as_bytes())? {
        TimestampFormat::DateDmy => JsonTimestampFormat::DateDmy,
        TimestampFormat::TimeHms => JsonTimestampFormat::TimeHms,
        TimestampFormat::Iso8601 => JsonTimestampFormat::Iso8601,
    })
}

/// Todos os valores são instantes no mesmo formato.
fn timestamp(values: &[&Occurrence]) -> Option<JsonTimestampFormat> {
    let mut found: Option<JsonTimestampFormat> = None;
    for occurrence in values {
        let format = match occurrence.value.as_ref()? {
            Value::String(text) => text_format(text)?,
            number @ Value::Number(_) => epoch_format(number)?,
            _ => return None,
        };
        if *found.get_or_insert(format) != format {
            return None;
        }
    }
    found
}

/// Inteiro que cresce a cada mensagem da sessão. `Some(passo)` com o passo mais comum, ou `Some(None)` se não há passo
/// que se repita.
fn counter(values: &[&Occurrence]) -> Option<Option<i64>> {
    let mut by_session: BTreeMap<_, Vec<(usize, i64)>> = BTreeMap::new();
    for occurrence in values {
        let number = occurrence.value.as_ref()?.as_i64()?;
        by_session
            .entry(occurrence.session)
            .or_default()
            .push((occurrence.message, number));
    }
    let mut steps: BTreeMap<i64, usize> = BTreeMap::new();
    let mut long_runs = 0;
    for run in by_session.values_mut() {
        run.sort_unstable();
        let increasing = run.windows(2).all(|pair| pair[1].1 > pair[0].1);
        if !increasing {
            return None;
        }
        long_runs += usize::from(run.len() >= MIN_COUNTER_SAMPLES);
        for pair in run.windows(2) {
            *steps.entry(pair[1].1 - pair[0].1).or_default() += 1;
        }
    }
    if long_runs == 0 {
        return None;
    }
    let common = steps
        .iter()
        .max_by_key(|(_, count)| **count)
        .filter(|(_, count)| **count > 1);
    Some(common.map(|(step, _)| *step))
}

fn enumeration(values: &[&Occurrence]) -> Option<Vec<Value>> {
    let counts = distinct(values);
    if counts.len() < MIN_DISTINCT || counts.len() > MAX_ENUM_DISTINCT || values.len() < ENUM_REPEATS * counts.len() {
        return None;
    }
    let mut seen = BTreeSet::new();
    Some(
        values
            .iter()
            .filter_map(|occurrence| occurrence.value.as_ref())
            .filter(|value| seen.insert(key(value)))
            .cloned()
            .collect(),
    )
}

/// Estável dentro de cada sessão e diferente entre sessões, sem regra que o explique.
fn volatile(values: &[&Occurrence]) -> bool {
    let mut per_session: BTreeMap<_, BTreeSet<String>> = BTreeMap::new();
    for occurrence in values {
        if let Some(value) = &occurrence.value {
            per_session.entry(occurrence.session).or_default().insert(key(value));
        }
    }
    let stable = per_session.values().all(|set| set.len() == 1);
    let overall: BTreeSet<&String> = per_session.values().flatten().collect();
    stable && per_session.len() >= 2 && overall.len() >= 2
}
