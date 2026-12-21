//! Script de eventos: mensagens que o dispositivo manda em instantes escolhidos pelo usuário, montadas a partir de
//! uma mensagem gravada do tipo com campos e caminhos JSON trocados.

use std::collections::BTreeMap;
use std::ops::Range;
use std::path::Path;
use std::time::Duration;

use camazotz_spec::{Direction, encode_value};
use serde::Deserialize;

use crate::error::SimError;
use crate::json_body::scan_body;
use crate::plan::Plan;

/// Teto do instante de um evento: um script malformado não prende a sessão.
const MAX_OFFSET: Duration = Duration::from_secs(24 * 3600);

/// Valor de um campo fixo: inteiro (escrito na largura e na ordem do campo) ou texto da mesma largura.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum FieldValue {
    Number(u64),
    Text(String),
}

/// Um evento do script.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventStep {
    /// Instante desde o início da sessão (`250ms`, `5s`, `2m`).
    #[serde(default)]
    pub at: Option<String>,
    /// Instante depois do evento anterior (ou do início, no primeiro).
    #[serde(default)]
    pub after: Option<String>,
    /// `id` do tipo de mensagem do dispositivo.
    pub message: String,
    /// Campos fixos trocados, por nome.
    #[serde(default)]
    pub fields: BTreeMap<String, FieldValue>,
    /// Valores do corpo JSON trocados, por caminho (`$.a.b`).
    #[serde(default)]
    pub json: BTreeMap<String, serde_json::Value>,
}

/// O script lido, ainda sem conferir contra a especificação.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventScript {
    #[serde(default)]
    pub events: Vec<EventStep>,
}

impl EventScript {
    /// Lê o script do texto; `json` escolhe o formato (senão TOML).
    pub fn parse(text: &str, json: bool) -> Result<Self, SimError> {
        if json {
            serde_json::from_str(text).map_err(|err| SimError::InvalidEvents(err.to_string()))
        } else {
            toml::from_str(text).map_err(|err| SimError::InvalidEvents(err.to_string()))
        }
    }

    /// Lê o arquivo; a extensão `.json` escolhe JSON, qualquer outra TOML.
    pub fn load(path: &Path) -> Result<Self, SimError> {
        let text = std::fs::read_to_string(path)?;
        let json = path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
        Self::parse(&text, json)
    }
}

/// Evento pronto: bytes já montados e o instante em que sai.
#[derive(Debug, Clone)]
pub(crate) struct PreparedEvent {
    pub at: Duration,
    pub kind: usize,
    pub bytes: Vec<u8>,
    /// (fim do corpo JSON, quantos bytes ele cresceu) quando a troca mudou a largura.
    pub shift: Option<(usize, isize)>,
    pub label: String,
}

fn bad(index: usize, reason: impl std::fmt::Display) -> SimError {
    SimError::InvalidEvents(format!("event {}: {reason}", index + 1))
}

/// `250ms`, `5s` ou `2m`, inteiros.
fn parse_offset(text: &str) -> Option<Duration> {
    let text = text.trim();
    let (digits, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit())?);
    let value: u64 = digits.parse().ok()?;
    let offset = match unit.trim() {
        "ms" => Duration::from_millis(value),
        "s" => Duration::from_secs(value),
        "m" => Duration::from_secs(value.checked_mul(60)?),
        _ => return None,
    };
    (offset <= MAX_OFFSET).then_some(offset)
}

/// Confere cada evento contra o plano e monta os bytes; falha no primeiro problema, antes da sessão começar.
pub(crate) fn prepare(script: &EventScript, plan: &Plan) -> Result<Vec<PreparedEvent>, SimError> {
    let spec = plan.spec();
    let mut prepared = Vec::with_capacity(script.events.len());
    let mut previous = Duration::ZERO;
    for (index, step) in script.events.iter().enumerate() {
        let at = match (&step.at, &step.after) {
            (Some(_), Some(_)) => return Err(bad(index, "use either `at` or `after`, not both")),
            (Some(text), None) => parse_offset(text).ok_or_else(|| bad(index, format!("bad time `{text}`")))?,
            (None, Some(text)) => {
                let delta = parse_offset(text).ok_or_else(|| bad(index, format!("bad time `{text}`")))?;
                previous.saturating_add(delta)
            }
            (None, None) => return Err(bad(index, "missing `at` or `after`")),
        };
        previous = at;
        let kind = plan
            .kind_of(&step.message)
            .ok_or_else(|| bad(index, format!("unknown message type `{}`", step.message)))?;
        let message = &spec.messages[kind];
        if message.direction != Direction::DeviceToClient {
            return Err(bad(
                index,
                format!("`{}` is not a device-to-client message", step.message),
            ));
        }
        let sample = plan.sample_of(kind).ok_or_else(|| {
            bad(
                index,
                format!("no recorded message of type `{}` to start from", step.message),
            )
        })?;
        let layout = message
            .resolved_layout(sample)
            .ok_or_else(|| bad(index, "the recorded message does not fit the type layout"))?;

        // Trocas sobre os bytes gravados; aplicadas da última para a primeira para os trechos seguirem válidos.
        let mut edits: Vec<(Range<usize>, Vec<u8>)> = Vec::new();
        for (name, value) in &step.fields {
            let field = layout
                .fields
                .iter()
                .find(|field| &field.name == name)
                .ok_or_else(|| bad(index, format!("unknown field `{name}`")))?;
            let range = field.offset..field.offset + field.width;
            let text = match value {
                FieldValue::Number(number) => {
                    let fits = field.width >= 8 || *number < 1u64 << (8 * field.width);
                    if !fits {
                        return Err(bad(
                            index,
                            format!("field `{name}` does not hold {number} in {} bytes", field.width),
                        ));
                    }
                    encode_value(*number, field.width, field.endianness)
                }
                FieldValue::Text(text) => {
                    if text.len() != field.width {
                        return Err(bad(
                            index,
                            format!(
                                "field `{name}` is {} bytes wide, the text has {}",
                                field.width,
                                text.len()
                            ),
                        ));
                    }
                    text.clone().into_bytes()
                }
            };
            if sample.get(range.clone()).is_none() {
                return Err(bad(index, format!("field `{name}` is outside the recorded message")));
            }
            edits.push((range, text));
        }

        let mut shift = None;
        if !step.json.is_empty() {
            let body = spec
                .bodies
                .iter()
                .find(|body| body.message == message.id)
                .ok_or_else(|| bad(index, format!("`{}` has no JSON body", step.message)))?;
            let scan = scan_body(message, body.field, sample)
                .ok_or_else(|| bad(index, "the recorded message has no readable JSON body"))?;
            let mut delta = 0isize;
            for (path, value) in &step.json {
                let node = scan
                    .scan
                    .nodes
                    .iter()
                    .find(|node| &node.path == path)
                    .ok_or_else(|| bad(index, format!("unknown JSON path `{path}`")))?;
                let text = serde_json::to_string(value)
                    .map_err(|err| bad(index, err))?
                    .into_bytes();
                let range = scan.start + node.span.start..scan.start + node.span.end;
                delta += isize::try_from(text.len()).unwrap_or(0) - isize::try_from(range.len()).unwrap_or(0);
                edits.push((range, text));
            }
            if delta != 0 {
                shift = Some((scan.start + scan.scan.root.end, delta));
            }
        }

        edits.sort_by_key(|(range, _)| range.start);
        if edits.windows(2).any(|pair| pair[0].0.end > pair[1].0.start) {
            return Err(bad(index, "two replacements touch the same bytes"));
        }
        let mut bytes = sample.to_vec();
        for (range, text) in edits.into_iter().rev() {
            bytes.splice(range, text);
        }
        prepared.push(PreparedEvent {
            at,
            kind,
            bytes,
            shift,
            label: format!("{} at {}ms", step.message, at.as_millis()),
        });
    }
    prepared.sort_by_key(|event| event.at);
    Ok(prepared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_offsets() {
        assert_eq!(parse_offset("250ms"), Some(Duration::from_millis(250)));
        assert_eq!(parse_offset("5s"), Some(Duration::from_secs(5)));
        assert_eq!(parse_offset("2m"), Some(Duration::from_secs(120)));
        for bad in ["", "5", "s", "-1s", "1.5s", "5h", "99999m"] {
            assert_eq!(parse_offset(bad), None, "{bad}");
        }
    }

    #[test]
    fn reads_toml_and_json() {
        let toml = "[[events]]\nat = \"1s\"\nmessage = \"x\"\n[events.fields]\ncode = 7\n";
        let script = EventScript::parse(toml, false).unwrap();
        assert_eq!(script.events.len(), 1);
        let json = r#"{"events":[{"after":"2s","message":"x","json":{"$.a":"b"}}]}"#;
        assert_eq!(EventScript::parse(json, true).unwrap().events[0].json.len(), 1);
        assert!(EventScript::parse("[[events]]\nbogus = 1\n", false).is_err());
    }
}
