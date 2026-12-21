//! Dados com estado (N3): onde, em cada tipo de mensagem, mora o valor que uma escrita guarda e que uma leitura devolve.
//!
//! Tudo aqui é função pura sobre bytes e sobre o mapa de valores; quem lê e grava o armazenamento é o `Plan`.
//! Valor de campo binário vira número (largura até 8 bytes, na endianness do campo) ou texto `0x..` (mais largo); valor
//! JSON é o próprio escalar. Valor que não cabe no campo de destino deixa o campo como foi gravado.

use std::ops::Range;

use camazotz_spec::{DataTarget, Endianness, MessageType, Spec};
use serde_json::Value;

use crate::json_body::{BodyScan, Patched, replace_scalars, scalar_in, scan_body};
use crate::store::Values;

/// Maior largura de campo binário guardada como número.
const MAX_NUMERIC_WIDTH: usize = 8;

const HEX_PREFIX: &str = "0x";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Json(String),
    Field(usize),
}

#[derive(Debug, Clone)]
struct Place {
    kind: usize,
    target: Target,
}

/// Uma ligação resolvida: o campo escrito, o campo lido e a chave do armazenamento.
#[derive(Debug, Clone)]
struct Link {
    write: Place,
    read: Place,
    key: String,
}

/// As ligações da seção `data`, resolvidas contra os tipos da especificação.
#[derive(Debug, Clone)]
pub(crate) struct DataPlan {
    messages: Vec<MessageType>,
    /// Índice do campo que carrega o corpo JSON, por tipo.
    body_fields: Vec<Option<usize>>,
    links: Vec<Link>,
}

impl DataPlan {
    /// Avisos de montagem: cada ponta de ligação que aponta para um nó de estrutura TLV, que o plano ainda não aplica
    /// e por isso descarta; com o tipo e o caminho do nó.
    pub(crate) fn dropped_tlv_links(spec: &Spec) -> Vec<String> {
        let Some(data) = spec.data.as_ref() else {
            return Vec::new();
        };
        data.links
            .iter()
            .flat_map(|link| [&link.read, &link.write])
            .filter_map(|reference| match &reference.target {
                DataTarget::Tlv { path } => Some(format!(
                    "data link to TLV node `{path}` of message type `{}` is not applied; the link is dropped",
                    reference.message
                )),
                _ => None,
            })
            .collect()
    }

    /// `None` quando a especificação não tem ligação nenhuma (o simulador não guarda nada).
    pub(crate) fn build(spec: &Spec) -> Option<Self> {
        let data = spec.data.as_ref()?;
        let kind_of = |id: &str| spec.messages.iter().position(|message| message.id == id);
        let resolve = |reference: &camazotz_spec::DataRef| {
            Some(Place {
                kind: kind_of(&reference.message)?,
                target: match &reference.target {
                    DataTarget::Json { path } => Target::Json(path.clone()),
                    DataTarget::Field { index } => Target::Field(*index),
                    // Ligação com nó de estrutura TLV: o plano de dados ainda não a aplica; a ligação é descartada.
                    DataTarget::Tlv { .. } => return None,
                },
            })
        };
        let links: Vec<Link> = data
            .links
            .iter()
            .filter_map(|link| {
                let read = resolve(&link.read)?;
                let key = key_of(&link.read);
                Some(Link {
                    write: resolve(&link.write)?,
                    read,
                    key,
                })
            })
            .collect();
        if links.is_empty() {
            return None;
        }
        let body_fields = spec
            .messages
            .iter()
            .map(|message| {
                spec.bodies
                    .iter()
                    .find(|body| body.message == message.id)
                    .map(|body| body.field)
            })
            .collect();
        Some(Self {
            messages: spec.messages.clone(),
            body_fields,
            links,
        })
    }

    pub(crate) fn reads(&self, kind: usize) -> bool {
        self.links.iter().any(|link| link.read.kind == kind)
    }

    pub(crate) fn writes(&self, kind: usize) -> bool {
        self.links.iter().any(|link| link.write.kind == kind)
    }

    /// Trechos do pedido que carregam valores a guardar; saem da comparação com os pedidos gravados.
    pub(crate) fn write_spans(&self, kind: usize, request: &[u8]) -> Vec<Range<usize>> {
        let mut body = None;
        self.links
            .iter()
            .filter(|link| link.write.kind == kind)
            .filter_map(|link| self.span(&link.write, request, &mut body))
            .collect()
    }

    /// Os valores que o pedido de escrita `request` guarda, por chave.
    pub(crate) fn written(&self, kind: usize, request: &[u8]) -> Values {
        let mut body = None;
        self.links
            .iter()
            .filter(|link| link.write.kind == kind)
            .filter_map(|link| Some((link.key.clone(), self.value(&link.write, request, &mut body)?)))
            .collect()
    }

    /// Os valores que a mensagem de leitura `message` mostra, por chave.
    pub(crate) fn shown(&self, kind: usize, message: &[u8]) -> Values {
        let mut body = None;
        self.links
            .iter()
            .filter(|link| link.read.kind == kind)
            .filter_map(|link| Some((link.key.clone(), self.value(&link.read, message, &mut body)?)))
            .collect()
    }

    /// `recorded` com os campos ligados trocados pelos valores guardados; `None` quando nada muda (nenhum valor
    /// guardado serve para o tipo).
    pub(crate) fn patched(&self, kind: usize, recorded: &[u8], stored: &Values) -> Option<Patched> {
        let layout = self.messages[kind].resolved_layout(recorded)?;
        let mut bytes = recorded.to_vec();
        let mut json_edits: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut changed = false;
        for link in self.links.iter().filter(|link| link.read.kind == kind) {
            let Some(value) = stored.get(&link.key) else {
                continue;
            };
            match &link.read.target {
                Target::Field(index) => {
                    let field = layout.fields.get(*index)?;
                    let Some(encoded) = encode_field(value, field.width, field.endianness) else {
                        continue;
                    };
                    bytes
                        .get_mut(field.offset..field.offset + field.width)?
                        .copy_from_slice(&encoded);
                    changed = true;
                }
                Target::Json(path) => {
                    json_edits.push((path.as_str(), serde_json::to_vec(value).ok()?));
                    changed = true;
                }
            }
        }
        if !changed {
            return None;
        }
        if json_edits.is_empty() {
            let boundary = bytes.len();
            return Some(Patched {
                bytes,
                boundary,
                delta: 0,
            });
        }
        let field = self.body_fields[kind]?;
        replace_scalars(&self.messages[kind], field, &bytes, &json_edits)
    }

    /// O trecho de `place` em `bytes`. `body` guarda a varredura do corpo JSON entre as ligações da mesma mensagem: a
    /// mensagem com várias ligações é varrida uma vez, não uma por ligação.
    fn span(&self, place: &Place, bytes: &[u8], body: &mut Option<Option<BodyScan>>) -> Option<Range<usize>> {
        match &place.target {
            Target::Field(index) => {
                let layout = self.messages[place.kind].resolved_layout(bytes)?;
                let field = layout.fields.get(*index)?;
                Some(field.offset..field.offset + field.width)
            }
            Target::Json(path) => {
                let scan = body.get_or_insert_with(|| {
                    let field = self.body_fields[place.kind]?;
                    scan_body(&self.messages[place.kind], field, bytes)
                });
                scalar_in(scan.as_ref()?, path)
            }
        }
    }

    fn value(&self, place: &Place, bytes: &[u8], body: &mut Option<Option<BodyScan>>) -> Option<Value> {
        let span = self.span(place, bytes, body)?;
        let slice = bytes.get(span)?;
        match &place.target {
            Target::Json(_) => serde_json::from_slice(slice).ok(),
            Target::Field(index) => {
                let layout = self.messages[place.kind].resolved_layout(bytes)?;
                Some(decode_field(slice, layout.fields.get(*index)?.endianness))
            }
        }
    }
}

/// Chave do armazenamento: o campo de leitura, que é o que o arquivo mostra e o usuário edita.
fn key_of(read: &camazotz_spec::DataRef) -> String {
    match &read.target {
        DataTarget::Json { path } => format!("{} {path}", read.message),
        DataTarget::Field { index } => format!("{} field {index}", read.message),
        DataTarget::Tlv { path } => format!("{} node {path}", read.message),
    }
}

fn decode_field(bytes: &[u8], endianness: Endianness) -> Value {
    if bytes.len() > MAX_NUMERIC_WIDTH {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        return Value::String(format!("{HEX_PREFIX}{hex}"));
    }
    let number = match endianness {
        Endianness::Big => bytes.iter().fold(0_u64, |acc, byte| (acc << 8) | u64::from(*byte)),
        Endianness::Little => bytes
            .iter()
            .rev()
            .fold(0_u64, |acc, byte| (acc << 8) | u64::from(*byte)),
    };
    Value::from(number)
}

/// Os `width` bytes do valor, ou `None` quando o valor não cabe ou não é do tipo certo.
fn encode_field(value: &Value, width: usize, endianness: Endianness) -> Option<Vec<u8>> {
    match value {
        Value::Number(number) => {
            let number = number.as_u64()?;
            if width > MAX_NUMERIC_WIDTH || (width < MAX_NUMERIC_WIDTH && number >> (width * 8) != 0) {
                return None;
            }
            let big = number.to_be_bytes();
            let mut bytes = big[MAX_NUMERIC_WIDTH - width..].to_vec();
            if endianness == Endianness::Little {
                bytes.reverse();
            }
            Some(bytes)
        }
        Value::String(text) => {
            let hex = text.strip_prefix(HEX_PREFIX)?;
            if hex.len() != width * 2 || !hex.is_ascii() {
                return None;
            }
            (0..width)
                .map(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok())
                .collect()
        }
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_a_link_to_a_tlv_node_when_building_the_plan_then_a_warning_names_the_type_and_the_node() {
        use camazotz_spec::{
            AccessKind, Confidence, DataAccess, DataLink, DataModel, DataRef, DeviceRole, Protocol, Transport,
        };
        let reference = |target| DataRef {
            message: "set".to_owned(),
            target,
        };
        let mut spec = Spec::new(Protocol {
            name: "target-01".to_owned(),
            transport: Transport::Tcp,
            device_role: DeviceRole::Server,
            port: None,
            decryption: None,
        });
        let link = |write| DataLink {
            write,
            read: reference(DataTarget::Field { index: 0 }),
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
        };
        spec.data = Some(DataModel {
            access: vec![DataAccess {
                message: "set".to_owned(),
                kind: AccessKind::Write,
                confidence: Confidence::new(1.0).unwrap(),
                evidence: Vec::new(),
            }],
            links: vec![
                link(reference(DataTarget::Tlv { path: "1/2".to_owned() })),
                link(reference(DataTarget::Field { index: 1 })),
            ],
        });
        let warnings = DataPlan::dropped_tlv_links(&spec);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("`1/2`") && warnings[0].contains("`set`"),
            "{warnings:?}"
        );
    }

    #[test]
    fn given_a_number_when_encoding_then_big_and_little_endian_differ_and_decode_back() {
        let value = Value::from(0x0102_u64);
        assert_eq!(encode_field(&value, 2, Endianness::Big), Some(vec![1, 2]));
        assert_eq!(encode_field(&value, 2, Endianness::Little), Some(vec![2, 1]));
        assert_eq!(decode_field(&[2, 1], Endianness::Little), value);
    }

    #[test]
    fn given_a_value_wider_than_the_field_when_encoding_then_nothing_is_written() {
        assert_eq!(encode_field(&Value::from(256_u64), 1, Endianness::Big), None);
        assert_eq!(encode_field(&Value::from(255_u64), 1, Endianness::Big), Some(vec![255]));
        assert_eq!(encode_field(&Value::from(0_u64), 1, Endianness::Big), Some(vec![0]));
    }

    #[test]
    fn given_a_wide_field_when_decoding_then_it_is_hex_text_that_encodes_back() {
        let bytes = [1_u8; 10];
        let value = decode_field(&bytes, Endianness::Big);
        assert_eq!(value, Value::String(format!("{HEX_PREFIX}{}", "01".repeat(10))));
        assert_eq!(encode_field(&value, 10, Endianness::Big), Some(bytes.to_vec()));
    }

    #[test]
    fn given_text_that_is_not_hex_of_the_right_size_when_encoding_then_nothing_is_written() {
        assert_eq!(
            encode_field(&Value::String("0x0102".to_owned()), 3, Endianness::Big),
            None
        );
        assert_eq!(encode_field(&Value::String("zz".to_owned()), 1, Endianness::Big), None);
        assert_eq!(encode_field(&Value::Bool(true), 1, Endianness::Big), None);
    }
}
