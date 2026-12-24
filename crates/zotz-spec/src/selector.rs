//! Campos seletores: os campos de um tipo de pedido cujo valor determina a resposta. Dois pedidos do mesmo tipo com o
//! mesmo valor nos seletores recebem a mesma forma de resposta (o caminho do recurso pedido, o código de uma leitura).
//! O simulador escolhe a troca gravada por eles antes de qualquer outro critério.

use serde::{Deserialize, Serialize};

use crate::body::MessageBody;
use crate::field::Confidence;
use crate::json_scan::scan_prefix;
use crate::message::MessageType;

/// Onde o valor do seletor mora no pedido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SelectorSource {
    /// Um campo do tipo (token de cabeçalho textual ou campo binário), pela posição na lista de campos.
    Field { field: usize },
    /// Um caminho do corpo JSON do pedido (ver `MessageBody`).
    JsonPath { path: String },
}

/// Um campo seletor de um tipo de pedido, com a evidência da dependência.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Selector {
    #[serde(flatten)]
    pub source: SelectorSource,
    /// O valor também é copiado para a resposta (o caminho é ecoado e ao mesmo tempo escolhe o corpo).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub echoed: bool,
    /// Valores distintos do campo nos pedidos pareados.
    pub distinct_values: usize,
    /// Parcela dos pedidos pareados cujo valor se repete em outro pedido, a única que prova a dependência.
    pub coverage: f64,
    pub confidence: Confidence,
    /// Índices das mensagens da captura (pedidos) que sustentam o seletor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<usize>,
}

/// Os seletores de um tipo de pedido.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypeSelectors {
    /// `id` do tipo de pedido.
    pub message: String,
    pub selectors: Vec<Selector>,
}

impl SelectorSource {
    /// O valor do seletor em `request`, como bytes do trecho (uma string JSON inclui as aspas). `ty` é o tipo do
    /// pedido e `body` o corpo JSON dele, quando o tipo tem. `None` quando o pedido não traz o campo.
    pub fn read(&self, ty: &MessageType, body: Option<&MessageBody>, request: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Field { field } => {
                let span = ty.field_span(request, *field)?;
                request.get(span).map(<[u8]>::to_vec)
            }
            Self::JsonPath { path } => {
                let body = body?;
                let span = ty.field_span(request, body.field)?;
                let text = request.get(span.start..)?;
                let scan = scan_prefix(text)?;
                let node = scan.nodes.iter().find(|node| node.path == *path)?;
                text.get(node.span.clone()).map(<[u8]>::to_vec)
            }
        }
    }
}

/// Confere que cada seletor aponta para um campo (ou caminho de corpo) que existe num tipo de pedido.
pub(crate) fn validate(
    selectors: &[TypeSelectors],
    messages: &[MessageType],
    bodies: &[MessageBody],
) -> Result<(), crate::SpecError> {
    let invalid = |reason: String| crate::SpecError::Invalid(reason);
    for (position, entry) in selectors.iter().enumerate() {
        let id = &entry.message;
        let Some(message) = messages.iter().find(|message| message.id == *id) else {
            return Err(invalid(format!("selectors name `{id}`, which is not a message type")));
        };
        if message.role != crate::MessageRole::Request {
            return Err(invalid(format!("selectors name `{id}`, which is not a request type")));
        }
        if selectors[..position].iter().any(|earlier| earlier.message == *id) {
            return Err(invalid(format!("`{id}` has two selector entries")));
        }
        if entry.selectors.is_empty() {
            return Err(invalid(format!("`{id}` has an empty selector list")));
        }
        for selector in &entry.selectors {
            match &selector.source {
                SelectorSource::Field { field } if *field >= message.fields.len() => {
                    return Err(invalid(format!("`{id}` selects field {field}, which does not exist")));
                }
                SelectorSource::JsonPath { path } => {
                    let known = bodies
                        .iter()
                        .find(|body| body.message == *id)
                        .is_some_and(|body| body.schema.json_fields().iter().any(|json| json.path == *path));
                    if !known {
                        return Err(invalid(format!(
                            "`{id}` selects JSON path `{path}`, which its body does not have"
                        )));
                    }
                }
                SelectorSource::Field { .. } => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{Endianness, Field, SemanticClass};
    use crate::message::{Direction, MessageRole};

    fn token(offset: usize, width: usize) -> Field {
        Field {
            name: format!("f{offset}"),
            offset,
            width,
            endianness: Endianness::Big,
            semantics: SemanticClass::Unknown,
            confidence: Confidence::new(1.0).expect("valid"),
            evidence: vec![],
            rule: None,
            delimiter: Some(0),
            width_from: None,
        }
    }

    fn request_type() -> MessageType {
        MessageType {
            id: "req".to_owned(),
            opcode: None,
            type_key: None,
            direction: Direction::ClientToDevice,
            role: MessageRole::Request,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields: vec![token(0, 1), token(2, 3), token(6, 1)],
        }
    }

    #[test]
    fn a_field_source_reads_the_token_at_its_position() {
        let source = SelectorSource::Field { field: 1 };
        assert_eq!(source.read(&request_type(), None, b"a\0/ab\0z"), Some(b"/ab".to_vec()));
    }

    #[test]
    fn a_field_source_survives_a_different_number_of_later_tokens() {
        let source = SelectorSource::Field { field: 1 };
        assert_eq!(source.read(&request_type(), None, b"a\0/ab"), Some(b"/ab".to_vec()));
        assert_eq!(
            source.read(&request_type(), None, b"a\0/ab\0z\0extra\0more"),
            Some(b"/ab".to_vec())
        );
    }

    #[test]
    fn a_field_source_beyond_the_message_reads_nothing() {
        let source = SelectorSource::Field { field: 2 };
        assert_eq!(source.read(&request_type(), None, b"a"), None);
    }

    #[test]
    fn validation_rejects_a_field_that_does_not_exist() {
        let selector = Selector {
            source: SelectorSource::Field { field: 3 },
            echoed: false,
            distinct_values: 2,
            coverage: 1.0,
            confidence: Confidence::new(1.0).expect("valid"),
            evidence: vec![],
        };
        let entries = [TypeSelectors {
            message: "req".to_owned(),
            selectors: vec![selector],
        }];
        assert!(validate(&entries, &[request_type()], &[]).is_err());
    }
}
