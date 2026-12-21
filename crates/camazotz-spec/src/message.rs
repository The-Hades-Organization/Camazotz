use serde::{Deserialize, Serialize};

use crate::fidelity::ResponseFidelity;
use crate::field::{Endianness, Field};

/// Sentido em que a mensagem trafega.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    ClientToDevice,
    DeviceToClient,
}

/// Papel da mensagem no par pedido/resposta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    Request,
    Response,
}

/// Campo que identifica o tipo da mensagem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opcode {
    pub offset: usize,
    pub width: usize,
    pub endianness: Endianness,
    /// Bits do campo que valem como tipo (o resto são flags); ausente quando o campo inteiro é o tipo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask: Option<u64>,
    pub value: u64,
}

/// Chave de tipo textual: um token do cabeçalho, entre separadores, cujo valor identifica o tipo (por exemplo um
/// caminho de recurso). Serve a protocolos texto/híbridos que não têm opcode binário.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeKey {
    /// Índice do token (começa em 0) ao dividir o cabeçalho pelo separador.
    pub index: usize,
    /// Byte que separa os tokens do cabeçalho (`0` para NUL, `32` para espaço, `47` para `/`).
    pub separator: u8,
    /// Valor do token neste tipo.
    pub value: String,
}

/// Quantos bytes do início da mensagem formam o cabeçalho onde a chave textual é procurada (o mesmo alcance da
/// inferência, para o casamento achar o token que a inferência viu).
pub const TYPE_KEY_HEADER_REACH: usize = 128;

impl TypeKey {
    /// O token `index` do cabeçalho, dividido por `separator`, vale `value`. O último token da janela é descartado
    /// quando a mensagem passa dela: ele pode estar cortado.
    pub fn matches(&self, message: &[u8]) -> bool {
        let truncated = message.len() > TYPE_KEY_HEADER_REACH;
        let header = &message[..message.len().min(TYPE_KEY_HEADER_REACH)];
        let mut tokens = header.split(|byte| *byte == self.separator);
        let Some(found) = tokens.nth(self.index) else {
            return false;
        };
        if truncated && tokens.next().is_none() {
            return false;
        }
        trim_line_terminator(found) == self.value.as_bytes()
    }
}

/// O token acaba no primeiro terminador de linha (`\r` ou `\n`), para que um comando sem argumento (`LIST\n`) tenha o
/// mesmo valor que os demais. A inferência e o casamento usam esta mesma regra.
pub fn trim_line_terminator(token: &[u8]) -> &[u8] {
    let end = token
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n'))
        .unwrap_or(token.len());
    &token[..end]
}

/// Por que o tipo é considerado iniciado pelo dispositivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitiativeBasis {
    /// É a primeira mensagem do dispositivo na sessão e nenhum pedido a precede.
    FirstOfSession,
    /// Aparece sem pedido pendente em mais de uma ocasião.
    UnsolicitedRepeated,
}

impl InitiativeBasis {
    /// O nome da base como aparece no arquivo e no log.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FirstOfSession => "first_of_session",
            Self::UnsolicitedRepeated => "unsolicited_repeated",
        }
    }
}

/// Evidência de que o dispositivo manda o tipo por conta própria, sem esperar pedido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Initiative {
    pub basis: InitiativeBasis,
    /// Índices das mensagens da captura que mostram a iniciativa (mesma numeração de `Field::evidence`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<usize>,
}

/// Um tipo de mensagem: o grupo de mensagens que compartilham opcode, sentido e estrutura de campos.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessageType {
    /// Identificador único dentro da especificação.
    pub id: String,
    /// Ausente quando o protocolo não tem opcode e o tipo vem só da estrutura.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opcode: Option<Opcode>,
    /// Chave textual do tipo, quando o protocolo é texto/híbrido e não há opcode binário.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_key: Option<TypeKey>,
    pub direction: Direction,
    pub role: MessageRole,
    /// Para uma resposta, o `id` do tipo de pedido que ela responde.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responds_to: Option<String>,
    /// Outros tipos de pedido que o mesmo tipo de resposta também responde, além de `responds_to`. Só existe quando a
    /// resposta não diz a qual pedido responde (JSON por linha: o método mora no pedido) e um único tipo de resposta
    /// atende a todos os métodos. Exige `responds_to`, que fica com o tipo de pedido mais frequente.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub responds_to_also: Vec<String>,
    /// Só em pedido cujo opcode tem máscara: os valores do campo do opcode inteiro (com os bits de flag) que recebem
    /// resposta. Vazio vale "todo valor do tipo recebe resposta". Serve a protocolos em que os bits de flag mudam se há
    /// resposta (o QoS de uma publicação), sem criar um tipo por combinação de flags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answered_opcodes: Vec<u64>,
    /// Nível e motivo de fallback da resposta que o simulador dá para este tipo. Só faz sentido em respostas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity: Option<ResponseFidelity>,
    /// Presente só quando a gravação mostra o dispositivo mandando o tipo sem pedido; o simulador só envia por
    /// conta própria os tipos marcados assim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiative: Option<Initiative>,
    /// Como as fronteiras dos campos foram achadas, quando o segmentador deixou fronteiras em disputa. O simulador
    /// ignora a chave; ela só alimenta o relatório e a revisão.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segmentation: Option<Segmentation>,
    pub fields: Vec<Field>,
}

/// Método que produziu a lista de campos de um tipo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentationMethod {
    Consensus,
    Delta,
}

/// Segmentador que propôs uma fronteira.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryProposer {
    Alignment,
    Delta,
}

/// Fronteira que um segmentador propôs e que ficou fora dos campos.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisputedBoundary {
    /// Deslocamento da fronteira na mensagem de referência.
    pub offset: usize,
    pub proposed_by: BoundaryProposer,
    /// Só em `delta`: parcela das mensagens que têm a fronteira (0 a 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support: Option<f64>,
}

/// Registro de segmentação de um tipo (só existe quando alguma fronteira ficou em disputa).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Segmentation {
    pub method: SegmentationMethod,
    /// Fronteiras propostas pelos dois segmentadores, sobre todas as fronteiras distintas propostas (0 a 1).
    pub agreement: f64,
    pub disputed: Vec<DisputedBoundary>,
}

impl Segmentation {
    /// Confere os limites do registro contra os campos do tipo `id`.
    pub(crate) fn validate(&self, id: &str, fields: &[crate::field::Field]) -> Result<(), crate::SpecError> {
        let invalid = |reason: String| Err(crate::SpecError::Invalid(format!("segmentation of `{id}`: {reason}")));
        if !(0.0..=1.0).contains(&self.agreement) {
            return invalid(format!("agreement {} is outside 0 to 1", self.agreement));
        }
        let end = fields.iter().map(|field| field.offset + field.width).max().unwrap_or(0);
        for boundary in &self.disputed {
            if boundary.offset >= end {
                return invalid(format!(
                    "disputed offset {} is at or beyond the end of the longest field ({end})",
                    boundary.offset
                ));
            }
            match (boundary.proposed_by, boundary.support) {
                (BoundaryProposer::Alignment, Some(_)) => {
                    return invalid(format!(
                        "disputed offset {} has support but came from alignment",
                        boundary.offset
                    ));
                }
                (BoundaryProposer::Delta, Some(support)) if !(0.0..=1.0).contains(&support) => {
                    return invalid(format!(
                        "disputed offset {} has support outside 0 to 1",
                        boundary.offset
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl MessageType {
    /// Os `id` dos tipos de pedido que a resposta responde: `responds_to` primeiro, depois `responds_to_also`.
    pub fn request_ids(&self) -> impl Iterator<Item = &str> {
        self.responds_to
            .iter()
            .chain(&self.responds_to_also)
            .map(String::as_str)
    }

    /// A resposta responde ao tipo de pedido `request_id` (pelo vínculo principal ou por um dos adicionais).
    pub fn answers(&self, request_id: &str) -> bool {
        self.request_ids().any(|id| id == request_id)
    }

    /// Algum campo tem largura variável (`delimiter` ou `width_from`).
    pub fn has_variable_fields(&self) -> bool {
        self.fields.iter().any(Field::is_variable)
    }

    /// O tipo com `offset` e `width` de cada campo refeitos para `message`. Campo com `delimiter` mede até a primeira
    /// ocorrência do byte (ou até o fim, se não houver); campo com `width_from` mede o valor do campo citado; a folga
    /// entre campos da referência é mantida; o campo variável vazio fica com largura zero. `None` quando a mensagem
    /// não comporta os campos. Sem campo variável devolve uma cópia.
    pub fn resolved(&self, message: &[u8]) -> Option<MessageType> {
        self.resolved_until(message, self.fields.len())
    }

    /// Como [`MessageType::resolved`], sem copiar o tipo quando nenhum campo tem largura variável: aí o layout de toda
    /// mensagem é o próprio tipo. É o que o caminho de cada pedido usa.
    pub fn resolved_layout(&self, message: &[u8]) -> Option<std::borrow::Cow<'_, MessageType>> {
        if self.has_variable_fields() {
            self.resolved(message).map(std::borrow::Cow::Owned)
        } else {
            Some(std::borrow::Cow::Borrowed(self))
        }
    }

    /// Como [`MessageType::resolved`], mas só até o campo `index` (inclusive): um pedido com mais ou menos tokens
    /// opcionais depois dele não impede achar o campo. `None` quando `index` não existe ou o trecho não comporta.
    pub fn field_span(&self, message: &[u8], index: usize) -> Option<std::ops::Range<usize>> {
        let resolved = self.resolved_until(message, index.checked_add(1)?)?;
        let field = resolved.fields.get(index)?;
        Some(field.offset..field.offset + field.width)
    }

    /// Resolve os `count` primeiros campos; os demais ficam como na referência. Para quem só precisa do começo: uma
    /// mensagem mais curta que a cauda do tipo ainda se resolve até ali.
    pub fn resolved_until(&self, message: &[u8], count: usize) -> Option<MessageType> {
        let mut resolved = self.clone();
        if !self.has_variable_fields() {
            return Some(resolved);
        }
        let mut cursor = self.fields.first().map_or(0, |field| field.offset);
        let mut previous_end = cursor;
        for (index, original) in self.fields.iter().enumerate().take(count) {
            cursor += original.offset.saturating_sub(previous_end);
            previous_end = original.offset + original.width;
            let rest = message.get(cursor..)?;
            let width = if let Some(delimiter) = original.delimiter {
                rest.iter().position(|byte| *byte == delimiter).unwrap_or(rest.len())
            } else if let Some(source) = original.width_from {
                // O campo citado vem antes, então já está resolvido para esta mensagem.
                let source = resolved.fields[..index].get(source)?;
                let bytes = message.get(source.offset..source.offset + source.width)?;
                usize::try_from(source.unsigned(bytes)?).ok()?
            } else {
                original.width
            };
            // Um campo variável pode vir vazio (o parâmetro ausente); o campo fixo nunca tem largura zero.
            if (width == 0 && !original.is_variable()) || width > rest.len() {
                return None;
            }
            resolved.fields[index].offset = cursor;
            resolved.fields[index].width = width;
            cursor += width;
        }
        Some(resolved)
    }
}

#[cfg(test)]
mod type_key_tests {
    use super::*;

    fn key(value: &str) -> TypeKey {
        TypeKey {
            index: 1,
            separator: 0,
            value: value.to_owned(),
        }
    }

    #[test]
    fn matches_the_token_at_the_index() {
        assert!(key("/A/1").matches(b"x\x00/A/1\x00y"));
    }

    #[test]
    fn a_different_value_with_the_same_prefix_does_not_match() {
        assert!(!key("/A/1").matches(b"x\x00/A/10\x00y"));
        assert!(!key("/A/1").matches(b"x\x00/A\x00y"));
    }

    #[test]
    fn a_token_ended_by_a_line_terminator_matches_its_value() {
        let separator_key = TypeKey {
            separator: b' ',
            index: 0,
            value: "LIST".to_owned(),
        };

        assert!(separator_key.matches(b"LIST\n"));
        assert!(separator_key.matches(b"LIST\r\n"));
        assert!(!separator_key.matches(b"LISTS\n"));
    }

    #[test]
    fn a_message_without_the_token_does_not_match() {
        assert!(!key("/A").matches(b"only-one-token"));
        assert!(!key("/A").matches(b""));
    }

    #[test]
    fn a_token_cut_by_the_header_window_does_not_match() {
        let mut message = b"x\x00/A".to_vec();
        message.resize(TYPE_KEY_HEADER_REACH + 10, b'z');
        assert!(!key("/A").matches(&message));
    }
}

#[cfg(test)]
mod resolved_tests {
    use super::*;
    use crate::field::{Confidence, SemanticClass};

    fn field(offset: usize, width: usize, delimiter: Option<u8>) -> Field {
        Field {
            name: format!("f{offset}"),
            offset,
            width,
            endianness: Endianness::Big,
            semantics: SemanticClass::Unknown,
            confidence: Confidence::new(1.0).expect("valid"),
            evidence: vec![],
            rule: None,
            delimiter,
            width_from: None,
        }
    }

    fn message_type(fields: Vec<Field>) -> MessageType {
        MessageType {
            id: "t".to_owned(),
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
            fields,
        }
    }

    #[test]
    fn a_type_without_variable_fields_resolves_to_itself() {
        let ty = message_type(vec![field(0, 2, None)]);
        assert_eq!(ty.resolved(b"ab"), Some(ty));
    }

    #[test]
    fn variable_fields_follow_the_delimiter_in_each_message() {
        let ty = message_type(vec![field(0, 3, Some(0)), field(3, 1, None), field(4, 2, None)]);
        let resolved = ty.resolved(b"abcde\x00zz").expect("fits");
        let spans: Vec<_> = resolved.fields.iter().map(|f| (f.offset, f.width)).collect();
        assert_eq!(spans, vec![(0, 5), (5, 1), (6, 2)]);
    }

    #[test]
    fn a_message_that_does_not_fit_does_not_resolve() {
        let ty = message_type(vec![field(0, 3, Some(0)), field(3, 1, None), field(4, 2, None)]);
        assert_eq!(ty.resolved(b"abc\x00z"), None);
        assert_eq!(ty.resolved(b"\x00\x00"), None);
    }

    #[test]
    fn a_delimited_token_may_be_empty_but_a_fixed_field_may_not() {
        let ty = message_type(vec![field(0, 3, Some(0)), field(3, 1, None), field(4, 2, None)]);
        let resolved = ty.resolved(b"\x00\x00zz").expect("empty token");
        let spans: Vec<_> = resolved.fields.iter().map(|f| (f.offset, f.width)).collect();
        assert_eq!(spans, vec![(0, 0), (0, 1), (1, 2)]);
        let fixed = message_type(vec![field(0, 2, None), field(2, 1, Some(0))]);
        assert_eq!(fixed.resolved(b"a"), None);
    }

    fn sized(offset: usize, width: usize, source: usize) -> Field {
        Field {
            width_from: Some(source),
            ..field(offset, width, None)
        }
    }

    #[test]
    fn a_field_takes_its_width_from_the_earlier_field_in_each_message() {
        let ty = message_type(vec![field(0, 2, None), sized(2, 3, 0), field(5, 2, None)]);
        let spans = |message: &[u8]| {
            let resolved = ty.resolved(message)?;
            Some(resolved.fields.iter().map(|f| (f.offset, f.width)).collect::<Vec<_>>())
        };
        assert_eq!(spans(b"\x00\x05abcdeID"), Some(vec![(0, 2), (2, 5), (7, 2)]));
        assert_eq!(spans(b"\x00\x00ID"), Some(vec![(0, 2), (2, 0), (2, 2)]));
        assert_eq!(spans(b"\x00\x05abID"), None);
        assert_eq!(spans(b"\x00"), None);
        assert_eq!(ty.field_span(b"\x00\x01aID", 2), Some(3..5));
    }

    #[test]
    fn the_gap_between_reference_fields_is_kept() {
        let ty = message_type(vec![field(0, 2, Some(b'-')), field(3, 1, None)]);
        let resolved = ty.resolved(b"abcd-x?").expect("fits");
        let spans: Vec<_> = resolved.fields.iter().map(|f| (f.offset, f.width)).collect();
        assert_eq!(spans, vec![(0, 4), (5, 1)]);
    }
}
