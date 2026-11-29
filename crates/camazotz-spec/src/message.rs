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
        found == self.value.as_bytes()
    }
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
    /// Nível e motivo de fallback da resposta que o simulador dá para este tipo. Só faz sentido em respostas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity: Option<ResponseFidelity>,
    pub fields: Vec<Field>,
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
