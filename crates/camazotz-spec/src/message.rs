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
