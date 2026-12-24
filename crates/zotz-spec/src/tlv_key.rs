//! Chave de tipo por nó TLV: o que separa tipos de pedido que dividem a tag externa. A tag (ou o valor curto) de um
//! filho direto do bloco externo, no segundo nível da árvore, identifica o tipo; a posição dele muda com a forma do
//! comprimento, então nenhum deslocamento fixo serve e a chave é um caminho.

use serde::{Deserialize, Serialize};

use crate::error::SpecError;
use crate::message::{MessageRole, MessageType};
use crate::spec::Spec;
use crate::structure::{LengthForm, Structure, StructureShape, TagForm, path_steps, read_leaf};

/// Passos de um caminho de chave: o bloco externo e o filho que carrega o tipo.
const KEY_DEPTH: usize = 2;

/// A chave de um tipo de pedido: o nó do segundo nível da estrutura TLV do tipo que o distingue dos outros que
/// dividem a mesma tag externa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlvTypeKey {
    /// `id` do tipo de pedido.
    pub message: String,
    /// Caminho do nó, sempre de dois passos (`/30/a0`), como em `structures`, sem `[]`.
    pub path: String,
    /// Valor do nó em hexadecimal minúsculo, quando a tag sozinha não separa os tipos; ausente vale "o nó existe".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

impl TlvTypeKey {
    /// O nó da chave existe em `region` (os bytes a partir do início da estrutura) e, se a chave traz valor, o valor
    /// confere. Região que não fecha até o nó não tem a chave.
    pub fn holds(&self, tag: TagForm, length: LengthForm, region: &[u8]) -> bool {
        read_leaf(tag, length, region, &self.path).is_some_and(|found| {
            self.value
                .as_deref()
                .is_none_or(|wanted| wanted == found.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
        })
    }
}

impl Spec {
    /// A chave de tipo por nó TLV de `messages[kind]`, se o tipo tem uma.
    pub fn tlv_key_of(&self, kind: usize) -> Option<&TlvTypeKey> {
        let id = &self.messages.get(kind)?.id;
        self.tlv_keys.iter().find(|key| &key.message == id)
    }

    /// A mensagem `bytes` carrega a chave de `messages[kind]`; `None` quando o tipo não tem chave (ou a estrutura
    /// dele não começa dentro da mensagem), e então o tipo se reconhece só pelo opcode e pelas constantes.
    pub fn tlv_key_holds(&self, kind: usize, bytes: &[u8]) -> Option<bool> {
        let key = self.tlv_key_of(kind)?;
        let message = &self.messages[kind];
        let structure = self
            .structures
            .iter()
            .find(|structure| structure.message == message.id)?;
        let StructureShape::Tlv { tag, length, .. } = &structure.shape else {
            return None;
        };
        let offset = message.fields.get(structure.field)?.offset;
        Some(
            bytes
                .get(offset..)
                .is_some_and(|region| key.holds(*tag, *length, region)),
        )
    }
}

// `is_multiple_of` só existe a partir do Rust 1.90; o mínimo do projeto é 1.88.
#[allow(clippy::manual_is_multiple_of)]
fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.len() % 2 == 0 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Cada chave é de um tipo de pedido com estrutura TLV, tem um caminho de dois passos em hexadecimal, não repete o tipo
/// e o nó existe na estrutura (um valor só vale sobre folha).
pub(crate) fn validate(
    keys: &[TlvTypeKey],
    messages: &[MessageType],
    structures: &[Structure],
) -> Result<(), SpecError> {
    let invalid = |reason: String| SpecError::Invalid(reason);
    let mut seen: Vec<&str> = Vec::new();
    for key in keys {
        let id = key.message.as_str();
        let Some(message) = messages.iter().find(|candidate| candidate.id == id) else {
            return Err(invalid(format!("tlv key names unknown message type `{id}`")));
        };
        // Resposta só tem chave quando é comum a vários tipos de pedido: a tag externa não a distingue de nada.
        if message.role != MessageRole::Request && message.responds_to_also.is_empty() {
            return Err(invalid(format!(
                "tlv key on `{id}`, which is neither a request nor a response shared by several request types"
            )));
        }
        if seen.contains(&id) {
            return Err(invalid(format!("`{id}` has more than one tlv key")));
        }
        seen.push(id);
        let steps = path_steps(&key.path).filter(|steps| steps.len() == KEY_DEPTH && steps.iter().all(|s| is_hex(s)));
        if steps.is_none() {
            return Err(invalid(format!(
                "tlv key path `{}` of `{id}` is not two hexadecimal tag steps",
                key.path
            )));
        }
        if key.value.as_deref().is_some_and(|value| !is_hex(value)) {
            return Err(invalid(format!("tlv key value of `{id}` is not lowercase hexadecimal")));
        }
        let nodes = structures.iter().find_map(|structure| match &structure.shape {
            StructureShape::Tlv { nodes, .. } if structure.message == id => Some(nodes),
            _ => None,
        });
        let Some(nodes) = nodes else {
            return Err(invalid(format!("tlv key on `{id}`, which has no tlv structure")));
        };
        let node = nodes
            .iter()
            .find(|node| crate::structure::normalized_path(&node.path) == key.path);
        match node {
            None => return Err(invalid(format!("tlv key path `{}` is not a node of `{id}`", key.path))),
            Some(node) if node.constructed && key.value.is_some() => {
                return Err(invalid(format!(
                    "tlv key of `{id}` has a value but its node is a block"
                )));
            }
            Some(_) => {}
        }
    }
    Ok(())
}
