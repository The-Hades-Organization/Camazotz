use std::collections::HashSet;
use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::structure::{Structure, StructureShape, normalized_path, walk_blocks};

/// Natureza de um valor sensível. Decide a forma do valor fictício que o substitui e o rótulo do relatório.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveKind {
    /// Usuário, senha, token, chave ou cabeçalho de autenticação.
    Credential,
    /// Número de série ou identificador de dispositivo.
    Serial,
    /// Endereço MAC.
    Mac,
    /// Endereço IP.
    Ip,
    /// Marcado à mão por um arquivo de máscara.
    Custom,
}

impl SensitiveKind {
    /// O nome da classe como aparece no arquivo, no relatório e na linha de comando.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Credential => "credential",
            Self::Serial => "serial",
            Self::Mac => "mac",
            Self::Ip => "ip",
            Self::Custom => "custom",
        }
    }
}

/// Marca de campo sensível: o campo `field` do tipo `message` carrega valores que não devem sair da máquina. Com
/// `path`, só a folha desse caminho na estrutura TLV do campo é sensível.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveMark {
    /// `id` do tipo de mensagem.
    pub message: String,
    /// `name` do campo dentro do tipo.
    pub field: String,
    pub kind: SensitiveKind,
    /// Caminho da folha na estrutura do campo, como em `StructureNode::path`; ausente quando o campo todo é sensível.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Onde a folha marcada está numa região de blocos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafSpans {
    /// O valor de cada ocorrência da folha, com deslocamentos contados do início da região.
    pub values: Vec<Range<usize>>,
    /// A região se leu inteira. Quando `false`, pode haver ocorrência fora de `values`.
    pub complete: bool,
}

impl SensitiveMark {
    /// Localiza a folha da marca na região que a `structure` descreve; `None` quando a marca é do campo todo ou a
    /// estrutura não é TLV.
    pub fn leaf_spans(&self, structure: &Structure, region: &[u8]) -> Option<LeafSpans> {
        let wanted = normalized_path(self.path.as_deref()?);
        let StructureShape::Tlv { tag, length, nodes, .. } = &structure.shape else {
            return None;
        };
        let constructed: HashSet<String> = nodes
            .iter()
            .filter(|node| node.constructed)
            .map(|node| normalized_path(&node.path))
            .collect();
        let blocks = walk_blocks(*tag, *length, region, &|path| constructed.contains(path));
        // Os blocos vêm em pré-ordem: a região só se leu inteira se cada um começa onde o anterior acabou.
        let mut open: Vec<usize> = Vec::new();
        let mut at = 0;
        let mut complete = true;
        for block in &blocks {
            while open.last() == Some(&at) {
                open.pop();
            }
            complete &= block.header.start == at;
            if constructed.contains(&block.path) {
                open.push(block.value.end);
                at = block.value.start;
            } else {
                at = block.value.end;
            }
        }
        while open.last() == Some(&at) {
            open.pop();
        }
        complete &= open.is_empty() && at == region.len();
        Some(LeafSpans {
            values: blocks
                .into_iter()
                .filter(|block| block.path == wanted)
                .map(|block| block.value)
                .collect(),
            complete,
        })
    }
}
