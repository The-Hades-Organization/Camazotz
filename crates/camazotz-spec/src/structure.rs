//! Estruturas aninhadas de uma mensagem: blocos tag-comprimento-valor (com blocos dentro de blocos) e listas de
//! registros de largura fixa. Como o corpo JSON (`body.rs`), uma estrutura ocupa um campo do tipo (`Structure::field`)
//! e é descrita por caminho; o caminho de um bloco é `/` mais a tag em hexadecimal minúsculo, um passo por nível, e
//! `[]` depois de um passo diz que a tag se repete naquele nível.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::error::SpecError;
use crate::field::{Confidence, Endianness, Field, StringEncoding};
use crate::message::MessageType;

/// Maior profundidade de aninhamento aceita (`max_depth`).
pub const MAX_STRUCTURE_DEPTH: usize = 8;

/// Como a tag de um bloco é escrita.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", rename_all = "snake_case")]
pub enum TagForm {
    /// Largura fixa de 1, 2 ou 4 bytes.
    Fixed {
        width: usize,
        /// Ausente com largura 1; ausente em largura maior vale big endian.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endianness: Option<Endianness>,
    },
    /// Um byte com o bit alto ligado continua a tag no byte seguinte.
    Base128,
}

/// Como o comprimento de um bloco é escrito.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", rename_all = "snake_case")]
pub enum LengthForm {
    /// Largura fixa de 1, 2 ou 4 bytes.
    Fixed {
        width: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endianness: Option<Endianness>,
    },
    /// Um byte abaixo de `0x80` é o comprimento; `0x80 + n` (n de 1 a 4) diz que o comprimento segue em n bytes big
    /// endian.
    ShortLong,
}

/// Quantas vezes um bloco aparece no nível dele.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Occurs {
    One,
    Optional,
    Many,
}

/// Codificação de um identificador numérico em grupos de 7 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentifierEncoding {
    Base128,
}

/// Classe semântica do valor de uma folha.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum NodeClass {
    Constant {
        #[serde(with = "crate::hex")]
        value: Vec<u8>,
    },
    Enumeration {
        #[serde(with = "crate::hex::list")]
        values: Vec<Vec<u8>>,
    },
    Counter,
    /// Valor copiado do pedido pareado: de um nó de uma estrutura do tipo de pedido (`request_path`) ou de um campo
    /// dele (`request_field`).
    Echo {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_field: Option<usize>,
    },
    Identifier {
        encoding: IdentifierEncoding,
    },
    String {
        encoding: StringEncoding,
    },
    Volatile,
    Unknown,
}

/// Faixa de comprimentos de valor observados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueLengthRange {
    pub min: usize,
    pub max: usize,
}

/// Um nó da árvore: um bloco construído ou uma folha com classe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructureNode {
    pub path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub constructed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurs: Option<Occurs>,
    #[serde(flatten)]
    pub class: Option<NodeClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length_range: Option<ValueLengthRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<usize>,
}

/// A forma da estrutura.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StructureShape {
    Tlv {
        tag: TagForm,
        length: LengthForm,
        /// Maior aninhamento visto, de 1 a 8; um leitor recusa descer mais.
        max_depth: usize,
        nodes: Vec<StructureNode>,
    },
    Records {
        /// Posição, na lista de campos do tipo, do campo com o número de registros; ausente quando os registros
        /// preenchem o campo.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        count_field: Option<usize>,
        /// Os campos de um registro, com deslocamentos contados do início do registro.
        record: Vec<Field>,
    },
}

/// Uma estrutura aninhada de um tipo de mensagem: o campo que a contém e a descrição.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Structure {
    /// `id` do tipo de mensagem.
    pub message: String,
    /// Posição, na lista de campos do tipo, do campo que contém a estrutura.
    pub field: usize,
    #[serde(flatten)]
    pub shape: StructureShape,
}

/// Os passos de um caminho (`/30/30[]/06` dá `30`, `30[]`, `06`); `None` quando o caminho é malformado.
pub fn path_steps(path: &str) -> Option<Vec<&str>> {
    let rest = path.strip_prefix('/')?;
    let steps: Vec<&str> = rest.split('/').collect();
    let well_formed = steps.iter().all(|step| {
        let tag = step.strip_suffix("[]").unwrap_or(step);
        !tag.is_empty()
            && tag.len() % 2 == 0
            && tag
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    well_formed.then_some(steps)
}

/// Maior largura, em bytes, de uma tag em base 128: a mesma para quem detecta, percorre e simula a estrutura.
pub const MAX_BASE128_TAG: usize = 5;

/// Largura da tag em base 128 no começo de `bytes`; `None` quando ela não termina em `MAX_BASE128_TAG` bytes.
pub fn base128_tag_width(bytes: &[u8]) -> Option<usize> {
    let last = bytes.iter().take(MAX_BASE128_TAG).position(|byte| *byte < 0x80)?;
    Some(last + 1)
}

/// O caminho do pai de um nó, na grafia em que o pai aparece em `nodes` (sem o `[]` do último passo).
pub fn parent_path(path: &str) -> Option<String> {
    let cut = path.rfind('/')?;
    if cut == 0 {
        return None;
    }
    Some(path[..cut].strip_suffix("[]").unwrap_or(&path[..cut]).to_string())
}

/// O caminho de um nó sem os `[]`, para comparar nós de pedido e de resposta.
pub fn normalized_path(path: &str) -> String {
    path.replace("[]", "")
}

/// O valor da folha em `path` de uma região de blocos (a primeira ocorrência de cada passo); `None` quando a região
/// não fecha no caminho. Serve ao relatório e à visualização, que só leem um valor.
pub fn read_leaf(tag: TagForm, length: LengthForm, region: &[u8], path: &str) -> Option<Vec<u8>> {
    let steps = path_steps(path)?;
    let mut level = region;
    for (position, step) in steps.iter().enumerate() {
        let wanted = step.strip_suffix("[]").unwrap_or(step);
        let mut at = 0;
        let mut found = None;
        while at < level.len() {
            let tag_width = match tag {
                TagForm::Fixed { width, .. } => width,
                TagForm::Base128 => base128_tag_width(&level[at..])?,
            };
            let tag_bytes = level.get(at..at + tag_width)?;
            let (length_width, size) = read_length_form(length, level, at + tag_width)?;
            let start = at + tag_width + length_width;
            let end = start.checked_add(size)?;
            let value = level.get(start..end)?;
            if tag_bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>() == wanted {
                found = Some(value);
                break;
            }
            at = end;
        }
        let value = found?;
        if position + 1 == steps.len() {
            return Some(value.to_vec());
        }
        level = value;
    }
    None
}

/// Um bloco lido de uma região: o caminho (sem `[]`), os bytes de tag e comprimento e os bytes do valor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockSpan {
    pub path: String,
    pub header: std::ops::Range<usize>,
    pub value: std::ops::Range<usize>,
}

/// Percorre todos os blocos de uma região, descendo só nos que `descend` aceita (pelo caminho sem `[]`). Para ao
/// primeiro bloco que não fecha; devolve o que leu até ali, com deslocamentos contados do início da região.
pub fn walk_blocks(tag: TagForm, length: LengthForm, region: &[u8], descend: &dyn Fn(&str) -> bool) -> Vec<BlockSpan> {
    let mut out = Vec::new();
    walk_level(tag, length, region, 0..region.len(), "", descend, 0, &mut out);
    out
}

#[allow(clippy::too_many_arguments)]
fn walk_level(
    tag: TagForm,
    length: LengthForm,
    region: &[u8],
    span: std::ops::Range<usize>,
    prefix: &str,
    descend: &dyn Fn(&str) -> bool,
    depth: usize,
    out: &mut Vec<BlockSpan>,
) {
    let mut at = span.start;
    while at < span.end && depth < MAX_STRUCTURE_DEPTH {
        let level = &region[..span.end];
        let tag_width = match tag {
            TagForm::Fixed { width, .. } => width,
            TagForm::Base128 => match base128_tag_width(&level[at..]) {
                Some(width) => width,
                None => return,
            },
        };
        let Some(tag_bytes) = level.get(at..at + tag_width) else {
            return;
        };
        let Some((length_width, size)) = read_length_form(length, level, at + tag_width) else {
            return;
        };
        let start = at + tag_width + length_width;
        let Some(end) = start.checked_add(size).filter(|end| *end <= span.end) else {
            return;
        };
        let hex: String = tag_bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = format!("{prefix}/{hex}");
        out.push(BlockSpan {
            path: path.clone(),
            header: at..start,
            value: start..end,
        });
        if descend(&path) {
            walk_level(tag, length, region, start..end, &path, descend, depth + 1, out);
        }
        at = end;
    }
}

fn read_length_form(form: LengthForm, bytes: &[u8], at: usize) -> Option<(usize, usize)> {
    let big = |field: &[u8], little: bool| {
        let mut ordered = field.to_vec();
        if little {
            ordered.reverse();
        }
        ordered.iter().try_fold(0usize, |acc, byte| {
            acc.checked_mul(256)?.checked_add(usize::from(*byte))
        })
    };
    match form {
        LengthForm::ShortLong => {
            let first = *bytes.get(at)?;
            if first < 0x80 {
                return Some((1, usize::from(first)));
            }
            let count = usize::from(first - 0x80);
            if count == 0 || count > 4 {
                return None;
            }
            Some((1 + count, big(bytes.get(at + 1..at + 1 + count)?, false)?))
        }
        LengthForm::Fixed { width, endianness } => Some((
            width,
            big(bytes.get(at..at + width)?, endianness == Some(Endianness::Little))?,
        )),
    }
}

fn invalid(reason: String) -> SpecError {
    SpecError::Invalid(reason)
}

fn validate_width(what: &str, id: &str, width: usize) -> Result<(), SpecError> {
    if matches!(width, 1 | 2 | 4) {
        Ok(())
    } else {
        Err(invalid(format!(
            "structure of `{id}` has a fixed {what} of width {width} (1, 2 or 4)"
        )))
    }
}

/// Confere que cada estrutura aponta para um campo que existe e que os caminhos, as larguras e os ecos se leem.
pub(crate) fn validate(structures: &[Structure], messages: &[MessageType]) -> Result<(), SpecError> {
    let mut seen = HashSet::new();
    for structure in structures {
        let id = &structure.message;
        let Some(message) = messages.iter().find(|candidate| &candidate.id == id) else {
            return Err(invalid(format!("structure of unknown message type `{id}`")));
        };
        if structure.field >= message.fields.len() {
            return Err(invalid(format!(
                "structure of `{id}` points at field {} that does not exist",
                structure.field
            )));
        }
        if !seen.insert((id.as_str(), structure.field)) {
            return Err(invalid(format!(
                "`{id}` has two structures in field {}",
                structure.field
            )));
        }
        match &structure.shape {
            StructureShape::Tlv {
                tag,
                length,
                max_depth,
                nodes,
            } => {
                if let TagForm::Fixed { width, .. } = tag {
                    validate_width("tag", id, *width)?;
                }
                if let LengthForm::Fixed { width, .. } = length {
                    validate_width("length", id, *width)?;
                }
                if !(1..=MAX_STRUCTURE_DEPTH).contains(max_depth) {
                    return Err(invalid(format!(
                        "structure of `{id}` has max_depth {max_depth} (1 to {MAX_STRUCTURE_DEPTH})"
                    )));
                }
                validate_nodes(id, message, *max_depth, nodes, structures, messages)?;
            }
            StructureShape::Records { count_field, record } => {
                if let Some(count) = count_field
                    && *count >= structure.field
                {
                    return Err(invalid(format!(
                        "structure of `{id}` has count_field {count}, which is not before field {}",
                        structure.field
                    )));
                }
                if record.is_empty() || record.iter().any(|field| field.width == 0) {
                    return Err(invalid(format!("record of `{id}` must have fields, none of width 0")));
                }
            }
        }
    }
    Ok(())
}

/// Um passo de `request_path` que casa um bloco de qualquer tag: o eco de uma resposta comum a vários tipos de
/// pedido, que se separam justamente por essa tag.
const ANY_STEP: &str = "*";

/// Se o caminho de um nó (`path`) é alcançado pelo caminho `pattern` de um eco.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    let (pattern, path) = (normalized_path(pattern), normalized_path(path));
    let (mut wanted, mut steps) = (pattern.split('/'), path.split('/'));
    loop {
        match (wanted.next(), steps.next()) {
            (None, None) => return true,
            (Some(want), Some(step)) if want == step || (want == ANY_STEP && !step.is_empty()) => {}
            _ => return false,
        }
    }
}

fn validate_nodes(
    id: &str,
    message: &MessageType,
    max_depth: usize,
    nodes: &[StructureNode],
    structures: &[Structure],
    messages: &[MessageType],
) -> Result<(), SpecError> {
    let mut paths = HashSet::new();
    for node in nodes {
        let Some(steps) = path_steps(&node.path) else {
            return Err(invalid(format!(
                "structure of `{id}` has the malformed path `{}`",
                node.path
            )));
        };
        if !paths.insert(node.path.as_str()) {
            return Err(invalid(format!(
                "structure of `{id}` lists the path `{}` twice",
                node.path
            )));
        }
        if steps.len() > max_depth {
            return Err(invalid(format!(
                "structure of `{id}` has path `{}` deeper than max_depth {max_depth}",
                node.path
            )));
        }
    }
    for node in nodes {
        if let Some(parent) = parent_path(&node.path)
            && !nodes.iter().any(|other| other.path == parent && other.constructed)
        {
            return Err(invalid(format!(
                "structure of `{id}` has path `{}` whose parent is not a constructed node",
                node.path
            )));
        }
        let Some(NodeClass::Echo {
            request_path,
            request_field,
        }) = &node.class
        else {
            continue;
        };
        let mut requests = message
            .request_ids()
            .map(|target| messages.iter().find(|candidate| candidate.id == target))
            .peekable();
        let resolvable = requests.peek().is_some()
            && requests.all(|request| {
                request.is_some_and(|request| match (request_path, request_field) {
                    (Some(path), _) => structures.iter().any(|other| {
                        other.message == request.id
                            && matches!(&other.shape, StructureShape::Tlv { nodes, .. }
                                if nodes.iter().any(|candidate| path_matches(path, &candidate.path)))
                    }),
                    (None, Some(index)) => *index < request.fields.len(),
                    (None, None) => false,
                })
            });
        if !resolvable {
            return Err(invalid(format!(
                "structure path `{id}` `{}` echoes a request node that does not exist",
                node.path
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT_LONG: (TagForm, LengthForm) = (
        TagForm::Fixed {
            width: 1,
            endianness: None,
        },
        LengthForm::ShortLong,
    );

    #[test]
    fn given_nested_blocks_when_reading_a_leaf_then_the_first_occurrence_of_the_path_is_returned() {
        let region = [
            0x30, 0x0b, 0x02, 0x01, 0x07, 0x02, 0x01, 0x09, 0x04, 0x03, b'a', b'b', b'c',
        ];
        assert_eq!(read_leaf(SHORT_LONG.0, SHORT_LONG.1, &region, "/30/02"), Some(vec![7]));
        assert_eq!(
            read_leaf(SHORT_LONG.0, SHORT_LONG.1, &region, "/30/04"),
            Some(b"abc".to_vec())
        );
        assert_eq!(read_leaf(SHORT_LONG.0, SHORT_LONG.1, &region, "/30/05"), None);
    }

    #[test]
    fn given_nested_blocks_when_walking_then_each_block_has_header_and_value_spans() {
        let region = [0x30, 0x07, 0x02, 0x01, 0x07, 0x04, 0x00, 0x04, 0x00];
        let spans = walk_blocks(SHORT_LONG.0, SHORT_LONG.1, &region, &|path| path == "/30");
        let paths: Vec<&str> = spans.iter().map(|span| span.path.as_str()).collect();
        assert_eq!(paths, ["/30", "/30/02", "/30/04", "/30/04"]);
        assert_eq!(spans[0].header, 0..2);
        assert_eq!(spans[1].value, 4..5);
        assert_eq!(walk_blocks(SHORT_LONG.0, SHORT_LONG.1, &region, &|_| false).len(), 1);
    }

    #[test]
    fn given_a_long_form_length_when_reading_a_leaf_then_it_is_followed() {
        let mut region = vec![0x30, 0x81, 0x83, 0x02, 0x81, 0x80];
        region.extend([5u8; 128]);
        assert_eq!(
            read_leaf(SHORT_LONG.0, SHORT_LONG.1, &region, "/30/02").map(|value| value.len()),
            Some(128)
        );
    }

    #[test]
    fn given_a_base_128_tag_when_walking_then_five_bytes_are_followed_and_six_are_not() {
        let five = [0x81, 0x81, 0x81, 0x81, 0x01, 0x00];
        let six = [0x81, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00];
        assert_eq!(
            read_leaf(TagForm::Base128, SHORT_LONG.1, &five, "/8181818101"),
            Some(Vec::new())
        );
        assert_eq!(read_leaf(TagForm::Base128, SHORT_LONG.1, &six, "/818181818101"), None);
        assert_eq!(walk_blocks(TagForm::Base128, SHORT_LONG.1, &five, &|_| false).len(), 1);
        assert!(walk_blocks(TagForm::Base128, SHORT_LONG.1, &six, &|_| false).is_empty());
    }

    #[test]
    fn given_a_wildcard_step_when_matching_then_any_tag_at_that_level_is_accepted() {
        assert!(path_matches("/30/*/02", "/30/a0/02"));
        assert!(path_matches("/30/*/02", "/30/a5/02"));
        assert!(path_matches("/30/a0/02", "/30/a0/02"));
    }

    #[test]
    fn given_a_different_depth_or_tag_when_matching_then_the_path_is_refused() {
        assert!(!path_matches("/30/*/02", "/30/02"));
        assert!(!path_matches("/30/*", "/30/a0/02"));
        assert!(!path_matches("/30/*/02", "/30/a0/04"));
        assert!(!path_matches("/30/a0/02", "/30/a1/02"));
    }
}
