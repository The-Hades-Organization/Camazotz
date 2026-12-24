//! Chave de tipo para mensagens de bloco TLV único: o primeiro byte (a tag externa) e, quando varia, a tag de um bloco
//! interno.
//!
//! O comprimento do bloco externo muda de forma (curta, `0x81`, `0x82`) com o tamanho do conteúdo, então nenhum
//! deslocamento fixo depois dele serve de opcode. A tag do bloco interno que separa os tipos (o tipo do pedido, dentro
//! de um envelope de versão e credencial) está sempre no mesmo bloco, contado a partir do início do conteúdo.

use std::collections::BTreeMap;

/// Largura máxima do campo de comprimento longo, em bytes.
const MAX_LONG_LENGTH_BYTES: usize = 2;

/// Mínimo de mensagens para propor a chave.
const MIN_MESSAGES: usize = 6;

/// Fração mínima das mensagens que são um bloco único com o comprimento batendo com o tamanho.
const MIN_BLOCK_SHARE: f32 = 0.6;

/// Fração mínima das mensagens cujo valor de chave aparece em pelo menos duas mensagens.
const MIN_RECURRING: f32 = 0.9;

/// Quantos blocos internos são candidatos a carregar o tipo.
const MAX_CHILD_INDEX: usize = 8;

/// A chave achada: os grupos por valor de chave e as mensagens sem grupo.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Proposal {
    pub groups: BTreeMap<String, Vec<usize>>,
    pub noise: Vec<usize>,
    /// Índice do bloco interno cuja tag separa os tipos, se algum separa.
    pub child_index: Option<usize>,
    pub confidence: f32,
}

/// Lê o comprimento de um bloco em `message[at..]`: devolve (bytes do cabeçalho, tamanho do valor).
pub(crate) fn read_length(message: &[u8], at: usize) -> Option<(usize, usize)> {
    let first = *message.get(at)?;
    if first < 0x80 {
        return Some((1, usize::from(first)));
    }
    let count = usize::from(first - 0x80);
    if count == 0 || count > MAX_LONG_LENGTH_BYTES {
        return None;
    }
    let bytes = message.get(at + 1..at + 1 + count)?;
    Some((
        1 + count,
        bytes.iter().fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte)),
    ))
}

/// O conteúdo do bloco único que ocupa a mensagem inteira, ou `None`.
pub(crate) fn outer_value(message: &[u8]) -> Option<&[u8]> {
    let (header, size) = read_length(message, 1)?;
    let start = 1 + header;
    (start + size == message.len()).then(|| &message[start..])
}

/// As tags dos blocos em sequência que preenchem exatamente `value` (tag de um byte). `None` se não fecha.
fn child_tags(value: &[u8]) -> Option<Vec<u8>> {
    let mut tags = Vec::new();
    let mut at = 0;
    while at < value.len() {
        let (header, size) = read_length(value, at + 1)?;
        tags.push(value[at]);
        at += 1 + header + size;
    }
    (at == value.len()).then_some(tags)
}

/// Procura a chave de tipo de um conjunto de mensagens do mesmo sentido.
pub(crate) fn detect(messages: &[&[u8]]) -> Option<Proposal> {
    if messages.len() < MIN_MESSAGES {
        return None;
    }
    let parsed: Vec<Option<Vec<u8>>> = messages
        .iter()
        .map(|message| outer_value(message).and_then(child_tags))
        .collect();
    let blocks = parsed.iter().flatten().count();
    if (blocks as f32) < MIN_BLOCK_SHARE * messages.len() as f32 {
        return None;
    }
    let max_distinct = (messages.len() / 4).max(4);
    // O primeiro bloco interno cuja tag separa os blocos em 2 ou mais valores, cada um recorrente.
    let child_index = (0..MAX_CHILD_INDEX).find(|index| {
        let mut counts: BTreeMap<u8, usize> = BTreeMap::new();
        for tags in parsed.iter().flatten() {
            if let Some(tag) = tags.get(*index) {
                *counts.entry(*tag).or_default() += 1;
            }
        }
        let seen: usize = counts.values().sum();
        let recurring: usize = counts.values().filter(|count| **count >= 2).sum();
        counts.len() >= 2
            && counts.len() <= max_distinct
            && seen as f32 >= MIN_RECURRING * blocks as f32
            && recurring as f32 >= MIN_RECURRING * seen as f32
    });
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    // Mensagens sem chave (vazias ou sem o bloco filho esperado) vão para o ruído em vez de sumirem.
    let mut skipped: Vec<usize> = Vec::new();
    for (position, message) in messages.iter().enumerate() {
        let Some(first) = message.first() else {
            skipped.push(position);
            continue;
        };
        let key = match (parsed[position].as_ref(), child_index) {
            (Some(tags), Some(index)) => match tags.get(index) {
                Some(tag) => format!("{first:02x}/{tag:02x}"),
                None => {
                    skipped.push(position);
                    continue;
                }
            },
            _ => format!("{first:02x}"),
        };
        groups.entry(key).or_default().push(position);
    }
    let (recurring, single): (BTreeMap<_, _>, BTreeMap<_, _>) =
        groups.into_iter().partition(|(_, members)| members.len() >= 2);
    let covered: usize = recurring.values().map(Vec::len).sum();
    if recurring.len() < 2 || recurring.len() > max_distinct || (covered as f32) < MIN_RECURRING * messages.len() as f32
    {
        return None;
    }
    let mut noise: Vec<usize> = single.into_values().flatten().chain(skipped).collect();
    noise.sort_unstable();
    Some(Proposal {
        confidence: covered as f32 / messages.len() as f32,
        groups: recurring,
        noise,
        child_index,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bloco `0x30` de comprimento curto ou longo, com `02 01 01 04 06 public`, o tipo `kind` e `pad` bytes de corpo.
    fn envelope(kind: u8, pad: usize) -> Vec<u8> {
        let mut inner = vec![0x02, 0x01, 0x01, 0x04, 0x06];
        inner.extend_from_slice(b"public");
        inner.push(kind);
        match pad {
            0..=127 => inner.push(pad as u8),
            128..=255 => inner.extend([0x81, pad as u8]),
            _ => inner.extend([0x82, (pad >> 8) as u8, pad as u8]),
        }
        inner.extend(std::iter::repeat_n(0u8, pad));
        let mut message = vec![0x30];
        match inner.len() {
            0..=127 => message.push(inner.len() as u8),
            128..=255 => message.extend([0x81, inner.len() as u8]),
            size => message.extend([0x82, (size >> 8) as u8, size as u8]),
        }
        message.extend(inner);
        message
    }

    fn refs(messages: &[Vec<u8>]) -> Vec<&[u8]> {
        messages.iter().map(Vec::as_slice).collect()
    }

    #[test]
    fn given_blocks_of_different_length_forms_when_detecting_then_the_inner_tag_separates_the_types() {
        let sizes = [3, 40, 90, 120, 130, 200, 255, 300];
        let messages: Vec<Vec<u8>> = (0..24)
            .map(|index| envelope([0xa0, 0xa1, 0xa3][index % 3], sizes[index % sizes.len()]))
            .collect();
        let proposal = detect(&refs(&messages)).expect("key");
        assert_eq!(proposal.child_index, Some(2));
        assert_eq!(
            proposal.groups.keys().cloned().collect::<Vec<_>>(),
            ["30/a0", "30/a1", "30/a3"]
        );
        assert!(proposal.noise.is_empty());
    }

    #[test]
    fn given_a_constant_inner_tag_and_a_second_opcode_when_detecting_then_the_first_byte_separates() {
        let mut messages: Vec<Vec<u8>> = (0..12).map(|index| envelope(0xa0, 5 + index * 20)).collect();
        messages.extend((0..4).map(|index| vec![0x21, 0x00, 0x05, index]));
        let proposal = detect(&refs(&messages)).expect("key");
        assert_eq!(proposal.child_index, None);
        assert_eq!(proposal.groups.keys().cloned().collect::<Vec<_>>(), ["21", "30"]);
    }

    #[test]
    fn given_messages_that_are_not_blocks_when_detecting_then_there_is_no_key() {
        let messages: Vec<Vec<u8>> = (0..12u8).map(|index| vec![index % 3, 0x7f, index, 9, 9, 9]).collect();
        assert_eq!(detect(&refs(&messages)), None);
    }
}
