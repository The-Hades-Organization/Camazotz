//! Alinhamento das mensagens de um tipo contra uma mensagem de referência (Needleman-Wunsch).
//!
//! Pontuação: acerto +2, troca -1, lacuna -2 (linear). Acerto vale mais que a perda de uma lacuna, então o
//! alinhamento prefere ancorar em bytes iguais (separadores, tags) a deslizar por trocas. A referência é a mensagem
//! mais longa do tipo: assim as outras só têm lacunas, e uma lacuna numa coluna é sinal de região de tamanho variável.
//! Bytes de uma mensagem que não encontram coluna na referência (inserções) são descartados das estatísticas.

use std::ops::Range;

pub(crate) const MATCH: i32 = 2;
pub(crate) const MISMATCH: i32 = -1;
pub(crate) const GAP: i32 = -2;

/// Teto de bytes alinhados por mensagem: a tabela do alinhamento cresce com o produto dos tamanhos.
pub(crate) const MAX_ALIGN_BYTES: usize = 256;

/// Teto de mensagens alinhadas por tipo.
pub(crate) const MAX_ALIGN_MESSAGES: usize = 512;

/// As mensagens de um tipo postas em colunas, uma por posição da referência.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Alignment {
    /// `columns[message][column]`: o byte da mensagem na coluna, ou `None` se ela tem lacuna ali.
    pub columns: Vec<Vec<Option<u8>>>,
    /// `consumed[message][column]`: quantos bytes da mensagem vêm antes da coluna (o início do campo naquela
    /// mensagem). Tem uma entrada a mais que as colunas: o tamanho analisado da mensagem.
    pub consumed: Vec<Vec<usize>>,
    /// Colunas depois das quais alguma mensagem tem bytes sem par na referência.
    pub insertions: Vec<usize>,
}

impl Alignment {
    pub fn width(&self) -> usize {
        self.columns.first().map_or(0, Vec::len)
    }
}

/// Alinhamento trivial de mensagens do mesmo tamanho: a coluna é a posição.
pub(crate) fn identity(messages: &[&[u8]]) -> Alignment {
    let length = messages.first().map_or(0, |message| message.len());
    Alignment {
        columns: messages
            .iter()
            .map(|message| message.iter().copied().map(Some).collect())
            .collect(),
        consumed: messages.iter().map(|_| (0..=length).collect()).collect(),
        insertions: Vec::new(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Diagonal,
    /// Coluna da referência sem byte na mensagem.
    GapInMessage,
    /// Byte da mensagem sem coluna.
    GapInReference,
}

/// Alinha `message` com `reference` e devolve a lista de passos, do início ao fim.
fn align_pair(reference: &[u8], message: &[u8]) -> Vec<Step> {
    let (rows, cols) = (reference.len() + 1, message.len() + 1);
    let mut score = vec![0i32; rows * cols];
    let mut trace = vec![Step::Diagonal; rows * cols];
    for row in 1..rows {
        score[row * cols] = GAP * row as i32;
        trace[row * cols] = Step::GapInMessage;
    }
    for col in 1..cols {
        score[col] = GAP * col as i32;
        trace[col] = Step::GapInReference;
    }
    for row in 1..rows {
        for col in 1..cols {
            let pair = if reference[row - 1] == message[col - 1] {
                MATCH
            } else {
                MISMATCH
            };
            let diagonal = score[(row - 1) * cols + col - 1] + pair;
            let up = score[(row - 1) * cols + col] + GAP;
            let left = score[row * cols + col - 1] + GAP;
            // Empate: a diagonal vence, depois a lacuna na mensagem (mantém as colunas da referência).
            let (best, step) = if diagonal >= up && diagonal >= left {
                (diagonal, Step::Diagonal)
            } else if up >= left {
                (up, Step::GapInMessage)
            } else {
                (left, Step::GapInReference)
            };
            score[row * cols + col] = best;
            trace[row * cols + col] = step;
        }
    }
    let (mut row, mut col) = (reference.len(), message.len());
    let mut steps = Vec::new();
    while row > 0 || col > 0 {
        let step = trace[row * cols + col];
        steps.push(step);
        match step {
            Step::Diagonal => {
                row -= 1;
                col -= 1;
            }
            Step::GapInMessage => row -= 1,
            Step::GapInReference => col -= 1,
        }
    }
    steps.reverse();
    steps
}

/// Alinha todas as mensagens contra a mais longa. Cada mensagem é cortada em `MAX_ALIGN_BYTES`.
pub(crate) fn align(messages: &[&[u8]]) -> Alignment {
    let messages: Vec<&[u8]> = messages.iter().map(|m| &m[..m.len().min(MAX_ALIGN_BYTES)]).collect();
    let reference = messages
        .iter()
        .copied()
        .max_by_key(|message| message.len())
        .unwrap_or(&[]);
    let width = reference.len();
    let mut result = Alignment {
        columns: Vec::with_capacity(messages.len()),
        consumed: Vec::with_capacity(messages.len()),
        insertions: Vec::new(),
    };
    for message in &messages {
        let mut columns: Vec<Option<u8>> = Vec::with_capacity(width);
        let mut consumed = Vec::with_capacity(width + 1);
        let mut position = 0usize;
        for step in align_pair(reference, message) {
            match step {
                Step::Diagonal => {
                    consumed.push(position);
                    columns.push(Some(message[position]));
                    position += 1;
                }
                Step::GapInMessage => {
                    consumed.push(position);
                    columns.push(None);
                }
                Step::GapInReference => {
                    // Byte sem coluna: marca a coluna seguinte como região instável.
                    result.insertions.push(columns.len().min(width.saturating_sub(1)));
                    position += 1;
                }
            }
        }
        consumed.push(position);
        result.columns.push(columns);
        result.consumed.push(consumed);
    }
    result.insertions.sort_unstable();
    result.insertions.dedup();
    result
}

/// Alinha só o que vem depois de um prefixo de `prefix` bytes (campos já conhecidos por outras etapas, que ficam na
/// posição fixa). Mensagens mais curtas que o prefixo derrubam o prefixo: o alinhamento é o de `align`.
pub(crate) fn align_after_prefix(messages: &[&[u8]], prefix: usize) -> Alignment {
    let prefix = prefix.min(MAX_ALIGN_BYTES);
    if prefix == 0 || messages.iter().any(|message| message.len() < prefix) {
        return align(messages);
    }
    let tails: Vec<&[u8]> = messages.iter().map(|message| &message[prefix..]).collect();
    let tail = align(&tails);
    let mut result = Alignment {
        columns: Vec::with_capacity(messages.len()),
        consumed: Vec::with_capacity(messages.len()),
        insertions: tail.insertions.iter().map(|column| column + prefix).collect(),
    };
    for (index, message) in messages.iter().enumerate() {
        let mut columns: Vec<Option<u8>> = message[..prefix].iter().copied().map(Some).collect();
        columns.extend_from_slice(&tail.columns[index]);
        let mut consumed: Vec<usize> = (0..prefix).collect();
        consumed.extend(tail.consumed[index].iter().map(|position| position + prefix));
        result.columns.push(columns);
        result.consumed.push(consumed);
    }
    result
}

/// Faixas de colunas com lacuna ou inserção, juntando as que ficam a menos de `merge_gap` colunas limpas uma da
/// outra: o alinhamento espalha lacunas dentro de um campo de tamanho variável, que é um campo só.
pub(crate) fn unstable_regions(alignment: &Alignment, merge_gap: usize) -> Vec<Range<usize>> {
    let width = alignment.width();
    let mut unstable = vec![false; width];
    for column in 0..width {
        unstable[column] = alignment.columns.iter().any(|message| message[column].is_none());
    }
    for column in &alignment.insertions {
        unstable[*column] = true;
    }
    let mut regions: Vec<Range<usize>> = Vec::new();
    for (column, flag) in unstable.iter().enumerate() {
        if !flag {
            continue;
        }
        match regions.last_mut() {
            Some(last) if column - last.end < merge_gap => last.end = column + 1,
            _ => regions.push(column..column + 1),
        }
    }
    regions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_equal_messages_when_aligning_then_there_are_no_gaps() {
        let alignment = align(&[b"abcd", b"abcd"]);
        assert!(alignment.columns.iter().flatten().all(Option::is_some));
        assert!(unstable_regions(&alignment, 3).is_empty());
    }

    #[test]
    fn given_a_shorter_message_when_aligning_then_the_reference_is_the_longest_and_gaps_mark_the_middle() {
        let alignment = align(&[b"AA.xxxx.BB", b"AA.x.BB"]);
        assert_eq!(alignment.width(), 10);
        let regions = unstable_regions(&alignment, 3);
        assert_eq!(regions.len(), 1);
        assert!(regions[0].start >= 3 && regions[0].end <= 8, "{regions:?}");
        // Os dois bytes finais continuam alinhados na mesma coluna.
        assert_eq!(alignment.columns[1][8], Some(b'B'));
        assert_eq!(alignment.consumed[1][alignment.width()], 7);
    }
}
