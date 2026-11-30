//! Detector de registros repetidos: um contador seguido de `contador * k` bytes, com `k` constante.
//!
//! O contador fica numa posição `p` de 0 a 15, com 1 ou 2 bytes big endian. A região depois dele vale `contador * k`
//! em 95% das mensagens (e em pelo menos 3), com `k` de 2 a 64 e pelo menos duas contagens distintas.

use std::collections::BTreeMap;

/// Maior posição do contador.
const MAX_COUNT_OFFSET: usize = 15;

/// Menor e maior largura de registro.
const MIN_RECORD: usize = 2;
const MAX_RECORD: usize = 64;

/// Mínimo de mensagens com registros que concordam.
const MIN_MESSAGES: usize = 3;

/// Fração das mensagens que concordam com a largura.
const MIN_SHARE: f32 = 0.95;

/// Coluna com no máximo tantos valores distintos conta como baixa entropia.
const LOW_DISTINCT: usize = 8;

/// Um grupo de colunas vizinhas do registro com o mesmo comportamento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Column {
    pub offset: usize,
    pub width: usize,
    /// O valor (big endian) é o índice do registro mais uma base, em toda mensagem, em toda mensagem.
    pub counter: bool,
}

/// O que o detector achou.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Records {
    pub count_offset: usize,
    pub count_width: usize,
    pub record_width: usize,
    pub columns: Vec<Column>,
    /// Posições (na lista dada) das mensagens que concordam.
    pub members: Vec<usize>,
}

fn read_count(message: &[u8], offset: usize, width: usize) -> Option<usize> {
    let bytes = message.get(offset..offset + width)?;
    Some(bytes.iter().fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte)))
}

pub(crate) fn detect(messages: &[&[u8]]) -> Option<Records> {
    for offset in 0..=MAX_COUNT_OFFSET {
        for width in [1usize, 2] {
            if let Some(found) = try_position(messages, offset, width) {
                return Some(found);
            }
        }
    }
    None
}

// `is_multiple_of` exige Rust 1.90 e o MSRV do workspace é 1.88.
#[allow(clippy::manual_is_multiple_of)]
fn try_position(messages: &[&[u8]], offset: usize, width: usize) -> Option<Records> {
    let mut widths: BTreeMap<usize, usize> = BTreeMap::new();
    let mut counts = BTreeMap::new();
    for message in messages {
        let Some(count) = read_count(message, offset, width) else {
            continue;
        };
        let rest = message.len() - (offset + width);
        if count > 0 && rest % count == 0 {
            let record = rest / count;
            if (MIN_RECORD..=MAX_RECORD).contains(&record) {
                *widths.entry(record).or_default() += 1;
                counts.insert(count, ());
            }
        }
    }
    let (record, hits) = widths.into_iter().max_by_key(|(_, hits)| *hits)?;
    if hits < MIN_MESSAGES || counts.len() < 2 || (hits as f32) < MIN_SHARE * messages.len() as f32 {
        return None;
    }
    let members: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter(|(_, message)| {
            read_count(message, offset, width)
                .is_some_and(|count| count > 0 && message.len() == offset + width + count * record)
        })
        .map(|(index, _)| index)
        .collect();
    let tables: Vec<&[u8]> = members
        .iter()
        .map(|index| &messages[*index][offset + width..])
        .collect();
    Some(Records {
        count_offset: offset,
        count_width: width,
        record_width: record,
        columns: columns_of(&tables, record),
        members,
    })
}

/// Parte o registro em grupos de colunas vizinhas de baixa ou de alta variação e marca os que contam.
fn columns_of(tables: &[&[u8]], record: usize) -> Vec<Column> {
    let low: Vec<bool> = (0..record)
        .map(|column| {
            let mut seen = std::collections::BTreeSet::new();
            for table in tables {
                seen.extend(table.chunks(record).map(|row| row[column]));
            }
            // Coluna que incrementa de linha em linha conta como baixa mesmo com mais de LOW_DISTINCT valores.
            seen.len() <= LOW_DISTINCT
                || (tables.iter().any(|table| table.len() >= 2 * record)
                    && tables.iter().all(|table| {
                        let values: Vec<u8> = table.chunks(record).map(|row| row[column]).collect();
                        values.windows(2).all(|pair| pair[1] == pair[0].wrapping_add(1))
                    }))
        })
        .collect();
    let mut columns: Vec<Column> = Vec::new();
    let mut start = 0;
    while start < record {
        let mut end = start + 1;
        while end < record && low[end] == low[start] {
            end += 1;
        }
        let width = end - start;
        let counter = low[start]
            && width <= 4
            && tables.iter().all(|table| {
                let values: Vec<usize> = table
                    .chunks(record)
                    .map(|row| {
                        row[start..end]
                            .iter()
                            .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte))
                    })
                    .collect();
                values.windows(2).all(|pair| pair[1] == pair[0] + 1)
            })
            && tables.iter().any(|table| table.len() >= 2 * record);
        columns.push(Column {
            offset: start,
            width,
            counter,
        });
        start = end;
    }
    columns
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(count: u8, seed: u8) -> Vec<u8> {
        let mut out = vec![0xa1, 0x12, 0x34, count];
        for index in 0..count {
            out.extend([
                0,
                index,
                seed.wrapping_add(index * 7),
                0x55 ^ index,
                seed ^ 0x3c,
                index.wrapping_mul(31),
            ]);
        }
        out
    }

    #[test]
    fn given_count_then_fixed_rows_when_detecting_then_the_count_and_row_width_are_found() {
        let messages: Vec<Vec<u8>> = [3u8, 5, 2, 7, 4, 6].iter().map(|n| table(*n, *n * 13)).collect();
        let refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
        let found = detect(&refs).expect("registros");
        assert_eq!((found.count_offset, found.count_width, found.record_width), (3, 1, 6));
        assert!(found.columns.iter().any(|column| column.counter && column.offset == 0));
    }

    #[test]
    fn given_a_constant_count_when_detecting_then_nothing_is_found() {
        let messages: Vec<Vec<u8>> = (0..6u8).map(|seed| table(4, seed)).collect();
        let refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
        assert!(detect(&refs).is_none());
    }

    #[test]
    fn given_rows_of_a_width_that_does_not_divide_when_detecting_then_nothing_is_found() {
        let messages: Vec<Vec<u8>> = [3u8, 5, 2, 7]
            .iter()
            .map(|n| {
                let mut message = table(*n, 1);
                message.push(9);
                message
            })
            .collect();
        let refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
        assert!(detect(&refs).is_none());
    }

    #[test]
    fn given_more_than_eight_rows_when_detecting_then_the_incrementing_column_is_still_a_counter() {
        let messages: Vec<Vec<u8>> = [12u8, 15, 10, 13, 11, 14].iter().map(|n| table(*n, *n * 13)).collect();
        let refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
        let found = detect(&refs).expect("registros");
        assert!(found.columns.iter().any(|column| column.counter && column.offset == 0));
    }
}
