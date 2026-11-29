//! Detector de tamanho fixo: registros de mesmo tamanho, sem campo de tamanho nem delimitador.

use crate::framing::{Decision, Framing, Split, confidence_from_count};

/// Maior tamanho de registro testado.
const MAX_SIZE: usize = 256;
/// Mínimo de registros: o tamanho fixo é a hipótese mais fraca, então exige mais repetição que as outras.
const MIN_RECORDS: usize = 8;
/// Máximo de valores distintos na posição estável: dados aleatórios ou texto variam demais num byte qualquer.
const MAX_STABLE_VALUES: usize = 4;
/// Desconto da confiança: o tamanho fixo é a hipótese mais fraca e perde para outra que dê as mesmas fronteiras.
const FIXED_SIZE_FACTOR: f32 = 0.75;

/// Parte o fluxo em registros de `size` bytes; o resto fica fora das mensagens.
pub(crate) fn split(data: &[u8], size: usize) -> Split {
    if size == 0 {
        return Split::finish(Vec::new(), 0, data.len(), true);
    }
    let count = data.len() / size;
    let messages = (0..count).map(|index| index * size..(index + 1) * size).collect();
    Split::finish(messages, count * size, data.len(), false)
}

/// Menor posição do registro cujo valor quase não muda, e quantos valores distintos há nela.
fn stable_position(streams: &[&[u8]], size: usize) -> Option<(usize, usize)> {
    let records: usize = streams.iter().map(|stream| stream.len() / size).sum();
    let mut varies = false;
    let mut stable = None;
    for position in 0..size {
        let mut present = [false; 256];
        for stream in streams {
            for record in stream.chunks_exact(size) {
                present[usize::from(record[position])] = true;
            }
        }
        let distinct = present.iter().filter(|seen| **seen).count();
        if distinct > 1 {
            varies = true;
        }
        if stable.is_none() && distinct <= (records / 8).clamp(2, MAX_STABLE_VALUES) {
            stable = Some((position, distinct));
        }
    }
    // Registros idênticos não mostram onde começa cada um: sem alguma variação não há fronteira a provar.
    if varies { stable } else { None }
}

/// Propõe um tamanho fixo para o grupo de fluxos, ou `None` sem evidência suficiente.
pub(crate) fn detect(streams: &[&[u8]]) -> Option<Decision> {
    let streams: Vec<&[u8]> = streams.iter().copied().filter(|stream| !stream.is_empty()).collect();
    let streams = streams.as_slice();
    for size in 2..=MAX_SIZE {
        // O tamanho tem de fechar todos os fluxos: um resto aceito deixaria passar qualquer tamanho por acaso.
        if streams.iter().any(|stream| stream.len() % size != 0) {
            continue;
        }
        let records: usize = streams.iter().map(|stream| stream.len() / size).sum();
        if records < MIN_RECORDS {
            continue;
        }
        if streams.is_empty() {
            return None;
        }
        let Some((position, distinct)) = stable_position(streams, size) else {
            continue;
        };
        return Some(Decision {
            framing: Framing::FixedSize { size },
            confidence: confidence_from_count(records) * FIXED_SIZE_FACTOR,
            evidence: vec![
                format!("{records} records of {size} bytes tile every flow exactly"),
                format!("record byte {position} takes {distinct} distinct value(s) across the records"),
            ],
        });
    }
    None
}
