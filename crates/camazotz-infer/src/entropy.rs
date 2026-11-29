//! Trechos de entropia alta: indício de conteúdo cifrado ou comprimido.

use std::ops::Range;

/// Tamanho da janela em bytes. Menor que isso a entropia amostral não chega perto do máximo nem em dados aleatórios.
pub const WINDOW_BYTES: usize = 256;
/// Passo entre janelas.
const STEP_BYTES: usize = WINDOW_BYTES / 2;
/// Entropia mínima, em bits por byte, para marcar a janela. Dados aleatórios de 256 bytes ficam perto de 7,2.
pub const THRESHOLD_BITS: f64 = 7.0;

/// Trecho de entropia alta: `range` é relativo ao início do fluxo.
#[derive(Debug, Clone, PartialEq)]
pub struct EntropySpan {
    pub range: Range<usize>,
    pub bits_per_byte: f64,
}

/// Entropia de Shannon dos bytes, em bits por byte (0 a 8).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for byte in bytes {
        counts[usize::from(*byte)] += 1;
    }
    let total = bytes.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let p = *count as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// Marca os trechos de `data` com entropia alta. `units` são as mensagens (em coordenadas de `data`): a janela
/// nunca cruza a fronteira de uma, para o cabeçalho de uma mensagem não esconder o corpo cifrado de outra.
/// Unidade menor que a janela não é avaliada: não há bytes para a medida ter sentido.
pub fn find_high_entropy(data: &[u8], units: &[Range<usize>]) -> Vec<EntropySpan> {
    let mut spans: Vec<Range<usize>> = Vec::new();
    for unit in units {
        let length = unit.len();
        if length < WINDOW_BYTES {
            continue;
        }
        let last = length - WINDOW_BYTES;
        let mut starts: Vec<usize> = (0..=last).step_by(STEP_BYTES).collect();
        if starts.last() != Some(&last) {
            starts.push(last);
        }
        let first_span_of_unit = spans.len();
        for start in starts {
            let window = unit.start + start..unit.start + start + WINDOW_BYTES;
            if shannon_entropy(&data[window.clone()]) < THRESHOLD_BITS {
                continue;
            }
            match spans.get_mut(first_span_of_unit..).and_then(|own| own.last_mut()) {
                Some(previous) if window.start <= previous.end => previous.end = previous.end.max(window.end),
                _ => spans.push(window),
            }
        }
    }
    spans
        .into_iter()
        .map(|range| EntropySpan {
            bits_per_byte: shannon_entropy(&data[range.clone()]),
            range,
        })
        .collect()
}
