//! Segmentador `delta`: fronteiras de campo de uma mensagem a partir da mudança da congruência de bits entre bytes
//! vizinhos, sem alinhamento (NEMESYS: Kleber, Kopp e Kargl, WOOT 2018). O custo é linear no tamanho da mensagem.

/// Mensagens maiores que isto são segmentadas só até aqui; o tipo ganha o aviso `delta segmentation stopped at ...`.
pub(crate) const MAX_DELTA_BYTES: usize = 65_536;

/// Menor mensagem segmentada; abaixo disso ela é um segmento só.
const MIN_MESSAGE_BYTES: usize = 3;
/// Desvio padrão e raio do núcleo gaussiano que suaviza o delta.
const SIGMA: f64 = 0.6;
const RADIUS: usize = 2;
/// Diferenças menores que isto contam como platô ao procurar extremos.
const FLAT: f64 = 1e-9;
/// Corrida mínima de ASCII imprimível que vira um segmento só.
const MIN_PRINTABLE_RUN: usize = 3;
/// Corrida mínima de zeros que fica dentro do segmento em que começa.
const MIN_ZERO_RUN: usize = 2;

/// Congruência de bits de cada par de vizinhos: `1 - popcount(a xor b) / 8`.
pub(crate) fn bit_congruence(message: &[u8]) -> Vec<f64> {
    message
        .windows(2)
        .map(|pair| 1.0 - f64::from((pair[0] ^ pair[1]).count_ones()) / 8.0)
        .collect()
}

/// Diferença entre congruências consecutivas.
pub(crate) fn delta(congruence: &[f64]) -> Vec<f64> {
    congruence.windows(2).map(|pair| pair[1] - pair[0]).collect()
}

/// Suaviza com núcleo gaussiano normalizado; as bordas repetem o primeiro e o último valor.
pub(crate) fn smooth(series: &[f64]) -> Vec<f64> {
    let weights: Vec<f64> = (0..=2 * RADIUS)
        .map(|index| {
            let distance = index as f64 - RADIUS as f64;
            (-(distance * distance) / (2.0 * SIGMA * SIGMA)).exp()
        })
        .collect();
    let total: f64 = weights.iter().sum();
    let last = series.len().saturating_sub(1);
    (0..series.len())
        .map(|center| {
            weights
                .iter()
                .enumerate()
                .map(|(index, weight)| {
                    let at = (center + index).saturating_sub(RADIUS).min(last);
                    weight * series[at]
                })
                .sum::<f64>()
                / total
        })
        .collect()
}

/// Mínimos locais seguidos de máximo local da série suavizada, como pares `(mínimo, máximo)`.
fn rises(series: &[f64]) -> Vec<(usize, usize)> {
    let mut extrema: Vec<(usize, bool)> = Vec::new(); // (índice, é mínimo)
    let mut direction = 0i8;
    let mut turn = 0usize;
    for index in 0..series.len().saturating_sub(1) {
        let step = series[index + 1] - series[index];
        let now = if step > FLAT {
            1
        } else if step < -FLAT {
            -1
        } else {
            continue;
        };
        if direction != 0 && now != direction {
            extrema.push((turn, now == 1));
        }
        direction = now;
        turn = index + 1;
    }
    extrema
        .windows(2)
        .filter(|pair| pair[0].1 && !pair[1].1)
        .map(|pair| (pair[0].0, pair[1].0))
        .collect()
}

/// Fronteiras (deslocamentos de byte onde um segmento começa, de `1` a `n - 1`) de uma mensagem, em ordem.
pub(crate) fn segment(message: &[u8]) -> Vec<usize> {
    let message = &message[..message.len().min(MAX_DELTA_BYTES)];
    let length = message.len();
    if length < MIN_MESSAGE_BYTES {
        return Vec::new();
    }
    let smoothed = smooth(&delta(&bit_congruence(message)));
    let mut bounds = vec![false; length + 1];
    for (low, high) in rises(&smoothed) {
        // A subida mais íngreme entre o mínimo e o máximo: `k` é a amostra em que ela termina.
        let steepest = (low + 1..=high)
            .max_by(|a, b| {
                let rise = |at: usize| smoothed[at] - smoothed[at - 1];
                rise(*a).total_cmp(&rise(*b)).then(b.cmp(a))
            })
            .unwrap_or(high);
        bounds[steepest + 1] = true;
    }
    for run in runs(message, |byte| (0x20..=0x7e).contains(&byte), MIN_PRINTABLE_RUN) {
        for inside in run.start + 1..run.end {
            bounds[inside] = false;
        }
        bounds[run.start] = true;
        bounds[run.end] = true;
    }
    for run in runs(message, |byte| byte == 0, MIN_ZERO_RUN) {
        for inside in run.start + 1..run.end {
            bounds[inside] = false;
        }
    }
    (1..length).filter(|at| bounds[*at]).collect()
}

/// Corridas de pelo menos `minimum` bytes que satisfazem `keep`.
fn runs(message: &[u8], keep: impl Fn(u8) -> bool, minimum: usize) -> Vec<std::ops::Range<usize>> {
    let mut found = Vec::new();
    let mut start = None;
    for (index, byte) in message.iter().enumerate().chain(std::iter::once((message.len(), &1u8))) {
        let inside = index < message.len() && keep(*byte);
        match (start, inside) {
            (None, true) => start = Some(index),
            (Some(begin), false) => {
                if index - begin >= minimum {
                    found.push(begin..index);
                }
                start = None;
            }
            _ => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_two_bytes_when_measuring_congruence_then_it_is_the_share_of_equal_bits() {
        assert_eq!(bit_congruence(&[0x00, 0x00, 0xff, 0x0f]), vec![1.0, 0.0, 0.5]);
    }

    #[test]
    fn given_a_congruence_series_when_taking_the_delta_then_it_is_the_consecutive_difference() {
        assert_eq!(delta(&[1.0, 0.0, 0.5]), vec![-1.0, 0.5]);
    }

    #[test]
    fn given_a_constant_series_when_smoothing_then_it_is_unchanged() {
        assert!(smooth(&[0.25; 6]).iter().all(|value| (value - 0.25).abs() < 1e-12));
    }

    #[test]
    fn given_a_printable_run_when_segmenting_then_it_is_one_segment() {
        let message = b"\x01\x02\x00\x00\x00hello world\x00\x07\x09\x00\x01";
        let bounds = segment(message);
        assert!(bounds.contains(&5), "{bounds:?}");
        assert!(bounds.contains(&16), "{bounds:?}");
        assert!((6..16).all(|inside| !bounds.contains(&inside)), "{bounds:?}");
    }

    #[test]
    fn given_a_two_and_a_four_byte_number_after_a_constant_when_segmenting_then_they_split() {
        // Constante 0x00 e depois números cujos bytes altos e baixos diferem muito entre si.
        let mut hits = 0;
        for seed in 0u32..40 {
            let two = (seed * 2_654_435_761).to_be_bytes();
            let four = (seed.wrapping_mul(40_503) ^ 0xdead_beef).to_be_bytes();
            let message = [
                0xaa,
                two[0] | 0x80,
                two[1] & 0x7f,
                four[0] | 0x80,
                four[1] & 0x7f,
                four[2],
                four[3],
            ];
            let bounds = segment(&message);
            hits += usize::from(bounds.contains(&1) || bounds.contains(&3));
        }
        assert!(hits > 10, "{hits}");
    }

    #[test]
    fn given_a_message_of_one_and_two_bytes_when_segmenting_then_it_is_one_segment() {
        assert!(segment(&[1]).is_empty());
        assert!(segment(&[1, 2]).is_empty());
        assert!(segment(&[]).is_empty());
    }

    #[test]
    fn given_a_message_over_the_cap_when_segmenting_then_it_stops_at_the_cap() {
        let message: Vec<u8> = (0..MAX_DELTA_BYTES + 1).map(|index| (index * 7 % 251) as u8).collect();
        let bounds = segment(&message);
        assert!(bounds.iter().all(|at| *at < MAX_DELTA_BYTES));
        assert_eq!(segment(&message[..MAX_DELTA_BYTES]), bounds);
    }

    #[test]
    fn given_a_constant_message_when_segmenting_then_there_is_no_boundary() {
        assert!(segment(&[0x55; 12]).is_empty());
    }
}
