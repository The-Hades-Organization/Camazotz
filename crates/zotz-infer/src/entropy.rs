//! Trechos de entropia alta: indício de conteúdo cifrado ou comprimido.

use std::ops::Range;

/// Tamanho da janela em bytes. Menor que isso a entropia amostral não chega perto do máximo nem em dados aleatórios.
pub const WINDOW_BYTES: usize = 256;
/// Passo entre janelas.
const STEP_BYTES: usize = WINDOW_BYTES / 2;
/// Fração mínima da entropia esperada de bytes uniformes do mesmo tamanho para marcar a amostra. Um limiar absoluto
/// não serve: dados aleatórios de 128 bytes ficam em 6,5 bits por byte, e texto cifrado por XOR com chave simples
/// nunca passa de 7 (o bit alto fica sempre limpo), enquanto texto claro de qualquer tamanho fica abaixo de 0,65.
pub const RELATIVE_THRESHOLD: f64 = 0.7;
/// Mensagens menores que a janela são avaliadas em conjunto; abaixo disto o conjunto é pequeno demais para a medida
/// distinguir cifra de texto.
pub const POOLED_MIN_BYTES: usize = 512;
/// Acima disto a entropia esperada já não muda de forma perceptível, e o cálculo exato fica barato e limitado.
const EXPECTED_MAX_SAMPLE: usize = 1 << 16;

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

/// Entropia média, em bits por byte, de `size` bytes uniformes e independentes: é o máximo que uma amostra desse
/// tamanho atinge, e fica bem abaixo de 8 quando a amostra é curta.
pub fn expected_uniform_entropy(size: usize) -> f64 {
    let size = size.min(EXPECTED_MAX_SAMPLE);
    if size == 0 {
        return 0.0;
    }
    let symbols = 256.0_f64;
    let trials = size as f64;
    let p = 1.0 / symbols;
    // Cada um dos 256 valores aparece k vezes com probabilidade binomial; a entropia é a soma das contribuições.
    let mut pmf = (1.0 - p).powf(trials);
    let mean = trials * p;
    let stop = mean + 12.0 * mean.sqrt() + 24.0;
    let mut total = 0.0;
    let mut k = 0usize;
    while k < size && (k as f64) < stop {
        if k > 0 {
            let q = k as f64 / trials;
            total += pmf * -q * q.log2();
        }
        pmf *= (trials - k as f64) / (k as f64 + 1.0) * p / (1.0 - p);
        k += 1;
    }
    symbols * total
}

/// Fração mínima de bytes no alfabeto base64 (que contém o hexadecimal) para a amostra valer como texto codificado.
/// Um campo codificado dentro de uma mensagem JSON traz as aspas e as chaves do entorno, então o piso é folgado. Cifra
/// de fluxo sobre texto fica longe: o XOR de dois caracteres ASCII cai em controle ou pontuação, e só cerca de metade
/// dos bytes (45% no XOR autokey do corpus) cai no alfabeto.
const MIN_ENCODED_TEXT_SHARE: f64 = 0.75;

/// Byte do alfabeto base64 (padrão e URL-safe), do preenchimento `=` ou da quebra de linha que o MIME põe no texto.
fn is_base64_alphabet(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_' | b'=' | b'\r' | b'\n')
}

/// A amostra é texto base64 ou hexadecimal: entropia alta de um alfabeto imprimível, não de cifra.
fn is_encoded_text(sample: &[u8]) -> bool {
    let inside = sample.iter().filter(|byte| is_base64_alphabet(**byte)).count();
    inside as f64 >= MIN_ENCODED_TEXT_SHARE * sample.len() as f64
}

/// A amostra se parece com bytes uniformes: entropia a pelo menos `RELATIVE_THRESHOLD` do esperado para o tamanho, e
/// fora do alfabeto base64 (um campo codificado atinge ~6 bits por byte, acima do limiar, sem ser cifra).
fn looks_random(sample: &[u8]) -> bool {
    shannon_entropy(sample) >= RELATIVE_THRESHOLD * expected_uniform_entropy(sample.len()) && !is_encoded_text(sample)
}

/// Marca os trechos de `data` com entropia alta. `units` são as mensagens (em coordenadas de `data`): a janela
/// nunca cruza a fronteira de uma, para o cabeçalho de uma mensagem não esconder o corpo cifrado de outra.
/// Unidades menores que a janela não têm bytes para a medida ter sentido sozinhas: avaliam-se em conjunto (veja
/// `flag_pooled_units`) e, se o conjunto for pequeno demais, não são avaliadas.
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
            if !looks_random(&data[window.clone()]) {
                continue;
            }
            match spans.get_mut(first_span_of_unit..).and_then(|own| own.last_mut()) {
                Some(previous) if window.start <= previous.end => previous.end = previous.end.max(window.end),
                _ => spans.push(window),
            }
        }
    }
    let mut found: Vec<EntropySpan> = spans
        .into_iter()
        .map(|range| EntropySpan {
            bits_per_byte: shannon_entropy(&data[range.clone()]),
            range,
        })
        .collect();
    found.extend(flag_pooled_units(data, units));
    found.sort_by_key(|span| span.range.start);
    found
}

/// Mensagens curtas cifradas: cada uma sozinha é pequena demais, mas juntas formam uma amostra. Se o conjunto das
/// unidades menores que a janela parece uniforme para o tamanho dele, cada uma é marcada com a entropia do conjunto.
fn flag_pooled_units(data: &[u8], units: &[Range<usize>]) -> Vec<EntropySpan> {
    let short: Vec<&Range<usize>> = units
        .iter()
        .filter(|unit| !unit.is_empty() && unit.len() < WINDOW_BYTES)
        .collect();
    let pooled: Vec<u8> = short
        .iter()
        .flat_map(|unit| data[(*unit).clone()].iter().copied())
        .collect();
    if pooled.len() < POOLED_MIN_BYTES || !looks_random(&pooled) {
        return Vec::new();
    }
    let bits_per_byte = shannon_entropy(&pooled);
    short
        .into_iter()
        .map(|unit| EntropySpan {
            range: unit.clone(),
            bits_per_byte,
        })
        .collect()
}
