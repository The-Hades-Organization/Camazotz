//! Tipos do enquadramento e a escolha entre os detectores.
//!
//! Cada detector (prefixo de tamanho, delimitador, tamanho fixo) vive no seu módulo, com a função `detect` que
//! propõe uma decisão e a função `split` que aplica uma decisão a um fluxo de bytes. A escolha aqui só compara a
//! confiança das propostas.

use std::ops::Range;

pub use camazotz_spec::Endianness;

use crate::{delimiter, fixed_size, length_prefix};

/// Teto de tamanho de mensagem aceito ao testar um enquadramento; um campo de tamanho acima disso é descartado.
pub const MAX_MESSAGE_BYTES: usize = 1 << 20;

/// Fração máxima dos bytes que pode sobrar no fim dos fluxos sem fechar uma mensagem. Um enquadramento errado costuma
/// engolir o resto do fluxo numa "mensagem incompleta"; uma captura cortada deixa só um pedaço no fim.
pub(crate) const MAX_REMAINDER_SHARE: f32 = 0.1;

/// Confiança mínima para uma proposta virar decisão.
pub const MIN_CONFIDENCE: f32 = 0.6;

/// Como o campo de tamanho é codificado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthEncoding {
    /// Inteiro sem sinal de largura fixa (1, 2 ou 4 bytes).
    Fixed { width: u8, endianness: Endianness },
    /// Inteiro de 7 bits por byte, o bit alto indica continuação, grupo menos significativo primeiro.
    Varint,
}

/// O que o valor do campo de tamanho conta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthCounts {
    /// Os bytes depois do campo de tamanho.
    BytesAfterField,
    /// A mensagem inteira, cabeçalho incluído.
    WholeMessage,
}

/// Prefixo de tamanho: `offset` é a posição do campo desde o início da mensagem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LengthPrefix {
    pub offset: usize,
    pub encoding: LengthEncoding,
    pub counts: LengthCounts,
}

/// O enquadramento decidido para um grupo de fluxos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Framing {
    /// Cada datagrama é uma mensagem (fronteira natural do UDP).
    Datagram,
    /// Mensagens terminam em `delimiter`, que faz parte da mensagem.
    Delimiter {
        delimiter: Vec<u8>,
    },
    LengthPrefix(LengthPrefix),
    /// Mensagens de `size` bytes.
    FixedSize {
        size: usize,
    },
    /// Nenhum enquadramento com evidência suficiente.
    None,
}

/// Uma decisão com a nota de confiança (0 a 1) e as evidências que a sustentam.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub framing: Framing,
    pub confidence: f32,
    pub evidence: Vec<String>,
}

impl Decision {
    pub(crate) fn none(evidence: Vec<String>) -> Self {
        Self {
            framing: Framing::None,
            confidence: 0.0,
            evidence,
        }
    }
}

/// Resultado de aplicar um enquadramento a um fluxo de bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Split {
    /// Mensagens completas, em ordem e sem lacunas, a partir do início do fluxo.
    pub messages: Vec<Range<usize>>,
    /// Bytes no fim que não fecham uma mensagem (captura cortada ou enquadramento errado).
    pub remainder: Range<usize>,
    /// O enquadramento deixou de valer no meio do fluxo (campo de tamanho impossível).
    pub violated: bool,
}

impl Split {
    pub(crate) fn finish(messages: Vec<Range<usize>>, end: usize, total: usize, violated: bool) -> Self {
        Self {
            messages,
            remainder: end..total,
            violated,
        }
    }
}

/// Aplica um enquadramento a um fluxo de bytes contíguo.
pub fn split(framing: &Framing, data: &[u8]) -> Split {
    match framing {
        Framing::Delimiter { delimiter } => delimiter::split(data, delimiter),
        Framing::LengthPrefix(prefix) => length_prefix::split(data, prefix),
        Framing::FixedSize { size } => fixed_size::split(data, *size),
        Framing::Datagram | Framing::None => Split::finish(Vec::new(), 0, data.len(), false),
    }
}

/// Detecta o enquadramento de um grupo de fluxos TCP do mesmo sentido (cada fatia é um fluxo independente).
pub fn detect_stream_framing(streams: &[&[u8]]) -> Decision {
    let proposals = [
        length_prefix::detect(streams),
        delimiter::detect(streams),
        fixed_size::detect(streams),
    ];
    let total: usize = streams.iter().map(|stream| stream.len()).sum();
    let mut accepted: Vec<Decision> = proposals
        .into_iter()
        .flatten()
        .filter(|decision| decision.confidence >= MIN_CONFIDENCE)
        .collect();
    accepted.sort_by(|a, b| b.confidence.total_cmp(&a.confidence));
    let Some(mut best) = accepted.first().cloned() else {
        return Decision::none(vec![format!(
            "no delimiter, length prefix or fixed size explains the {total} bytes with enough evidence"
        )]);
    };
    if let Some(second) = accepted.get(1) {
        // Duas hipóteses plausíveis: a nota cai e a evidência registra a alternativa.
        best.confidence *= 0.85;
        best.evidence.push(format!(
            "also plausible: {:?} (confidence {:.2})",
            second.framing, second.confidence
        ));
    }
    best
}

/// Nota de confiança pela quantidade de mensagens que a hipótese explica: cresce rápido e satura.
pub(crate) fn confidence_from_count(messages: usize) -> f32 {
    1.0 - 0.5f32.powf(messages as f32 / 3.0)
}

/// Mínimo de mensagens para aceitar um enquadramento: abaixo disso o encaixe pode ser acaso.
pub(crate) const MIN_MESSAGES: usize = 4;

/// Regularidade do cabeçalho: a posição (fora de `skip`) cujo byte menos varia entre as mensagens.
///
/// Dados sem estrutura quase nunca têm uma posição assim, então é o que separa um enquadramento real de um encaixe
/// por acaso. Devolve a posição e quantos valores distintos ela assume nas `seen` mensagens que a alcançam.
pub(crate) fn header_regularity(
    starts: &[(&[u8], usize)],
    positions: Range<usize>,
    skip: Range<usize>,
) -> Option<Regularity> {
    let mut best: Option<Regularity> = None;
    for position in positions {
        if skip.contains(&position) {
            continue;
        }
        let mut seen_values = [false; 256];
        let mut seen = 0usize;
        for (data, start) in starts {
            if let Some(byte) = data.get(start + position) {
                seen_values[usize::from(*byte)] = true;
                seen += 1;
            }
        }
        let distinct = seen_values.iter().filter(|present| **present).count();
        if seen >= MIN_MESSAGES && best.is_none_or(|current| distinct < current.distinct) {
            best = Some(Regularity {
                position,
                distinct,
                seen,
            });
        }
    }
    best
}

/// Byte de texto legível: ASCII imprimível, tabulação e quebras de linha.
pub(crate) fn is_printable(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7E | b'\t' | b'\r' | b'\n')
}

/// Uma posição do cabeçalho e quão estável ela é.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Regularity {
    pub position: usize,
    pub distinct: usize,
    pub seen: usize,
}

impl Regularity {
    /// Poucos valores distintos para o número de mensagens: um oitavo delas, no máximo (e nunca menos que dois).
    pub(crate) fn is_stable(&self) -> bool {
        self.distinct <= (self.seen / 8).max(2)
    }
}
