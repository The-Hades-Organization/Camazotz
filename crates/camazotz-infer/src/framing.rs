//! Tipos do enquadramento e a escolha entre os detectores.
//!
//! Cada detector (prefixo de tamanho, delimitador, tamanho fixo) vive no seu módulo, com a função `detect` que
//! propõe uma decisão e a função `split` que aplica uma decisão a um fluxo de bytes. A escolha aqui só compara a
//! confiança das propostas.

use std::ops::Range;

pub use camazotz_spec::{Endianness, StatusFraming};

use crate::{ascii_length, delimiter, fixed_size, framing_header, length_prefix, status_byte};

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

/// Onde começa o campo de tamanho em dígitos ASCII, contado desde o início da mensagem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthAnchor {
    /// Posição fixa.
    Fixed { offset: usize },
    /// Logo depois da `count`-ésima ocorrência de `byte` (a primeira é `count == 1`); serve quando o cabeçalho
    /// antes do campo tem campos de largura variável separados por esse byte.
    AfterSeparator { byte: u8, count: usize },
    /// No primeiro token de exatamente `digits` dígitos que vem logo depois de `byte` (e não é seguido de outro dígito),
    /// seja qual for o número de separadores antes dele; serve quando campos de largura variável (e até campos a mais)
    /// deslocam o campo de tamanho de uma mensagem para outra.
    DigitToken { byte: u8 },
}

/// Tamanho escrito em dígitos ASCII decimais de largura fixa (por exemplo `00042`).
///
/// A mensagem inteira mede o fim do campo, mais o valor, mais `trailer` bytes constantes depois do corpo (um
/// terminador, por exemplo). Com `trailer == 0` o valor conta tudo o que resta da mensagem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsciiLength {
    pub anchor: LengthAnchor,
    pub digits: u8,
    pub trailer: usize,
}

/// Bloco de cabeçalhos de texto (linha inicial, linhas `Nome: valor` em CRLF, linha vazia) seguido de um corpo.
///
/// Cada mensagem escolhe a forma do corpo: em pedaços, se o cabeçalho `transfer_header` termina em `chunked`; senão do
/// tamanho decimal do cabeçalho `length_header`; sem nenhum dos dois, vazio. Os dois nomes são lidos dos dados.
///
/// Com `interleaved`, o byte indicado abre um quadro binário entre dois blocos: marcador, canal de 1 byte, tamanho do
/// conteúdo em 16 bits (ordem de rede) e o conteúdo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderBlock {
    pub length_header: Option<Vec<u8>>,
    pub transfer_header: Option<Vec<u8>>,
    pub interleaved: Option<u8>,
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
    /// Tamanho do corpo em dígitos ASCII decimais.
    AsciiLength(AsciiLength),
    /// Bloco de cabeçalhos com corpo de tamanho declarado num cabeçalho.
    HeaderBlock(HeaderBlock),
    /// Byte de status, dados de 7 bits e blocos delimitados, sem campo de tamanho.
    StatusByte(StatusFraming),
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
        Framing::AsciiLength(length) => ascii_length::split(data, length),
        Framing::FixedSize { size } => fixed_size::split(data, *size),
        Framing::HeaderBlock(header) => framing_header::split(data, header),
        Framing::StatusByte(status) => status_byte::split(data, status),
        Framing::Datagram | Framing::None => Split::finish(Vec::new(), 0, data.len(), false),
    }
}

/// Detecta o enquadramento de um grupo de fluxos TCP do mesmo sentido (cada fatia é um fluxo independente).
pub fn detect_stream_framing(streams: &[&[u8]]) -> Decision {
    let proposals = [
        length_prefix::detect(streams),
        ascii_length::detect(streams),
        delimiter::detect(streams),
        fixed_size::detect(streams),
        framing_header::detect(streams),
        status_byte::detect(streams),
    ];
    let total: usize = streams.iter().map(|stream| stream.len()).sum();
    let mut accepted: Vec<Decision> = proposals
        .into_iter()
        .flatten()
        .map(|decision| weigh_length_prefix(streams, decision))
        .filter(|decision| decision.confidence >= MIN_CONFIDENCE)
        .collect();
    accepted.sort_by(|a, b| b.confidence.total_cmp(&a.confidence));
    if accepted.is_empty() {
        return Decision::none(vec![format!(
            "no delimiter, length prefix or fixed size explains the {total} bytes with enough evidence"
        )]);
    }
    let mut set_aside = Vec::new();
    // O byte de status explica cada byte alto do fluxo, e só é proposto com regra de tamanho na maioria das mensagens;
    // um prefixo de tamanho ou um delimitador que também "feche" o fluxo cola várias mensagens numa.
    if let Some(index) = accepted
        .iter()
        .position(|decision| matches!(decision.framing, Framing::StatusByte(_)))
    {
        let mut status = accepted.swap_remove(index);
        for other in &accepted {
            status.evidence.push(format!(
                "set aside: {:?} (confidence {:.2}) does not follow the status bytes",
                other.framing, other.confidence
            ));
        }
        return status;
    }
    // Um par início/fim que corta todos os quadros vence uma leitura com fronteiras diferentes e sem marcadores: o
    // prefixo de tamanho de 1 byte lendo texto cai em qualquer lugar e também "fecha" o fluxo.
    let pair = accepted
        .iter()
        .position(|decision| delimiter::cuts_every_frame(streams, &decision.framing));
    if let Some(pair) = pair {
        let pair_framing = accepted[pair].framing.clone();
        let mut index = 0;
        accepted.retain(|decision| {
            let keep = index == pair
                || same_boundaries(streams, &decision.framing, &pair_framing)
                || has_frame_markers(streams, &decision.framing);
            if !keep {
                set_aside.push(format!(
                    "set aside: {:?} (confidence {:.2}) cuts differently from the start/end pair, which marks every frame, and its own frames share no start and end markers",
                    decision.framing, decision.confidence
                ));
            }
            index += 1;
            keep
        });
        let paired = accepted
            .iter()
            .position(|decision| decision.framing == pair_framing)
            .unwrap_or(0);
        let preferred = accepted.remove(paired);
        accepted.insert(0, preferred);
    }
    // Cabeçalhos em texto com corpo de tamanho declarado explicam a estrutura; o delimitador de linha (ou qualquer
    // outro corte) só acerta por acaso as linhas e deixa os corpos soltos.
    if pair.is_none()
        && !matches!(accepted[0].framing, Framing::HeaderBlock(_))
        && let Some(index) = accepted
            .iter()
            .position(|decision| matches!(decision.framing, Framing::HeaderBlock(_)))
    {
        let preferred = accepted.remove(index);
        accepted.insert(0, preferred);
    }
    // Um tamanho em dígitos explica a estrutura; o delimitador que dá as mesmas fronteiras é só consequência dela.
    if matches!(accepted[0].framing, Framing::Delimiter { .. })
        && let Some(index) = accepted.iter().position(|decision| {
            matches!(decision.framing, Framing::AsciiLength(_))
                && same_boundaries(streams, &decision.framing, &accepted[0].framing)
        })
    {
        let preferred = accepted.remove(index);
        accepted.insert(0, preferred);
    }
    let mut best = accepted.remove(0);
    best.evidence.extend(set_aside);
    let mut distinct = false;
    for other in &accepted {
        if same_boundaries(streams, &best.framing, &other.framing) {
            best.evidence.push(format!(
                "equivalent reading with the same boundaries: {:?} (confidence {:.2})",
                other.framing, other.confidence
            ));
        } else {
            // Hipótese plausível com fronteiras diferentes: a nota cai e a evidência registra a alternativa.
            distinct = true;
            best.evidence.push(format!(
                "also plausible, with different boundaries: {:?} (confidence {:.2})",
                other.framing, other.confidence
            ));
        }
    }
    if distinct {
        best.confidence *= 0.85;
    }
    best
}

/// Quantas mensagens por valor distinto da posição regular do cabeçalho uma leitura precisa para valer a nota cheia.
const FULL_HEADER_REPEAT: f32 = 4.0;

/// Prefixo de tamanho que fecha em poucas mensagens, com a posição "regular" do cabeçalho tendo só 2 valores em 5
/// mensagens, é acaso: um fluxo de comandos curtos sem campo de tamanho também fecha em algum deslocamento. A nota cai
/// na proporção em que a regularidade fica abaixo de `FULL_HEADER_REPEAT` mensagens por valor distinto.
///
/// A penalidade vale só para estrutura fraca: quando a leitura fecha todos os fluxos sem sobra nem violação, o ajuste
/// por acaso já foi descontado pela contagem de mensagens e um cabeçalho com poucos valores repetidos (tipo em 2
/// valores, contador rotativo) não é motivo para cortar a nota de uma captura curta.
fn weigh_length_prefix(streams: &[&[u8]], mut decision: Decision) -> Decision {
    let Framing::LengthPrefix(prefix) = decision.framing else {
        return decision;
    };
    let mut starts: Vec<(&[u8], usize)> = Vec::new();
    let mut min_total = usize::MAX;
    let mut closes_every_flow = true;
    for stream in streams {
        let parts = split(&decision.framing, stream);
        closes_every_flow &= parts.remainder.is_empty() && !parts.violated;
        for range in parts.messages {
            min_total = min_total.min(range.len());
            starts.push((*stream, range.start));
        }
    }
    if closes_every_flow {
        return decision;
    }
    let skipped = match prefix.encoding {
        LengthEncoding::Fixed { width, .. } => usize::from(width),
        LengthEncoding::Varint => 4,
    };
    let window = 0..16.min(min_total);
    let Some(regularity) = header_regularity(&starts, window, prefix.offset..prefix.offset + skipped) else {
        return decision;
    };
    let repeat = regularity.seen as f32 / regularity.distinct.max(1) as f32;
    if repeat < FULL_HEADER_REPEAT {
        decision.confidence *= repeat / FULL_HEADER_REPEAT;
        decision.evidence.push(format!(
            "weak evidence: the steadiest header byte repeats only {repeat:.1} time(s) per value, the size field may be chance"
        ));
    }
    decision
}

/// Todas as mensagens do corte começam com o mesmo byte e terminam com o mesmo byte.
fn has_frame_markers(streams: &[&[u8]], framing: &Framing) -> bool {
    let mut ends = (None, None);
    streams.iter().all(|stream| {
        split(framing, stream).messages.iter().all(|range| {
            let (first, last) = (stream[range.start], stream[range.end - 1]);
            let starts_alike = *ends.0.get_or_insert(first) == first;
            let ends_alike = *ends.1.get_or_insert(last) == last;
            starts_alike && ends_alike
        })
    })
}

/// Dois enquadramentos cortam todos os fluxos nos mesmos pontos.
fn same_boundaries(streams: &[&[u8]], a: &Framing, b: &Framing) -> bool {
    streams.iter().all(|stream| {
        let (first, second) = (split(a, stream), split(b, stream));
        first.messages == second.messages
    })
}

/// Nota de confiança pela quantidade de mensagens que a hipótese explica: cresce rápido e satura.
pub(crate) fn confidence_from_count(messages: usize) -> f32 {
    1.0 - 0.5f32.powf(messages as f32 / 3.0)
}

/// Teto absoluto de valores distintos numa posição de cabeçalho para ela valer como estável (o primeiro byte do MQTT,
/// com tipo e flags, é o caso mais variado dos protocolos de referência).
pub(crate) const MAX_STABLE_DISTINCT: usize = 16;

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
    ///
    /// O limite relativo cresce com o fluxo; sem um teto absoluto, um corte errado que gera milhares de pedaços sempre
    /// acharia uma posição "estável" dentro de texto comum.
    pub(crate) fn is_stable(&self) -> bool {
        self.distinct <= (self.seen / 8).clamp(2, MAX_STABLE_DISTINCT)
    }
}
