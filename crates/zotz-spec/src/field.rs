use serde::{Deserialize, Serialize};

use crate::hex;

/// Ordem dos bytes de um campo numérico.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Endianness {
    Big,
    Little,
}

/// Codificação de um campo de texto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    Ascii,
    Utf8,
}

/// Classe semântica de um campo. O v0.2.0 acrescenta variantes (CRC, identificador de sessão); eco, timestamp e
/// volátil já existem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum SemanticClass {
    /// Mesmo valor em todas as mensagens do tipo.
    Constant {
        #[serde(with = "hex")]
        value: Vec<u8>,
    },
    /// Token delimitado que aparece em poucas formas no tipo (a vazia entre elas): os valores observados.
    Variants {
        #[serde(with = "hex::list")]
        values: Vec<Vec<u8>>,
    },
    /// Tamanho da mensagem ou de uma parte dela.
    Size,
    /// Valor que cresce a cada mensagem.
    Counter,
    /// Conjunto pequeno e fechado de valores observados.
    Enumeration { values: Vec<u64> },
    /// Texto.
    String { encoding: StringEncoding },
    /// Valor copiado de um campo do pedido pareado; a regra diz de qual.
    Echo,
    /// Data ou hora em texto; a regra diz o formato.
    Timestamp,
    /// Texto que muda por sessão e não tem regra: o simulador o ignora no casamento.
    Volatile,
    /// Soma de verificação ou CRC de uma faixa da mensagem; a regra diz o algoritmo, a faixa e a posição.
    Checksum,
    /// Identificador de sessão: constante dentro da sessão, diferente entre sessões; a regra diz quem o atribui.
    SessionId,
    /// Nenhum detector explicou o campo.
    Unknown,
}

/// Trecho da mensagem que um campo de tamanho mede.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SizeSpan {
    /// A mensagem inteira.
    WholeMessage,
    /// Do fim do campo ao fim da mensagem.
    AfterField,
    /// O campo seguinte.
    NextField,
}

/// Regra de um campo de tamanho: `valor * scale + delta` é o comprimento, em bytes, de `span`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SizeRule {
    pub span: SizeSpan,
    pub scale: u64,
    pub delta: i64,
}

/// Regra de um contador, por sessão e sentido.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterRule {
    /// Passo mais comum entre uma mensagem e a seguinte; ausente quando o passo varia (o contador também é
    /// incrementado por mensagens de outros tipos).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u64>,
    /// Valor em que o contador volta a zero, quando a captura mostrou a volta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap: Option<u64>,
    /// A sequência passa por mensagens de tipos diferentes (a da família, não só a do tipo).
    pub shared_across_types: bool,
}

/// Regra de um campo de eco: a resposta repete o campo `request_field` do pedido pareado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoRule {
    /// Posição do campo na lista de campos do tipo de pedido (o `responds_to` do tipo da resposta).
    pub request_field: usize,
}

/// Formato de um timestamp em texto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampFormat {
    /// `dd/mm/aaaa`.
    DateDmy,
    /// `hh:mm:ss`.
    TimeHms,
    /// ISO 8601 com data e hora, como `2025-03-01T12:30:45`, com frações e fuso opcionais.
    Iso8601,
}

/// Regra de um campo de timestamp: o formato do texto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampRule {
    pub format: TimestampFormat,
}

/// Parâmetros de um CRC no modelo de Rocksoft (largura, polinômio normal, valor inicial, reflexão de entrada e de
/// saída, xor final). Os algoritmos comuns são nomeados só por esses parâmetros.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrcParams {
    /// Largura em bits: 16 ou 32.
    pub width: u8,
    pub poly: u32,
    pub init: u32,
    pub reflect_in: bool,
    pub reflect_out: bool,
    pub xor_out: u32,
}

/// Algoritmo de um checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChecksumAlgorithm {
    /// Soma dos bytes módulo 2^`bits` (8 ou 16).
    Sum { bits: u8 },
    /// Complemento de dois da soma dos bytes módulo 2^`bits` (8 ou 16): a soma da faixa mais o campo dá zero.
    TwosComplementSum { bits: u8 },
    /// XOR de todos os bytes (1 byte).
    Xor,
    /// CRC de 16 ou 32 bits.
    Crc(CrcParams),
}

impl ChecksumAlgorithm {
    /// Largura do valor, em bytes.
    pub fn width(&self) -> usize {
        match *self {
            Self::Sum { bits } | Self::TwosComplementSum { bits } => usize::from(bits / 8),
            Self::Xor => 1,
            Self::Crc(params) => usize::from(params.width / 8),
        }
    }
}

/// Onde o campo de checksum fica na mensagem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumPosition {
    /// Nos últimos bytes da mensagem, qualquer que seja o tamanho dela.
    End,
    /// No `offset` do campo.
    Fixed,
}

/// Regra de um campo de checksum: o valor é o `algorithm` aplicado aos bytes de `start` até o início do campo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecksumRule {
    pub algorithm: ChecksumAlgorithm,
    /// Primeiro byte coberto, contado do início da mensagem (0 quando a faixa começa na mensagem; maior quando um
    /// cabeçalho fica de fora).
    pub start: usize,
    pub position: ChecksumPosition,
    /// Ordem dos bytes do valor no fio.
    pub endianness: Endianness,
}

/// Quem atribui o identificador de sessão.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionOrigin {
    /// O cliente escolhe o valor; o dispositivo o repete.
    Client,
    /// O dispositivo atribui o valor na primeira resposta; o cliente o repete depois.
    Device,
}

/// Regra de um campo de identificador de sessão.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIdRule {
    pub origin: SessionOrigin,
}

/// Regra que acompanha a classe `size`, `counter`, `echo`, `timestamp`, `checksum` ou `session_id`, para o simulador
/// recalcular o campo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FieldRule {
    Size(SizeRule),
    Counter(CounterRule),
    Echo(EchoRule),
    Timestamp(TimestampRule),
    Checksum(ChecksumRule),
    SessionId(SessionIdRule),
}

/// Confiança de uma inferência, entre 0 e 1 inclusive.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct Confidence(f64);

impl Confidence {
    /// Rejeita valores fora de `0.0..=1.0` e NaN.
    pub fn new(value: f64) -> Result<Self, String> {
        if (0.0..=1.0).contains(&value) {
            Ok(Self(value))
        } else {
            Err(format!("confidence must be between 0 and 1, got {value}"))
        }
    }

    pub fn get(self) -> f64 {
        self.0
    }
}

impl TryFrom<f64> for Confidence {
    type Error = String;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Confidence> for f64 {
    fn from(confidence: Confidence) -> Self {
        confidence.0
    }
}

/// Um campo de um tipo de mensagem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    /// Posição do primeiro byte, contada a partir do início da mensagem.
    pub offset: usize,
    /// Largura em bytes.
    pub width: usize,
    pub endianness: Endianness,
    #[serde(flatten)]
    pub semantics: SemanticClass,
    pub confidence: Confidence,
    /// Índices das mensagens da captura que sustentam a classificação.
    pub evidence: Vec<usize>,
    /// Como recalcular o campo; só acompanha as classes `size`, `counter`, `echo`, `timestamp`, `checksum` e `session_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<FieldRule>,
    /// Largura variável: o campo vai até antes da primeira ocorrência deste byte (que pertence ao campo seguinte).
    /// `offset` e `width` descrevem então a mensagem de referência; `MessageType::resolved` refaz ambos por mensagem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<u8>,
    /// Largura variável: o índice, na lista de campos do mesmo tipo, do campo anterior cujo valor (inteiro sem sinal,
    /// na ordem de bytes dele) é a largura deste em bytes. Zero vale (o texto vazio).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width_from: Option<usize>,
}

/// Maior largura, em bytes, de um campo que dá a largura de outro.
pub const MAX_WIDTH_SOURCE_BYTES: usize = 8;

impl Field {
    /// A largura muda de mensagem para mensagem (`delimiter` ou `width_from`).
    pub fn is_variable(&self) -> bool {
        self.delimiter.is_some() || self.width_from.is_some()
    }

    /// O valor do campo lido como inteiro sem sinal; `None` quando está vazio ou passa de
    /// [`MAX_WIDTH_SOURCE_BYTES`].
    pub fn unsigned(&self, bytes: &[u8]) -> Option<u64> {
        if bytes.is_empty() || bytes.len() > MAX_WIDTH_SOURCE_BYTES {
            return None;
        }
        let push = |value: u64, byte: &u8| (value << 8) | u64::from(*byte);
        Some(match self.endianness {
            Endianness::Big => bytes.iter().fold(0, push),
            Endianness::Little => bytes.iter().rev().fold(0, push),
        })
    }
}
