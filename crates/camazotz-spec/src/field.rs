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

/// Regra que acompanha a classe `size`, `counter`, `echo` ou `timestamp`, para o simulador recalcular o campo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FieldRule {
    Size(SizeRule),
    Counter(CounterRule),
    Echo(EchoRule),
    Timestamp(TimestampRule),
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
    /// Como recalcular o campo; só acompanha as classes `size`, `counter`, `echo` e `timestamp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<FieldRule>,
    /// Largura variável: o campo vai até antes da primeira ocorrência deste byte (que pertence ao campo seguinte).
    /// `offset` e `width` descrevem então a mensagem de referência; `MessageType::resolved` refaz ambos por mensagem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<u8>,
}
