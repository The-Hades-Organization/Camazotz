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

/// Classe semântica de um campo. O v0.2.0 acrescenta variantes (CRC, timestamp, identificador de sessão, eco).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum SemanticClass {
    /// Mesmo valor em todas as mensagens do tipo.
    Constant {
        #[serde(with = "hex")]
        value: Vec<u8>,
    },
    /// Tamanho da mensagem ou de uma parte dela.
    Size,
    /// Valor que cresce a cada mensagem.
    Counter,
    /// Conjunto pequeno e fechado de valores observados.
    Enumeration { values: Vec<u64> },
    /// Texto.
    String { encoding: StringEncoding },
    /// Nenhum detector explicou o campo.
    Unknown,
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
}
