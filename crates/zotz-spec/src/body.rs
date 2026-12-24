//! Corpo estruturado de uma mensagem: hoje, um corpo JSON descrito por caminho. O corpo ocupa um campo do tipo
//! (`MessageBody::field`) e a especificação diz, para cada caminho JSON, o tipo, a classe e a faixa observados.
//!
//! O caminho JSON é o identificador estável de um campo do corpo (a onda de dados lê e escreve por ele): `$` é a raiz,
//! `.chave` desce em um objeto (`["chave"]` quando a chave não é um identificador simples) e `[]` desce nos itens de
//! uma lista, sem índice, porque as listas variam de tamanho entre mensagens. Exemplo: `$.args.channel`, `$.rows[].v`.

use serde::{Deserialize, Serialize};

use crate::field::Confidence;

/// Tipo JSON do valor num caminho.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonType {
    Null,
    Bool,
    /// Número sem parte fracionária nem expoente.
    Integer,
    /// Número com fração ou expoente (inteiros misturados a eles contam aqui).
    Number,
    String,
    Array,
    Object,
    /// Tipos diferentes em mensagens diferentes.
    Mixed,
}

impl JsonType {
    /// O nome como aparece no arquivo e no relatório.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "bool",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
            Self::Object => "object",
            Self::Mixed => "mixed",
        }
    }
}

/// Formato de um valor de data ou hora dentro do corpo JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonTimestampFormat {
    /// Segundos desde 1970-01-01 UTC, inteiro ou com fração (o número de casas vem da amostra gravada).
    EpochSeconds,
    /// Milissegundos desde 1970-01-01 UTC, inteiro.
    EpochMillis,
    /// Texto `dd/mm/aaaa`.
    DateDmy,
    /// Texto `hh:mm:ss`.
    TimeHms,
    /// Texto ISO 8601 com data e hora (`T` ou espaço), frações e fuso opcionais.
    Iso8601,
}

impl JsonTimestampFormat {
    /// O nome como aparece no relatório.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EpochSeconds => "epoch seconds",
            Self::EpochMillis => "epoch milliseconds",
            Self::DateDmy => "dd/mm/yyyy",
            Self::TimeHms => "hh:mm:ss",
            Self::Iso8601 => "ISO 8601",
        }
    }
}

/// Classe semântica de um caminho do corpo. Os parâmetros da regra vão na própria variante.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum JsonClass {
    /// Mesmo valor em todas as mensagens do tipo.
    Constant { value: serde_json::Value },
    /// Poucos valores, cada um recorrente: os valores observados.
    Enumeration { values: Vec<serde_json::Value> },
    /// Inteiro que cresce a cada mensagem da sessão; `step` é o passo mais comum.
    Counter {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        step: Option<i64>,
    },
    /// Data ou hora no formato dado; o simulador escreve o horário atual.
    Timestamp { format: JsonTimestampFormat },
    /// Data ou hora que, na gravação, mantém uma diferença constante de outro caminho `Timestamp` do mesmo corpo
    /// (por exemplo hora local = hora UTC menos um deslocamento fixo). O simulador escreve o instante do caminho
    /// `offset_from` somado a `seconds`, em vez de gerar "agora" para os dois.
    TimestampOffset {
        format: JsonTimestampFormat,
        offset_from: String,
        /// Este instante menos o de `offset_from`, em segundos inteiros (pode ser negativo).
        seconds: i64,
    },
    /// Muda por sessão e é estável dentro dela, sem regra: o simulador o ignora no casamento.
    Volatile,
    /// Valor copiado do corpo do pedido pareado, no caminho `request_path`.
    Echo { request_path: String },
    /// Inteiro igual ao número de itens da lista no caminho `of`.
    ListLength { of: String },
    /// Nenhum detector explicou o caminho.
    Unknown,
}

/// Faixa de valores numéricos observados.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NumericRange {
    pub min: f64,
    pub max: f64,
}

/// Faixa de tamanhos observados: caracteres de uma string, itens de uma lista ou chaves de um objeto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LengthRange {
    pub min: usize,
    pub max: usize,
}

/// Um caminho do corpo JSON e o que se inferiu dele.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonField {
    /// Caminho JSON, o identificador estável do campo (ver o módulo).
    pub path: String,
    pub json_type: JsonType,
    /// Ausente em parte das mensagens do tipo.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
    /// Faixa de valores, só em caminho numérico.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<NumericRange>,
    /// Faixa de tamanhos, só em string, lista ou objeto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<LengthRange>,
    #[serde(flatten)]
    pub semantics: JsonClass,
    pub confidence: Confidence,
    /// Índices das mensagens da captura que sustentam a classificação.
    pub evidence: Vec<usize>,
}

/// O que o corpo é, além de bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BodySchema {
    /// Objeto ou lista JSON, descrito por caminho.
    Json { fields: Vec<JsonField> },
}

impl BodySchema {
    /// Os campos JSON do corpo.
    pub fn json_fields(&self) -> &[JsonField] {
        match self {
            Self::Json { fields } => fields,
        }
    }

    /// Os campos JSON do corpo, para um ajuste do humano trocar a classe de um caminho.
    pub fn json_fields_mut(&mut self) -> &mut [JsonField] {
        match self {
            Self::Json { fields } => fields,
        }
    }
}

/// O corpo de um tipo de mensagem: o campo que o contém e o esquema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessageBody {
    /// `id` do tipo de mensagem.
    pub message: String,
    /// Posição, na lista de campos do tipo, do campo que contém o corpo.
    pub field: usize,
    #[serde(flatten)]
    pub schema: BodySchema,
}
