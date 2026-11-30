//! Dados com estado: quais tipos de mensagem leem e quais escrevem, e a ligação entre cada campo escrito e o campo da
//! leitura que o reflete. É o que o simulador de nível N3 usa para guardar o que foi escrito e devolver nas leituras
//! seguintes.

use serde::{Deserialize, Serialize};

use crate::field::Confidence;

/// Onde um valor mora numa mensagem: um caminho do corpo JSON ou um campo binário/texto do tipo.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum DataTarget {
    /// Caminho JSON dentro do corpo do tipo (`MessageBody`).
    Json { path: String },
    /// Caminho de um nó de uma estrutura TLV do tipo (`Structure`).
    Tlv { path: String },
    /// Posição do campo na lista de campos do tipo.
    Field { index: usize },
}

/// Um valor endereçado: o tipo de mensagem e onde, dentro dele.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DataRef {
    /// `id` do tipo de mensagem.
    pub message: String,
    #[serde(flatten)]
    pub target: DataTarget,
}

/// O que um tipo de mensagem faz com os dados do dispositivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    /// Pedido que muda o que uma leitura posterior devolve.
    Write,
    /// Pedido de leitura, ou resposta que traz valores guardados.
    Read,
}

/// Classificação de um tipo de mensagem como leitura ou escrita.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataAccess {
    /// `id` do tipo de mensagem.
    pub message: String,
    pub kind: AccessKind,
    pub confidence: Confidence,
    /// Índices das mensagens da captura que sustentam a classificação.
    pub evidence: Vec<usize>,
}

/// Ligação entre um campo escrito e o campo da leitura que o reflete: o valor do campo `write`, depois de aceito,
/// aparece em `read` nas leituras seguintes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataLink {
    pub write: DataRef,
    pub read: DataRef,
    pub confidence: Confidence,
    /// Índices das mensagens da captura (a escrita e a leitura que a reflete) que sustentam a ligação.
    pub evidence: Vec<usize>,
}

/// A seção `data` da especificação.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DataModel {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access: Vec<DataAccess>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<DataLink>,
}

impl DataModel {
    /// Sem ligação nenhuma, o simulador não guarda nada.
    pub fn is_empty(&self) -> bool {
        self.links.is_empty()
    }

    /// As ligações cuja escrita é o tipo `message`.
    pub fn writes_of<'a>(&'a self, message: &'a str) -> impl Iterator<Item = &'a DataLink> {
        self.links.iter().filter(move |link| link.write.message == message)
    }

    /// As ligações cuja leitura é o tipo `message`.
    pub fn reads_of<'a>(&'a self, message: &'a str) -> impl Iterator<Item = &'a DataLink> {
        self.links.iter().filter(move |link| link.read.message == message)
    }
}
