//! Ajustes do humano sobre a inferência: renomear, juntar, dividir e reclassificar campos. A lista fica na seção
//! `overrides` da especificação e o `infer` a reaplica na reanálise. Cada ajuste nomeia o campo por uma chave estável
//! (tipo mais posição, índice de token ou caminho JSON), nunca pelo nome gerado, que muda de uma inferência à outra.

use serde::{Deserialize, Serialize};

use crate::body::JsonClass;
use crate::field::{FieldRule, SemanticClass};

/// Como o ajuste acha o campo dentro do tipo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum OverrideTarget {
    /// O campo que começa neste byte da mensagem de referência (tipos binários).
    Offset { offset: usize },
    /// O campo na posição `index` da lista de campos do tipo (tipos de texto, de campos delimitados).
    Token { index: usize },
    /// O caminho JSON de um campo do corpo (`bodies`).
    JsonPath { path: String },
}

/// O que o ajuste muda.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OverrideAction {
    /// Troca o nome do campo; o nome é único dentro do tipo.
    Rename { name: String },
    /// Troca a classe (e a regra, quando a classe tem) de um campo; a confiança passa a 1.
    SetClass {
        semantics: SemanticClass,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule: Option<FieldRule>,
    },
    /// Move a fronteira com o campo seguinte para o campo ter `width` bytes (o último campo só muda de largura).
    Resize { width: usize },
    /// Junta o campo com o seguinte, que tem de começar onde ele termina.
    Merge,
    /// Divide o campo em dois; o primeiro fica com `at` bytes.
    Split { at: usize },
    /// Troca a classe de um caminho do corpo JSON; a confiança passa a 1.
    SetJsonClass { semantics: JsonClass },
}

/// Um ajuste do humano: o campo (`target`) do tipo `message` e a mudança (`action`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Override {
    /// `id` do tipo de mensagem.
    pub message: String,
    pub target: OverrideTarget,
    #[serde(flatten)]
    pub action: OverrideAction,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rename() -> Override {
        Override {
            message: "t".to_owned(),
            target: OverrideTarget::Offset { offset: 4 },
            action: OverrideAction::Rename {
                name: "length".to_owned(),
            },
        }
    }

    #[test]
    fn an_override_is_written_flat_next_to_its_target() {
        let json = serde_json::to_value(rename()).expect("serialize");
        assert_eq!(
            json,
            serde_json::json!({"message": "t", "target": {"by": "offset", "offset": 4}, "op": "rename", "name": "length"})
        );
    }

    #[test]
    fn every_action_round_trips() {
        let actions = [
            OverrideAction::SetClass {
                semantics: SemanticClass::Counter,
                rule: None,
            },
            OverrideAction::Resize { width: 2 },
            OverrideAction::Merge,
            OverrideAction::Split { at: 1 },
            OverrideAction::SetJsonClass {
                semantics: JsonClass::Volatile,
            },
        ];
        for action in actions {
            let ov = Override {
                message: "t".to_owned(),
                target: OverrideTarget::JsonPath { path: "$.a".to_owned() },
                action,
            };
            let text = serde_json::to_string(&ov).expect("serialize");
            assert_eq!(serde_json::from_str::<Override>(&text).expect("parse"), ov);
        }
    }

    #[test]
    fn an_unknown_operation_is_rejected() {
        let text = r#"{"message":"t","target":{"by":"token","index":1},"op":"explode"}"#;
        assert!(serde_json::from_str::<Override>(text).is_err());
    }
}
