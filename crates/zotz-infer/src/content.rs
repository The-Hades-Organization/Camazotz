//! Classificação de um fluxo em texto ou binário.

use crate::framing::confidence_from_count;

/// Fração mínima de caracteres imprimíveis (UTF-8 válido, sem controle além de tab e quebras de linha) para texto.
const MIN_TEXT_SHARE: f32 = 0.95;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKind {
    Text,
    Binary,
    /// Fluxo sem bytes.
    Empty,
}

/// Texto ou binário, com a nota de confiança e a evidência.
#[derive(Debug, Clone, PartialEq)]
pub struct Classification {
    pub kind: ContentKind,
    pub confidence: f32,
    pub evidence: Vec<String>,
}

/// Fração dos caracteres que são texto legível. Byte que não decodifica como UTF-8 conta como não legível.
fn readable_share(data: &[u8]) -> f32 {
    let decoded = String::from_utf8_lossy(data);
    let mut total = 0usize;
    let mut readable = 0usize;
    for character in decoded.chars() {
        total += 1;
        let is_text_control = matches!(character, '\t' | '\r' | '\n');
        if (!character.is_control() || is_text_control) && character != char::REPLACEMENT_CHARACTER {
            readable += 1;
        }
    }
    if total == 0 {
        0.0
    } else {
        readable as f32 / total as f32
    }
}

/// Classifica os bytes de um fluxo. Poucos bytes dão nota baixa, qualquer que seja o resultado.
pub fn classify(data: &[u8]) -> Classification {
    if data.is_empty() {
        return Classification {
            kind: ContentKind::Empty,
            confidence: 1.0,
            evidence: vec!["the flow has no bytes".to_string()],
        };
    }
    let share = readable_share(data);
    let has_nul = data.contains(&0);
    let kind = if share >= MIN_TEXT_SHARE && !has_nul {
        ContentKind::Text
    } else {
        ContentKind::Binary
    };
    // Quanto mais longe do limiar, mais firme a decisão; o tamanho da amostra limita a nota.
    let margin = match kind {
        ContentKind::Text => (share - MIN_TEXT_SHARE) / (1.0 - MIN_TEXT_SHARE),
        _ if has_nul => 1.0,
        _ => (MIN_TEXT_SHARE - share) / MIN_TEXT_SHARE,
    };
    let confidence = (0.5 + 0.5 * margin.clamp(0.0, 1.0)) * confidence_from_count(data.len() / 8);
    let mut evidence = vec![format!("{:.1}% of the characters are readable text", share * 100.0)];
    if has_nul {
        evidence.push("contains NUL bytes".to_string());
    }
    Classification {
        kind,
        confidence,
        evidence,
    }
}
