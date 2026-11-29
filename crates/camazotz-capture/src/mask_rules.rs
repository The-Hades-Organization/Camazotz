//! Regras de máscara: os detectores embutidos mais as regras manuais de um arquivo de texto.
//!
//! Uma regra por linha; `#` abre um comentário e linhas em branco são ignoradas:
//!
//! ```text
//! login.password      # tipo.campo da especificação
//! $.auth.token        # caminho JSON
//! re:(?-u)SN-[0-9]{6} # regex de bytes (o grupo 1, se houver, é o valor; o resto fica)
//! ```

use std::fmt;

use regex::bytes::{Regex, RegexBuilder};

use crate::mask_json::{JsonPath, JsonPathError};

/// Teto do programa compilado de uma regex manual.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Campo da especificação marcado à mão: `tipo.campo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRef {
    pub message: String,
    pub field: String,
}

/// Regra que o arquivo de máscara não deixou ler.
#[derive(Debug)]
pub enum MaskRulesError {
    Line { number: usize, reason: String },
}

impl fmt::Display for MaskRulesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Line { number, reason } => write!(f, "mask file line {number}: {reason}"),
        }
    }
}

impl std::error::Error for MaskRulesError {}

/// O que mascarar numa captura, especificação ou relatório.
#[derive(Debug, Clone)]
pub struct MaskRules {
    pub(crate) builtin: bool,
    pub(crate) json_paths: Vec<JsonPath>,
    pub(crate) regexes: Vec<Regex>,
    fields: Vec<FieldRef>,
}

impl MaskRules {
    /// Só os detectores embutidos.
    pub fn builtin() -> Self {
        Self {
            builtin: true,
            json_paths: Vec::new(),
            regexes: Vec::new(),
            fields: Vec::new(),
        }
    }

    /// Só as regras manuais, sem os detectores embutidos.
    pub fn manual_only() -> Self {
        Self {
            builtin: false,
            ..Self::builtin()
        }
    }

    /// Acrescenta as regras de um arquivo de máscara.
    pub fn add_file(&mut self, text: &str) -> Result<(), MaskRulesError> {
        for (index, raw) in text.lines().enumerate() {
            let number = index + 1;
            // O padrão de uma regex pode conter `#`: só as outras regras aceitam comentário no fim da linha.
            let trimmed = raw.trim();
            let line = if trimmed.starts_with("re:") {
                trimmed
            } else {
                trimmed.split('#').next().unwrap_or("").trim()
            };
            if line.is_empty() {
                continue;
            }
            let fail = |reason: String| MaskRulesError::Line { number, reason };
            if let Some(pattern) = line.strip_prefix("re:") {
                let regex = RegexBuilder::new(pattern)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|err| fail(format!("invalid regex: {err}")))?;
                self.regexes.push(regex);
            } else if line.starts_with('$') {
                let path = JsonPath::parse(line).map_err(|err: JsonPathError| fail(err.to_string()))?;
                self.json_paths.push(path);
            } else if let Some((message, field)) = line.rsplit_once('.').filter(|(m, f)| !m.is_empty() && !f.is_empty())
            {
                self.fields.push(FieldRef {
                    message: message.to_string(),
                    field: field.to_string(),
                });
            } else {
                return Err(fail(
                    "expected `type.field`, a JSON path starting with `$`, or `re:<pattern>`".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Campos `tipo.campo` do arquivo, para quem tem a especificação resolver.
    pub fn fields(&self) -> &[FieldRef] {
        &self.fields
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_three_rule_forms_and_skips_comments() {
        let mut rules = MaskRules::builtin();
        rules
            .add_file("# header\n\nlogin.password  # trailing\n$.auth.token\nre:(?-u)SN-[0-9]{6}\n")
            .unwrap();
        assert_eq!(rules.fields().len(), 1);
        assert_eq!(rules.fields()[0].message, "login");
        assert_eq!(rules.json_paths.len(), 1);
        assert_eq!(rules.regexes.len(), 1);
    }

    #[test]
    fn names_the_line_of_a_bad_rule() {
        let mut rules = MaskRules::builtin();
        let error = rules.add_file("ok.field\nnonsense\n").unwrap_err();
        assert!(error.to_string().contains("line 2"), "{error}");
        assert!(MaskRules::builtin().add_file("re:(unclosed").is_err());
    }
}
