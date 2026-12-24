//! Caminhos JSON (`$.auth.token`, `$.items[0].serial`, `$.items[*].id`) e a varredura que acha, em bytes quaisquer, os
//! documentos JSON e o valor de cada folha. Serve às regras manuais do arquivo de máscara.

use std::fmt;

/// Profundidade máxima de aninhamento aceita na varredura (entrada externa não controla a pilha).
const MAX_DEPTH: usize = 64;

/// Um passo de um caminho.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Key(Vec<u8>),
    Index(usize),
    AnyIndex,
}

/// Caminho JSON de uma regra manual.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonPath {
    steps: Vec<Step>,
}

/// Caminho JSON mal escrito.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonPathError(String);

impl fmt::Display for JsonPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JsonPathError {}

impl JsonPath {
    /// Lê `$`, `$.chave`, `$.chave[2]`, `$.lista[*].chave`. Chaves têm letras, dígitos, `_` e `-`.
    pub fn parse(text: &str) -> Result<Self, JsonPathError> {
        let bad = |why: &str| JsonPathError(format!("invalid JSON path `{text}`: {why}"));
        let rest = text.strip_prefix('$').ok_or_else(|| bad("it must start with `$`"))?;
        let bytes = rest.as_bytes();
        let mut steps = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'.' => {
                    let start = index + 1;
                    let length = bytes[start..]
                        .iter()
                        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_' || **byte == b'-')
                        .count();
                    if length == 0 {
                        return Err(bad("empty key after `.`"));
                    }
                    steps.push(Step::Key(bytes[start..start + length].to_vec()));
                    index = start + length;
                }
                b'[' => {
                    let close = bytes[index..]
                        .iter()
                        .position(|byte| *byte == b']')
                        .ok_or_else(|| bad("missing `]`"))?;
                    let inside = &rest[index + 1..index + close];
                    if inside == "*" {
                        steps.push(Step::AnyIndex);
                    } else {
                        let number = inside.parse().map_err(|_| bad("an index must be a number or `*`"))?;
                        steps.push(Step::Index(number));
                    }
                    index += close + 1;
                }
                _ => return Err(bad("expected `.` or `[`")),
            }
        }
        Ok(Self { steps })
    }

    fn matches(&self, path: &[Step]) -> bool {
        self.steps.len() == path.len()
            && self.steps.iter().zip(path).all(|(rule, actual)| match (rule, actual) {
                (Step::AnyIndex, Step::Index(_)) => true,
                (rule, actual) => rule == actual,
            })
    }
}

/// Valor de uma folha de JSON cujo caminho casou com uma regra: `[start, end)` cobre o conteúdo (sem as aspas).
pub(crate) fn find_json_values(data: &[u8], rules: &[JsonPath]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    if rules.is_empty() {
        return found;
    }
    let mut index = 0;
    while index < data.len() {
        if data[index] == b'{' || data[index] == b'[' {
            let mut scan = Scan {
                data,
                rules,
                path: Vec::new(),
                found: Vec::new(),
            };
            if let Some(end) = scan.value(index, 0) {
                found.append(&mut scan.found);
                index = end;
                continue;
            }
        }
        index += 1;
    }
    found
}

struct Scan<'a> {
    data: &'a [u8],
    rules: &'a [JsonPath],
    path: Vec<Step>,
    found: Vec<(usize, usize)>,
}

impl Scan<'_> {
    fn skip_space(&self, mut at: usize) -> usize {
        while self.data.get(at).is_some_and(|byte| byte.is_ascii_whitespace()) {
            at += 1;
        }
        at
    }

    /// Lê o valor que começa em `at` (depois de espaços) e devolve a posição seguinte ao valor.
    fn value(&mut self, at: usize, depth: usize) -> Option<usize> {
        if depth > MAX_DEPTH {
            return None;
        }
        let at = self.skip_space(at);
        match *self.data.get(at)? {
            b'{' => self.object(at + 1, depth),
            b'[' => self.array(at + 1, depth),
            b'"' => {
                let end = self.string_end(at)?;
                self.leaf(at + 1, end - 1);
                Some(end)
            }
            _ => {
                let length = self.data[at..]
                    .iter()
                    .take_while(|byte| !matches!(byte, b',' | b'}' | b']') && !byte.is_ascii_whitespace())
                    .count();
                if length == 0 {
                    return None;
                }
                self.leaf(at, at + length);
                Some(at + length)
            }
        }
    }

    fn leaf(&mut self, start: usize, end: usize) {
        if start < end && self.rules.iter().any(|rule| rule.matches(&self.path)) {
            self.found.push((start, end));
        }
    }

    /// Posição seguinte à aspa de fechamento da string que abre em `at`.
    fn string_end(&self, at: usize) -> Option<usize> {
        let mut cursor = at + 1;
        while cursor < self.data.len() {
            match self.data[cursor] {
                b'\\' => cursor += 2,
                b'"' => return Some(cursor + 1),
                _ => cursor += 1,
            }
        }
        None
    }

    fn object(&mut self, mut at: usize, depth: usize) -> Option<usize> {
        loop {
            at = self.skip_space(at);
            match *self.data.get(at)? {
                b'}' => return Some(at + 1),
                b',' => at += 1,
                b'"' => {
                    let key_end = self.string_end(at)?;
                    let key = self.data[at + 1..key_end - 1].to_vec();
                    at = self.skip_space(key_end);
                    if *self.data.get(at)? != b':' {
                        return None;
                    }
                    self.path.push(Step::Key(key));
                    let next = self.value(at + 1, depth + 1);
                    self.path.pop();
                    at = next?;
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self, mut at: usize, depth: usize) -> Option<usize> {
        let mut index = 0;
        loop {
            at = self.skip_space(at);
            match *self.data.get(at)? {
                b']' => return Some(at + 1),
                b',' => at += 1,
                _ => {
                    self.path.push(Step::Index(index));
                    let next = self.value(at, depth + 1);
                    self.path.pop();
                    at = next?;
                    index += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(text: &str, path: &str) -> Vec<String> {
        let rules = [JsonPath::parse(path).unwrap()];
        find_json_values(text.as_bytes(), &rules)
            .into_iter()
            .map(|(start, end)| text[start..end].to_string())
            .collect()
    }

    #[test]
    fn nested_key_inside_surrounding_text() {
        let text = r#"POST /x {"auth": {"token": "abc", "other": "no"}, "n": 1} tail"#;
        assert_eq!(values(text, "$.auth.token"), ["abc"]);
    }

    #[test]
    fn index_and_wildcard() {
        let text = r#"{"items": [{"id": "a"}, {"id": "b"}]}"#;
        assert_eq!(values(text, "$.items[1].id"), ["b"]);
        assert_eq!(values(text, "$.items[*].id"), ["a", "b"]);
    }

    #[test]
    fn numbers_are_leaves_too() {
        assert_eq!(values(r#"{"pin": 1234}"#, "$.pin"), ["1234"]);
    }

    #[test]
    fn malformed_document_yields_nothing() {
        assert!(values(r#"{"a": "x""#, "$.a").is_empty());
    }

    #[test]
    fn path_must_start_with_dollar() {
        assert!(JsonPath::parse("a.b").is_err());
        assert!(JsonPath::parse("$.a[").is_err());
        assert!(JsonPath::parse("$.").is_err());
    }
}
