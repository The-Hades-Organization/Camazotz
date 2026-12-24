//! Leitura de um corpo JSON que devolve, para cada valor, o caminho e o trecho de bytes em que ele está. O simulador
//! troca só o trecho de um valor e deixa o resto do corpo como foi gravado (ordem das chaves, espaçamento,
//! preenchimento), o que uma leitura para `serde_json::Value` e nova serialização não preserva.

use std::ops::Range;

use crate::body::JsonType;

/// Profundidade máxima de aninhamento: o corpo vem de fora e a leitura é recursiva.
pub const MAX_DEPTH: usize = 32;

/// Quantos valores um corpo pode ter antes de a leitura desistir.
pub const MAX_NODES: usize = 50_000;

/// Um valor do corpo: o caminho, o trecho de bytes e o tipo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonNode {
    pub path: String,
    /// Trecho do valor no texto de entrada (uma string inclui as aspas).
    pub span: Range<usize>,
    pub kind: JsonType,
    /// Itens de uma lista ou chaves de um objeto; zero nos demais.
    pub items: usize,
}

/// Resultado da leitura: onde o valor raiz está e todos os valores dele, a raiz primeiro, em ordem de aparição.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonScan {
    /// Trecho do valor raiz (objeto ou lista): o começo pula o espaço inicial e o fim é o das chaves balanceadas.
    pub root: Range<usize>,
    pub nodes: Vec<JsonNode>,
}

/// Lê `bytes` como um objeto ou lista JSON, com espaço opcional antes e depois e nada mais. `None` quando não é JSON
/// válido, quando a raiz não é objeto nem lista ou quando passa dos limites de profundidade e de tamanho.
pub fn scan(bytes: &[u8]) -> Option<JsonScan> {
    let (root, nodes) = scan_prefix_inner(bytes)?;
    bytes[root.end..]
        .iter()
        .all(|byte| is_space(*byte))
        .then_some(JsonScan { root, nodes })
}

/// Como [`scan`], mas aceita bytes depois do valor raiz: o corpo termina onde as chaves se equilibram. Serve a um campo
/// que engoliu o que vem depois do corpo.
pub fn scan_prefix(bytes: &[u8]) -> Option<JsonScan> {
    let (root, nodes) = scan_prefix_inner(bytes)?;
    Some(JsonScan { root, nodes })
}

fn scan_prefix_inner(bytes: &[u8]) -> Option<(Range<usize>, Vec<JsonNode>)> {
    let start = bytes.iter().position(|byte| !is_space(*byte))?;
    if !matches!(bytes[start], b'{' | b'[') {
        return None;
    }
    let mut scanner = Scanner {
        bytes,
        at: start,
        nodes: Vec::new(),
    };
    scanner.value("$", 0)?;
    Some((start..scanner.at, scanner.nodes))
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// O caminho de um filho de objeto: `.chave` para identificador simples, `["chave"]` para o resto.
pub fn key_path(parent: &str, key: &str) -> String {
    let simple = key
        .chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if simple {
        format!("{parent}.{key}")
    } else {
        let quoted = serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""));
        format!("{parent}[{quoted}]")
    }
}

/// O caminho dos itens de uma lista, sem índice.
pub fn item_path(parent: &str) -> String {
    format!("{parent}[]")
}

struct Scanner<'a> {
    bytes: &'a [u8],
    at: usize,
    nodes: Vec<JsonNode>,
}

impl Scanner<'_> {
    fn skip_space(&mut self) {
        while self.bytes.get(self.at).is_some_and(|byte| is_space(*byte)) {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn eat(&mut self, byte: u8) -> Option<()> {
        (self.peek()? == byte).then(|| self.at += 1)
    }

    /// Lê um valor em `path` e registra o nó dele (antes dos filhos, para a raiz ficar primeiro).
    fn value(&mut self, path: &str, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH || self.nodes.len() >= MAX_NODES {
            return None;
        }
        self.skip_space();
        let start = self.at;
        let slot = self.nodes.len();
        self.nodes.push(JsonNode {
            path: path.to_owned(),
            span: start..start,
            kind: JsonType::Null,
            items: 0,
        });
        let (kind, items) = match self.peek()? {
            b'{' => (JsonType::Object, self.object(path, depth)?),
            b'[' => (JsonType::Array, self.array(path, depth)?),
            b'"' => {
                self.string()?;
                (JsonType::String, 0)
            }
            b't' => (self.literal(b"true", JsonType::Bool)?, 0),
            b'f' => (self.literal(b"false", JsonType::Bool)?, 0),
            b'n' => (self.literal(b"null", JsonType::Null)?, 0),
            _ => (self.number()?, 0),
        };
        let node = &mut self.nodes[slot];
        node.span = start..self.at;
        node.kind = kind;
        node.items = items;
        Some(())
    }

    fn object(&mut self, path: &str, depth: usize) -> Option<usize> {
        self.eat(b'{')?;
        self.skip_space();
        if self.peek()? == b'}' {
            self.at += 1;
            return Some(0);
        }
        let mut count = 0;
        loop {
            self.skip_space();
            let key_start = self.at;
            self.string()?;
            let key: String = serde_json::from_slice(&self.bytes[key_start..self.at]).ok()?;
            self.skip_space();
            self.eat(b':')?;
            self.value(&key_path(path, &key), depth + 1)?;
            count += 1;
            self.skip_space();
            match self.peek()? {
                b',' => self.at += 1,
                b'}' => {
                    self.at += 1;
                    return Some(count);
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self, path: &str, depth: usize) -> Option<usize> {
        self.eat(b'[')?;
        self.skip_space();
        if self.peek()? == b']' {
            self.at += 1;
            return Some(0);
        }
        let item = item_path(path);
        let mut count = 0;
        loop {
            self.value(&item, depth + 1)?;
            count += 1;
            self.skip_space();
            match self.peek()? {
                b',' => self.at += 1,
                b']' => {
                    self.at += 1;
                    return Some(count);
                }
                _ => return None,
            }
        }
    }

    /// Consome uma string, com as aspas; rejeita byte de controle e escape inválido.
    fn string(&mut self) -> Option<()> {
        self.eat(b'"')?;
        loop {
            match self.peek()? {
                b'"' => {
                    self.at += 1;
                    return Some(());
                }
                b'\\' => {
                    self.at += 1;
                    match self.peek()? {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.at += 1,
                        b'u' => {
                            self.at += 1;
                            let digits = self.bytes.get(self.at..self.at + 4)?;
                            if !digits.iter().all(u8::is_ascii_hexdigit) {
                                return None;
                            }
                            self.at += 4;
                        }
                        _ => return None,
                    }
                }
                0..=0x1f => return None,
                _ => self.at += 1,
            }
        }
    }

    fn literal(&mut self, word: &[u8], kind: JsonType) -> Option<JsonType> {
        let end = self.at.checked_add(word.len())?;
        (self.bytes.get(self.at..end)? == word).then(|| {
            self.at = end;
            kind
        })
    }

    /// Número no formato JSON: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
    fn number(&mut self) -> Option<JsonType> {
        let mut integer = true;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek()? {
            b'0' => self.at += 1,
            b'1'..=b'9' => self.digits(),
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            integer = false;
            self.require_digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            integer = false;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            self.require_digits()?;
        }
        Some(if integer { JsonType::Integer } else { JsonType::Number })
    }

    fn digits(&mut self) {
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.at += 1;
        }
    }

    fn require_digits(&mut self) -> Option<()> {
        let before = self.at;
        self.digits();
        (self.at > before).then_some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(text: &str) -> Vec<(String, JsonType)> {
        scan(text.as_bytes())
            .expect("valid")
            .nodes
            .into_iter()
            .map(|node| (node.path, node.kind))
            .collect()
    }

    #[test]
    fn given_a_nested_body_when_scanning_then_every_value_has_its_path() {
        let found = paths(r#"{"a":1,"b":{"c":"x"},"d":[1,2]}"#);
        let expected = [
            ("$", JsonType::Object),
            ("$.a", JsonType::Integer),
            ("$.b", JsonType::Object),
            ("$.b.c", JsonType::String),
            ("$.d", JsonType::Array),
            ("$.d[]", JsonType::Integer),
            ("$.d[]", JsonType::Integer),
        ];
        let expected: Vec<_> = expected
            .iter()
            .map(|(path, kind)| ((*path).to_owned(), *kind))
            .collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn given_a_value_when_scanning_then_the_span_covers_exactly_its_bytes() {
        let text = br#"{ "t" : "12:00:00" ,"n":  17 }"#;
        let scan = scan(text).expect("valid");
        let text_of = |path: &str| {
            let node = scan.nodes.iter().find(|node| node.path == path).expect("path");
            String::from_utf8(text[node.span.clone()].to_vec()).expect("utf8")
        };
        assert_eq!(text_of("$.t"), "\"12:00:00\"");
        assert_eq!(text_of("$.n"), "17");
    }

    #[test]
    fn given_a_key_that_is_not_an_identifier_when_scanning_then_the_path_uses_brackets() {
        let found = paths(r#"{"a b":1,"x.y":2}"#);
        assert_eq!(found[1].0, r#"$["a b"]"#);
        assert_eq!(found[2].0, r#"$["x.y"]"#);
    }

    #[test]
    fn given_padding_around_the_body_when_scanning_then_the_root_skips_it() {
        let scan = scan(b"  {\"a\":1}  ").expect("valid");
        assert_eq!(scan.root, 2..9);
    }

    #[test]
    fn given_bytes_after_the_body_when_scanning_then_only_the_prefix_form_accepts_them() {
        assert!(scan(b"{\"a\":1}tail").is_none());
        let prefix = scan_prefix(b"{\"a\":1}tail").expect("balanced prefix");
        assert_eq!(prefix.root, 0..7);
    }

    #[test]
    fn given_braces_inside_strings_when_scanning_then_they_do_not_count() {
        let text = br#"{"a":"}{\"}"}x"#;
        let scan = scan_prefix(text).expect("valid");
        assert_eq!(&text[scan.root], br#"{"a":"}{\"}"}"#);
    }

    #[test]
    fn given_invalid_json_when_scanning_then_nothing_is_returned() {
        for text in [
            "",
            "{",
            "{\"a\"}",
            "{\"a\":}",
            "{\"a\":01}",
            "{\"a\":1,}",
            "[1 2]",
            "{\"a\":\"\\q\"}",
            "{'a':1}",
            "{\"a\":tru}",
            "{\"a\":1.}",
            "{\"a\":-}",
        ] {
            assert!(scan(text.as_bytes()).is_none(), "{text:?}");
        }
    }

    #[test]
    fn given_a_scalar_root_when_scanning_then_it_is_not_a_body() {
        assert!(scan(b"123").is_none());
        assert!(scan(b"\"x\"").is_none());
    }

    #[test]
    fn given_numbers_when_scanning_then_integers_and_fractions_are_told_apart() {
        let found = paths("[1,-2,3.5,1e3,0]");
        let kinds: Vec<_> = found.iter().skip(1).map(|(_, kind)| *kind).collect();
        assert_eq!(
            kinds,
            [
                JsonType::Integer,
                JsonType::Integer,
                JsonType::Number,
                JsonType::Number,
                JsonType::Integer
            ]
        );
    }

    #[test]
    fn given_a_body_nested_too_deep_when_scanning_then_it_is_refused() {
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 5), "]".repeat(MAX_DEPTH + 5));
        assert!(scan(deep.as_bytes()).is_none());
    }

    #[test]
    fn given_empty_containers_when_scanning_then_they_have_no_items() {
        let scan = scan(br#"{"a":[],"b":{}}"#).expect("valid");
        assert!(scan.nodes.iter().all(|node| node.items == 0 || node.path == "$"));
    }
}
