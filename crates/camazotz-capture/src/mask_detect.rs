//! Detectores embutidos de valores sensíveis em bytes de texto: credenciais depois de uma chave, cabeçalhos de
//! autenticação, seriais depois de uma chave de identificação, MACs e endereços IPv4. Cada detector devolve trechos
//! `[start, end)` que cobrem só o valor, nunca a chave.

use camazotz_spec::SensitiveKind;

/// Trecho de bytes que contém um valor sensível.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: SensitiveKind,
}

/// Chaves cujo valor é credencial. A comparação ignora maiúsculas e exige que a chave não seja o fim de uma palavra
/// maior (`monkey` não vale, `new_password` e `X-Api-Key` valem).
const CREDENTIAL_KEYS: &[&str] = &[
    "username",
    "user",
    "login",
    "passphrase",
    "passwd",
    "password",
    "pass",
    "pwd",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "secret",
    "key",
    "auth",
    "community",
];

/// Chaves cujo valor identifica o dispositivo.
const SERIAL_KEYS: &[&str] = &[
    "serialnumber",
    "serial_number",
    "serial-number",
    "serialno",
    "serial",
    "deviceid",
    "device_id",
    "imei",
    "sn",
];

/// Cabeçalhos cujo valor inteiro é credencial (depois do esquema, quando há).
const AUTH_HEADERS: &[&str] = &["proxy-authorization", "authorization", "x-auth-token"];
/// Cabeçalhos de cookie: cada `nome=valor` tem o valor mascarado.
const COOKIE_HEADERS: &[&str] = &["set-cookie", "cookie"];

/// Valores literais de JSON que não são segredo.
const JSON_LITERALS: &[&str] = &["null", "true", "false"];

const MAC_GROUPS: usize = 6;
const IPV4_OCTETS: usize = 4;
const MAX_OCTET: u32 = 255;

/// Todos os trechos sensíveis de `data`, ordenados e sem sobreposição. Em sobreposição vale o de maior prioridade
/// (credencial, serial, MAC, IP).
pub fn find_sensitive(data: &[u8]) -> Vec<Span> {
    let mut spans = Vec::new();
    find_key_values(data, CREDENTIAL_KEYS, SensitiveKind::Credential, &mut spans);
    find_auth_headers(data, &mut spans);
    find_key_values(data, SERIAL_KEYS, SensitiveKind::Serial, &mut spans);
    find_macs(data, &mut spans);
    find_ipv4(data, &mut spans);
    resolve_overlaps(spans)
}

/// Classe do valor quando `key` (uma palavra como `user` ou `X-Api-Key`, sem `:`/`=`) é uma chave conhecida: a palavra
/// inteira ou o fim dela depois de `_`/`-` (`new_password`).
pub fn key_kind(key: &[u8]) -> Option<SensitiveKind> {
    let lower = key.to_ascii_lowercase();
    let ends_with_key = |keys: &[&str]| {
        keys.iter().any(|name| {
            lower.ends_with(name.as_bytes())
                && (lower.len() == name.len() || matches!(lower[lower.len() - name.len() - 1], b'_' | b'-'))
        })
    };
    if ends_with_key(CREDENTIAL_KEYS) {
        Some(SensitiveKind::Credential)
    } else if ends_with_key(SERIAL_KEYS) {
        Some(SensitiveKind::Serial)
    } else {
        None
    }
}

/// Classe de um valor isolado que se reconhece pelo conteúdo (MAC ou IPv4), sem precisar de chave.
pub fn value_kind(value: &[u8]) -> Option<SensitiveKind> {
    find_sensitive(value)
        .into_iter()
        .map(|span| span.kind)
        .find(|kind| matches!(kind, SensitiveKind::Mac | SensitiveKind::Ip))
}

fn priority(kind: SensitiveKind) -> u8 {
    match kind {
        SensitiveKind::Credential | SensitiveKind::Custom => 0,
        SensitiveKind::Serial => 1,
        SensitiveKind::Mac => 2,
        SensitiveKind::Ip => 3,
    }
}

fn resolve_overlaps(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by_key(|span| (span.start, priority(span.kind), std::cmp::Reverse(span.end)));
    let mut kept: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        if span.end <= span.start {
            continue;
        }
        match kept.last() {
            Some(last) if span.start < last.end => {}
            _ => kept.push(span),
        }
    }
    kept
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn is_line_start(data: &[u8], index: usize) -> bool {
    index == 0 || data[index - 1] == b'\n'
}

fn starts_with_ignore_case(data: &[u8], index: usize, word: &str) -> bool {
    data.get(index..index + word.len())
        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(word.as_bytes()))
}

/// Procura `chave` seguida de `:`/`=` (JSON, query, cabeçalho), de espaço no início de linha (`PASS valor`) ou de NUL
/// entre tokens, e mascara o valor.
fn find_key_values(data: &[u8], keys: &[&str], kind: SensitiveKind, spans: &mut Vec<Span>) {
    let mut index = 0;
    while index < data.len() {
        let at_boundary = data[index].is_ascii_alphabetic() && (index == 0 || !is_word(data[index - 1]));
        if at_boundary {
            // A chave mais longa que casa nesta posição vence (`password` antes de `pass`).
            let longest = keys
                .iter()
                .filter(|key| starts_with_ignore_case(data, index, key))
                .map(|key| key.len())
                .max();
            if let Some(length) = longest {
                if let Some(span) = value_after_key(data, index, index + length, kind) {
                    index = span.end.max(index + length);
                    spans.push(span);
                    continue;
                }
                index += length;
                continue;
            }
        }
        index += 1;
    }
}

fn skip_spaces(data: &[u8], mut index: usize) -> usize {
    while data.get(index).is_some_and(|byte| *byte == b' ' || *byte == b'\t') {
        index += 1;
    }
    index
}

fn value_after_key(data: &[u8], key_start: usize, key_end: usize, kind: SensitiveKind) -> Option<Span> {
    let mut cursor = key_end;
    // A chave pode vir entre aspas (JSON).
    if matches!(data.get(cursor), Some(b'"' | b'\'')) {
        cursor += 1;
    }
    // Forma de comando (`PASS valor`): o próprio espaço depois da chave é o separador, no início da linha.
    let bare_space = matches!(data.get(cursor), Some(b' ' | b'\t')) && is_line_start(data, key_start);
    let after_spaces = skip_spaces(data, cursor);
    let value_start = match data.get(after_spaces)? {
        _ if bare_space => after_spaces,
        b':' | b'=' => skip_spaces(data, after_spaces + 1),
        0 if key_start == 0 || data[key_start - 1] == 0 => after_spaces + 1,
        _ => return None,
    };
    let (start, end) = value_extent(data, value_start)?;
    if start == end {
        return None;
    }
    // Na forma de comando, um valor que já é `chave=valor` é outro par (o `user=` de `login user=bob`), não a senha.
    if bare_space && data[start..end].contains(&b'=') {
        return None;
    }
    let literal = &data[start..end];
    let is_json_literal = JSON_LITERALS
        .iter()
        .any(|word| literal.eq_ignore_ascii_case(word.as_bytes()));
    if is_json_literal && data.get(value_start) != Some(&b'"') {
        return None;
    }
    Some(Span { start, end, kind })
}

/// Início e fim do valor que começa em `start`: entre aspas até a aspa de fechamento, ou até o primeiro delimitador.
fn value_extent(data: &[u8], start: usize) -> Option<(usize, usize)> {
    let first = *data.get(start)?;
    if first == b'"' || first == b'\'' {
        let mut end = start + 1;
        while end < data.len() && data[end] != first {
            // Uma barra invertida protege a aspa seguinte.
            end += if data[end] == b'\\' { 2 } else { 1 };
        }
        return Some((start + 1, end.min(data.len())));
    }
    let end = data[start..]
        .iter()
        .position(|byte| {
            matches!(
                byte,
                b' ' | b'\t' | b'\r' | b'\n' | 0 | b'&' | b',' | b';' | b'}' | b']' | b')' | b'"' | b'\''
            )
        })
        .map_or(data.len(), |offset| start + offset);
    Some((start, end))
}

/// Linhas `Cabeçalho: valor`: autenticação (valor depois do esquema) e cookies (valor de cada par).
fn find_auth_headers(data: &[u8], spans: &mut Vec<Span>) {
    let mut line_start = 0;
    while line_start < data.len() {
        let line_end = data[line_start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(data.len(), |offset| line_start + offset);
        let mut content_end = line_end;
        if content_end > line_start && data[content_end - 1] == b'\r' {
            content_end -= 1;
        }
        header_line(data, line_start, content_end, spans);
        line_start = line_end + 1;
    }
}

fn header_line(data: &[u8], start: usize, end: usize, spans: &mut Vec<Span>) {
    let Some(colon) = data[start..end]
        .iter()
        .position(|byte| *byte == b':')
        .map(|offset| start + offset)
    else {
        return;
    };
    let name = &data[start..colon];
    let value_start = skip_spaces(data, colon + 1);
    if value_start >= end {
        return;
    }
    if AUTH_HEADERS
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header.as_bytes()))
    {
        // `Basic dXNlcjpwdw==`: o esquema fica, as credenciais saem. Sem esquema, o valor inteiro sai.
        let scheme_end = data[value_start..end]
            .iter()
            .position(|byte| *byte == b' ')
            .map(|offset| skip_spaces(data, value_start + offset));
        let credentials = scheme_end.filter(|at| *at < end).unwrap_or(value_start);
        spans.push(Span {
            start: credentials,
            end,
            kind: SensitiveKind::Credential,
        });
    } else if COOKIE_HEADERS
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header.as_bytes()))
    {
        cookie_values(data, value_start, end, spans);
    }
}

fn cookie_values(data: &[u8], start: usize, end: usize, spans: &mut Vec<Span>) {
    let mut pair_start = start;
    while pair_start < end {
        let pair_end = data[pair_start..end]
            .iter()
            .position(|byte| *byte == b';')
            .map_or(end, |offset| pair_start + offset);
        if let Some(equals) = data[pair_start..pair_end].iter().position(|byte| *byte == b'=') {
            let value = pair_start + equals + 1;
            if value < pair_end {
                spans.push(Span {
                    start: value,
                    end: pair_end,
                    kind: SensitiveKind::Credential,
                });
            }
        }
        pair_start = skip_spaces(data, pair_end + 1);
    }
}

fn is_hex(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

fn find_macs(data: &[u8], spans: &mut Vec<Span>) {
    let length = MAC_GROUPS * 3 - 1;
    let mut index = 0;
    while index + length <= data.len() {
        if is_hex(data[index]) && mac_boundary(data, index) && mac_at(data, index) {
            spans.push(Span {
                start: index,
                end: index + length,
                kind: SensitiveKind::Mac,
            });
            index += length;
        } else {
            index += 1;
        }
    }
}

/// O MAC não começa no meio de uma sequência maior de grupos hexadecimais (`11:22:...` dentro de um id de 8 bytes).
fn mac_boundary(data: &[u8], index: usize) -> bool {
    let after_group = index >= 2 && matches!(data[index - 1], b':' | b'-') && is_hex(data[index - 2]);
    (index == 0 || !is_hex(data[index - 1])) && !after_group
}

/// `xx:xx:xx:xx:xx:xx` ou `xx-xx-xx-xx-xx-xx`, com o mesmo separador, sem mais hexadecimais colados nas pontas.
fn mac_at(data: &[u8], start: usize) -> bool {
    let separator = match data.get(start + 2) {
        Some(b':') => b':',
        Some(b'-') => b'-',
        _ => return false,
    };
    for group in 0..MAC_GROUPS {
        let at = start + group * 3;
        let Some(pair) = data.get(at..at + 2) else { return false };
        if !pair.iter().all(|byte| is_hex(*byte)) {
            return false;
        }
        if group + 1 < MAC_GROUPS && data.get(at + 2) != Some(&separator) {
            return false;
        }
    }
    let end = start + MAC_GROUPS * 3 - 1;
    // Mais um grupo hexadecimal depois (ou um dígito colado) indica outra coisa, como um identificador de 8 bytes.
    let glued = data.get(end).is_some_and(|byte| is_hex(*byte));
    let longer = data.get(end) == Some(&separator) && data.get(end + 1).is_some_and(|byte| is_hex(*byte));
    !glued && !longer
}

fn find_ipv4(data: &[u8], spans: &mut Vec<Span>) {
    let mut index = 0;
    while index < data.len() {
        let starts_here = data[index].is_ascii_digit()
            && (index == 0 || !(data[index - 1].is_ascii_alphanumeric() || data[index - 1] == b'.'));
        match starts_here.then(|| ipv4_end(data, index)).flatten() {
            Some(end) => {
                spans.push(Span {
                    start: index,
                    end,
                    kind: SensitiveKind::Ip,
                });
                index = end;
            }
            None => index += 1,
        }
    }
}

/// Fim do endereço `a.b.c.d` que começa em `start`, ou `None` se não for um (quatro octetos de até 255, sem mais
/// dígitos ou pontos com dígito colados no fim).
fn ipv4_end(data: &[u8], start: usize) -> Option<usize> {
    let mut cursor = start;
    for octet in 0..IPV4_OCTETS {
        let digits = data[cursor..].iter().take_while(|byte| byte.is_ascii_digit()).count();
        if digits == 0 || digits > 3 {
            return None;
        }
        let value: u32 = data[cursor..cursor + digits]
            .iter()
            .fold(0, |acc, byte| acc * 10 + u32::from(byte - b'0'));
        if value > MAX_OCTET {
            return None;
        }
        cursor += digits;
        if octet + 1 < IPV4_OCTETS {
            if data.get(cursor) != Some(&b'.') {
                return None;
            }
            cursor += 1;
        }
    }
    let more_digits = data.get(cursor).is_some_and(|byte| byte.is_ascii_alphanumeric());
    let more_octets = data.get(cursor) == Some(&b'.') && data.get(cursor + 1).is_some_and(u8::is_ascii_digit);
    (!more_digits && !more_octets).then_some(cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(String, SensitiveKind)> {
        find_sensitive(text.as_bytes())
            .into_iter()
            .map(|span| (text[span.start..span.end].to_string(), span.kind))
            .collect()
    }

    #[test]
    fn credential_after_json_key() {
        let hits = found(r#"{"user": "alice", "password":"s3cret!", "mode": "fast"}"#);
        assert_eq!(
            hits,
            vec![
                ("alice".to_string(), SensitiveKind::Credential),
                ("s3cret!".to_string(), SensitiveKind::Credential)
            ]
        );
    }

    #[test]
    fn credential_after_query_and_line_commands() {
        let hits = found("GET /login?user=bob&token=abc123 HTTP/1.1\nPASS hunter2\r\n");
        let values: Vec<&str> = hits.iter().map(|(value, _)| value.as_str()).collect();
        assert_eq!(values, ["bob", "abc123", "hunter2"]);
    }

    #[test]
    fn key_inside_a_larger_word_is_not_a_credential() {
        assert!(found("monkey=banana passage=1").is_empty());
    }

    #[test]
    fn json_literals_are_not_values() {
        assert!(found(r#"{"token": null, "secret": true}"#).is_empty());
    }

    #[test]
    fn authorization_keeps_the_scheme() {
        let hits = found("Authorization: Bearer abc.def.ghi\r\nHost: x\r\n");
        assert_eq!(hits, vec![("abc.def.ghi".to_string(), SensitiveKind::Credential)]);
    }

    #[test]
    fn cookie_values_are_credentials() {
        let hits = found("Cookie: sid=XYZ; theme=dark\r\n");
        let values: Vec<&str> = hits.iter().map(|(value, _)| value.as_str()).collect();
        assert_eq!(values, ["XYZ", "dark"]);
    }

    #[test]
    fn serial_after_its_key() {
        let hits = found("serial=AB12CD34 model=X1");
        assert_eq!(hits, vec![("AB12CD34".to_string(), SensitiveKind::Serial)]);
    }

    #[test]
    fn macs_in_both_separators_and_cases() {
        let hits = found("a 00:1A:2b:3c:4d:5e b 00-11-22-33-44-55 c");
        let values: Vec<&str> = hits.iter().map(|(value, _)| value.as_str()).collect();
        assert_eq!(values, ["00:1A:2b:3c:4d:5e", "00-11-22-33-44-55"]);
    }

    #[test]
    fn eight_byte_identifier_is_not_a_mac() {
        assert!(found("00:11:22:33:44:55:66:77").is_empty());
    }

    #[test]
    fn ipv4_needs_four_octets_up_to_255() {
        let hits = found("from 192.0.2.7 to 10.0.0.256 v1.2.3 1.2.3.4.5");
        assert_eq!(hits, vec![("192.0.2.7".to_string(), SensitiveKind::Ip)]);
    }

    #[test]
    fn credential_wins_over_an_address_inside_it() {
        let hits = found("token=192.0.2.7");
        assert_eq!(hits, vec![("192.0.2.7".to_string(), SensitiveKind::Credential)]);
    }
}
