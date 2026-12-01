//! Prova de senha: um valor do pedido que é o resumo de campos voláteis do mesmo pedido com a senha. A senha não
//! trafega, então a receita não sai da captura sozinha: com a senha dada pelo operador, procura-se a concatenação que
//! reproduz os valores gravados, e o simulador passa a conferir a mesma conta em cada pedido novo.
//!
//! Os valores são lidos pelo nome que o texto dá a eles (elemento, chave ou cabeçalho), não pela posição: o nonce e a
//! data mudam a cada pedido e o resto do pedido muda de tamanho entre operações.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sha1::{Digest, Sha1};
use sha2::Sha256;

use crate::hex;

/// Bytes que separam um valor do texto em volta.
const DELIMITERS: &[u8] = b"<>\"' \r\n\t,;{}[]";
/// Teto de nomes distintos lidos por mensagem: limita a busca sobre uma entrada de fora.
const MAX_NAMES: usize = 64;
/// Teto de tamanho de um nome ou valor considerado.
const MAX_TOKEN: usize = 256;
/// Quão longe antes de um valor se procura o nome dele: sem teto, o custo cresce com o quadrado da mensagem.
const MAX_NAME_REACH: usize = 4 * MAX_TOKEN;
/// Teto de pedidos com cara de resumo em que a receita é procurada, para a senha errada não custar a gravação inteira.
const MAX_SEARCHED: usize = 64;
const SHA1_LEN: usize = 20;
const SHA256_LEN: usize = 32;
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Como um valor é escrito no texto, quando é a codificação de bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Base64,
    Hex,
}

impl Encoding {
    fn decode(self, text: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Base64 => base64_decode(text),
            Self::Hex => hex::decode(std::str::from_utf8(text).ok()?).ok(),
        }
    }
}

/// Algoritmo do resumo: o da receita, nunca o que o tamanho do valor recebido sugerir.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
}

impl Hash {
    fn of_len(len: usize) -> Option<Self> {
        match len {
            SHA1_LEN => Some(Self::Sha1),
            SHA256_LEN => Some(Self::Sha256),
            _ => None,
        }
    }

    fn digest(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(input).to_vec(),
            Self::Sha256 => Sha256::digest(input).to_vec(),
        }
    }
}

/// Um pedaço da entrada do resumo.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    /// O valor de um nome, como texto ou decodificado.
    Value {
        name: String,
        decoded: Option<Encoding>,
    },
    Secret,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Recipe {
    proof: String,
    encoding: Encoding,
    hash: Hash,
    parts: Vec<Part>,
}

/// A receita achada na gravação e a senha que a alimenta.
#[derive(Clone)]
pub(crate) struct Proof {
    recipe: Recipe,
    secret: Vec<u8>,
}

/// A senha nunca sai na formatação.
impl fmt::Debug for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Proof({:?})", self.recipe)
    }
}

impl Proof {
    /// Procura nos pedidos gravados o resumo de até dois valores com `secret`, ao menos um deles volátil. Um resumo
    /// criptográfico que
    /// confere uma vez não é coincidência, então um pedido basta; os pedidos de senha errada só não confirmam nada.
    pub(crate) fn learn(requests: &[&[u8]], secret: &[u8]) -> Option<Self> {
        let named: Vec<BTreeMap<String, &[u8]>> = requests.iter().map(|request| named_values(request)).collect();
        let volatile = volatile_names(&named);
        let with_digest = named
            .iter()
            .filter(|values| values.values().any(|text| digests_in(text).next().is_some()));
        for values in with_digest.take(MAX_SEARCHED) {
            for (proof, text) in values {
                for (encoding, wanted) in digests_in(text) {
                    let Some(hash) = Hash::of_len(wanted.len()) else {
                        continue;
                    };
                    let inputs = inputs(values, proof);
                    let found = candidates(&inputs)
                        .filter(|parts| parts.iter().filter_map(name_of).any(|name| volatile.contains(name)))
                        .find(|parts| digest(parts, values, secret, hash).as_ref() == Some(&wanted));
                    if let Some(parts) = found {
                        let recipe = Recipe {
                            proof: proof.clone(),
                            encoding,
                            hash,
                            parts,
                        };
                        return Some(Self {
                            recipe,
                            secret: secret.to_vec(),
                        });
                    }
                }
            }
        }
        None
    }

    /// Os pedidos que erraram a senha: a prova não confere e nada contradiz a credencial dos que conferem. Só a conta
    /// não separa a senha errada da senha certa de outro usuário; o que separa é o que o pedido diz de quem é. Vale como
    /// credencial o valor igual em todos os pedidos conferidos, salvo o que nunca se repete na gravação (nonce, data).
    pub(crate) fn wrong_proofs(&self, requests: &[&[u8]]) -> Vec<bool> {
        let verdicts: Vec<Option<bool>> = requests.iter().map(|request| self.verdict(request)).collect();
        let named: Vec<BTreeMap<String, &[u8]>> = requests.iter().map(|request| named_values(request)).collect();
        let fresh = fresh_names(&named);
        let accepted = || {
            let passing = named
                .iter()
                .zip(&verdicts)
                .filter(|(_, verdict)| **verdict == Some(true));
            passing.map(|(values, _)| values)
        };
        let mut credential = accepted().next().cloned().unwrap_or_default();
        credential.retain(|name, value| {
            *name != self.recipe.proof
                && !fresh.contains(name.as_str())
                && accepted().all(|values| values.get(name) == Some(value))
        });
        named
            .iter()
            .zip(&verdicts)
            .map(|(values, verdict)| {
                let same_credential = || {
                    credential
                        .iter()
                        .all(|(name, value)| values.get(name).is_none_or(|own| own == value))
                };
                *verdict == Some(false) && same_credential()
            })
            .collect()
    }

    /// `Some(true)` quando a prova do pedido confere com a senha, `None` quando o pedido não tem o campo da prova e
    /// portanto não há o que julgar. Com o campo, todo o resto é `Some(false)`: valor da receita ausente ou com outro
    /// nome, prova vazia, ilegível ou de outro algoritmo.
    pub(crate) fn verdict(&self, request: &[u8]) -> Option<bool> {
        let Recipe {
            proof,
            encoding,
            hash,
            parts,
        } = &self.recipe;
        let in_recipe = |name: &str| name == proof || parts.iter().any(|part| name_of(part) == Some(name));
        // Sem o teto de nomes: enchimento antes da prova não pode escondê-la.
        let values = read_values(request, in_recipe, usize::MAX);
        if !values.contains_key(proof) && !has_field(request, proof) {
            return None;
        }
        let Some(given) = values.get(proof).and_then(|text| encoding.decode(text)) else {
            return Some(false);
        };
        Some(digest(parts, &values, &self.secret, *hash) == Some(given))
    }
}

/// `field`, em qualquer caixa, aparece em posição de nome (elemento, chave, atributo ou cabeçalho), mesmo sem um valor
/// legível depois.
fn has_field(message: &[u8], field: &str) -> bool {
    let boundary = |byte: &u8| DELIMITERS.contains(byte) || b":=/".contains(byte);
    message.windows(field.len()).enumerate().any(|(at, word)| {
        if !word.eq_ignore_ascii_case(field.as_bytes()) {
            return false;
        }
        let (before, after) = (&message[..at], &message[at + word.len()..]);
        let element = match before.split_last() {
            Some((b'<', _)) => true,
            Some((b':', prefix)) => {
                prefix
                    .iter()
                    .rev()
                    .take(MAX_TOKEN)
                    .find(|byte| DELIMITERS.contains(byte))
                    == Some(&b'<')
            }
            _ => false,
        };
        let keyed = after.iter().take(MAX_TOKEN).find(|byte| !b"\"' \t".contains(byte));
        before.last().is_none_or(boundary)
            && after.first().is_none_or(boundary)
            && (element || matches!(keyed, Some(b':' | b'=')))
    })
}

/// O resumo das partes; `None` quando falta um valor ou ele não decodifica.
fn digest(parts: &[Part], values: &BTreeMap<String, &[u8]>, secret: &[u8], hash: Hash) -> Option<Vec<u8>> {
    let mut input = Vec::new();
    for part in parts {
        match part {
            Part::Secret => input.extend_from_slice(secret),
            Part::Value { name, decoded: None } => input.extend_from_slice(values.get(name)?),
            Part::Value {
                name,
                decoded: Some(encoding),
            } => input.extend(encoding.decode(values.get(name)?)?),
        }
    }
    Some(hash.digest(&input))
}

/// As leituras de `text` que têm o tamanho de um resumo conhecido.
fn digests_in(text: &[u8]) -> impl Iterator<Item = (Encoding, Vec<u8>)> + '_ {
    [Encoding::Hex, Encoding::Base64].into_iter().filter_map(|encoding| {
        let bytes = encoding.decode(text)?;
        matches!(bytes.len(), SHA1_LEN | SHA256_LEN).then_some((encoding, bytes))
    })
}

/// Nomes cujo valor muda entre os pedidos que o trazem.
fn volatile_names<'a>(named: &'a [BTreeMap<String, &[u8]>]) -> BTreeSet<&'a str> {
    let mut first: BTreeMap<&str, &[u8]> = BTreeMap::new();
    let mut volatile = BTreeSet::new();
    for (name, value) in named.iter().flatten() {
        let seen = *first.entry(name).or_insert(value);
        if seen != *value {
            volatile.insert(name.as_str());
        }
    }
    volatile
}

/// Nomes que, trazidos por mais de um pedido, nunca repetem o valor.
fn fresh_names<'a>(named: &'a [BTreeMap<String, &[u8]>]) -> BTreeSet<&'a str> {
    let mut seen: BTreeMap<&str, (usize, BTreeSet<&[u8]>)> = BTreeMap::new();
    for (name, value) in named.iter().flatten() {
        let (carriers, distinct) = seen.entry(name).or_default();
        *carriers += 1;
        distinct.insert(value);
    }
    seen.into_iter()
        .filter(|(_, (carriers, distinct))| *carriers > 1 && distinct.len() == *carriers)
        .map(|(name, _)| name)
        .collect()
}

/// As formas em que cada valor do pedido pode entrar no resumo: o texto e, quando decodifica, os bytes.
fn inputs(values: &BTreeMap<String, &[u8]>, proof: &str) -> Vec<Part> {
    values
        .iter()
        .filter(|(name, _)| name.as_str() != proof)
        .flat_map(|(name, value)| {
            let decoded = [Encoding::Base64, Encoding::Hex]
                .into_iter()
                .filter(|encoding| encoding.decode(value).is_some())
                .map(Some);
            std::iter::once(None).chain(decoded).map(|decoded| Part::Value {
                name: name.clone(),
                decoded,
            })
        })
        .collect()
}

/// Um ou dois valores de nomes distintos, com a senha em qualquer posição.
fn candidates(inputs: &[Part]) -> impl Iterator<Item = Vec<Part>> + '_ {
    let one = inputs.iter().map(|part| vec![part.clone()]);
    let two = inputs.iter().flat_map(move |first| {
        inputs
            .iter()
            .filter(move |second| name_of(second) != name_of(first))
            .map(move |second| vec![first.clone(), second.clone()])
    });
    one.chain(two).flat_map(|parts| {
        (0..=parts.len()).map(move |position| {
            let mut with_secret = parts.clone();
            with_secret.insert(position, Part::Secret);
            with_secret
        })
    })
}

fn name_of(part: &Part) -> Option<&str> {
    match part {
        Part::Value { name, .. } => Some(name),
        Part::Secret => None,
    }
}

/// Cada valor do texto pelo nome que o precede; vale a primeira ocorrência de cada nome.
fn named_values(message: &[u8]) -> BTreeMap<String, &[u8]> {
    read_values(message, |_| true, MAX_NAMES)
}

/// Como `named_values`, só com os nomes que `wanted` aceita e até `limit` deles.
fn read_values(message: &[u8], wanted: impl Fn(&str) -> bool, limit: usize) -> BTreeMap<String, &[u8]> {
    let mut values = BTreeMap::new();
    let mut start = 0;
    for end in 0..=message.len() {
        if end < message.len() && !DELIMITERS.contains(&message[end]) {
            continue;
        }
        let from = value_start(message, start, end);
        let token = &message[from..end];
        let name = (!token.is_empty() && token.len() <= MAX_TOKEN && !is_label(message, from, end))
            .then(|| name_before(&message[from.saturating_sub(MAX_NAME_REACH)..from]))
            .flatten();
        if let Some(name) = name.filter(|name| wanted(name)) {
            values.entry(name).or_insert(token);
            if values.len() == limit {
                break;
            }
        }
        start = end + 1;
    }
    values
}

/// Um rótulo (`Header:`, `"key":`, `atributo=` antes das aspas) nomeia o que vem depois e não é valor de ninguém. O
/// `=` final de um valor em base64 entre aspas vem precedido da aspa de abertura.
fn is_label(message: &[u8], start: usize, end: usize) -> bool {
    let quote = |byte: &u8| matches!(byte, b'"' | b'\'');
    match message[start..end].last() {
        Some(b':') => true,
        Some(b'=') => message.get(end).is_some_and(quote) && !message[..start].last().is_some_and(quote),
        _ => false,
    }
}

/// Onde começa o valor de um trecho entre delimitadores: depois do `:` ou `=` que o cola ao nome (`:1700`, `ts=1700`).
/// Fica inteiro o que é elemento, conteúdo de elemento ou rótulo, o que já tem nome antes (`Host: name:80`), o texto
/// entre aspas e o preenchimento de base64.
fn value_start(message: &[u8], start: usize, end: usize) -> usize {
    let (before, token) = (&message[..start], &message[start..end]);
    let separator = |byte: &u8| matches!(byte, b':' | b'=');
    let Some(at) = token.iter().position(separator) else {
        return start;
    };
    let quoted = matches!(before.last(), Some(b'"' | b'\''));
    let named = before
        .iter()
        .rev()
        .take(MAX_TOKEN)
        .find(|byte| !b"\"' \t".contains(byte))
        .is_some_and(separator);
    let glued_name = at > 0 && (quoted || !(token[0].is_ascii_alphabetic() || token[0] == b'_'));
    let padding = token[at + 1..].iter().all(separator);
    if matches!(before.last(), Some(b'<' | b'>')) || is_label(message, start, end) || named || glued_name || padding {
        return start;
    }
    start + at + 1
}

/// O nome de um valor: o elemento que ele preenche (sem prefixo de espaço de nomes) ou a chave, atributo ou cabeçalho
/// que vem antes dele.
fn name_before(before: &[u8]) -> Option<String> {
    let name = if let Some(tag) = before.strip_suffix(b">") {
        let open = tag.iter().rposition(|&byte| byte == b'<')?;
        let element = tag[open + 1..].split(|byte| b" \r\n\t/".contains(byte)).next()?;
        element.rsplit(|&byte| byte == b':').next()?
    } else {
        let end = before.iter().rposition(|byte| !b"\"' \t:=".contains(byte))? + 1;
        let word = &before[..end];
        let begin = word
            .iter()
            .rposition(|byte| DELIMITERS.contains(byte) || b":=".contains(byte))
            .map_or(0, |at| at + 1);
        &word[begin..]
    };
    if name.is_empty() || name.len() > MAX_TOKEN {
        return None;
    }
    std::str::from_utf8(name).ok().map(str::to_owned)
}

/// Base64 do alfabeto padrão, com o preenchimento obrigatório.
fn base64_decode(text: &[u8]) -> Option<Vec<u8>> {
    // Resto por máscara em vez de `is_multiple_of`, que só existe depois do MSRV (1.88).
    if text.is_empty() || text.len() & 3 != 0 {
        return None;
    }
    let data = text
        .strip_suffix(b"==")
        .or_else(|| text.strip_suffix(b"="))
        .unwrap_or(text);
    let mut bytes = Vec::with_capacity(data.len() * 3 / 4);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for byte in data {
        let value = BASE64.iter().position(|digit| digit == byte)?;
        buffer = ((buffer << 6) | value as u32) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"fictitious-secret";

    fn base64(bytes: &[u8]) -> String {
        let mut text = String::new();
        for chunk in bytes.chunks(3) {
            let mut block = [0_u8; 3];
            block[..chunk.len()].copy_from_slice(chunk);
            let word = u32::from_be_bytes([0, block[0], block[1], block[2]]);
            for index in 0..4 {
                if index <= chunk.len() {
                    text.push(char::from(BASE64[(word >> (18 - 6 * index)) as usize & 63]));
                } else {
                    text.push('=');
                }
            }
        }
        text
    }

    /// Prova `SHA-1(bytes do nonce + data + senha)` num corpo com marcação.
    fn markup(nonce: u8, secret: &[u8]) -> Vec<u8> {
        let raw = [nonce; 16];
        let when = format!("2030-01-01T00:00:{nonce:02}Z");
        let proof = Sha1::digest([&raw[..], when.as_bytes(), secret].concat());
        format!(
            "<a:Auth><a:Proof Type=\"digest\">{}</a:Proof><a:Nonce>{}</a:Nonce><a:At>{when}</a:At></a:Auth>",
            base64(&proof),
            base64(&raw)
        )
        .into_bytes()
    }

    /// Prova `SHA-256(senha + nonce + data)` em hexadecimal, em chaves de um objeto; a data é a mesma em todos.
    fn object(nonce: u8) -> Vec<u8> {
        let nonce = hex::encode(&[nonce; 8]);
        let proof = Sha256::digest([SECRET, nonce.as_bytes(), b"1700"].concat());
        format!(
            "{{\"nonce\": \"{nonce}\", \"ts\": \"1700\", \"proof\": \"{}\"}}",
            hex::encode(&proof)
        )
        .into_bytes()
    }

    fn learn(requests: &[Vec<u8>], secret: &[u8]) -> Option<Proof> {
        let requests: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
        Proof::learn(&requests, secret)
    }

    #[test]
    fn learns_a_digest_over_decoded_nonce_and_date() {
        // O primeiro pedido gravado tem a senha errada: a receita sai dos outros.
        let requests = [markup(1, b"wrong"), markup(2, SECRET), markup(3, SECRET)];
        let proof = learn(&requests, SECRET).unwrap();
        assert_eq!(proof.verdict(&markup(40, SECRET)), Some(true));
        assert_eq!(proof.verdict(&markup(40, b"wrong")), Some(false));
        assert_eq!(proof.verdict(&requests[0]), Some(false));
    }

    #[test]
    fn learns_a_digest_with_the_secret_first_and_a_value_that_never_changes() {
        let proof = learn(&[object(1), object(2)], SECRET).unwrap();
        assert_eq!(proof.verdict(&object(9)), Some(true));
    }

    #[test]
    fn another_secret_finds_no_recipe() {
        assert!(learn(&[markup(1, SECRET), markup(2, SECRET)], b"other").is_none());
        assert!(learn(&[], SECRET).is_none());
    }

    #[test]
    fn a_request_without_the_proof_is_not_judged() {
        let proof = learn(&[markup(1, SECRET), markup(2, SECRET)], SECRET).unwrap();
        assert_eq!(proof.verdict(b"<a:Ping/>"), None);
        assert_eq!(proof.verdict(b"<a:Ping>Proof</a:Ping>"), None);
        let garbled = b"<Proof>!!</Proof><Nonce>AAAA</Nonce><At>x</At>";
        assert_eq!(proof.verdict(garbled), Some(false));
    }

    #[test]
    fn a_proof_field_without_every_value_of_the_recipe_is_refused() {
        let proof = learn(&[markup(1, SECRET), markup(2, SECRET)], SECRET).unwrap();
        let right = String::from_utf8(markup(40, SECRET)).unwrap();
        let long = format!("<a:Proof>{}</a:Proof>", "A".repeat(MAX_TOKEN + 4));
        for request in [
            right.replace("a:Nonce", "a:Other"),
            right.replace("a:Nonce", "a:nonce"),
            right.replace("a:Proof", "a:proof"),
            "<a:Proof>abc</a:Proof>".to_owned(),
            "<a:Proof></a:Proof>".to_owned(),
            "<Proof/>".to_owned(),
            "{\"Proof\": \"\"}".to_owned(),
            long,
        ] {
            assert_eq!(proof.verdict(request.as_bytes()), Some(false), "{request}");
        }
    }

    #[test]
    fn a_digest_of_another_algorithm_is_refused() {
        let proof = learn(&[object(1), object(2)], SECRET).unwrap();
        let nonce = hex::encode(&[9; 8]);
        let shorter = hex::encode(&Sha1::digest([SECRET, nonce.as_bytes(), b"1700"].concat()));
        let request = format!("{{\"nonce\": \"{nonce}\", \"ts\": \"1700\", \"proof\": \"{shorter}\"}}");
        assert_eq!(proof.verdict(request.as_bytes()), Some(false));
    }

    #[test]
    fn the_secret_stays_out_of_debug_output() {
        let proof = learn(&[markup(1, SECRET), markup(2, SECRET)], SECRET).unwrap();
        assert!(!format!("{proof:?}").contains("fictitious"));
    }

    #[test]
    fn values_are_named_by_element_key_attribute_and_header() {
        let values = named_values(b"X-Proof: abc\r\n<n:Id kind=\"k\">7</n:Id>{\"key\":\"v\"}");
        assert_eq!(values.get("X-Proof"), Some(&&b"abc"[..]));
        assert_eq!(values.get("Id"), Some(&&b"7"[..]));
        assert_eq!(values.get("kind"), Some(&&b"k"[..]));
        assert_eq!(values.get("key"), Some(&&b"v"[..]));

        let padded = named_values(b"<Nonce>AA==</Nonce><m id=\"QQ==\"/>");
        assert_eq!(padded.get("Nonce"), Some(&&b"AA=="[..]));
        assert_eq!(padded.get("id"), Some(&&b"QQ=="[..]));
    }

    #[test]
    fn a_value_glued_to_its_separator_is_read_without_it() {
        for message in [
            "{\"ts\":1700}",
            "ts=1700",
            "ts: 1700",
            "ts:1700",
            "<m ts=1700>",
            "a=1, ts=1700",
        ] {
            let values = named_values(message.as_bytes());
            assert_eq!(values.get("ts"), Some(&&b"1700"[..]), "{message}");
        }
        let whole = named_values(b"Host: device-1:8080\r\n<At>2030-01-01T00:00:01Z</At>{\"k\":\"a=b\"} X: QQ==");
        assert_eq!(whole.get("Host"), Some(&&b"device-1:8080"[..]));
        assert_eq!(whole.get("At"), Some(&&b"2030-01-01T00:00:01Z"[..]));
        assert_eq!(whole.get("k"), Some(&&b"a=b"[..]));
        assert_eq!(whole.get("X"), Some(&&b"QQ=="[..]));
    }

    #[test]
    fn learns_a_digest_over_an_unquoted_value() {
        let compact = |nonce: u8| {
            let nonce = hex::encode(&[nonce; 8]);
            let proof = Sha256::digest([SECRET, nonce.as_bytes(), b"1700"].concat());
            format!(
                "{{\"nonce\":\"{nonce}\",\"ts\":1700,\"proof\":\"{}\"}}",
                hex::encode(&proof)
            )
            .into_bytes()
        };
        let proof = learn(&[compact(1), compact(2)], SECRET).unwrap();
        assert_eq!(proof.verdict(&compact(9)), Some(true));
    }

    #[test]
    fn a_name_too_far_before_its_value_is_not_read() {
        let mut message = b"<Id".to_vec();
        message.extend(b" ".repeat(MAX_NAME_REACH));
        message.extend_from_slice(b">7</Id>");
        assert!(named_values(&message).is_empty());
    }

    #[test]
    fn base64_rejects_bad_length_and_alphabet() {
        assert_eq!(base64_decode(b"TWFu"), Some(b"Man".to_vec()));
        assert_eq!(base64_decode(b"TQ=="), Some(b"M".to_vec()));
        assert_eq!(base64_decode(b""), None);
        assert_eq!(base64_decode(b"TWF"), None);
        assert_eq!(base64_decode(b"TW-u"), None);
    }
}
