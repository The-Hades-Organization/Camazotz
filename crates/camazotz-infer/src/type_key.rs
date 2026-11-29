//! Detector de chave de tipo textual: o token do cabeçalho, entre separadores, cujo valor agrupa as mensagens.
//!
//! Protocolos texto/híbridos não têm opcode binário estável: o tipo é um token legível (um caminho de recurso, um
//! verbo). A chave tem poucos valores, todos recorrentes, e não é só rastro da sessão (endereço e porta efêmera do
//! cliente repetem dentro de uma sessão e mudam entre elas). Um token que varia sempre (identificador de transação,
//! hora) tem valores demais ou valores que não recorrem, e um que nunca varia não separa nada.

use std::collections::{BTreeMap, BTreeSet};

use camazotz_capture::{Direction, SessionId};
use camazotz_spec::{MessageRole, TypeKey};

use crate::framing::confidence_from_count;
use crate::message_types::InferredType;

/// Quantos bytes do início da mensagem formam o cabeçalho onde a chave é procurada.
pub(crate) const HEADER_REACH: usize = 128;

/// Quantos tokens do cabeçalho são candidatos.
pub(crate) const MAX_TOKENS: usize = 16;

/// Aspas: dividem um objeto JSON em tokens em que a chave e o valor de cada campo ficam em posições fixas
/// (`{"id":7,"method":"x"}` dá `{`, `id`, `:7,`, `method`, `:`, `x`...), então o valor de um campo de método é um token.
pub(crate) const JSON_QUOTE: u8 = b'"';

/// Separadores testados, em ordem de preferência: o NUL de cabeçalhos híbridos, o espaço e a barra, e por último as
/// aspas do JSON. Texto que é um objeto JSON por mensagem testa as aspas primeiro (ver `separator_order`).
pub(crate) const SEPARATORS: [u8; 4] = [0x00, b' ', b'/', JSON_QUOTE];

/// Fração mínima das mensagens que abrem um objeto JSON para as aspas virarem o separador preferido.
const MIN_JSON_SHARE: f32 = 0.9;

/// Mínimo de mensagens do sentido para procurar a chave: abaixo disso qualquer token parece recorrente.
pub(crate) const MIN_MESSAGES: usize = 6;

/// Tamanho máximo do valor da chave, em bytes.
const MAX_VALUE_LEN: usize = 64;

/// Fração mínima das mensagens em que o token existe e é texto legível.
const MIN_COVERAGE: f32 = 0.9;

/// Fração mínima das mensagens cujo valor aparece em pelo menos duas mensagens: o resto é ruído.
const MIN_RECURRING: f32 = 0.9;

/// Onde está a chave: o separador e o índice do token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyField {
    pub separator: u8,
    pub index: usize,
}

/// A melhor chave, com os grupos que ela forma. Os índices são posições na fatia recebida.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Proposal {
    pub field: KeyField,
    pub coverage: f32,
    pub groups: BTreeMap<String, Vec<usize>>,
    /// Mensagens sem o token legível.
    pub noise: Vec<usize>,
    pub confidence: f32,
    /// Quantos valores de ocorrência única viraram grupo (já contados em `groups`).
    pub single_count: usize,
}

fn max_distinct(messages: usize) -> usize {
    (messages / 4).max(4)
}

/// O token `index` do cabeçalho dividido por `separator`, ou `None` se a mensagem não chega lá. O último token da
/// janela é descartado quando a mensagem passa dela: ele pode estar cortado.
pub(crate) fn token(message: &[u8], field: KeyField) -> Option<&[u8]> {
    let truncated = message.len() > HEADER_REACH;
    let header = &message[..message.len().min(HEADER_REACH)];
    let mut tokens = header.split(|byte| *byte == field.separator);
    let found = tokens.nth(field.index)?;
    if truncated && tokens.next().is_none() {
        return None;
    }
    Some(found)
}

/// O valor textual do token, se for legível (ASCII imprimível, tamanho limitado).
pub(crate) fn key_value(message: &[u8], field: KeyField) -> Option<&str> {
    let found = token(message, field)?;
    let readable = !found.is_empty() && found.len() <= MAX_VALUE_LEN && found.iter().all(|b| (0x21..=0x7e).contains(b));
    if readable {
        std::str::from_utf8(found).ok()
    } else {
        None
    }
}

fn evaluate(field: KeyField, messages: &[&[u8]], sessions: &[SessionId]) -> Option<Proposal> {
    let mut by_value: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut missing = Vec::new();
    for (position, message) in messages.iter().enumerate() {
        match key_value(message, field) {
            Some(value) => by_value.entry(value).or_default().push(position),
            None => missing.push(position),
        }
    }
    let seen = messages.len() - missing.len();
    if (seen as f32) < MIN_COVERAGE * messages.len() as f32 {
        return None;
    }
    // A chave é escolhida só pelos valores recorrentes; os de ocorrência única entram depois, quando ela já está firme.
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut singles: Vec<(&str, usize)> = Vec::new();
    for (value, members) in by_value {
        if members.len() >= 2 {
            groups.insert(value.to_owned(), members);
        } else {
            singles.extend(members.into_iter().map(|member| (value, member)));
        }
    }
    let recurring = messages.len() - missing.len() - singles.len();
    if groups.len() < 2
        || groups.len() > max_distinct(messages.len())
        || (recurring as f32) < MIN_RECURRING * messages.len() as f32
    {
        return None;
    }
    if tracks_session(&groups, sessions) {
        return None;
    }
    let single_count = singles.len();
    for (value, member) in singles {
        groups.insert(value.to_owned(), vec![member]);
    }
    let mut noise = missing;
    noise.sort_unstable();
    Some(Proposal {
        field,
        coverage: seen as f32 / messages.len() as f32,
        confidence: (recurring as f32 / messages.len() as f32) * (seen as f32 / messages.len() as f32),
        groups,
        noise,
        single_count,
    })
}

/// Com mais de uma sessão, um token em que cada valor só aparece numa sessão identifica a sessão, não o tipo
/// (endereço e porta efêmera do cliente).
fn tracks_session(groups: &BTreeMap<String, Vec<usize>>, sessions: &[SessionId]) -> bool {
    let distinct_sessions: BTreeSet<SessionId> = sessions.iter().copied().collect();
    distinct_sessions.len() >= 2
        && groups.values().all(|members| {
            let owners: BTreeSet<SessionId> = members.iter().map(|member| sessions[*member]).collect();
            owners.len() == 1
        })
}

/// Procura a chave de tipo. `sessions[i]` é a sessão de `messages[i]`. `preferred` é a chave achada no outro sentido:
/// se ela também serve aqui, vale, porque pedido e resposta dividem a mesma chave.
pub(crate) fn detect(messages: &[&[u8]], sessions: &[SessionId], preferred: Option<KeyField>) -> Option<Proposal> {
    if messages.len() < MIN_MESSAGES || messages.len() != sessions.len() {
        return None;
    }
    // Vale o primeiro separador que tem algum token válido (o tipo vem antes do corpo, e um token do corpo com poucos
    // valores não desbanca o caminho do recurso). Dentro dele, o token que mais separa as mensagens: um endereço do
    // cliente com duas formas (`a.b.c.d:porta` e `::ffff:a.b.c.d:porta`) também tem poucos valores recorrentes, mas
    // separa menos que o caminho do recurso. Token só de dígitos (tamanho, contador) só vale se não houver outro: ele
    // tem muitos valores sem nomear nada. Empate fica com o token mais cedo.
    let order = separator_order(messages);
    // Em JSON os campos de controle (método, resultado) abrem o objeto e o corpo vem depois: vale o token mais cedo,
    // não o de mais valores (que seria um campo do corpo). E a posição do pedido não vale para a resposta: o pedido
    // traz o método e a resposta traz o resultado, em posições e com chaves diferentes, e o token do pedido cairia num
    // campo do corpo da resposta.
    let earliest = order[0] == JSON_QUOTE;
    if let Some(proposal) = preferred
        .filter(|_| !earliest)
        .and_then(|field| evaluate(field, messages, sessions))
    {
        return Some(proposal);
    }
    order.into_iter().find_map(|separator| {
        let found: Vec<Proposal> = (0..MAX_TOKENS)
            .filter_map(|index| evaluate(KeyField { separator, index }, messages, sessions))
            .collect();
        let named = found.iter().any(|proposal| !is_numeric(proposal));
        found
            .into_iter()
            .filter(|proposal| !named || !is_numeric(proposal))
            .reduce(|best, other| {
                if named && !(earliest && separator == JSON_QUOTE) && other.groups.len() > best.groups.len() {
                    other
                } else {
                    best
                }
            })
    })
}

/// Ordem dos separadores. Numa mensagem que é um objeto JSON o espaço só aparece depois dos dois-pontos (e dentro de
/// textos), então o token que ele isola não é o método: nesse caso as aspas vão na frente.
fn separator_order(messages: &[&[u8]]) -> [u8; 4] {
    let json = messages.iter().filter(|message| opens_json_object(message)).count();
    if json as f32 >= MIN_JSON_SHARE * messages.len() as f32 {
        [JSON_QUOTE, 0x00, b' ', b'/']
    } else {
        SEPARATORS
    }
}

/// A mensagem começa com `{` (depois de espaço em branco): é um objeto JSON, não um cabeçalho de campos.
fn opens_json_object(message: &[u8]) -> bool {
    message
        .iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| *byte == b'{')
}

/// Todos os valores do grupo são só dígitos.
fn is_numeric(proposal: &Proposal) -> bool {
    proposal
        .groups
        .keys()
        .all(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Fator da confiança de um tipo visto uma vez só: a posição da chave está firme, mas o valor não recorre.
const SINGLE_OCCURRENCE_FACTOR: f32 = 0.5;

/// Confiança de um tipo da chave: a da chave, escalada pelo tamanho do grupo. Ocorrência única vale menos.
pub(crate) fn group_confidence(proposal: &Proposal, members: usize) -> f32 {
    let base = proposal.confidence * confidence_from_count(members);
    if members == 1 {
        base * SINGLE_OCCURRENCE_FACTOR
    } else {
        base
    }
}

/// O tipo de uma chave em JSON por linha mora nas aspas: o método só existe no pedido.
pub(crate) fn is_json_key(key: &TypeKey) -> bool {
    key.separator == JSON_QUOTE
}

/// Em JSON por linha a resposta não traz o método (`{"id":7,"result":...}`): o tipo dela é o do pedido que ela
/// responde, achado pelo eco do id. Cada tipo de resposta com chave JSON é reagrupado pelo método do pedido pareado
/// (`pairs` são (pedido, resposta)); o que não tem par (notificação espontânea) fica no tipo original.
pub(crate) fn split_responses_by_request(types: &mut Vec<InferredType>, pairs: &[(usize, usize)]) {
    let request_key: BTreeMap<usize, &TypeKey> = types
        .iter()
        .filter(|kind| kind.role == MessageRole::Request)
        .filter_map(|kind| kind.type_key.as_ref().map(|key| (kind, key)))
        .flat_map(|(kind, key)| kind.messages.iter().map(move |message| (*message, key)))
        .filter(|(_, key)| is_json_key(key))
        .collect();
    let method_of: BTreeMap<usize, TypeKey> = pairs
        .iter()
        .filter_map(|(request, response)| request_key.get(request).map(|key| (*response, (*key).clone())))
        .collect();
    if method_of.is_empty() {
        return;
    }
    // Um tipo por método, juntando as respostas de todos os tipos de resposta com chave JSON.
    let mut by_method: BTreeMap<String, (TypeKey, InferredType)> = BTreeMap::new();
    for kind in types
        .iter_mut()
        .filter(|kind| kind.role == MessageRole::Response && kind.type_key.as_ref().is_some_and(is_json_key))
    {
        let (paired, rest): (Vec<usize>, Vec<usize>) = kind
            .messages
            .iter()
            .partition(|message| method_of.contains_key(message));
        for message in paired {
            let key = &method_of[&message];
            let entry = by_method.entry(key.value.clone()).or_insert_with(|| {
                let id = format!("{}.key_{}", direction_prefix(kind.direction), key.value);
                let created = InferredType {
                    id,
                    direction: kind.direction,
                    role: kind.role,
                    opcode: None,
                    type_key: None,
                    responds_to: None,
                    messages: Vec::new(),
                    confidence: kind.confidence,
                    evidence: vec![format!(
                        "responses echo the id of a request whose method is {:?} (token {} of the request)",
                        key.value, key.index
                    )],
                };
                (key.clone(), created)
            });
            entry.1.messages.push(message);
        }
        kind.messages = rest;
    }
    types.retain(|kind| !(kind.role == MessageRole::Response && kind.type_key.is_some() && kind.messages.is_empty()));
    for (_, (_, mut created)) in by_method {
        created.messages.sort_unstable();
        created.confidence *= confidence_from_count(created.messages.len());
        types.push(created);
    }
}

fn direction_prefix(direction: Direction) -> &'static str {
    match direction {
        Direction::ToDevice => "to_device",
        Direction::FromDevice => "from_device",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(id: usize, path: &str, port: usize) -> Vec<u8> {
        format!("\x01{id:06}\x00127.0.0.1:{port}\x00{path}\x0000012\x00{{}}\x04").into_bytes()
    }

    fn refs(messages: &[Vec<u8>]) -> Vec<&[u8]> {
        messages.iter().map(Vec::as_slice).collect()
    }

    #[test]
    fn given_a_path_token_with_few_recurring_values_when_detecting_then_it_is_the_key() {
        let paths = ["/Status/Read", "/Config/Write", "/Status/Read"];
        let messages: Vec<Vec<u8>> = (0..30).map(|i| message(i, paths[i % 3], 4000)).collect();
        let sessions = vec![SessionId(0); 30];

        let proposal = detect(&refs(&messages), &sessions, None).expect("a key");

        assert_eq!(proposal.field, KeyField { separator: 0, index: 2 });
        assert_eq!(proposal.groups.len(), 2);
        assert_eq!(proposal.groups["/Status/Read"].len(), 20);
    }

    #[test]
    fn given_an_address_with_two_forms_when_detecting_then_the_path_with_more_values_is_the_key() {
        // Um único endereço de sessão com duas formas também recorre, mas o caminho separa mais.
        let paths = ["/A/1", "/A/2", "/B/1", "/B/2", "/C/1"];
        let messages: Vec<Vec<u8>> = (0..40)
            .map(|i| {
                let endpoint = if i % 2 == 0 {
                    "::ffff:127.0.0.1:4000"
                } else {
                    "127.0.0.1:4000"
                };
                format!(
                    "\x01{i:06}\x00{endpoint}\x00REQ\x00{}\x0000012\x00{{}}\x04",
                    paths[i % 5]
                )
                .into_bytes()
            })
            .collect();
        let sessions = vec![SessionId(0); 40];

        let proposal = detect(&refs(&messages), &sessions, None).expect("a key");

        assert_eq!(proposal.field, KeyField { separator: 0, index: 3 });
        assert_eq!(proposal.groups.len(), 5);
    }

    #[test]
    fn given_a_token_that_always_changes_when_detecting_then_no_key_is_found() {
        // Só o identificador de transação varia: nenhum token tem valores recorrentes e em poucos grupos.
        let messages: Vec<Vec<u8>> = (0..30).map(|i| message(i, "/Status/Read", 4000)).collect();
        let sessions = vec![SessionId(0); 30];

        assert_eq!(detect(&refs(&messages), &sessions, None), None);
    }

    #[test]
    fn given_a_token_that_only_identifies_the_session_when_detecting_then_it_is_not_the_key() {
        // A porta efêmera muda por sessão, o caminho é constante: nada separa tipos.
        let messages: Vec<Vec<u8>> = (0..30).map(|i| message(i, "/Status/Read", 4000 + i / 10)).collect();
        let sessions: Vec<SessionId> = (0..30).map(|i| SessionId(i / 10)).collect();

        assert_eq!(detect(&refs(&messages), &sessions, None), None);
    }

    #[test]
    fn given_a_stable_key_when_a_value_occurs_once_then_it_becomes_a_group() {
        let paths = ["/Status/Read", "/Config/Write", "/Status/Read"];
        let mut messages: Vec<Vec<u8>> = (0..30).map(|i| message(i, paths[i % 3], 4000)).collect();
        messages.push(message(30, "/Session/Hello", 4000));
        let sessions = vec![SessionId(0); 31];

        let proposal = detect(&refs(&messages), &sessions, None).expect("a key");

        assert_eq!(proposal.groups.len(), 3);
        assert_eq!(proposal.groups["/Session/Hello"], vec![30]);
        assert_eq!(proposal.single_count, 1);
        assert!(proposal.noise.is_empty());
    }

    #[test]
    fn given_no_stable_key_when_values_occur_once_then_they_do_not_become_groups() {
        // Só valores únicos: nenhum token recorre, então não há chave e nada vira tipo.
        let messages: Vec<Vec<u8>> = (0..30).map(|i| message(i, &format!("/R/{i}"), 4000)).collect();

        assert_eq!(detect(&refs(&messages), &[SessionId(0); 30], None), None);
    }

    #[test]
    fn given_too_few_messages_when_detecting_then_no_key_is_found() {
        let paths = ["/A/B", "/C/D"];
        let messages: Vec<Vec<u8>> = (0..4).map(|i| message(i, paths[i % 2], 4000)).collect();

        assert_eq!(detect(&refs(&messages), &[SessionId(0); 4], None), None);
    }
}
