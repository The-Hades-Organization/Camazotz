//! Pareamento de pedido e resposta dentro de cada sessão.
//!
//! Se algum campo do pedido volta igual na resposta (identificador de transação, ID de consulta), o pareamento
//! usa esse eco e é firme. Sem eco, só resta a ordem (o n-ésimo pedido com a n-ésima resposta), que assume
//! alternância e por isso tem teto de confiança e cai quando as contagens não batem.
//!
//! Em protocolos texto/híbridos o eco é um token do cabeçalho (identificador de transação em ASCII) e não uma janela
//! de bytes fixa; quando há chave de tipo, a resposta só se liga a um pedido da mesma chave.

use std::collections::BTreeSet;

use crate::framing::confidence_from_count;
use crate::type_key::{self, KeyField};

/// Quantos bytes do início da mensagem podem conter o campo ecoado.
const MAX_ECHO_OFFSET: usize = 24;

/// Larguras testadas para o campo ecoado, da menor para a maior: só uma largura que traz mais valores distintos
/// desbanca a anterior, então a mais estreita vence empates.
const ECHO_WIDTHS: [usize; 3] = [1, 2, 4];

/// Fração mínima das respostas cujo valor do campo foi enviado em algum pedido da sessão.
const MIN_ECHO_MATCH: f32 = 0.9;

/// Fração mínima de valores distintos entre os pedidos: um campo constante (versão, unidade) também "volta igual",
/// mas não identifica qual pedido a resposta responde.
const MIN_ECHO_DISTINCT: f32 = 0.2;

/// Mínimo de respostas para aceitar um eco.
const MIN_ECHO_PAIRS: usize = 4;

/// Teto da confiança do pareamento só por ordem.
const ORDER_CONFIDENCE_CAP: f32 = 0.6;

/// Como os pedidos foram ligados às respostas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingMethod {
    /// Um campo do pedido volta igual na resposta.
    Echo { offset: usize, width: usize },
    /// Um token do cabeçalho do pedido (dividido por `separator`) volta igual na resposta.
    TokenEcho { separator: u8, index: usize },
    /// O n-ésimo pedido da sessão com a n-ésima resposta.
    Order,
}

/// As mensagens de uma sessão, por papel, como índices globais de mensagem.
#[derive(Debug, Clone, Default)]
pub(crate) struct SessionMessages {
    pub requests: Vec<usize>,
    pub responses: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PairingResult {
    /// (índice do pedido, índice da resposta).
    pub pairs: Vec<(usize, usize)>,
    pub method: PairingMethod,
    pub confidence: f32,
    pub evidence: Vec<String>,
}

fn ordinal_pairs(sessions: &[SessionMessages]) -> Vec<(usize, usize)> {
    sessions
        .iter()
        .flat_map(|session| session.requests.iter().copied().zip(session.responses.iter().copied()))
        .collect()
}

/// De onde sai o valor ecoado.
#[derive(Debug, Clone, Copy)]
enum Extract {
    Window { offset: usize, width: usize },
    Token(KeyField),
}

impl Extract {
    fn read<'a>(&self, message: &'a [u8]) -> Option<&'a [u8]> {
        match self {
            Extract::Window { offset, width } => message.get(*offset..*offset + *width),
            Extract::Token(field) => type_key::token(message, *field).filter(|found| !found.is_empty()),
        }
    }
}

struct Echo {
    extract: Extract,
    distinct_share: f32,
    /// Respostas comparadas na detecção.
    comparable: usize,
}

fn window_candidates() -> Vec<Extract> {
    (0..MAX_ECHO_OFFSET)
        .flat_map(|offset| {
            ECHO_WIDTHS
                .into_iter()
                .map(move |width| Extract::Window { offset, width })
        })
        .collect()
}

/// Os tokens candidatos a identificador de transação, menos o que já é a chave de tipo (que repete por construção).
fn token_candidates(key: Option<KeyField>) -> Vec<Extract> {
    type_key::SEPARATORS
        .into_iter()
        .flat_map(|separator| (0..type_key::MAX_TOKENS).map(move |index| KeyField { separator, index }))
        .filter(|field| Some(*field) != key)
        .map(Extract::Token)
        .collect()
}

/// O campo que mais volta nas respostas com um valor que a sessão já tinha enviado em algum pedido, e que não é
/// constante. Comparar com o conjunto de pedidos da sessão (e não com o pedido de mesma posição) deixa a detecção
/// valer também quando as respostas chegam fora de ordem.
fn detect_echo(sessions: &[SessionMessages], bytes: &[&[u8]], candidates: &[Extract]) -> Option<Echo> {
    let total_responses: usize = sessions.iter().map(|session| session.responses.len()).sum();
    if total_responses < MIN_ECHO_PAIRS {
        return None;
    }
    let mut best: Option<Echo> = None;
    for extract in candidates {
        let mut comparable = 0usize;
        let mut matching = 0usize;
        let mut distinct: BTreeSet<&[u8]> = BTreeSet::new();
        for session in sessions {
            let sent: BTreeSet<&[u8]> = session
                .requests
                .iter()
                .filter_map(|request| extract.read(bytes[*request]))
                .collect();
            for response in &session.responses {
                let Some(value) = extract.read(bytes[*response]) else {
                    continue;
                };
                comparable += 1;
                if sent.contains(value) {
                    matching += 1;
                    distinct.insert(value);
                }
            }
        }
        if comparable < MIN_ECHO_PAIRS || (matching as f32) < MIN_ECHO_MATCH * comparable as f32 {
            continue;
        }
        let distinct_share = distinct.len() as f32 / comparable as f32;
        if distinct_share >= MIN_ECHO_DISTINCT
            && best
                .as_ref()
                .is_none_or(|current| distinct_share > current.distinct_share)
        {
            best = Some(Echo {
                extract: *extract,
                distinct_share,
                comparable,
            });
        }
    }
    best
}

/// Liga cada resposta ao primeiro pedido ainda livre da sessão com o mesmo valor no campo ecoado e, quando os dois
/// têm chave de tipo, a mesma chave.
fn pair_by_echo(
    sessions: &[SessionMessages],
    bytes: &[&[u8]],
    keys: &[Option<String>],
    echo: &Echo,
) -> (Vec<(usize, usize)>, usize) {
    let mut pairs = Vec::new();
    let mut total_responses = 0usize;
    for session in sessions {
        let mut taken: BTreeSet<usize> = BTreeSet::new();
        for response in &session.responses {
            total_responses += 1;
            let wanted = echo.extract.read(bytes[*response]);
            let request = session.requests.iter().find(|request| {
                !taken.contains(request)
                    && wanted.is_some()
                    && echo.extract.read(bytes[**request]) == wanted
                    && same_key(keys[**request].as_deref(), keys[*response].as_deref())
            });
            if let Some(request) = request {
                taken.insert(*request);
                pairs.push((*request, *response));
            }
        }
    }
    (pairs, total_responses)
}

fn same_key(request: Option<&str>, response: Option<&str>) -> bool {
    match (request, response) {
        (Some(request), Some(response)) => request == response,
        _ => true,
    }
}

fn echo_description(extract: &Extract) -> String {
    match extract {
        Extract::Window { offset, width } => format!("bytes {offset}..{}", offset + width),
        Extract::Token(field) => format!("token {} (separator {:#04x})", field.index, field.separator),
    }
}

fn echo_method(extract: &Extract) -> PairingMethod {
    match extract {
        Extract::Window { offset, width } => PairingMethod::Echo {
            offset: *offset,
            width: *width,
        },
        Extract::Token(field) => PairingMethod::TokenEcho {
            separator: field.separator,
            index: field.index,
        },
    }
}

/// Pareia pedidos e respostas. `keys[i]` é a chave de tipo textual da mensagem `i`, se houver; `key_field` diz onde
/// ela mora, para o identificador de transação não ser confundido com ela.
pub(crate) fn pair(
    sessions: &[SessionMessages],
    bytes: &[&[u8]],
    keys: &[Option<String>],
    key_field: Option<KeyField>,
) -> Option<PairingResult> {
    let ordinal = ordinal_pairs(sessions);
    if ordinal.is_empty() {
        return None;
    }
    // Com chave textual o cabeçalho é texto: o identificador de transação é um token, não uma janela fixa.
    let mut candidates = Vec::new();
    if key_field.is_some() {
        candidates.extend(token_candidates(key_field));
    }
    candidates.extend(window_candidates());
    if let Some(echo) = detect_echo(sessions, bytes, &candidates) {
        let (pairs, responses) = pair_by_echo(sessions, bytes, keys, &echo);
        if !pairs.is_empty() {
            let matched_share = pairs.len() as f32 / responses.max(1) as f32;
            return Some(PairingResult {
                confidence: matched_share * confidence_from_count(pairs.len()),
                evidence: vec![
                    format!(
                        "{} of the request come back unchanged in the response ({:.0} distinct value(s) in {} response(s))",
                        echo_description(&echo.extract),
                        (echo.distinct_share * echo.comparable as f32).round(),
                        echo.comparable
                    ),
                    format!(
                        "{} of {responses} response(s) matched to a request by that value",
                        pairs.len()
                    ),
                ],
                method: echo_method(&echo.extract),
                pairs,
            });
        }
    }
    let requests: usize = sessions.iter().map(|session| session.requests.len()).sum();
    let responses: usize = sessions.iter().map(|session| session.responses.len()).sum();
    let balance = sessions
        .iter()
        .map(|session| session.requests.len().min(session.responses.len()))
        .sum::<usize>() as f32
        / sessions
            .iter()
            .map(|session| session.requests.len().max(session.responses.len()))
            .sum::<usize>()
            .max(1) as f32;
    let mut evidence = vec![
        "no request field comes back in the response: paired by order within each session".to_string(),
        format!(
            "{requests} request(s) and {responses} response(s) in {} session(s)",
            sessions.len()
        ),
    ];
    if requests != responses {
        evidence.push("the counts differ, so the order may be misaligned".to_string());
    }
    Some(PairingResult {
        confidence: ORDER_CONFIDENCE_CAP * balance * confidence_from_count(ordinal.len()),
        evidence,
        method: PairingMethod::Order,
        pairs: ordinal,
    })
}
