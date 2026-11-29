//! Pareamento de pedido e resposta dentro de cada sessão.
//!
//! Se algum campo do pedido volta igual na resposta (identificador de transação, ID de consulta), o pareamento
//! usa esse eco e é firme. Sem eco, só resta a ordem (o n-ésimo pedido com a n-ésima resposta), que assume
//! alternância e por isso tem teto de confiança e cai quando as contagens não batem.

use std::collections::BTreeSet;

use crate::framing::confidence_from_count;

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

struct Echo {
    offset: usize,
    width: usize,
    distinct_share: f32,
    /// Respostas comparadas na detecção.
    comparable: usize,
}

/// O campo que mais volta nas respostas com um valor que a sessão já tinha enviado em algum pedido, e que não é
/// constante. Comparar com o conjunto de pedidos da sessão (e não com o pedido de mesma posição) deixa a detecção
/// valer também quando as respostas chegam fora de ordem.
fn detect_echo(sessions: &[SessionMessages], bytes: &[&[u8]]) -> Option<Echo> {
    let total_responses: usize = sessions.iter().map(|session| session.responses.len()).sum();
    if total_responses < MIN_ECHO_PAIRS {
        return None;
    }
    let mut best: Option<Echo> = None;
    for offset in 0..MAX_ECHO_OFFSET {
        for width in ECHO_WIDTHS {
            let field = offset..offset + width;
            let mut comparable = 0usize;
            let mut matching = 0usize;
            let mut distinct: BTreeSet<&[u8]> = BTreeSet::new();
            for session in sessions {
                let sent: BTreeSet<&[u8]> = session
                    .requests
                    .iter()
                    .filter_map(|request| bytes[*request].get(field.clone()))
                    .collect();
                for response in &session.responses {
                    let Some(value) = bytes[*response].get(field.clone()) else {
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
                    offset,
                    width,
                    distinct_share,
                    comparable,
                });
            }
        }
    }
    best
}

/// Liga cada resposta ao primeiro pedido ainda livre da sessão com o mesmo valor no campo ecoado.
fn pair_by_echo(sessions: &[SessionMessages], bytes: &[&[u8]], echo: &Echo) -> (Vec<(usize, usize)>, usize) {
    let field = echo.offset..echo.offset + echo.width;
    let mut pairs = Vec::new();
    let mut total_responses = 0usize;
    for session in sessions {
        let mut taken: BTreeSet<usize> = BTreeSet::new();
        for response in &session.responses {
            total_responses += 1;
            let wanted = bytes[*response].get(field.clone());
            let request = session.requests.iter().find(|request| {
                !taken.contains(request) && wanted.is_some() && bytes[**request].get(field.clone()) == wanted
            });
            if let Some(request) = request {
                taken.insert(*request);
                pairs.push((*request, *response));
            }
        }
    }
    (pairs, total_responses)
}

pub(crate) fn pair(sessions: &[SessionMessages], bytes: &[&[u8]]) -> Option<PairingResult> {
    let ordinal = ordinal_pairs(sessions);
    if ordinal.is_empty() {
        return None;
    }
    if let Some(echo) = detect_echo(sessions, bytes) {
        let (pairs, responses) = pair_by_echo(sessions, bytes, &echo);
        if !pairs.is_empty() {
            let matched_share = pairs.len() as f32 / responses.max(1) as f32;
            return Some(PairingResult {
                confidence: matched_share * confidence_from_count(pairs.len()),
                evidence: vec![
                    format!(
                        "bytes {}..{} of the request come back unchanged in the response ({:.0} distinct value(s) in {} response(s))",
                        echo.offset,
                        echo.offset + echo.width,
                        (echo.distinct_share * echo.comparable as f32).round(),
                        echo.comparable
                    ),
                    format!(
                        "{} of {responses} response(s) matched to a request by that value",
                        pairs.len()
                    ),
                ],
                method: PairingMethod::Echo {
                    offset: echo.offset,
                    width: echo.width,
                },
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
