//! Pareamento de pedido e resposta dentro de cada sessão.
//!
//! Se algum campo do pedido volta igual na resposta (identificador de transação, ID de consulta), o pareamento
//! usa esse eco e é firme. Sem eco, só resta a ordem (o n-ésimo pedido com a n-ésima resposta), que assume
//! alternância e por isso tem teto de confiança e cai quando as contagens não batem.
//!
//! Em protocolos texto/híbridos o eco é um token do cabeçalho (identificador de transação em ASCII) e não uma janela
//! de bytes fixa; quando há chave de tipo, a resposta só se liga a um pedido da mesma chave.

use std::collections::{BTreeMap, BTreeSet};

use crate::framing::confidence_from_count;
use crate::tlv_key;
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

/// Profundidade máxima (em blocos descendo a partir do bloco externo) do campo ecoado dentro de um TLV.
const MAX_NODE_STEPS: usize = 4;

/// Quantos filhos de cada bloco são candidatos a carregar o id: o id vem junto da tag de tipo, nos primeiros blocos.
const MAX_NODE_CHILD: u8 = 4;

/// Teto da confiança do pareamento só por ordem.
const ORDER_CONFIDENCE_CAP: f32 = 0.6;

/// Como os pedidos foram ligados às respostas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingMethod {
    /// Um campo do pedido volta igual na resposta.
    Echo { offset: usize, width: usize },
    /// Um token do cabeçalho do pedido (dividido por `separator`) volta igual na resposta.
    TokenEcho { separator: u8, index: usize },
    /// O valor de um bloco TLV do pedido volta igual na resposta. `steps` são os índices dos filhos, do bloco externo
    /// até a folha; o campo se acha pela posição do bloco, não por deslocamento, então vale com qualquer forma de
    /// comprimento (curta, `0x81`, `0x82`).
    NodeEcho { steps: NodeSteps },
    /// O n-ésimo pedido da sessão com a n-ésima resposta.
    Order,
}

/// O caminho de índices de filhos até um bloco TLV, no máximo `MAX_NODE_STEPS` passos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeSteps {
    indexes: [u8; MAX_NODE_STEPS],
    len: u8,
}

impl NodeSteps {
    pub fn as_slice(&self) -> &[u8] {
        &self.indexes[..usize::from(self.len)]
    }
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
    Node(NodeSteps),
}

/// O conteúdo do `index`-ésimo bloco (tag de um byte, comprimento curto ou longo) de uma sequência de blocos.
fn nth_block(sequence: &[u8], index: usize) -> Option<&[u8]> {
    let mut at = 0;
    for position in 0.. {
        let (header, size) = tlv_key::read_length(sequence, at + 1)?;
        let start = at + 1 + header;
        let content = sequence.get(start..start + size)?;
        if position == index {
            return Some(content);
        }
        at = start + size;
    }
    None
}

/// A folha que o caminho de índices alcança dentro do bloco externo da mensagem.
fn node_value<'a>(message: &'a [u8], steps: &NodeSteps) -> Option<&'a [u8]> {
    steps
        .as_slice()
        .iter()
        .try_fold(tlv_key::outer_value(message)?, |value, step| {
            nth_block(value, usize::from(*step))
        })
        .filter(|leaf| !leaf.is_empty())
}

impl Extract {
    fn read<'a>(&self, message: &'a [u8]) -> Option<&'a [u8]> {
        match self {
            Extract::Window { offset, width } => message.get(*offset..*offset + *width),
            Extract::Token(field) => type_key::token(message, *field).filter(|found| !found.is_empty()),
            Extract::Node(steps) => node_value(message, steps),
        }
    }
}

struct Echo {
    extract: Extract,
    /// Valores distintos que voltaram.
    distinct: usize,
    distinct_share: f32,
    /// Respostas comparadas na detecção.
    comparable: usize,
    /// Pedidos cujo valor não se repete na sessão: só nesses o valor diz qual pedido a resposta fecha.
    unique: usize,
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

/// Os caminhos candidatos a id dentro de um bloco TLV: o primeiro passo é sempre 0 (o bloco de segundo nível, que
/// carrega o tipo do pedido) e os demais ficam entre os primeiros filhos.
fn node_candidates(first_steps: std::ops::Range<u8>) -> Vec<Extract> {
    let mut all: Vec<Vec<u8>> = first_steps.map(|child| vec![child]).collect();
    let mut found = Vec::new();
    for _ in 1..MAX_NODE_STEPS {
        all = all
            .iter()
            .flat_map(|path| {
                (0..MAX_NODE_CHILD).map(move |child| {
                    let mut next = path.clone();
                    next.push(child);
                    next
                })
            })
            .collect();
        found.extend(all.iter().map(|path| {
            let mut indexes = [0u8; MAX_NODE_STEPS];
            indexes[..path.len()].copy_from_slice(path);
            Extract::Node(NodeSteps {
                indexes,
                len: path.len() as u8,
            })
        }));
    }
    found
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
        let mut unique = 0usize;
        for session in sessions {
            let mut sent: BTreeMap<&[u8], usize> = BTreeMap::new();
            for value in session
                .requests
                .iter()
                .filter_map(|request| extract.read(bytes[*request]))
            {
                *sent.entry(value).or_default() += 1;
            }
            unique += sent.values().filter(|times| **times == 1).count();
            for response in &session.responses {
                let Some(value) = extract.read(bytes[*response]) else {
                    continue;
                };
                comparable += 1;
                if sent.contains_key(value) {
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
                distinct: distinct.len(),
                distinct_share,
                comparable,
                unique,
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

/// O melhor bloco depois do primeiro filho lê o id melhor que a janela fixa já achada (`current`).
///
/// Uma janela fixa só acerta o id enquanto o que vem antes e o próprio id têm sempre o mesmo tamanho: com id de largura
/// variável ela perde parte das respostas e, nas outras, casa pedaços de valores por coincidência, que mudam de uma
/// captura para outra. Por isso o critério não depende de quais pares ela formou. O bloco toma o lugar quando pareia e
/// distingue ao menos tanto quanto ela; parear mais sozinho não basta, porque um conteúdo repetido também pareia.
///
/// No empate de pares e de valores distintos, quem decide é quantos pedidos o valor identifica sozinho: um conteúdo
/// repetido (um nome ecoado) pareia pela ordem e trocaria o id quando as respostas chegam fora de ordem.
///
/// Sem eco nenhum, o bloco precisa parear quase todas as respostas: um eco que só parte dos tipos carrega trocaria o
/// pareamento por ordem por um parcial.
fn block_reads_better(block: (&Echo, usize), current: Option<(&Echo, usize)>, responses: usize) -> bool {
    let (block, block_pairs) = block;
    match current {
        Some((current, pairs)) => {
            let tie = block_pairs == pairs && block.distinct == current.distinct;
            block_pairs >= pairs && block.distinct >= current.distinct && (!tie || block.unique >= current.unique)
        }
        None => block_pairs as f32 >= MIN_ECHO_MATCH * responses as f32,
    }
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
        Extract::Node(steps) => format!("TLV block at child path {:?}", steps.as_slice()),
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
        Extract::Node(steps) => PairingMethod::NodeEcho { steps: *steps },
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
    // Depois das janelas: um eco que uma janela fixa já acha continua sendo dela (empate fica com a primeira).
    candidates.extend(node_candidates(0..1));
    let paired = |echo: Echo| {
        let (pairs, responses) = pair_by_echo(sessions, bytes, keys, &echo);
        (echo, pairs, responses)
    };
    let mut found = detect_echo(sessions, bytes, &candidates).map(paired);
    // Só a janela fixa depende do tamanho do que vem antes: um eco já lido por bloco ou por token de texto fica.
    if found
        .as_ref()
        .is_none_or(|(echo, ..)| matches!(echo.extract, Extract::Window { .. }))
        && let Some((block, block_pairs, responses)) =
            detect_echo(sessions, bytes, &node_candidates(1..MAX_NODE_CHILD)).map(paired)
        && block_reads_better(
            (&block, block_pairs.len()),
            found.as_ref().map(|(echo, pairs, _)| (echo, pairs.len())),
            responses,
        )
    {
        found = Some((block, block_pairs, responses));
    }
    if let Some((echo, pairs, responses)) = found
        && !pairs.is_empty()
    {
        let matched_share = pairs.len() as f32 / responses.max(1) as f32;
        return Some(PairingResult {
            confidence: matched_share * confidence_from_count(pairs.len()),
            evidence: vec![
                format!(
                    "{} of the request come back unchanged in the response ({} distinct value(s) in {} response(s))",
                    echo_description(&echo.extract),
                    echo.distinct,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn block(tag: u8, value: &[u8]) -> Vec<u8> {
        let size = u8::try_from(value.len()).expect("short block");
        let mut out = vec![tag];
        if size > 0x7f {
            out.push(0x81);
        }
        out.push(size);
        out.extend_from_slice(value);
        out
    }

    /// `[versão, nome, operação [id, ...], dados]`: com 128 bytes de dados ou mais o comprimento externo ganha um byte
    /// e tudo que vem depois anda uma posição.
    fn message(operation: u8, id: u32, data: usize) -> Vec<u8> {
        let mut inner = block(0x02, &id.to_be_bytes());
        inner.extend(block(0x02, &[0]));
        let mut outer = block(0x02, &[1]);
        outer.extend(block(0x04, b"public"));
        outer.extend(block(operation, &inner));
        outer.extend(block(0x04, &vec![0x55; data]));
        block(0x30, &outer)
    }

    /// `[operação [id], [nome]]`: o nome ecoado se repete na sessão, o id não.
    fn named(operation: u8, id: u8, name: u8) -> Vec<u8> {
        let mut outer = block(operation, &block(0x02, &[0x40, id]));
        outer.extend(block(0x30, &block(0x04, &[name; 4])));
        block(0x30, &outer)
    }

    /// Os ids recomeçam a cada sessão e há tantos nomes quanto ids ao todo: pares e valores distintos empatam.
    #[test]
    fn given_ids_restarting_per_session_and_a_repeated_name_when_pairing_then_the_id_keeps_the_pairing() {
        let mut messages = Vec::new();
        let mut sessions = Vec::new();
        for session_index in 0..4u8 {
            let mut session = SessionMessages {
                requests: Vec::new(),
                responses: Vec::new(),
            };
            let name = |id: u8| 0x61 + session_index * 2 + id / 4;
            for id in 0..8u8 {
                session.requests.push(messages.len());
                messages.push(named(0xa0, id, name(id)));
            }
            // As respostas chegam na ordem inversa.
            for id in (0..8u8).rev() {
                session.responses.push(messages.len());
                messages.push(named(0xa2, id, name(id)));
            }
            sessions.push(session);
        }
        let bytes: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
        let keys = vec![None; bytes.len()];

        let result = pair(&sessions, &bytes, &keys, None).expect("pairing");

        assert_eq!(result.pairs.len(), 32);
        for (request, response) in result.pairs {
            // Pedido e resposta têm o mesmo tamanho e só diferem na operação.
            assert_eq!(bytes[request][4..], bytes[response][4..], "{:?}", result.method);
        }
    }

    #[test]
    fn given_a_few_responses_with_a_longer_header_when_pairing_then_the_id_is_read_by_its_block() {
        let messages: Vec<Vec<u8>> = (0..40u32)
            .flat_map(|n| {
                let id = 0x1100_0000 + n * 0x0001_0307;
                let data = if n % 20 == 7 { 120 } else { 4 };
                [message(0xa0, id, 4), message(0xa2, id, data)]
            })
            .collect();
        let bytes: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
        let session = SessionMessages {
            requests: (0..bytes.len()).step_by(2).collect(),
            responses: (1..bytes.len()).step_by(2).collect(),
        };
        let keys = vec![None; bytes.len()];

        let result = pair(&[session], &bytes, &keys, None).expect("pairing");

        assert!(
            matches!(result.method, PairingMethod::NodeEcho { steps } if steps.as_slice() == [2, 0]),
            "{:?}",
            result.method
        );
        assert_eq!(result.pairs.len(), 40);
    }
}
