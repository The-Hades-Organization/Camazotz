//! Etapa de tipos: agrupa as mensagens separadas pelo enquadramento em tipos, acha o campo de opcode, registra o
//! sentido de cada tipo e pareia pedidos com respostas.
//!
//! Índice de mensagem: posição na concatenação das mensagens de `FlowAnalysis::messages`, na ordem dos fluxos.
//! É o que todas as evidências citam; `TypeAnalysis::messages` diz onde cada índice mora.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use camazotz_capture::{Direction, SessionId};
use camazotz_spec::{MessageRole, MessageType, TypeKey, first_body_element};

use crate::analyze::FlowAnalysis;
use crate::cluster::{Clustering, cluster};
use crate::flow::Flow;
use crate::framing::{Framing, LengthEncoding, confidence_from_count};
use crate::opcode::{self, OpcodeField, Proposal};
use crate::pairing::{self, PairingMethod, PairingResult, SessionMessages};
use crate::tlv_key;
use crate::type_key::{self, KeyField};

/// Parcela mínima das respostas de um tipo ligadas ao mesmo tipo de pedido para registrar a ligação.
const MIN_LINK_SHARE: f32 = 0.5;
/// Parte mínima dos pares de uma resposta que um tipo de pedido precisa ter para entrar no vínculo dos pedidos TLV que
/// dividem a tag externa quando só a ordem os liga: abaixo disso são pares espúrios, não um método. Com id ecoado cada
/// par está provado e o piso não vale (a escrita é poucos por cento de cada tipo de resposta).
const MIN_TLV_LINK_SHARE: f32 = 0.1;

/// Parcela mínima de um sentido em linhas de pedido de alvo absoluto para o método ser a chave.
const MIN_METHOD_SHARE: f32 = 0.9;

/// Mínimo de respostas para tratar o par de tags comum como um tipo compartilhado.
const MIN_SHARED_RESPONSES: usize = 4;

/// Se o segundo tipo de pedido leva esta parcela das respostas, a ligação é ambígua.
const AMBIGUOUS_LINK_SHARE: f32 = 0.3;

/// Onde uma mensagem está: no fluxo e na faixa dentro de `Flow::data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageRef {
    pub flow: usize,
    pub range: Range<usize>,
    pub session: SessionId,
    pub direction: Direction,
}

/// O campo de opcode de um sentido, com a nota de confiança e a evidência.
#[derive(Debug, Clone, PartialEq)]
pub struct OpcodeDecision {
    pub direction: Direction,
    pub field: OpcodeField,
    pub confidence: f32,
    pub evidence: Vec<String>,
}

/// Valor de opcode de um tipo, com a posição onde é lido.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpcodeValue {
    pub field: OpcodeField,
    pub value: u64,
}

/// A que tipo de pedido um tipo de resposta responde.
#[derive(Debug, Clone, PartialEq)]
pub struct Pairing {
    /// `id` do tipo de pedido.
    pub request_type: String,
    pub confidence: f32,
    /// Pares (pedido, resposta) que sustentam a ligação, como índices de mensagem.
    pub pairs: Vec<(usize, usize)>,
    pub evidence: Vec<String>,
    /// Outros tipos de pedido que a mesma resposta também responde (JSON por linha: uma resposta sem método atende a
    /// todos os métodos). Vazio quando a resposta responde a um tipo só.
    pub also: Vec<AlsoPairing>,
}

/// Um tipo de pedido além do principal a que uma resposta responde, com os pares que o sustentam.
#[derive(Debug, Clone, PartialEq)]
pub struct AlsoPairing {
    pub request_type: String,
    pub pairs: Vec<(usize, usize)>,
}

impl Pairing {
    /// Todos os vínculos da resposta: o principal e depois os adicionais, cada um com o `id` do tipo de pedido e os
    /// pares (pedido, resposta) que o sustentam.
    pub fn links(&self) -> impl Iterator<Item = (&str, &[(usize, usize)])> {
        std::iter::once((self.request_type.as_str(), self.pairs.as_slice())).chain(
            self.also
                .iter()
                .map(|link| (link.request_type.as_str(), link.pairs.as_slice())),
        )
    }
}

/// Um tipo de mensagem inferido.
#[derive(Debug, Clone, PartialEq)]
pub struct InferredType {
    pub id: String,
    pub direction: Direction,
    pub role: MessageRole,
    /// Ausente quando o tipo vem só da estrutura (nenhum campo de opcode).
    pub opcode: Option<OpcodeValue>,
    /// Chave de tipo textual (token do cabeçalho), quando o protocolo é texto/híbrido e não há opcode.
    pub type_key: Option<TypeKey>,
    /// Presente só em respostas, quando o pareamento aponta um tipo de pedido.
    pub responds_to: Option<Pairing>,
    /// Índices das mensagens do tipo: a evidência da decisão.
    pub messages: Vec<usize>,
    pub confidence: f32,
    pub evidence: Vec<String>,
}

impl InferredType {
    /// O tipo no modelo de `camazotz-spec`. Os campos ficam vazios: a divisão em campos é de outra etapa.
    pub fn to_message_type(&self) -> MessageType {
        MessageType {
            id: self.id.clone(),
            opcode: self.opcode.map(|opcode| camazotz_spec::Opcode {
                offset: opcode.field.offset,
                width: opcode.field.width,
                endianness: opcode.field.endianness,
                mask: opcode.field.mask,
                value: opcode.value,
            }),
            type_key: self.type_key.clone(),
            direction: match self.direction {
                Direction::ToDevice => camazotz_spec::Direction::ClientToDevice,
                Direction::FromDevice => camazotz_spec::Direction::DeviceToClient,
            },
            role: self.role,
            responds_to: self.responds_to.as_ref().map(|pairing| pairing.request_type.clone()),
            responds_to_also: self.responds_to.as_ref().map_or_else(Vec::new, |pairing| {
                pairing.also.iter().map(|link| link.request_type.clone()).collect()
            }),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields: Vec::new(),
        }
    }
}

/// Como os pedidos foram ligados às respostas na captura inteira.
#[derive(Debug, Clone, PartialEq)]
pub struct PairingSummary {
    pub method: PairingMethod,
    pub confidence: f32,
    pub evidence: Vec<String>,
}

/// O que a etapa concluiu.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TypeAnalysis {
    pub messages: Vec<MessageRef>,
    /// Ordenados por sentido (para o dispositivo primeiro) e pela primeira mensagem.
    pub types: Vec<InferredType>,
    pub opcodes: Vec<OpcodeDecision>,
    /// Sentido em que as sessões começam a conversa: o dos pedidos. `None` sem mensagens.
    pub request_direction: Option<Direction>,
    pub pairing: Option<PairingSummary>,
    /// Mensagens que não couberam em nenhum tipo (valor de opcode raro, grupo minúsculo): ruído provável.
    pub unassigned: Vec<usize>,
    pub warnings: Vec<String>,
}

impl TypeAnalysis {
    /// Os tipos no modelo de `camazotz-spec`.
    pub fn to_message_types(&self) -> Vec<MessageType> {
        self.types.iter().map(InferredType::to_message_type).collect()
    }
}

/// Faixa de bytes do campo de tamanho do enquadramento: ele explica o tamanho por construção, não é um tipo.
pub(crate) fn framing_field(framing: &Framing) -> Range<usize> {
    match framing {
        Framing::LengthPrefix(prefix) => match prefix.encoding {
            LengthEncoding::Fixed { width, .. } => prefix.offset..prefix.offset + usize::from(width),
            LengthEncoding::Varint => prefix.offset..prefix.offset + 1,
        },
        _ => 0..0,
    }
}

fn direction_label(direction: Direction) -> &'static str {
    match direction {
        Direction::ToDevice => "to_device",
        Direction::FromDevice => "from_device",
    }
}

/// Sentido dos pedidos: o em que a maioria das sessões começa, salvo saudação. Empate fica com o sentido para o
/// dispositivo.
///
/// Quando o dispositivo fala primeiro e, em cada sessão em que isso acontece, manda mais mensagens do que o cliente
/// (que também fala), a primeira é uma saudação que ninguém responde: os pedidos são os do cliente.
fn request_direction(flows: &[Flow], analyses: &[FlowAnalysis], warnings: &mut Vec<String>) -> Option<Direction> {
    let mut initiators: BTreeMap<SessionId, Direction> = BTreeMap::new();
    let mut counts: BTreeMap<SessionId, [usize; 2]> = BTreeMap::new();
    for (flow, analysis) in flows.iter().zip(analyses) {
        initiators.entry(flow.session).or_insert(flow.direction);
        counts.entry(flow.session).or_default()[usize::from(flow.direction == Direction::FromDevice)] +=
            analysis.messages.len();
    }
    let from_device = initiators.values().filter(|d| **d == Direction::FromDevice).count();
    let to_device = initiators.len() - from_device;
    if initiators.is_empty() {
        None
    } else if from_device > to_device {
        let greeted = initiators
            .iter()
            .filter(|(_, direction)| **direction == Direction::FromDevice)
            .all(|(session, _)| {
                counts
                    .get(session)
                    .is_some_and(|[client, device]| *client > 0 && device > client)
            });
        if greeted {
            warnings.push(
                "the device speaks first and sends more messages than the client in every session: its first message is read as an unanswered greeting, and the client direction carries the requests"
                    .to_string(),
            );
            Some(Direction::ToDevice)
        } else {
            Some(Direction::FromDevice)
        }
    } else {
        Some(Direction::ToDevice)
    }
}

fn collect_messages<'a>(
    flows: &'a [Flow],
    analyses: &[FlowAnalysis],
    warnings: &mut Vec<String>,
) -> (Vec<MessageRef>, Vec<&'a [u8]>) {
    let mut refs = Vec::new();
    let mut bytes = Vec::new();
    for (index, (flow, analysis)) in flows.iter().zip(analyses).enumerate() {
        if analysis.messages.is_empty() && !flow.data.is_empty() {
            warnings.push(format!(
                "flow {index} (session {}) has no separated messages and was left out of the type analysis",
                flow.session.0
            ));
        }
        for range in &analysis.messages {
            refs.push(MessageRef {
                flow: index,
                range: range.clone(),
                session: flow.session,
                direction: flow.direction,
            });
            bytes.push(&flow.data[range.clone()]);
        }
    }
    (refs, bytes)
}

/// Um grupo de mensagens que virou tipo, antes de receber id e papel.
struct Group {
    opcode: Option<OpcodeValue>,
    type_key: Option<TypeKey>,
    /// Índices globais de mensagem.
    members: Vec<usize>,
    confidence: f32,
    evidence: Vec<String>,
}

fn groups_from_opcode(proposal: &Proposal, indexes: &[usize], total: usize) -> Vec<Group> {
    proposal
        .groups
        .iter()
        .map(|(value, members)| {
            let per_type = confidence_from_count(members.len());
            Group {
                opcode: Some(OpcodeValue {
                    field: proposal.field,
                    value: *value,
                }),
                type_key: None,
                members: members.iter().map(|member| indexes[*member]).collect(),
                confidence: proposal.confidence * per_type,
                evidence: vec![format!(
                    "value {value:#x} at bytes {}..{} in {} of {total} message(s)",
                    proposal.field.offset,
                    proposal.field.offset + proposal.field.width,
                    members.len()
                )],
            }
        })
        .collect()
}

fn groups_from_clusters(clustering: &Clustering, indexes: &[usize], total: usize) -> Vec<Group> {
    let single = clustering.clusters.len() == 1;
    clustering
        .clusters
        .iter()
        .map(|cluster| {
            let mut evidence = vec![format!(
                "{} of {total} message(s) share the same header structure and a similar size ({:.0}% similarity)",
                cluster.members.len(),
                cluster.cohesion * 100.0
            )];
            if single {
                evidence.push("no byte position separates the messages into more than one type".to_string());
            }
            Group {
                opcode: None,
                type_key: None,
                members: cluster.members.iter().map(|member| indexes[*member]).collect(),
                confidence: cluster.cohesion * confidence_from_count(cluster.members.len()),
                evidence,
            }
        })
        .collect()
}

/// Grupos pela chave de bloco TLV: sem opcode nem chave textual na especificação, como os grupos por agrupamento.
fn groups_from_tlv_key(proposal: &tlv_key::Proposal, indexes: &[usize], total: usize) -> Vec<Group> {
    proposal
        .groups
        .iter()
        .map(|(value, members)| Group {
            opcode: None,
            type_key: None,
            members: members.iter().map(|member| indexes[*member]).collect(),
            confidence: proposal.confidence * confidence_from_count(members.len()),
            evidence: vec![match proposal.child_index {
                Some(index) => format!(
                    "outer tag and the tag of inner block {index} are {value} in {} of {total} message(s)",
                    members.len()
                ),
                None => format!("the first byte is {value} in {} of {total} message(s)", members.len()),
            }],
        })
        .collect()
}

fn groups_from_type_key(proposal: &type_key::Proposal, indexes: &[usize], total: usize) -> Vec<Group> {
    proposal
        .groups
        .iter()
        .map(|(value, members)| Group {
            opcode: None,
            type_key: Some(TypeKey {
                index: proposal.field.index,
                separator: proposal.field.separator,
                value: value.clone(),
            }),
            members: members.iter().map(|member| indexes[*member]).collect(),
            confidence: type_key::group_confidence(proposal, members.len()),
            evidence: {
                let mut evidence = vec![format!(
                    "token {} (separator {:#04x}) of the header is {value:?} in {} of {total} message(s)",
                    proposal.field.index,
                    proposal.field.separator,
                    members.len()
                )];
                if members.len() == 1 {
                    evidence.push(
                        "seen once: the key position is set by the other messages, the value itself does not recur"
                            .to_string(),
                    );
                }
                evidence
            },
        })
        .collect()
}

/// As duas primeiras tags de uma mensagem que é um bloco TLV externo inteiro: a externa e a do primeiro bloco interno.
fn two_level_tags(message: &[u8]) -> Option<(u8, u8)> {
    if !is_outer_tlv_block(message) {
        return None;
    }
    Some((*message.first()?, *tlv_key::outer_value(message)?.first()?))
}

/// Quando os pedidos se separam pela tag de segundo nível e todas as respostas dividem a externa e a de segundo nível,
/// as respostas são um tipo só: nenhum byte delas diz a que pedido respondem, e agrupá-las pelo resto do conteúdo
/// inventaria tipos ligados ao pedido errado. Quem liga cada uma é o id ecoado.
fn shared_response_group(responses: &[&[u8]], requests: &[&[u8]], indexes: &[usize]) -> Option<Group> {
    let (outer, inner) = two_level_tags(responses.first()?)?;
    if responses.len() < MIN_SHARED_RESPONSES
        || responses
            .iter()
            .any(|message| two_level_tags(message) != Some((outer, inner)))
    {
        return None;
    }
    let asked: BTreeSet<u8> = requests
        .iter()
        .map(|message| {
            two_level_tags(message)
                .filter(|(tag, _)| *tag == outer)
                .map(|(_, inner)| inner)
        })
        .collect::<Option<_>>()?;
    (asked.len() >= 2).then(|| Group {
        opcode: None,
        type_key: None,
        members: indexes.to_vec(),
        confidence: confidence_from_count(responses.len()),
        evidence: vec![format!(
            "all {} message(s) share the outer tag {outer:02x} and the second-level tag {inner:02x}, while the requests use {} second-level tags",
            responses.len(),
            asked.len()
        )],
    })
}

/// Onde a chave textual de uma mensagem em bloco de cabeçalhos pode estar.
struct KeyView<'a> {
    bytes: &'a [u8],
    /// A vista acaba no meio da linha: só o espaço separa os mesmos tokens aqui e na mensagem inteira.
    cut_inside_line: bool,
    /// O método, numa linha de pedido de alvo absoluto.
    method: Option<&'a str>,
}

/// `Nome/1.0`: a versão que abre uma linha de estado ou fecha uma linha de pedido.
fn is_version(token: &[u8]) -> bool {
    let Some(slash) = token.iter().position(|byte| *byte == b'/') else {
        return false;
    };
    let (name, number) = token.split_at(slash);
    !name.is_empty()
        && name.iter().all(u8::is_ascii_alphabetic)
        && matches!(number, [_, major, b'.', minor] if major.is_ascii_digit() && minor.is_ascii_digit())
}

/// A linha depois da linha inicial é vazia ou um cabeçalho `Nome: valor`.
fn opens_header_block(after: &[u8]) -> bool {
    let name = after
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        .count();
    after.starts_with(b"\r\n") || (name > 0 && after.get(name) == Some(&b':'))
}

/// A mensagem é um bloco de cabeçalhos que abre com uma linha de estado.
fn is_status_line(message: &[u8]) -> bool {
    let view = key_view(message);
    view.bytes.len() < message.len() && view.bytes.split(|byte| *byte == b' ').next().is_some_and(is_version)
}

/// Num bloco de cabeçalhos a chave sai só da linha inicial: os valores dos cabeçalhos mudam de tamanho e de ordem de um
/// cliente para outro. Na linha de estado vale até o código. Na linha de pedido com alvo absoluto (ou `*`) vale só o
/// método: o alvo leva o endereço do dispositivo. Outra mensagem fica inteira.
fn key_view(message: &[u8]) -> KeyView<'_> {
    let whole = KeyView {
        bytes: message,
        cut_inside_line: false,
        method: None,
    };
    let Some(end) = message.windows(2).position(|pair| pair == b"\r\n") else {
        return whole;
    };
    let line = &message[..end];
    if !opens_header_block(&message[end + 2..]) {
        return whole;
    }
    let tokens: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
    let cut = match tokens.as_slice() {
        [version, code, ..] if is_version(version) => Some(version.len() + 1 + code.len()),
        [method, target, version] if is_version(version) => {
            (*target == b"*" || target.windows(3).any(|part| part == b"://")).then_some(method.len())
        }
        _ => return whole,
    };
    let method = tokens
        .first()
        .filter(|first| cut == Some(first.len()))
        .filter(|first| first.iter().all(|byte| byte.is_ascii_uppercase() || *byte == b'_'))
        .and_then(|first| std::str::from_utf8(first).ok());
    // O espaço depois do último token fica na vista: sem ele, o separador NUL leria a vista cortada como um token só.
    let cut = cut.map(|cut| line.len().min(cut + 1));
    KeyView {
        bytes: cut.map_or(line, |cut| &line[..cut]),
        cut_inside_line: cut.is_some_and(|cut| cut < line.len()),
        method,
    }
}

/// Pedidos de alvo absoluto: a gramática da linha já diz que o método é a chave. Não vale o teto de valores distintos
/// da busca estatística, que uma captura curta com poucas repetições de cada método estoura.
fn method_key(views: &[KeyView]) -> Option<type_key::Proposal> {
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut noise = Vec::new();
    for (position, view) in views.iter().enumerate() {
        match view.method {
            Some(method) => groups.entry(method.to_owned()).or_default().push(position),
            None => noise.push(position),
        }
    }
    let coverage = 1.0 - noise.len() as f32 / views.len().max(1) as f32;
    (views.len() >= type_key::MIN_MESSAGES && coverage >= MIN_METHOD_SHARE).then(|| type_key::Proposal {
        field: KeyField {
            separator: b' ',
            index: 0,
        },
        coverage,
        confidence: coverage,
        single_count: groups.values().filter(|members| members.len() == 1).count(),
        groups,
        noise,
    })
}

/// A chave textual do sentido, procurada na linha inicial quando a mensagem é um bloco de cabeçalhos.
fn detect_type_key(
    members: &[&[u8]],
    sessions: &[SessionId],
    preferred: Option<KeyField>,
) -> Option<type_key::Proposal> {
    let views: Vec<KeyView> = members.iter().map(|message| key_view(message)).collect();
    if let Some(proposal) = method_key(&views) {
        return Some(proposal);
    }
    let bytes: Vec<&[u8]> = views.iter().map(|view| view.bytes).collect();
    let spaces_only = views.iter().any(|view| view.cut_inside_line);
    type_key::detect(&bytes, sessions, preferred).filter(|proposal| !spaces_only || proposal.field.separator == b' ')
}

/// Pedidos com a mesma chave textual e corpos XML de operações diferentes viram um grupo por operação. Só divide quando
/// toda mensagem do grupo tem o elemento: sem ele não haveria como o simulador reconhecê-la.
fn split_by_body_element(groups: Vec<Group>, proposal: &type_key::Proposal, bytes: &[&[u8]]) -> Vec<Group> {
    let mut out = Vec::new();
    for group in groups {
        let mut by_element: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let all = group.members.iter().all(|member| {
            first_body_element(bytes[*member])
                .map(|element| by_element.entry(element).or_default().push(*member))
                .is_some()
        });
        if !all || by_element.len() < 2 {
            out.push(group);
            continue;
        }
        for (element, members) in by_element {
            let mut evidence = group.evidence.clone();
            evidence.push(format!(
                "the body of {} of those message(s) carries the element {element:?}",
                members.len()
            ));
            out.push(Group {
                opcode: None,
                type_key: group.type_key.clone(),
                confidence: type_key::group_confidence(proposal, members.len()),
                members,
                evidence,
            });
        }
    }
    out
}

/// Nomes dos cabeçalhos de um bloco, na ordem e em minúsculas (o nome não distingue caixa).
fn header_names(message: &[u8]) -> Vec<Vec<u8>> {
    message
        .split(|byte| *byte == b'\n')
        .skip(1)
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .take_while(|line| !line.is_empty())
        .filter_map(|line| {
            let colon = line.iter().position(|byte| *byte == b':')?;
            Some(line[..colon].to_ascii_lowercase())
        })
        .collect()
}

/// Respostas de linha de estado com cabeçalhos diferentes viram um grupo por lista de nomes: num grupo só, um valor
/// que vem em parte delas (o id de sessão que o dispositivo atribui) não ganha campo e é comparado byte a byte. A lista
/// que continua outra fica com ela, como cabeçalho opcional no fim: separá-las impediria o simulador, que escolhe entre
/// respostas de um mesmo tipo, de preferir a completa. Grupo com chave textual não se divide: a especificação não teria
/// como distinguir dois tipos de mesma chave.
fn split_by_header_names(groups: Vec<Group>, bytes: &[&[u8]]) -> Vec<Group> {
    let mut out = Vec::new();
    for group in groups {
        let status_lines = group.opcode.is_none()
            && group.type_key.is_none()
            && group.members.iter().all(|member| is_status_line(bytes[*member]));
        if !status_lines {
            out.push(group);
            continue;
        }
        let mut by_list: BTreeMap<Vec<Vec<u8>>, Vec<usize>> = BTreeMap::new();
        for member in &group.members {
            by_list.entry(header_names(bytes[*member])).or_default().push(*member);
        }
        // Na ordem lexicográfica, as listas que continuam um prefixo vêm logo depois dele.
        let mut by_names: Vec<(Vec<Vec<u8>>, Vec<usize>)> = Vec::new();
        for (list, members) in by_list {
            match by_names.last_mut() {
                Some((prefix, joined)) if list.starts_with(prefix) => joined.extend(members),
                _ => by_names.push((list, members)),
            }
        }
        if by_names.len() < 2 {
            out.push(group);
            continue;
        }
        for (list, mut members) in by_names {
            members.sort_unstable();
            let mut evidence = group.evidence.clone();
            evidence.push(format!(
                "{} of those message(s) carry the header(s) {:?}, alone or followed by others",
                members.len(),
                String::from_utf8_lossy(&list.join(&b','))
            ));
            out.push(Group {
                opcode: None,
                type_key: None,
                confidence: group.confidence.min(confidence_from_count(members.len())),
                members,
                evidence,
            });
        }
    }
    out
}

/// Infere os tipos a partir dos fluxos e da análise de mensagens (`analyses[i]` é a análise de `flows[i]`).
pub fn infer_types(flows: &[Flow], analyses: &[FlowAnalysis]) -> TypeAnalysis {
    let mut result = TypeAnalysis::default();
    let (refs, bytes) = collect_messages(flows, analyses, &mut result.warnings);
    result.request_direction = request_direction(flows, analyses, &mut result.warnings);
    let request_direction = result.request_direction.unwrap_or(Direction::ToDevice);
    // Chave textual achada no primeiro sentido: o outro sentido tenta a mesma antes de procurar outra.
    let mut key_field: Option<KeyField> = None;

    for direction in [Direction::ToDevice, Direction::FromDevice] {
        let indexes: Vec<usize> = (0..refs.len())
            .filter(|index| refs[*index].direction == direction)
            .collect();
        if indexes.is_empty() {
            continue;
        }
        let members: Vec<&[u8]> = indexes.iter().map(|index| bytes[*index]).collect();
        let excluded = indexes
            .first()
            .map(|first| framing_field(&analyses[refs[*first].flow].framing.framing))
            .unwrap_or(0..0);
        let role = if direction == request_direction {
            MessageRole::Request
        } else {
            MessageRole::Response
        };
        let sessions: Vec<SessionId> = indexes.iter().map(|index| refs[*index].session).collect();
        let key_proposal = detect_type_key(&members, &sessions, key_field);
        // Com chave textual no cabeçalho, um "opcode" feito só de texto é rastro de identificador, não tipo.
        let opcode_proposal = opcode::detect(&members, &excluded)
            .filter(|proposal| key_proposal.is_none() || !opcode::is_textual(&proposal.field, &members));
        let requests: Vec<&[u8]> = (0..refs.len())
            .filter(|index| refs[*index].direction == request_direction)
            .map(|index| bytes[index])
            .collect();
        let shared_response = (role == MessageRole::Response)
            .then(|| shared_response_group(&members, &requests, &indexes))
            .flatten();
        let mut groups = match opcode_proposal.filter(|_| shared_response.is_none()) {
            Some(proposal) => {
                let mut evidence = vec![format!(
                    "the value at bytes {}..{} explains {:.0}% of the variation in other header bytes or in the message size, with {} distinct value(s)",
                    proposal.field.offset,
                    proposal.field.offset + proposal.field.width,
                    proposal.gain * 100.0,
                    proposal.groups.len()
                )];
                for alternative in &proposal.alternatives {
                    evidence.push(format!(
                        "also plausible: bytes {}..{}",
                        alternative.offset,
                        alternative.offset + alternative.width
                    ));
                }
                result.opcodes.push(OpcodeDecision {
                    direction,
                    field: proposal.field,
                    confidence: proposal.confidence,
                    evidence,
                });
                result
                    .unassigned
                    .extend(proposal.noise.iter().map(|noise| indexes[*noise]));
                groups_from_opcode(&proposal, &indexes, members.len())
            }
            None => {
                if let Some(group) = shared_response {
                    vec![group]
                } else if let Some(proposal) = key_proposal {
                    key_field = Some(proposal.field);
                    result
                        .unassigned
                        .extend(proposal.noise.iter().map(|noise| indexes[*noise]));
                    let groups = groups_from_type_key(&proposal, &indexes, members.len());
                    if role == MessageRole::Request {
                        split_by_body_element(groups, &proposal, &bytes)
                    } else {
                        groups
                    }
                } else if let Some(proposal) = tlv_key::detect(&members) {
                    result
                        .unassigned
                        .extend(proposal.noise.iter().map(|noise| indexes[*noise]));
                    groups_from_tlv_key(&proposal, &indexes, members.len())
                } else {
                    let clustering = cluster(&members);
                    result
                        .unassigned
                        .extend(clustering.noise.iter().map(|noise| indexes[*noise]));
                    groups_from_clusters(&clustering, &indexes, members.len())
                }
            }
        };
        if role == MessageRole::Response {
            groups = split_by_header_names(groups, &bytes);
        }
        groups.sort_by_key(|group| group.members[0]);
        // Chave textual repetida entre grupos: o id leva o elemento do corpo que os separa.
        let shared: BTreeSet<String> = groups
            .iter()
            .enumerate()
            .filter_map(|(at, group)| {
                let value = &group.type_key.as_ref()?.value;
                groups[..at]
                    .iter()
                    .any(|other| other.type_key.as_ref().is_some_and(|key| &key.value == value))
                    .then(|| value.clone())
            })
            .collect();
        for (position, group) in groups.into_iter().enumerate() {
            let id = match (&group.opcode, &group.type_key) {
                (Some(opcode), _) => format!("{}.op_{:#04x}", direction_label(direction), opcode.value),
                (None, Some(key)) => {
                    let element = first_body_element(bytes[group.members[0]]).filter(|_| shared.contains(&key.value));
                    let suffix = element.map(|element| format!("#{element}")).unwrap_or_default();
                    format!("{}.key_{}{suffix}", direction_label(direction), key.value)
                }
                (None, None) => format!("{}.t{:02}", direction_label(direction), position + 1),
            };
            result.types.push(InferredType {
                id,
                direction,
                role,
                opcode: group.opcode,
                type_key: group.type_key,
                responds_to: None,
                messages: group.members,
                confidence: group.confidence,
                evidence: group.evidence,
            });
        }
    }
    result.unassigned.sort_unstable();
    link_requests(&mut result, &refs, &bytes, request_direction, key_field);
    result.messages = refs;
    result
}

/// Pareia pedidos e respostas por sessão e liga cada tipo de resposta ao tipo de pedido mais frequente, ou a vários
/// quando a resposta não diz a que operação responde.
fn link_requests(
    result: &mut TypeAnalysis,
    refs: &[MessageRef],
    bytes: &[&[u8]],
    request_direction: Direction,
    key_field: Option<KeyField>,
) {
    // Chave de tipo de cada mensagem; a pedido e a resposta de um par só se ligam se a chave for a mesma.
    let mut keys: Vec<Option<String>> = vec![None; refs.len()];
    for key in result
        .types
        .iter()
        .filter_map(|kind| kind.type_key.as_ref().map(|key| (kind, key)))
        .filter(|(kind, key)| kind.role == MessageRole::Request || !type_key::is_json_key(key))
    {
        for message in &key.0.messages {
            keys[*message] = Some(key.1.value.clone());
        }
    }
    let mut sessions: BTreeMap<SessionId, SessionMessages> = BTreeMap::new();
    for (index, message) in refs.iter().enumerate() {
        let session = sessions.entry(message.session).or_default();
        if message.direction == request_direction {
            session.requests.push(index);
        } else {
            session.responses.push(index);
        }
    }
    let sessions: Vec<SessionMessages> = sessions.into_values().collect();
    let Some(PairingResult {
        pairs,
        method,
        confidence,
        evidence,
    }) = pairing::pair(&sessions, bytes, &keys, key_field)
    else {
        return;
    };
    result.pairing = Some(PairingSummary {
        method,
        confidence,
        evidence,
    });

    let type_of: BTreeMap<usize, usize> = result
        .types
        .iter()
        .enumerate()
        .flat_map(|(type_index, kind)| kind.messages.iter().map(move |message| (*message, type_index)))
        .collect();
    for response_type in 0..result.types.len() {
        if result.types[response_type].role != MessageRole::Response {
            continue;
        }
        // Pares cuja resposta é deste tipo, agrupados pelo tipo do pedido.
        let mut by_request: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
        for (request, response) in &pairs {
            if type_of.get(response) == Some(&response_type)
                && let Some(request_type) = type_of.get(request)
            {
                by_request.entry(*request_type).or_default().push((*request, *response));
            }
        }
        let total: usize = by_request.values().map(Vec::len).sum();
        let Some((best_type, best_pairs)) = by_request.iter().max_by_key(|(_, pairs)| pairs.len()) else {
            continue;
        };
        let share = best_pairs.len() as f32 / total as f32;
        // Pedidos TLV que dividem a tag externa e uma resposta só (a tag de resposta comum): sem método no pedido nem
        // id ecoado num deslocamento fixo ou, na falta dele, a ordem da sessão. Vale pelo eco, ou pela ordem só quando
        // toda sessão alterna um para um; o tipo do pedido sai da chave de segundo nível (`node_key`).
        let tlv_link: BTreeMap<usize, Vec<(usize, usize)>> = by_request
            .iter()
            .filter(|(_, pairs)| is_echo(method) || pairs.len() as f32 >= MIN_TLV_LINK_SHARE * total as f32)
            .map(|(kind, pairs)| (*kind, pairs.clone()))
            .collect();
        if tlv_link.len() > 1
            && shares_outer_tag(&result.types, &tlv_link, bytes)
            && (is_echo(method)
                || (matches!(method, PairingMethod::Order)
                    && sessions
                        .iter()
                        .all(|session| session.requests.len() == session.responses.len())))
        {
            let linked_total = tlv_link.values().map(Vec::len).sum();
            let basis = if is_echo(method) {
                LinkBasis::EchoedId
            } else {
                LinkBasis::SessionOrder
            };
            result.types[response_type].responds_to = Some(link_all_methods(
                &result.types,
                &tlv_link,
                *best_type,
                linked_total,
                confidence,
                basis,
            ));
            continue;
        }
        // JSON por linha: o método mora no pedido e a resposta é uma só (sem método), então ela responde a um tipo de
        // pedido por método. Com o id ecoado confirmando cada par, o vínculo sai com todos esses tipos; só pela ordem
        // da fila nada prova que a resposta é de um método, e o vínculo fica de fora.
        if by_request.len() > 1 && best_pairs_are_by_method(&result.types[*best_type]) {
            let all_by_method = by_request
                .keys()
                .all(|request| best_pairs_are_by_method(&result.types[*request]));
            let mut linked_to_all = false;
            let echo_pairs = if matches!(method, PairingMethod::Order) {
                // A ordem da fila não prova a que método a resposta responde (notificações do dispositivo a
                // deslocam): refaz os pares pelo id que o pedido manda e a resposta devolve.
                let responses: BTreeSet<usize> = result.types[response_type].messages.iter().copied().collect();
                pair_by_echoed_token(&sessions, bytes, &responses)
            } else {
                Some(
                    pairs
                        .iter()
                        .filter(|(_, response)| type_of.get(response) == Some(&response_type))
                        .copied()
                        .collect(),
                )
            };
            if let (true, Some(echo_pairs)) = (all_by_method, echo_pairs) {
                let mut by_echo: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
                for (request, response) in echo_pairs {
                    if let Some(request_type) = type_of.get(&request) {
                        by_echo.entry(*request_type).or_default().push((request, response));
                    }
                }
                let echo_total = by_echo.values().map(Vec::len).sum();
                let best = by_echo
                    .iter()
                    .max_by_key(|(_, pairs)| pairs.len())
                    .map(|(kind, _)| *kind);
                if let (Some(best), true) = (
                    best,
                    by_echo
                        .keys()
                        .all(|request| best_pairs_are_by_method(&result.types[*request])),
                ) {
                    result.types[response_type].responds_to = Some(link_all_methods(
                        &result.types,
                        &by_echo,
                        best,
                        echo_total,
                        confidence,
                        LinkBasis::EchoedId,
                    ));
                    linked_to_all = true;
                }
            }
            if linked_to_all {
                continue;
            }
            // O id ecoado não confirmou todos os pares: segue para o vínculo simples abaixo, avisando.
            result.warnings.push(format!(
                "responses of type {} could not be tied to every method by an echoed id: linking the most common request type only",
                result.types[response_type].id
            ));
        }
        // Linha de estado não diz a que operação responde: o mesmo código atende a todos os pedidos com que tem par.
        // Ligar só ao mais frequente deixaria os demais sem troca gravada no simulador.
        // Não vale para o tipo por opcode: ali a linha de estado divide o sentido com dados que não
        // são resposta, e o vínculo restringiria o simulador a pares que a ordem da sessão não prova.
        if by_request.len() > 1
            && result.types[response_type].opcode.is_none()
            && result.types[response_type]
                .messages
                .iter()
                .all(|message| is_status_line(bytes[*message]))
        {
            result.types[response_type].responds_to = Some(link_all_methods(
                &result.types,
                &by_request,
                *best_type,
                total,
                confidence,
                LinkBasis::StatusLine,
            ));
            continue;
        }
        if share < MIN_LINK_SHARE {
            result.warnings.push(format!(
                "responses of type {} are split among several request types: no link recorded",
                result.types[response_type].id
            ));
            continue;
        }
        let ambiguous = by_request
            .iter()
            .any(|(other, pairs)| other != best_type && pairs.len() as f32 / total as f32 >= AMBIGUOUS_LINK_SHARE);
        let mut link_evidence = vec![format!(
            "{} of {total} paired response(s) of this type answer requests of type {}",
            best_pairs.len(),
            result.types[*best_type].id
        )];
        let mut link_confidence = share * confidence;
        if ambiguous {
            link_confidence *= 0.85;
            link_evidence.push("another request type also accounts for a large share of the responses".to_string());
        }
        let pairing = Pairing {
            request_type: result.types[*best_type].id.clone(),
            confidence: link_confidence,
            pairs: best_pairs.clone(),
            evidence: link_evidence,
            also: Vec::new(),
        };
        result.types[response_type].responds_to = Some(pairing);
    }
}

/// Quantos pares e quantos valores distintos o id ecoado precisa ter para valer como confirmação.
const MIN_ECHO_EVIDENCE: usize = 4;

/// Pareia, em cada sessão, as respostas `responses` ao pedido que manda o mesmo id: um token do texto (cortado pelas
/// aspas do JSON) que volta igual na resposta, único entre os pedidos da sessão e com valores que mudam (não uma
/// constante). `None` quando nenhum token casa quase todas as respostas.
fn pair_by_echoed_token(
    sessions: &[SessionMessages],
    bytes: &[&[u8]],
    responses: &BTreeSet<usize>,
) -> Option<Vec<(usize, usize)>> {
    const MAX_TOKEN: usize = 8;
    let token = |message: usize, index: usize| bytes[message].split(|byte| *byte == type_key::JSON_QUOTE).nth(index);
    let wanted: usize = sessions
        .iter()
        .map(|session| {
            session
                .responses
                .iter()
                .filter(|response| responses.contains(response))
                .count()
        })
        .sum();
    if wanted < MIN_ECHO_EVIDENCE {
        return None;
    }
    (0..MAX_TOKEN).find_map(|index| {
        let mut pairs = Vec::new();
        let mut values: BTreeSet<&[u8]> = BTreeSet::new();
        for session in sessions {
            let mut by_value: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
            for request in &session.requests {
                if let Some(value) = token(*request, index).filter(|value| !value.is_empty()) {
                    by_value.entry(value).or_default().push(*request);
                }
            }
            for response in session.responses.iter().filter(|response| responses.contains(response)) {
                let Some(value) = token(*response, index) else { continue };
                if let Some([request]) = by_value.get(value).map(Vec::as_slice) {
                    pairs.push((*request, *response));
                    values.insert(value);
                }
            }
        }
        (pairs.len() * 10 >= wanted * 9 && values.len() >= MIN_ECHO_EVIDENCE && values.len() * 4 >= pairs.len())
            .then_some(pairs)
    })
}

/// O que sustenta os pares de um vínculo a vários tipos de pedido.
#[derive(Clone, Copy)]
enum LinkBasis {
    EchoedId,
    SessionOrder,
    StatusLine,
}

impl LinkBasis {
    fn text(self) -> &'static str {
        match self {
            Self::EchoedId => "the echoed id confirms each pair",
            Self::SessionOrder => "the session order pairs each response with its request (every session alternates)",
            Self::StatusLine => "a status line names no operation, so each one it was paired with is linked",
        }
    }
}

/// O vínculo de uma resposta sem método a todos os tipos de pedido que ela responde: o mais frequente é o principal e
/// os demais vão em ordem de `id`, para a especificação sair igual a cada execução.
fn link_all_methods(
    types: &[InferredType],
    by_request: &BTreeMap<usize, Vec<(usize, usize)>>,
    best_type: usize,
    total: usize,
    confidence: f32,
    basis: LinkBasis,
) -> Pairing {
    let mut also: Vec<AlsoPairing> = by_request
        .iter()
        .filter(|(request_type, _)| **request_type != best_type)
        .map(|(request_type, pairs)| AlsoPairing {
            request_type: types[*request_type].id.clone(),
            pairs: pairs.clone(),
        })
        .collect();
    also.sort_by(|a, b| a.request_type.cmp(&b.request_type));
    Pairing {
        request_type: types[best_type].id.clone(),
        confidence,
        pairs: by_request[&best_type].clone(),
        evidence: vec![format!(
            "the {total} paired response(s) of this type answer {} request types and {}",
            by_request.len(),
            basis.text()
        )],
        also,
    }
}

/// A mensagem é um bloco TLV externo inteiro: tag construída e comprimento (curto, `0x81` ou `0x82`) que cobre o resto.
fn is_outer_tlv_block(bytes: &[u8]) -> bool {
    let Some((&tag, rest)) = bytes.split_first() else {
        return false;
    };
    if tag & 0x20 == 0 {
        return false;
    }
    match rest {
        [short, ..] if *short < 0x80 => usize::from(*short) + 2 == bytes.len(),
        [0x81, len, ..] => usize::from(*len) + 3 == bytes.len(),
        [0x82, high, low, ..] => usize::from(u16::from_be_bytes([*high, *low])) + 4 == bytes.len(),
        _ => false,
    }
}

/// Todos os tipos de pedido do vínculo são blocos TLV externos, começam pela mesma tag (primeiro byte) e nenhum tem
/// chave própria de tipo.
fn shares_outer_tag(
    types: &[InferredType],
    by_request: &BTreeMap<usize, Vec<(usize, usize)>>,
    bytes: &[&[u8]],
) -> bool {
    let mut first: Option<u8> = None;
    by_request.keys().all(|request| {
        let kind = &types[*request];
        kind.type_key.is_none()
            && kind.messages.iter().all(|message| {
                let data = bytes[*message];
                is_outer_tlv_block(data) && data.first().is_some_and(|tag| *first.get_or_insert(*tag) == *tag)
            })
    })
}

/// O pareamento se apoia num valor que volta na resposta (janela de bytes ou campo de um bloco TLV).
fn is_echo(method: PairingMethod) -> bool {
    matches!(method, PairingMethod::Echo { .. } | PairingMethod::NodeEcho { .. })
}

fn best_pairs_are_by_method(request: &InferredType) -> bool {
    request.type_key.as_ref().is_some_and(type_key::is_json_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_an_absolute_target_when_viewing_the_key_then_only_the_method_is_left() {
        let view = key_view(b"OPTIONS stc://10.0.0.1:554/a STC/1.0\r\nCSeq: 1\r\n\r\n");
        assert_eq!(view.bytes, b"OPTIONS ");
        assert!(view.cut_inside_line);
    }

    #[test]
    fn given_more_methods_than_a_short_capture_repeats_when_detecting_then_the_method_is_still_the_key() {
        let methods = ["OPTIONS", "DESCRIBE", "DESCRIBE", "SETUP", "PLAY", "TEARDOWN"];
        let messages: Vec<Vec<u8>> = methods
            .iter()
            .map(|method| format!("{method} stc://10.0.0.1/a STC/1.0\r\nCSeq: 1\r\n\r\n").into_bytes())
            .collect();
        let refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
        let proposal = detect_type_key(&refs, &[SessionId(0); 6], None).expect("a key");
        assert_eq!(proposal.groups.len(), 5);
        assert_eq!(proposal.groups["DESCRIBE"], vec![1, 2]);
    }

    #[test]
    fn given_a_path_target_when_viewing_the_key_then_the_request_line_is_left() {
        let view = key_view(b"POST /svc/a HTTP/1.1\r\nContent-Length: 275\r\n\r\nbody");
        assert_eq!(view.bytes, b"POST /svc/a HTTP/1.1");
        assert!(!view.cut_inside_line);
    }

    #[test]
    fn given_a_status_line_when_viewing_the_key_then_it_ends_at_the_code() {
        let view = key_view(b"HTTP/1.1 404 Not Found\r\n\r\n");
        assert_eq!(view.bytes, b"HTTP/1.1 404 ");
    }

    /// Divide um grupo só, com todas as mensagens, e devolve os membros de cada grupo resultante.
    fn split(messages: &[&[u8]]) -> Vec<Vec<usize>> {
        let group = Group {
            opcode: None,
            type_key: None,
            members: (0..messages.len()).collect(),
            confidence: 1.0,
            evidence: Vec::new(),
        };
        let mut members: Vec<Vec<usize>> = split_by_header_names(vec![group], messages)
            .into_iter()
            .map(|group| group.members)
            .collect();
        members.sort();
        members
    }

    #[test]
    fn given_status_replies_with_different_headers_when_splitting_then_each_header_list_is_a_group() {
        let messages: [&[u8]; 3] = [
            b"STC/1.0 200 OK\r\nCSeq: 1\r\nSession: 0a1b\r\n\r\n",
            b"STC/1.0 200 OK\r\nCSeq: 2\r\nPublic: PLAY\r\n\r\n",
            b"STC/1.0 200 OK\r\ncseq: 3\r\nsession: 2c3d\r\n\r\n",
        ];
        assert_eq!(split(&messages), vec![vec![0, 2], vec![1]]);
    }

    #[test]
    fn given_a_header_added_at_the_end_when_splitting_then_the_replies_stay_together() {
        let messages: [&[u8]; 3] = [
            b"STC/1.0 200 OK\r\nCSeq: 1\r\nSession: 0a1b\r\nInfo: 7\r\n\r\n",
            b"STC/1.0 200 OK\r\nCSeq: 2\r\nSession: 0a1b\r\n\r\n",
            b"STC/1.0 200 OK\r\nCSeq: 3\r\nSession: 0a1b\r\nInfo: 9\r\nMore: 1\r\n\r\n",
        ];
        assert_eq!(split(&messages), vec![vec![0, 1, 2]]);
    }

    #[test]
    fn given_a_group_with_a_text_key_when_splitting_then_it_stays_whole() {
        let messages: [&[u8]; 2] = [
            b"STC/1.0 200 OK\r\nCSeq: 1\r\n\r\n",
            b"STC/1.0 200 OK\r\nPublic: PLAY\r\n\r\n",
        ];
        let group = Group {
            opcode: None,
            type_key: Some(TypeKey {
                index: 1,
                separator: b' ',
                value: "200".to_owned(),
            }),
            members: vec![0, 1],
            confidence: 1.0,
            evidence: Vec::new(),
        };
        assert_eq!(split_by_header_names(vec![group], &messages).len(), 1);
    }

    #[test]
    fn given_a_group_that_is_not_all_status_lines_when_splitting_then_it_stays_whole() {
        let messages: [&[u8]; 2] = [b"STC/1.0 200 OK\r\nCSeq: 1\r\n\r\n", b"\x01\x02"];
        assert_eq!(split(&messages), vec![vec![0, 1]]);
    }

    #[test]
    fn given_a_message_that_is_no_header_block_when_viewing_the_key_then_it_stays_whole() {
        for message in [
            &b"GET name\r\n"[..],
            b"GET /a HTTP/1.1\r\nnot a header",
            b"$\x00\x00\x02ab",
            b"",
        ] {
            assert_eq!(key_view(message).bytes, message);
        }
    }
}
