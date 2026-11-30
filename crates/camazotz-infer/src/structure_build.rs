//! Monta a seção `structures` da especificação a partir dos detectores de estrutura: para cada tipo de mensagem sem
//! corpo JSON, procura um trecho TLV a partir de algum início de campo e descreve a árvore por caminho.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use camazotz_spec::{
    Confidence, Endianness, Field, FieldRule, MessageRole, NodeClass, Occurs, Opcode, SemanticClass, Spec, SpecError,
    Structure, StructureNode, StructureShape, TagForm, ValueLengthRange,
};

use crate::detect_records::Records;
use crate::detect_tlv::{self, Encoding, Fitted, Path};
use crate::flow::Flow;
use crate::framing::confidence_from_count;
use crate::message_types::TypeAnalysis;

/// Quantos campos, do começo do tipo, são candidatos a iniciar a estrutura.
const MAX_START_FIELD: usize = 8;

/// Folhas distintas que uma sequência plana de blocos precisa ter para valer como estrutura.
const MIN_FLAT_LEAVES: usize = 4;

/// Mensagens em que uma folha precisa aparecer para contar como recorrente.
const MIN_RECURRENCE: usize = 3;

/// Quantas mensagens ficam como evidência do campo da estrutura.
const MAX_FIELD_EVIDENCE: usize = 8;

/// Uma estrutura TLV achada para um tipo, antes de resolver os ecos.
struct Found {
    type_index: usize,
    start_field: usize,
    start_offset: usize,
    width: usize,
    fitted: Fitted,
}

/// Acrescenta à especificação as estruturas aninhadas dos tipos de mensagem. Tipo que já tem corpo JSON fica como está;
/// tipo em que nenhuma codificação vale (ou que estoura o teto de nós) fica plano. Sem estrutura a especificação sai
/// igual.
pub fn with_structures(mut spec: Spec, flows: &[Flow], types: &TypeAnalysis) -> Result<Spec, SpecError> {
    let bytes = |message: usize| -> &[u8] {
        let reference = &types.messages[message];
        &flows[reference.flow].data[reference.range.clone()]
    };
    let sessions = |message: usize| types.messages[message].session;
    let message_len = |message: usize| bytes(message).len();

    let mut found: Vec<Found> = Vec::new();
    for (type_index, kind) in types.types.iter().enumerate() {
        let Some(message_type) = spec.messages.iter().find(|candidate| candidate.id == kind.id) else {
            continue;
        };
        if spec.bodies.iter().any(|body| body.message == kind.id) {
            continue;
        }
        let shortest = kind
            .messages
            .iter()
            .map(|message| bytes(*message).len())
            .min()
            .unwrap_or(0);
        for (index, field) in message_type.fields.iter().enumerate().take(MAX_START_FIELD) {
            if field.offset >= shortest || field.is_variable() {
                continue;
            }
            let regions: Vec<(usize, &[u8])> = kind
                .messages
                .iter()
                .filter_map(|message| Some((*message, bytes(*message).get(field.offset..)?)))
                .collect();
            let Some(fitted) = detect_tlv::best_fit(&regions, &sessions, &message_len).filter(describes_a_structure)
            else {
                continue;
            };
            let reference = fitted.members.first().map_or(0, |message| bytes(*message).len());
            found.push(Found {
                type_index,
                start_field: index,
                start_offset: field.offset,
                width: reference.saturating_sub(field.offset).max(1),
                fitted,
            });
            break;
        }
    }

    prefer_dominant_encoding(&mut found, types, &bytes);

    // Cada estrutura entra sozinha e só fica se a especificação continua válida (um eco de outro tipo pode apontar
    // para um campo que a fusão apaga); a que não passa deixa o tipo plano.
    // Pedidos primeiro: o eco de uma resposta se valida contra a estrutura do pedido, que precisa já estar na cópia.
    let mut order: Vec<&Found> = found.iter().collect();
    order.sort_by_key(|item| types.types[item.type_index].direction != camazotz_capture::Direction::ToDevice);
    for item in order {
        let kind = &types.types[item.type_index];
        let echoes = echoes_of(item, &found, types);
        let mut candidate = spec.clone();
        candidate.structures.push(Structure {
            message: kind.id.clone(),
            field: item.start_field,
            shape: StructureShape::Tlv {
                tag: item.fitted.encoding.tag,
                length: item.fitted.encoding.length,
                max_depth: item.fitted.depth.clamp(1, camazotz_spec::MAX_STRUCTURE_DEPTH),
                nodes: nodes_of(item, &echoes, &sessions, &message_len, kind.direction),
            },
        });
        if kind.direction == camazotz_capture::Direction::ToDevice {
            release_flat_echoes(&mut candidate, item, &found, types);
        }
        let message_type = candidate
            .messages
            .iter_mut()
            .find(|message_type| message_type.id == kind.id)
            .expect("tipo já conferido");
        merge_fields(&mut message_type.fields, item);
        if candidate.validate().is_ok() {
            spec = candidate;
            name_by_outer_tag(&mut spec, item, &kind.id, &|tag| {
                (0..types.messages.len()).all(|message| bytes(message).first() == Some(&tag))
            });
        }
    }
    for (type_index, kind) in types.types.iter().enumerate() {
        if found.iter().any(|item| item.type_index == type_index)
            || spec.bodies.iter().any(|body| body.message == kind.id)
        {
            continue;
        }
        let messages: Vec<&[u8]> = kind.messages.iter().map(|message| bytes(*message)).collect();
        let Some(records) = crate::detect_records::detect(&messages) else {
            continue;
        };
        let mut candidate = spec.clone();
        let Some(message_type) = candidate
            .messages
            .iter_mut()
            .find(|message_type| message_type.id == kind.id)
        else {
            continue;
        };
        let evidence: Vec<usize> = records
            .members
            .iter()
            .map(|index| kind.messages[*index])
            .take(8)
            .collect();
        let count_field = rebuild_fields(&mut message_type.fields, &records, &evidence);
        candidate.structures.push(Structure {
            message: kind.id.clone(),
            field: count_field + 1,
            shape: StructureShape::Records {
                count_field: Some(count_field),
                record: record_fields(&records, &evidence),
            },
        });
        if candidate.validate().is_ok() {
            spec = candidate;
        }
    }
    Ok(spec)
}

/// Um protocolo escreve os blocos de um jeito só. Um tipo cujas mensagens têm todas o comprimento na forma longa
/// também fecha com a tag em base 128, que engole os bytes de comprimento e esconde os blocos de dentro (e o eco do
/// id de correlação com eles). Quando uma codificação cobre mais da metade das mensagens estruturadas, o tipo que
/// escolheu outra passa a usá-la, desde que ela feche ao menos as mesmas mensagens.
fn prefer_dominant_encoding<'a>(found: &mut [Found], types: &TypeAnalysis, bytes: &dyn Fn(usize) -> &'a [u8]) {
    let total: usize = found.iter().map(|item| item.fitted.members.len()).sum();
    let covered = |encoding: Encoding| -> usize {
        found
            .iter()
            .filter(|item| item.fitted.encoding == encoding)
            .map(|item| item.fitted.members.len())
            .sum()
    };
    let Some(dominant) = detect_tlv::candidates()
        .into_iter()
        .find(|encoding| covered(*encoding) * 2 > total)
    else {
        return;
    };
    for item in found.iter_mut().filter(|item| item.fitted.encoding != dominant) {
        let regions: Vec<(usize, &[u8])> = types.types[item.type_index]
            .messages
            .iter()
            .filter_map(|message| Some((*message, bytes(*message).get(item.start_offset..)?)))
            .collect();
        // O teto de nós estourado (`Err`) deixa o tipo com a leitura que ele já tinha.
        let Ok(Some(refit)) = detect_tlv::fit(&regions, dominant) else {
            continue;
        };
        if refit.members.len() < item.fitted.members.len() || !describes_a_structure(&refit) {
            continue;
        }
        let reference = refit.members.first().map_or(0, |message| bytes(*message).len());
        item.width = reference.saturating_sub(item.start_offset).max(1);
        item.fitted = refit;
    }
}

/// A leitura descreve uma estrutura de verdade: há bloco dentro de bloco com duas folhas recorrentes, ou ao menos
/// `MIN_FLAT_LEAVES` folhas recorrentes numa sequência plana. Um cabeçalho de comprimento variável seguido de dois ou três campos também fecha como "TLV" por acaso.
fn describes_a_structure(fitted: &Fitted) -> bool {
    // Folha que reaparece em várias mensagens: tag que carrega significado, não coincidência de bytes aleatórios.
    let recurring = fitted
        .leaves
        .values()
        .filter(|samples| samples.iter().map(|leaf| leaf.message).collect::<BTreeSet<_>>().len() >= MIN_RECURRENCE)
        .count();
    let nested = fitted.constructed.iter().any(|path| path.len() >= 2);
    recurring >= if nested { 2 } else { MIN_FLAT_LEAVES }
}

/// Funde os campos de `start_field` até o fim num só campo, que carrega a estrutura.
fn merge_fields(fields: &mut Vec<Field>, item: &Found) {
    fields.truncate(item.start_field);
    let step = item.fitted.members.len().div_ceil(MAX_FIELD_EVIDENCE).max(1);
    fields.push(Field {
        name: format!("field_{:02}", item.start_field),
        offset: item.start_offset,
        width: item.width,
        endianness: Endianness::Big,
        semantics: SemanticClass::Unknown,
        confidence: Confidence::new(f64::from(confidence_from_count(item.fitted.members.len())))
            .expect("confiança em 0..=1"),
        evidence: item.fitted.members.iter().copied().step_by(step).collect(),
        rule: None,
        delimiter: None,
        width_from: None,
    });
}

/// A árvore de um pedido funde os campos a partir do início dela, e a regra plana de eco de uma resposta que apontava
/// para um deles perderia o alvo, o que reprovaria a árvore. A regra sai quando o campo que a carrega também vai para
/// uma árvore, que o absorve.
fn release_flat_echoes(spec: &mut Spec, request: &Found, all: &[Found], types: &TypeAnalysis) {
    let request_id = &types.types[request.type_index].id;
    for response in spec.messages.iter_mut().filter(|message| message.answers(request_id)) {
        let Some(own) = all.iter().find(|other| types.types[other.type_index].id == response.id) else {
            continue;
        };
        for field in response.fields.iter_mut().skip(own.start_field) {
            if matches!(&field.rule, Some(FieldRule::Echo(echo)) if echo.request_field >= request.start_field) {
                field.rule = None;
                field.semantics = SemanticClass::Unknown;
            }
        }
    }
}

/// O eco de cada folha da resposta: caminho (no texto da especificação) da folha do pedido que ela repete. Uma
/// resposta ligada a vários tipos de pedido precisa do eco em todos; quando os caminhos só diferem em passos
/// intermediários (a tag que separa os tipos), o passo vira `*`.
fn echoes_of(item: &Found, all: &[Found], types: &TypeAnalysis) -> BTreeMap<Path, (String, f32, Vec<usize>)> {
    let mut echoes = BTreeMap::new();
    let kind = &types.types[item.type_index];
    let Some(pairing) = &kind.responds_to else {
        return echoes;
    };
    let find_request = |id: &str| all.iter().find(|candidate| types.types[candidate.type_index].id == id);
    let links: Option<Vec<(&Found, BTreeMap<usize, usize>)>> = std::iter::once((&pairing.request_type, &pairing.pairs))
        .chain(pairing.also.iter().map(|also| (&also.request_type, &also.pairs)))
        .map(|(id, pairs)| {
            Some((
                find_request(id)?,
                pairs.iter().map(|(ask, answer)| (*answer, *ask)).collect(),
            ))
        })
        .collect();
    let Some(links) = links else {
        return echoes;
    };
    for (path, samples) in &item.fitted.leaves {
        let groups: Vec<Vec<detect_tlv::Leaf>> = links
            .iter()
            .map(|(_, pairs)| {
                let answered = samples.iter().filter(|leaf| pairs.contains_key(&leaf.message));
                answered.cloned().collect()
            })
            .collect();
        if !detect_tlv::echo_sample_holds(groups.iter().flatten()) {
            continue;
        }
        let candidates: Vec<Vec<(String, Vec<usize>)>> = links
            .iter()
            .zip(&groups)
            .map(|((request, pairs), answered)| {
                detect_tlv::echo_candidates(answered, &request.fitted.leaves, pairs)
                    .into_iter()
                    .map(|found| (path_text(&request.fitted, &found.path), found.hits))
                    .collect()
            })
            .collect();
        if let Some(echo) = agreed_echo(&candidates) {
            echoes.insert(path.clone(), echo);
        }
    }
    echoes
}

/// Um caminho que sirva a todos os grupos (um por tipo de pedido). O maior grupo propõe, por ser o que tem menos
/// chance de bater por coincidência, e cada um dos outros entra com o primeiro candidato compatível. Um grupo sem
/// candidato veta. A evidência é a do tipo de pedido principal, o primeiro.
fn agreed_echo(candidates: &[Vec<(String, Vec<usize>)>]) -> Option<(String, f32, Vec<usize>)> {
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    order.sort_by_key(|group| Reverse(candidates[*group].first().map_or(0, |(_, hits)| hits.len())));
    let (largest, others) = order.split_first()?;
    candidates[*largest].iter().find_map(|proposed| {
        let mut chosen = vec![(*largest, proposed)];
        for group in others {
            let compatible = candidates[*group].iter().find(|(path, _)| {
                let paths = chosen.iter().map(|(_, (path, _))| path.as_str());
                common_path(paths.chain([path.as_str()])).is_some()
            })?;
            chosen.push((*group, compatible));
        }
        let request_path = common_path(chosen.iter().map(|(_, (path, _))| path.as_str()))?;
        let total = chosen.iter().map(|(_, (_, hits))| hits.len()).sum();
        let (_, (_, hits)) = chosen.iter().find(|(group, _)| *group == 0)?;
        let step = hits.len().div_ceil(8).max(1);
        let evidence = hits.iter().copied().step_by(step).collect();
        Some((request_path, confidence_from_count(total), evidence))
    })
}

/// Um caminho só para vários: os passos iguais ficam e os intermediários que diferem viram `*`. `None` quando os
/// caminhos têm profundidades diferentes ou diferem na raiz ou na folha, que são o que identifica o campo.
fn common_path<'a>(mut paths: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut steps: Vec<&str> = paths.next()?.split('/').collect();
    let mut differing: BTreeSet<usize> = BTreeSet::new();
    for path in paths {
        let other: Vec<&str> = path.split('/').collect();
        if other.len() != steps.len() {
            return None;
        }
        differing.extend((0..steps.len()).filter(|at| other[*at] != steps[*at]));
    }
    // O primeiro pedaço é o vazio antes da barra e o segundo é a raiz.
    if differing.iter().any(|at| *at < 2 || *at + 1 == steps.len()) {
        return None;
    }
    for at in differing {
        steps[at] = "*";
    }
    Some(steps.join("/"))
}

/// O caminho como a especificação o escreve: um passo por nível em hexadecimal minúsculo, com `[]` nos passos
/// ancestrais cuja tag se repete no nível. O último passo nunca leva `[]`.
fn path_text(fitted: &Fitted, path: &Path) -> String {
    let mut text = String::new();
    for (depth, tag) in path.iter().enumerate() {
        text.push('/');
        for byte in tag {
            text.push_str(&format!("{byte:02x}"));
        }
        let repeats = depth + 1 < path.len() && fitted.shape.get(&path[..=depth]).is_some_and(|(_, _, most)| *most > 1);
        if repeats {
            text.push_str("[]");
        }
    }
    text
}

fn occurs_of(fitted: &Fitted, path: &Path) -> Option<Occurs> {
    let (with, total, most) = *fitted.shape.get(path)?;
    Some(if most > 1 {
        Occurs::Many
    } else if with < total {
        Occurs::Optional
    } else {
        Occurs::One
    })
}

fn nodes_of(
    item: &Found,
    echoes: &BTreeMap<Path, (String, f32, Vec<usize>)>,
    sessions: &dyn Fn(usize) -> camazotz_capture::SessionId,
    message_len: &dyn Fn(usize) -> usize,
    direction: camazotz_capture::Direction,
) -> Vec<StructureNode> {
    let fitted = &item.fitted;
    let to_device = direction == camazotz_capture::Direction::ToDevice;
    let mut nodes: Vec<(Path, StructureNode)> = Vec::new();
    for path in &fitted.constructed {
        nodes.push((
            path.clone(),
            StructureNode {
                path: path_text(fitted, path),
                constructed: true,
                occurs: occurs_of(fitted, path),
                class: None,
                length_range: None,
                confidence: None,
                evidence: Vec::new(),
            },
        ));
    }
    for (path, samples) in &fitted.leaves {
        let mut class = detect_tlv::classify(samples, sessions, message_len, to_device);
        let mut confidence = class.confidence;
        let mut evidence = class.evidence.clone();
        if let Some((request_path, echo_confidence, echo_evidence)) = echoes.get(path) {
            class.class = NodeClass::Echo {
                request_path: Some(request_path.clone()),
                request_field: None,
            };
            confidence = *echo_confidence;
            evidence = echo_evidence.clone();
        }
        let occurs = occurs_of(fitted, path).filter(|occurs| *occurs != Occurs::One);
        nodes.push((
            path.clone(),
            StructureNode {
                path: path_text(fitted, path),
                constructed: false,
                occurs,
                class: Some(class.class),
                length_range: Some(ValueLengthRange {
                    min: class.min,
                    max: class.max,
                }),
                confidence: Confidence::new(f64::from(confidence.clamp(0.0, 1.0))).ok(),
                evidence,
            },
        ));
    }
    // Ordem dos caminhos (pai antes dos filhos), estável entre execuções.
    nodes.sort_by(|left, right| left.0.cmp(&right.0));
    nodes.into_iter().map(|(_, node)| node).collect()
}

fn unknown_field(index: usize, offset: usize, width: usize, evidence: &[usize]) -> Field {
    Field {
        name: format!("field_{index:02}"),
        offset,
        width,
        endianness: Endianness::Big,
        semantics: SemanticClass::Unknown,
        confidence: Confidence::new(f64::from(confidence_from_count(evidence.len()))).expect("confiança em 0..=1"),
        evidence: evidence.to_vec(),
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

/// Refaz a lista de campos de um tipo com registros: os campos que terminam antes do contador, a lacuna, o contador e
/// o campo dos registros até o fim da mensagem. Devolve o índice do campo do contador.
fn rebuild_fields(fields: &mut Vec<Field>, records: &Records, evidence: &[usize]) -> usize {
    let count_end = records.count_offset + records.count_width;
    fields.retain(|field| field.offset + field.width <= records.count_offset);
    let covered = fields.last().map_or(0, |field| field.offset + field.width);
    if covered < records.count_offset {
        fields.push(unknown_field(
            fields.len(),
            covered,
            records.count_offset - covered,
            evidence,
        ));
    }
    let count_field = fields.len();
    fields.push(unknown_field(
        count_field,
        records.count_offset,
        records.count_width,
        evidence,
    ));
    fields.push(unknown_field(
        count_field + 1,
        count_end,
        records.record_width,
        evidence,
    ));
    count_field
}

/// Os campos de um registro: um por grupo de colunas.
fn record_fields(records: &Records, evidence: &[usize]) -> Vec<Field> {
    records
        .columns
        .iter()
        .enumerate()
        .map(|(index, column)| {
            let mut field = unknown_field(index, column.offset, column.width, evidence);
            if column.counter {
                field.semantics = SemanticClass::Counter;
            }
            field
        })
        .collect()
}

/// Um tipo cuja estrutura abre a mensagem e que não tem opcode, chave nem constante não tem como ser reconhecido pelo
/// simulador: a tag externa (um byte) passa a ser o opcode, desde que nenhum outro tipo da mesma direção e papel a
/// use (senão a tag não separa os tipos e o tipo fica como está).
fn name_by_outer_tag(spec: &mut Spec, item: &Found, id: &str, opens_every_message: &dyn Fn(u8) -> bool) {
    let Some(first) = spec.messages.iter().find(|message| message.id == id) else {
        return;
    };
    if item.start_offset != 0 || !is_unsigned(first) {
        return;
    }
    let Some(StructureShape::Tlv {
        tag: TagForm::Fixed { width: 1, .. },
        nodes,
        ..
    }) = spec
        .structures
        .iter()
        .find(|structure| structure.message == id)
        .map(|structure| structure.shape.clone())
    else {
        return;
    };
    let Some(tag) = nodes
        .iter()
        .find(|node| node.constructed && node.path.matches('/').count() == 1)
        .and_then(|node| u8::from_str_radix(node.path.trim_start_matches('/'), 16).ok())
    else {
        return;
    };
    let (direction, role) = (first.direction, first.role);
    // A única resposta de vários tipos de pedido é reconhecida pela chave TLV: se a tag abre toda mensagem da captura,
    // nos dois sentidos, ela não vira opcode. Com outros tipos de resposta o opcode fica, pois é o que os classifica.
    // As condições são as de `node_key::shared_response_keys`: sem a chave, tirar o opcode deixaria o tipo sem nada.
    let keyed_by_node = role == MessageRole::Response
        && !first.responds_to_also.is_empty()
        && nodes
            .iter()
            .filter(|node| node.constructed && node.path.matches('/').count() == 2)
            .count()
            == 1
        && spec.messages.iter().filter(|other| other.role == role).count() == 1;
    // Outro tipo da mesma direção e papel sem assinatura própria dividiria a tag com este: ela não os separa.
    let taken = spec.messages.iter().any(|other| {
        other.id != id
            && other.direction == direction
            && other.role == role
            && (is_unsigned(other)
                || other.opcode.is_some_and(|opcode| {
                    opcode.offset == 0 && opcode.mask.is_none() && opcode.value == u64::from(tag)
                }))
    });
    if taken || (keyed_by_node && opens_every_message(tag)) {
        return;
    }
    if let Some(message) = spec.messages.iter_mut().find(|message| message.id == id) {
        message.opcode = Some(Opcode {
            offset: 0,
            width: 1,
            endianness: Endianness::Big,
            mask: None,
            value: u64::from(tag),
        });
    }
}

/// O tipo não tem opcode, chave textual nem campo constante: o simulador não o reconhece.
fn is_unsigned(message: &camazotz_spec::MessageType) -> bool {
    message.opcode.is_none()
        && message.type_key.is_none()
        && !message
            .fields
            .iter()
            .any(|field| matches!(field.semantics, SemanticClass::Constant { .. }))
}
