//! Detector do enquadramento por byte de status: cada mensagem abre com um byte de 0x80 ou mais e os dados são menores
//! que 0x80. Não há campo de tamanho; um par de status pode abrir e fechar um bloco, e o número de bytes de dados de
//! cada status sai da gravação.

use std::collections::BTreeMap;

use camazotz_spec::{FIRST_STATUS_BYTE, MAX_STATUS_DATA_BYTES, StatusBlock, StatusDataBytes, StatusFraming};

use crate::framing::{
    Decision, Framing, MAX_MESSAGE_BYTES, MAX_REMAINDER_SHARE, MIN_MESSAGES, Split, confidence_from_count,
};

/// Mensagens fora de blocos exigidas: abaixo disso a repetição do número de dados pode ser acaso.
const MIN_PLAIN_MESSAGES: usize = 2 * MIN_MESSAGES;
/// Status distintos exigidos fora de blocos: um byte só é marcador de início, não um status.
const MIN_STATUS_VALUES: usize = 2;
/// Ocorrências que um status precisa para o número de dados dele valer como regra.
const MIN_OBSERVATIONS: usize = 2;
/// Fração mínima das mensagens fora de blocos cujo status tem número fixo de dados.
const MIN_FIXED_SHARE: f32 = 0.8;
/// Os bytes de dados precisam ser ao menos um em cada `DATA_SHARE_DIVISOR` do fluxo (metade): com os bytes altos em
/// maioria eles são conteúdo binário, e não status.
const DATA_SHARE_DIVISOR: usize = 2;
/// Primeiro status de sistema: dali para cima o status não carrega canal, e cada valor tem a sua regra.
const FIRST_SYSTEM_STATUS: u8 = 0xF0;

fn is_status(byte: u8) -> bool {
    byte >= FIRST_STATUS_BYTE
}

/// Posição do próximo status depois de `from`.
fn next_status(data: &[u8], from: usize) -> Option<usize> {
    data[from + 1..]
        .iter()
        .position(|byte| is_status(*byte))
        .map(|at| from + 1 + at)
}

/// Aplica o enquadramento ao fluxo, a partir do byte 0.
pub(crate) fn split(data: &[u8], framing: &StatusFraming) -> Split {
    let mut messages = Vec::new();
    let mut position = 0;
    while position < data.len() {
        let status = data[position];
        if !is_status(status) {
            return Split::finish(messages, position, data.len(), true);
        }
        let next = next_status(data, position);
        let end = match (framing.block.filter(|block| block.start == status), next) {
            (Some(block), Some(at)) if data[at] == block.end => at + 1,
            (Some(_), Some(at)) => at,
            // Bloco aberto no fim do fluxo: a captura foi cortada.
            (Some(_), None) => break,
            (None, Some(at)) => at,
            (None, None) => match framing.data_bytes_of(status) {
                Some(count) if data.len() - position <= count => break,
                _ => data.len(),
            },
        };
        if end - position > MAX_MESSAGE_BYTES {
            return Split::finish(messages, position, data.len(), true);
        }
        messages.push(position..end);
        position = end;
    }
    Split::finish(messages, position, data.len(), false)
}

/// Um status e quantos bytes de dados vieram depois dele; `last` marca o fim do fluxo, onde a captura pode ter cortado.
#[derive(Debug, Clone, Copy)]
struct Run {
    status: u8,
    data: usize,
    last: bool,
}

fn runs(stream: &[u8]) -> Vec<Run> {
    let mut runs = Vec::new();
    let mut position = 0;
    while position < stream.len() {
        let next = next_status(stream, position);
        let end = next.unwrap_or(stream.len());
        runs.push(Run {
            status: stream[position],
            data: end - position - 1,
            last: next.is_none(),
        });
        position = end;
    }
    runs
}

/// O par de início e fim: o status de fim não leva dados e só aparece logo depois do de início, que sempre o recebe e
/// cujo número de dados varia (com número fixo, duas mensagens seguidas são indistinguíveis de um bloco).
fn block_pair(flows: &[Vec<Run>]) -> Option<StatusBlock> {
    let mut previous: BTreeMap<u8, Option<u8>> = BTreeMap::new();
    for flow in flows {
        for (index, run) in flow.iter().enumerate() {
            let before = index.checked_sub(1).map(|at| flow[at].status).filter(|_| run.data == 0);
            previous
                .entry(run.status)
                .and_modify(|seen| *seen = seen.filter(|status| Some(*status) == before))
                .or_insert(before);
        }
    }
    previous
        .into_iter()
        .filter_map(|(end, start)| start.map(|start| StatusBlock { start, end }))
        .find(|block| {
            let mut sizes = Vec::new();
            let closed = flows.iter().all(|flow| {
                flow.iter().enumerate().all(|(index, run)| {
                    if run.status != block.start {
                        return true;
                    }
                    sizes.push(run.data);
                    run.last || flow[index + 1].status == block.end
                })
            });
            closed && block.start != block.end && sizes.iter().any(|size| *size != sizes[0])
        })
}

/// O que a gravação mostrou sobre um status fora de blocos.
#[derive(Debug, Default)]
struct Seen {
    times: usize,
    /// Número de dados comum a todas as ocorrências; `None` quando elas diferem.
    count: Option<usize>,
}

fn observe(flows: &[Vec<Run>], block: Option<StatusBlock>) -> BTreeMap<u8, Seen> {
    let mut seen: BTreeMap<u8, Seen> = BTreeMap::new();
    let plain = |run: &&Run| block.is_none_or(|block| run.status != block.start && run.status != block.end);
    // A última mensagem de um fluxo pode estar cortada: só entra depois, se não contradiz o que já se viu.
    for run in flows.iter().flatten().filter(plain).filter(|run| !run.last) {
        let entry = seen.entry(run.status).or_default();
        entry.count = match entry.times {
            0 => Some(run.data),
            _ => entry.count.filter(|count| *count == run.data),
        };
        entry.times += 1;
    }
    for run in flows.iter().flatten().filter(plain).filter(|run| run.last) {
        let entry = seen.entry(run.status).or_default();
        if entry.times == 0 {
            entry.count = Some(run.data);
        } else if entry.count.is_some_and(|count| run.data > count) {
            entry.count = None;
        }
        entry.times += 1;
    }
    seen
}

/// As regras de número de dados: a faixa de 16 valores quando todos os vistos nela concordam, senão valor a valor.
fn data_rules(seen: &BTreeMap<u8, Seen>) -> Vec<StatusDataBytes> {
    let mut groups: BTreeMap<u8, Vec<(u8, &Seen)>> = BTreeMap::new();
    for (&status, entry) in seen {
        let key = if status < FIRST_SYSTEM_STATUS {
            status & 0xF0
        } else {
            status
        };
        groups.entry(key).or_default().push((status, entry));
    }
    let mut rules = Vec::new();
    for (key, values) in groups {
        let times: usize = values.iter().map(|(_, entry)| entry.times).sum();
        let shared = values[0].1.count;
        let agree = values.iter().all(|(_, entry)| entry.count == shared);
        if key < FIRST_SYSTEM_STATUS && agree {
            if let Some(count) = shared.filter(|_| times >= MIN_OBSERVATIONS) {
                rules.push(StatusDataBytes {
                    from: key,
                    to: key | 0x0F,
                    count,
                });
            }
            continue;
        }
        rules.extend(values.into_iter().filter_map(|(status, entry)| {
            entry
                .count
                .filter(|_| entry.times >= MIN_OBSERVATIONS)
                .map(|count| StatusDataBytes {
                    from: status,
                    to: status,
                    count,
                })
        }));
    }
    // Acima do teto a spec não valida: o status fica sem regra.
    rules.retain(|rule| rule.count <= MAX_STATUS_DATA_BYTES);
    rules
}

/// Propõe o enquadramento por byte de status, ou `None` sem evidência suficiente.
pub(crate) fn detect(streams: &[&[u8]]) -> Option<Decision> {
    let streams: Vec<&[u8]> = streams.iter().copied().filter(|stream| !stream.is_empty()).collect();
    if streams.is_empty() || !streams.iter().all(|stream| is_status(stream[0])) {
        return None;
    }
    let total: usize = streams.iter().map(|stream| stream.len()).sum();
    let data = streams
        .iter()
        .flat_map(|stream| stream.iter())
        .filter(|byte| !is_status(**byte))
        .count();
    if data * DATA_SHARE_DIVISOR < total {
        return None;
    }
    let flows: Vec<Vec<Run>> = streams.iter().map(|stream| runs(stream)).collect();
    let block = block_pair(&flows);
    let seen = observe(&flows, block);
    let plain: usize = seen.values().map(|entry| entry.times).sum();
    if plain < MIN_PLAIN_MESSAGES || seen.len() < MIN_STATUS_VALUES || seen.len() * 2 > plain {
        return None;
    }
    let framing = StatusFraming {
        block,
        data_bytes: data_rules(&seen),
    };
    let fixed: usize = seen
        .iter()
        .filter(|(status, _)| framing.data_bytes_of(**status).is_some())
        .map(|(_, entry)| entry.times)
        .sum();
    let fixed_share = fixed as f32 / plain as f32;
    if fixed_share < MIN_FIXED_SHARE {
        return None;
    }
    let parts: Vec<Split> = streams.iter().map(|stream| split(stream, &framing)).collect();
    let remainder: usize = parts.iter().map(|part| part.remainder.len()).sum();
    if parts.iter().any(|part| part.violated) || remainder as f32 > MAX_REMAINDER_SHARE * total as f32 {
        return None;
    }
    let messages: usize = parts.iter().map(|part| part.messages.len()).sum();
    let mut evidence = vec![
        format!(
            "status byte framing: every message opens with a byte of 0x80 or above and its data bytes are below 0x80 \
             ({messages} messages across {} flow(s), {} status value(s) outside blocks)",
            streams.len(),
            seen.len()
        ),
        format!("{fixed} of {plain} messages outside blocks have a status with a fixed number of data bytes"),
    ];
    if let Some(block) = framing.block {
        evidence.push(format!(
            "status 0x{:02x} opens a block that status 0x{:02x} closes, with no size field",
            block.start, block.end
        ));
    }
    Some(Decision {
        framing: Framing::StatusByte(framing),
        confidence: confidence_from_count(messages) * fixed_share,
        evidence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream() -> Vec<u8> {
        let mut data = Vec::new();
        for round in 0..8u8 {
            data.extend([0x90 | (round % 3), 0x30 + round, 0x40]);
            data.extend([0xC1, round]);
            data.push(0xF0);
            data.extend(std::iter::repeat_n(0x11, 2 + usize::from(round % 4)));
            data.push(0xF7);
        }
        data
    }

    fn framing_of(data: &[u8]) -> StatusFraming {
        match detect(&[data]).expect("status byte framing is detected").framing {
            Framing::StatusByte(framing) => framing,
            other => panic!("unexpected framing {other:?}"),
        }
    }

    #[test]
    fn given_status_and_blocks_when_detecting_then_the_pair_and_the_counts_come_from_the_data() {
        let framing = framing_of(&stream());
        assert_eq!(framing.block, Some(StatusBlock { start: 0xF0, end: 0xF7 }));
        assert_eq!(framing.data_bytes_of(0x9F), Some(2), "the whole range");
        assert_eq!(framing.data_bytes_of(0xC1), Some(1));
        assert_eq!(framing.data_bytes_of(0xB0), None);
    }

    #[test]
    fn given_a_stream_when_splitting_then_every_message_starts_at_a_status() {
        let data = stream();
        let parts = split(&data, &framing_of(&data));
        assert_eq!(parts.messages.len(), 24);
        assert!(parts.remainder.is_empty() && !parts.violated);
        assert!(parts.messages.iter().all(|range| is_status(data[range.start])));
    }

    #[test]
    fn given_a_capture_cut_inside_a_message_when_splitting_then_it_stays_in_the_remainder() {
        let data = stream();
        let framing = framing_of(&data);
        let mut cut = data.clone();
        cut.extend([0x90, 0x30]);
        assert_eq!(split(&cut, &framing).remainder.len(), 2);
        let mut open = data;
        open.extend([0xF0, 0x11]);
        assert_eq!(split(&open, &framing).remainder.len(), 2);
    }

    #[test]
    fn given_a_data_byte_first_when_splitting_then_the_stream_is_violated() {
        assert!(split(&[0x10, 0x90], &StatusFraming::default()).violated);
    }

    #[test]
    fn given_only_blocks_when_detecting_then_nothing_is_proposed() {
        let data: Vec<u8> = (0..20)
            .flat_map(|n| {
                if n % 2 == 0 {
                    vec![0xF0, 1, 0xF7]
                } else {
                    vec![0xF0, 1, 2, 0xF7]
                }
            })
            .collect();
        assert!(detect(&[&data]).is_none());
    }

    #[test]
    fn given_binary_noise_when_detecting_then_nothing_is_proposed() {
        let mut state = 0x2545_F491u32;
        let mut data = vec![0x90];
        for _ in 0..4000 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            data.push(state.to_le_bytes()[1]);
        }
        assert!(detect(&[&data]).is_none());
    }

    #[test]
    fn given_a_count_above_the_spec_limit_when_building_rules_then_the_status_has_none() {
        let seen = BTreeMap::from([(
            0xF1,
            Seen {
                times: MIN_OBSERVATIONS,
                count: Some(MAX_STATUS_DATA_BYTES + 1),
            },
        )]);
        assert!(data_rules(&seen).is_empty());
    }

    #[test]
    fn given_empty_streams_when_detecting_then_nothing_is_proposed() {
        assert!(detect(&[]).is_none());
        assert!(detect(&[b""]).is_none());
    }
}
