//! Clusterização por similaridade de bytes, para quando não há opcode: mensagens do mesmo tipo repetem o início do
//! cabeçalho e têm tamanho parecido. Posições que variam muito (identificadores, contadores) não entram na
//! comparação, senão duas mensagens do mesmo tipo pareceriam diferentes.

use std::collections::{BTreeMap, BTreeSet};

/// Quantos bytes do início da mensagem entram na comparação.
const WINDOW: usize = 16;

/// Similaridade mínima para duas assinaturas caírem no mesmo grupo.
const MERGE_SIMILARITY: f32 = 0.8;

/// Razão mínima entre os tamanhos de duas mensagens para o mesmo grupo: tamanho muito diferente é outro tipo.
const MIN_LENGTH_RATIO: f32 = 0.5;

/// Grupos com menos mensagens que isto são ruído, desde que haja mensagens suficientes para distinguir.
const MIN_CLUSTER_SIZE: usize = 2;

/// Número de mensagens a partir do qual um grupo minúsculo deixa de ser tipo raro e passa a ser ruído.
const NOISE_FLOOR_MESSAGES: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    /// Posição que varia demais: ignorada na comparação.
    Wildcard,
    Byte(u8),
    /// A mensagem acaba antes desta posição.
    Absent,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Cluster {
    /// Posições na fatia recebida.
    pub members: Vec<usize>,
    /// Similaridade média dos membros com o líder do grupo (0 a 1).
    pub cohesion: f32,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Clustering {
    pub clusters: Vec<Cluster>,
    pub noise: Vec<usize>,
}

fn wildcard_positions(messages: &[&[u8]]) -> BTreeSet<usize> {
    let mut wild = BTreeSet::new();
    for position in 0..WINDOW {
        let values: Vec<u8> = messages
            .iter()
            .filter_map(|message| message.get(position).copied())
            .collect();
        let distinct: BTreeSet<u8> = values.iter().copied().collect();
        if values.len() >= 2 && distinct.len() > (values.len() / 4).max(4) {
            wild.insert(position);
        }
    }
    wild
}

fn signature(message: &[u8], wild: &BTreeSet<usize>) -> Vec<Slot> {
    (0..WINDOW)
        .map(|position| {
            if wild.contains(&position) {
                Slot::Wildcard
            } else {
                message.get(position).map_or(Slot::Absent, |byte| Slot::Byte(*byte))
            }
        })
        .collect()
}

/// Fração das posições comparáveis em que as assinaturas concordam. Uma mensagem curta contra uma longa discorda
/// nas posições que faltam: o tamanho é um sinal.
fn similarity(a: &[Slot], b: &[Slot]) -> f32 {
    let mut compared = 0usize;
    let mut equal = 0usize;
    for (left, right) in a.iter().zip(b) {
        match (left, right) {
            (Slot::Wildcard, _) | (_, Slot::Wildcard) | (Slot::Absent, Slot::Absent) => {}
            _ => {
                compared += 1;
                equal += usize::from(left == right);
            }
        }
    }
    if compared == 0 {
        1.0
    } else {
        equal as f32 / compared as f32
    }
}

fn comparable_lengths(a: usize, b: usize) -> bool {
    let (short, long) = (a.min(b), a.max(b));
    long == 0 || short as f32 / long as f32 >= MIN_LENGTH_RATIO
}

struct Leader {
    signature: Vec<Slot>,
    length: usize,
    members: Vec<usize>,
    similarity_sum: f32,
}

pub(crate) fn cluster(messages: &[&[u8]]) -> Clustering {
    let wild = wildcard_positions(messages);
    let mut by_signature: BTreeMap<Vec<Slot>, Vec<usize>> = BTreeMap::new();
    for (index, message) in messages.iter().enumerate() {
        by_signature.entry(signature(message, &wild)).or_default().push(index);
    }
    // Os grupos mais populosos viram líderes primeiro; o desempate pelo primeiro membro mantém a ordem estável.
    let mut groups: Vec<(Vec<Slot>, Vec<usize>)> = by_signature.into_iter().collect();
    groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.1[0].cmp(&b.1[0])));

    let mut leaders: Vec<Leader> = Vec::new();
    for (signature, members) in groups {
        let length = messages[members[0]].len();
        let target = leaders.iter_mut().find_map(|leader| {
            let score = similarity(&leader.signature, &signature);
            (score >= MERGE_SIMILARITY && comparable_lengths(leader.length, length)).then_some((leader, score))
        });
        match target {
            Some((leader, score)) => {
                leader.similarity_sum += score * members.len() as f32;
                leader.members.extend(members);
            }
            None => leaders.push(Leader {
                signature,
                length,
                similarity_sum: members.len() as f32,
                members,
            }),
        }
    }

    let mut result = Clustering::default();
    for mut leader in leaders {
        if messages.len() >= NOISE_FLOOR_MESSAGES && leader.members.len() < MIN_CLUSTER_SIZE {
            result.noise.extend(leader.members);
            continue;
        }
        leader.members.sort_unstable();
        result.clusters.push(Cluster {
            cohesion: leader.similarity_sum / leader.members.len() as f32,
            members: leader.members,
        });
    }
    result.clusters.sort_by_key(|cluster| cluster.members[0]);
    result.noise.sort_unstable();
    result
}
