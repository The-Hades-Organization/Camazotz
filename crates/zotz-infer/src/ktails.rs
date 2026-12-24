//! Aprendizado de autômato por k-tails (Biermann e Feldman, 1972): monta a árvore de prefixos das sequências, funde os
//! estados que têm as mesmas caudas de até `k` símbolos e determiniza o resultado, para que haja no máximo uma
//! transição por estado e símbolo.
//!
//! A saída é determinística: os estados são numerados por busca em largura a partir do inicial, com as transições na
//! ordem em que apareceram nas sequências, então a mesma entrada dá sempre os mesmos nomes.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

/// Maior `k` aceito: as caudas crescem com a ramificação elevada a `k`, e acima disto o autômato já é a própria árvore.
pub const MAX_K: usize = 8;

/// Mensagens de evidência guardadas por aresta da árvore de prefixos.
const EVIDENCE_PER_TREE_EDGE: usize = 4;

/// Mensagens de evidência guardadas por transição do autômato.
const MAX_EVIDENCE: usize = 8;

/// Símbolo que marca o fim da sequência dentro de uma cauda; fica fora do alfabeto dos tipos.
const END: u32 = u32::MAX;

/// Um passo de uma sequência: o símbolo e o índice da mensagem que o produziu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Step {
    pub symbol: u32,
    pub message: usize,
}

/// Uma sequência de passos (uma sessão).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Trace {
    pub steps: Vec<Step>,
    /// A sequência terminou de verdade; falso quando foi cortada pelo teto de tamanho, e então o fim não é evidência.
    pub ended: bool,
}

/// Uma transição do autômato aprendido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Edge {
    pub from: usize,
    pub to: usize,
    pub symbol: u32,
    pub count: u64,
    pub evidence: Vec<usize>,
}

/// O autômato: o estado 0 é o inicial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Automaton {
    /// Sessões que terminaram em cada estado.
    pub ends: Vec<u64>,
    /// Ordenadas por estado de origem e, dentro dele, pela ordem de chegada.
    pub edges: Vec<Edge>,
}

impl Automaton {
    pub fn states(&self) -> usize {
        self.ends.len()
    }

    /// A transição de `from` rotulada por `symbol`, se houver.
    pub fn edge_from(&self, from: usize, symbol: u32) -> Option<usize> {
        self.edges
            .iter()
            .position(|edge| edge.from == from && edge.symbol == symbol)
    }
}

struct TreeEdge {
    symbol: u32,
    node: usize,
    count: u64,
    evidence: Vec<usize>,
}

#[derive(Default)]
struct TreeNode {
    children: Vec<TreeEdge>,
    ends: u64,
}

fn prefix_tree(traces: &[Trace]) -> Vec<TreeNode> {
    let mut nodes = vec![TreeNode::default()];
    for trace in traces {
        let mut current = 0;
        for step in &trace.steps {
            let existing = nodes[current]
                .children
                .iter()
                .position(|edge| edge.symbol == step.symbol);
            let position = match existing {
                Some(position) => position,
                None => {
                    nodes.push(TreeNode::default());
                    let node = nodes.len() - 1;
                    nodes[current].children.push(TreeEdge {
                        symbol: step.symbol,
                        node,
                        count: 0,
                        evidence: Vec::new(),
                    });
                    nodes[current].children.len() - 1
                }
            };
            let edge = &mut nodes[current].children[position];
            edge.count += 1;
            if edge.evidence.len() < EVIDENCE_PER_TREE_EDGE {
                edge.evidence.push(step.message);
            }
            current = edge.node;
        }
        if trace.ended {
            nodes[current].ends += 1;
        }
    }
    nodes
}

type Tails = BTreeSet<Vec<u32>>;

/// Caudas de até `k` símbolos de cada nó, com `END` quando a sequência pode acabar ali.
fn tails(nodes: &[TreeNode], k: usize) -> Vec<Tails> {
    let mut previous: Vec<Tails> = vec![BTreeSet::from([Vec::new()]); nodes.len()];
    for _ in 0..k {
        let mut current: Vec<Tails> = Vec::with_capacity(nodes.len());
        for node in nodes {
            let mut set = Tails::new();
            if node.ends > 0 {
                set.insert(vec![END]);
            }
            for edge in &node.children {
                for tail in &previous[edge.node] {
                    let mut extended = Vec::with_capacity(tail.len() + 1);
                    extended.push(edge.symbol);
                    extended.extend_from_slice(tail);
                    set.insert(extended);
                }
            }
            current.push(set);
        }
        previous = current;
    }
    previous
}

fn find(parent: &mut [usize], item: usize) -> usize {
    let mut root = item;
    while parent[root] != root {
        root = parent[root];
    }
    let mut walker = item;
    while parent[walker] != root {
        let next = parent[walker];
        parent[walker] = root;
        walker = next;
    }
    root
}

/// Aprende o autômato das sequências com caudas de tamanho `k` (`1..=MAX_K`; fora disso é limitado).
pub(crate) fn learn(traces: &[Trace], k: usize) -> Automaton {
    let nodes = prefix_tree(traces);
    let signatures = tails(&nodes, k.clamp(1, MAX_K));

    // Um bloco por assinatura de cauda, numerado pelo primeiro nó que a tem.
    let mut block_of_signature: BTreeMap<&Tails, usize> = BTreeMap::new();
    let mut block_of: Vec<usize> = Vec::with_capacity(nodes.len());
    for signature in &signatures {
        let next = block_of_signature.len();
        block_of.push(*block_of_signature.entry(signature).or_insert(next));
    }
    let blocks = block_of_signature.len();
    let mut parent: Vec<usize> = (0..blocks).collect();

    // Determinização: dois destinos do mesmo símbolo a partir do mesmo bloco viram um só, até nada mais mudar.
    loop {
        let mut changed = false;
        let mut target: BTreeMap<(usize, u32), usize> = BTreeMap::new();
        for (index, node) in nodes.iter().enumerate() {
            let from = find(&mut parent, block_of[index]);
            for edge in &node.children {
                let to = find(&mut parent, block_of[edge.node]);
                let known = *target.entry((from, edge.symbol)).or_insert(to);
                let (known, to) = (find(&mut parent, known), find(&mut parent, to));
                if known != to {
                    parent[to] = known;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Transições e finais por bloco, na ordem de chegada.
    let mut outgoing: BTreeMap<usize, Vec<Edge>> = BTreeMap::new();
    let mut block_ends: BTreeMap<usize, u64> = BTreeMap::new();
    for (index, node) in nodes.iter().enumerate() {
        let from = find(&mut parent, block_of[index]);
        *block_ends.entry(from).or_default() += node.ends;
        for edge in &node.children {
            let to = find(&mut parent, block_of[edge.node]);
            let list = outgoing.entry(from).or_default();
            let slot = match list.iter().position(|known| known.symbol == edge.symbol) {
                Some(slot) => slot,
                None => {
                    list.push(Edge {
                        from,
                        to,
                        symbol: edge.symbol,
                        count: 0,
                        evidence: Vec::new(),
                    });
                    list.len() - 1
                }
            };
            let merged = &mut list[slot];
            merged.count += edge.count;
            let room = MAX_EVIDENCE.saturating_sub(merged.evidence.len());
            merged.evidence.extend(edge.evidence.iter().copied().take(room));
        }
    }

    // Nomes estáveis: busca em largura a partir do bloco da raiz.
    let root = find(&mut parent, block_of[0]);
    let mut named: BTreeMap<usize, usize> = BTreeMap::from([(root, 0)]);
    let mut queue = vec![root];
    let mut cursor = 0;
    while cursor < queue.len() {
        let block = queue[cursor];
        cursor += 1;
        for edge in outgoing.get(&block).into_iter().flatten() {
            if !named.contains_key(&edge.to) {
                named.insert(edge.to, named.len());
                queue.push(edge.to);
            }
        }
    }
    let mut ends = vec![0u64; queue.len()];
    let mut edges = Vec::new();
    for block in &queue {
        ends[named[block]] = block_ends.get(block).copied().unwrap_or(0);
        for edge in outgoing.get(block).into_iter().flatten() {
            edges.push(Edge {
                from: named[&edge.from],
                to: named[&edge.to],
                symbol: edge.symbol,
                count: edge.count,
                evidence: edge.evidence.clone(),
            });
        }
    }
    Automaton { ends, edges }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace(symbols: &[u32], ended: bool) -> Trace {
        Trace {
            steps: symbols
                .iter()
                .enumerate()
                .map(|(message, symbol)| Step {
                    symbol: *symbol,
                    message,
                })
                .collect(),
            ended,
        }
    }

    #[test]
    fn given_a_repeating_pair_when_learning_with_k2_then_the_repetition_becomes_a_loop() {
        // a b (c d)(c d)(c d) e
        let automaton = learn(&[trace(&[1, 2, 3, 4, 3, 4, 3, 4, 5], true)], 2);
        assert!(automaton.states() < 9, "the chain was not generalised: {automaton:?}");
        let loops = automaton.edges.iter().filter(|edge| edge.to <= edge.from).count();
        assert!(loops >= 1, "no edge goes back: {automaton:?}");
    }

    #[test]
    fn given_the_same_traces_when_learning_twice_then_the_automaton_is_identical() {
        let traces = [trace(&[1, 2, 3, 3, 4], true), trace(&[1, 2, 3, 4], true)];
        assert_eq!(learn(&traces, 2), learn(&traces, 2));
    }

    #[test]
    fn given_the_learned_automaton_then_no_state_has_two_edges_with_the_same_symbol() {
        let traces = [
            trace(&[1, 2, 3, 4, 3, 4, 5], true),
            trace(&[1, 2, 3, 4, 3, 4, 3, 4, 5], true),
            trace(&[1, 2, 6], true),
        ];
        let automaton = learn(&traces, 2);
        let mut seen = BTreeSet::new();
        for edge in &automaton.edges {
            assert!(seen.insert((edge.from, edge.symbol)), "{automaton:?}");
        }
    }

    #[test]
    fn given_one_symbol_when_learning_then_there_are_two_states_and_one_edge() {
        let automaton = learn(&[trace(&[7], true)], 2);
        assert_eq!(automaton.states(), 2);
        assert_eq!(automaton.edges.len(), 1);
        assert_eq!(automaton.ends, vec![0, 1]);
    }

    #[test]
    fn given_a_cut_sequence_when_learning_then_the_cut_is_not_counted_as_an_end() {
        let automaton = learn(&[trace(&[1, 2], false)], 2);
        assert!(automaton.ends.iter().all(|ends| *ends == 0));
    }

    #[test]
    fn given_two_sessions_when_counting_then_the_shared_edge_counts_both() {
        let automaton = learn(&[trace(&[1, 2], true), trace(&[1, 3], true)], 2);
        let first = automaton.edge_from(0, 1).expect("aresta inicial");
        assert_eq!(automaton.edges[first].count, 2);
    }
}
