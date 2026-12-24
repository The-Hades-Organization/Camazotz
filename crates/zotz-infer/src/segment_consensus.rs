//! Consenso entre o alinhamento e o segmentador `delta` (`segment_delta`): projeta as fronteiras de cada mensagem sobre a
//! mensagem de referência, decide quais entram nos campos e registra as que ficam em disputa. Tudo aqui é função pura
//! sobre deslocamentos; quem monta os campos é `fields.rs`.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

use crate::align::Alignment;

/// Parcela mínima de mensagens com a fronteira para ela ser candidata do tipo.
pub(crate) const CANDIDATE_SUPPORT: f64 = 0.6;
/// Parcela mínima para uma fronteira só do `delta` entrar nos campos.
pub(crate) const KEEP_SUPPORT: f64 = 0.8;
/// Diferença de deslocamento em que duas propostas contam como a mesma fronteira.
const SAME_BOUNDARY: usize = 1;
/// Fator de confiança de um campo com uma ponta proposta por um segmentador só.
pub(crate) const ONE_SIDED_FACTOR: f32 = 0.85;
/// Fator, sobre o apoio, de um campo que só existe pelo `delta`.
pub(crate) const DELTA_ONLY_FACTOR: f64 = 0.7;
/// Larguras de número que o alinhamento reconhece.
const NUMERIC_WIDTHS: [usize; 4] = [1, 2, 4, 8];

/// Fronteira que ficou fora dos campos. `support` é `Some` para a do `delta` e `None` para a do alinhamento, que só
/// entra em disputa quando corta ao meio um número que o `delta` enxerga inteiro (regra 3); nas regiões variáveis ele
/// não propõe nada (regra 4).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Disputed {
    pub offset: usize,
    pub support: Option<f64>,
}

/// Fronteira candidata do `delta` projetada na referência.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Candidate {
    pub offset: usize,
    pub support: f64,
}

/// Fronteiras por mensagem (`segment_delta::segment`) projetadas na mensagem de referência. As zonas limpas do
/// alinhamento (entre regiões de tamanho variável) são ancoradas no começo da mensagem ou no fim da região anterior;
/// fronteiras dentro de uma região não entram aqui (ver [`chain`]). O apoio é a parcela das mensagens que têm a
/// fronteira, entre as que têm byte naquela posição.
pub(crate) fn project(
    messages: &[&[u8]],
    per_message: &[Vec<usize>],
    alignment: &Alignment,
    regions: &[Range<usize>],
) -> Vec<Candidate> {
    let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
    for (index, bounds) in per_message.iter().enumerate() {
        let consumed = &alignment.consumed[index];
        for &boundary in bounds {
            if let Some(offset) = offset_in_reference(boundary, consumed, regions) {
                *counts.entry(offset).or_default() += 1;
            }
        }
    }
    counts
        .into_iter()
        .filter_map(|(offset, count)| {
            let covering = messages
                .iter()
                .zip(&alignment.consumed)
                .filter(|(message, consumed)| {
                    let (anchor_column, anchor_position) = anchor_of_offset(offset, consumed, regions);
                    anchor_position + (offset - anchor_column) < message.len()
                })
                .count();
            let support = count as f64 / covering.max(1) as f64;
            (support >= CANDIDATE_SUPPORT).then_some(Candidate { offset, support })
        })
        .collect()
}

/// Âncora (coluna, posição na mensagem) de um deslocamento da referência: começo da mensagem ou fim da última região
/// que termina até ele.
fn anchor_of_offset(offset: usize, consumed: &[usize], regions: &[Range<usize>]) -> (usize, usize) {
    regions
        .iter()
        .filter(|region| region.end <= offset)
        .map(|region| (region.end, consumed[region.end]))
        .next_back()
        .unwrap_or((0, 0))
}

/// Deslocamento, na referência, de uma fronteira na posição `boundary` da mensagem; `None` dentro de uma região.
fn offset_in_reference(boundary: usize, consumed: &[usize], regions: &[Range<usize>]) -> Option<usize> {
    let (mut anchor_column, mut anchor_position) = (0usize, 0usize);
    for region in regions {
        if boundary <= consumed[region.start] {
            break;
        }
        if boundary < consumed[region.end] {
            return None;
        }
        (anchor_column, anchor_position) = (region.end, consumed[region.end]);
    }
    Some(anchor_column + (boundary - anchor_position))
}

/// Entrada da decisão das zonas limpas.
pub(crate) struct Decision<'a> {
    /// Começos de campo que o alinhamento propôs (sem o zero).
    pub alignment_cuts: &'a [usize],
    pub candidates: &'a [Candidate],
    /// Faixas de campos conhecidos: nunca divididas.
    pub frozen: &'a [Range<usize>],
    /// Campos do alinhamento de largura numérica com endianness decidida: o `delta` não os divide.
    pub decided_numbers: &'a [Range<usize>],
    /// `delta` sozinho: o alinhamento só dá a estrutura (conhecidos e regiões), não as fronteiras.
    pub delta_only: bool,
}

/// Fronteira que ficou nos campos.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Kept {
    pub offset: usize,
    /// Os dois segmentadores propuseram.
    pub agreed: bool,
    /// Só o `delta` propôs; guarda o apoio.
    pub delta_support: Option<f64>,
}

/// Resultado das zonas limpas.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Outcome {
    pub kept: Vec<Kept>,
    pub disputed: Vec<Disputed>,
    /// Fronteiras distintas propostas por algum segmentador, e as propostas pelos dois.
    pub distinct: usize,
    pub shared: usize,
}

fn inside(range: &Range<usize>, offset: usize) -> bool {
    range.start < offset && offset < range.end
}

/// A fronteira só do alinhamento corta ao meio um número que o `delta` enxerga inteiro: duas fronteiras suas, com apoio
/// de manutenção, a cercam com largura numérica e nenhuma outra cai entre elas.
fn splits_delta_number(cut: usize, candidates: &[Candidate]) -> bool {
    let firm = |candidate: &&Candidate| candidate.support >= KEEP_SUPPORT;
    let before = candidates
        .iter()
        .filter(firm)
        .filter(|c| c.offset < cut)
        .map(|c| c.offset)
        .max();
    let after = candidates
        .iter()
        .filter(firm)
        .filter(|c| c.offset > cut)
        .map(|c| c.offset)
        .min();
    let nothing_between = |from: usize, to: usize| !candidates.iter().any(|c| from < c.offset && c.offset < to);
    matches!((before, after), (Some(from), Some(to))
        if NUMERIC_WIDTHS.contains(&(to - from)) && nothing_between(from, to))
}

/// Regras 1, 2, 3 e 5 do consenso (a 4 é [`chain`]).
pub(crate) fn decide(input: &Decision<'_>) -> Outcome {
    let mut outcome = Outcome::default();
    let mut used = vec![false; input.candidates.len()];
    let mut alignment_cuts: Vec<usize> = input.alignment_cuts.to_vec();
    alignment_cuts.sort_unstable();
    alignment_cuts.dedup();
    for &cut in &alignment_cuts {
        let twin = input
            .candidates
            .iter()
            .enumerate()
            .find(|(index, candidate)| !used[*index] && candidate.offset.abs_diff(cut) <= SAME_BOUNDARY)
            .map(|(index, _)| index);
        outcome.distinct += 1;
        if let Some(index) = twin {
            used[index] = true;
            outcome.shared += 1;
        } else if !input.delta_only
            && !input.frozen.iter().any(|range| range.start <= cut && cut <= range.end)
            && splits_delta_number(cut, input.candidates)
        {
            outcome.disputed.push(Disputed {
                offset: cut,
                support: None,
            });
            continue;
        }
        if input.delta_only {
            // Sem o alinhamento, só os extremos dos campos conhecidos continuam fronteiras.
            let edge = input.frozen.iter().any(|range| range.start == cut || range.end == cut);
            if twin.is_none() && !edge {
                continue;
            }
        }
        outcome.kept.push(Kept {
            offset: cut,
            agreed: twin.is_some(),
            delta_support: None,
        });
    }
    for (index, candidate) in input.candidates.iter().enumerate() {
        if used[index] {
            continue;
        }
        outcome.distinct += 1;
        if input.frozen.iter().any(|range| inside(range, candidate.offset)) {
            continue;
        }
        let splits_number = input
            .decided_numbers
            .iter()
            .any(|range| NUMERIC_WIDTHS.contains(&range.len()) && inside(range, candidate.offset));
        let threshold = if input.delta_only {
            CANDIDATE_SUPPORT
        } else {
            KEEP_SUPPORT
        };
        if candidate.support >= threshold && !(splits_number && !input.delta_only) {
            outcome.kept.push(Kept {
                offset: candidate.offset,
                agreed: false,
                delta_support: Some(candidate.support),
            });
        } else {
            outcome.disputed.push(Disputed {
                offset: candidate.offset,
                support: Some(candidate.support),
            });
        }
    }
    outcome.kept.sort_by_key(|kept| kept.offset);
    outcome.disputed.sort_by_key(|disputed| disputed.offset);
    outcome
}

/// Forma em que uma fronteira dentro de uma região de tamanho variável cabe na especificação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CutKind {
    /// Sub-campo inicial de largura fixa.
    Leading(usize),
    /// Sub-campo que vai até antes deste byte.
    Delimited(u8),
}

/// Corte de uma região: posição em cada mensagem.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Cut {
    pub kind: CutKind,
    pub positions: Vec<usize>,
    pub support: f64,
}

/// Regra 4: cortes de uma região variável. `bounds[i]` são as fronteiras `delta` da mensagem `i` (posições absolutas),
/// `regions[i]` o trecho da região nela. O corte seguinte conta a partir do anterior. Devolve os cortes e as
/// fronteiras candidatas que não cabem (posição na mensagem `reference`).
pub(crate) fn chain(
    messages: &[&[u8]],
    bounds: &[Vec<usize>],
    regions: &[Range<usize>],
    reference: usize,
) -> (Vec<Cut>, Vec<Disputed>) {
    let mut current: Vec<usize> = regions.iter().map(|region| region.start).collect();
    let mut cuts: Vec<Cut> = Vec::new();
    // Rejeitadas de todas as passadas: uma fronteira recusada antes de um corte fica antes do novo início e não volta.
    let mut all_rejected: Vec<Disputed> = Vec::new();
    loop {
        let mut leading: HashMap<usize, usize> = HashMap::new();
        let mut delimited: HashMap<u8, usize> = HashMap::new();
        let mut covering = 0usize;
        for (index, message) in messages.iter().enumerate() {
            let (start, end) = (current[index], regions[index].end);
            if end > start + 1 {
                covering += 1;
            }
            for &position in &bounds[index] {
                if position > start && position < end {
                    *leading.entry(position - start).or_default() += 1;
                    let byte = message[position];
                    if !message[start..position].contains(&byte) {
                        *delimited.entry(byte).or_default() += 1;
                    }
                }
            }
        }
        if covering == 0 {
            return finish_chain(cuts, all_rejected, reference);
        }
        let share = |count: usize| count as f64 / covering as f64;
        let mut options: Vec<(usize, u8, Cut)> = Vec::new(); // (distância na referência, preferência, corte)
        let mut rejected: Vec<Disputed> = Vec::new();
        for (&distance, &count) in &leading {
            let support = share(count);
            if support < CANDIDATE_SUPPORT {
                continue;
            }
            let fits = (0..messages.len()).all(|index| current[index] + distance < regions[index].end);
            if fits && support >= KEEP_SUPPORT {
                let positions = current.iter().map(|start| start + distance).collect();
                options.push((
                    distance,
                    0,
                    Cut {
                        kind: CutKind::Leading(distance),
                        positions,
                        support,
                    },
                ));
            } else {
                rejected.push(disputed_at(current[reference] + distance, support));
            }
        }
        for (&byte, &count) in &delimited {
            let support = share(count);
            if support < CANDIDATE_SUPPORT {
                continue;
            }
            let positions: Option<Vec<usize>> = (0..messages.len())
                .map(|index| {
                    let (start, end) = (current[index], regions[index].end);
                    messages[index][start..end]
                        .iter()
                        .position(|candidate| *candidate == byte)
                        .filter(|at| *at > 0)
                        .map(|at| start + at)
                })
                .collect();
            match positions {
                Some(positions) if support >= KEEP_SUPPORT => {
                    let distance = positions[reference] - current[reference];
                    options.push((
                        distance,
                        1,
                        Cut {
                            kind: CutKind::Delimited(byte),
                            positions,
                            support,
                        },
                    ));
                }
                _ => {
                    let at = messages[reference][current[reference]..regions[reference].end]
                        .iter()
                        .position(|candidate| *candidate == byte)
                        .map_or(current[reference], |at| current[reference] + at);
                    rejected.push(disputed_at(at, support));
                }
            }
        }
        options.sort_by_key(|option| (option.0, option.1));
        all_rejected.append(&mut rejected);
        let Some((_, _, cut)) = options.into_iter().next() else {
            return finish_chain(cuts, all_rejected, reference);
        };
        current.clone_from(&cut.positions);
        cuts.push(cut);
    }
}

/// Fecha a cadeia: uma fronteira recusada numa passada e aceita noutra é corte, não disputa.
fn finish_chain(cuts: Vec<Cut>, mut rejected: Vec<Disputed>, reference: usize) -> (Vec<Cut>, Vec<Disputed>) {
    rejected.retain(|boundary| cuts.iter().all(|cut| cut.positions[reference] != boundary.offset));
    rejected.sort_by_key(|boundary| boundary.offset);
    rejected.dedup_by_key(|boundary| boundary.offset);
    (cuts, rejected)
}

fn disputed_at(offset: usize, support: f64) -> Disputed {
    Disputed {
        offset,
        support: Some(support),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::align::identity;

    fn fixed(messages: &[&[u8]], per_message: &[Vec<usize>]) -> Vec<Candidate> {
        project(messages, per_message, &identity(messages), &[])
    }

    #[test]
    fn given_the_same_boundary_in_most_messages_when_projecting_then_it_is_a_candidate_with_its_support() {
        let messages: [&[u8]; 5] = [&[0; 6]; 5];
        let found = fixed(&messages, &[vec![2], vec![2], vec![2], vec![2], vec![4]]);
        assert_eq!(
            found,
            vec![Candidate {
                offset: 2,
                support: 0.8
            }]
        );
    }

    #[test]
    fn given_a_boundary_below_the_candidate_share_when_projecting_then_it_is_dropped() {
        let messages: [&[u8]; 5] = [&[0; 6]; 5];
        let found = fixed(&messages, &[vec![2], vec![2], vec![3], vec![4], vec![5]]);
        assert!(found.is_empty());
    }

    fn decision<'a>(alignment_cuts: &'a [usize], candidates: &'a [Candidate]) -> Decision<'a> {
        Decision {
            alignment_cuts,
            candidates,
            frozen: &[],
            decided_numbers: &[],
            delta_only: false,
        }
    }

    #[test]
    fn given_both_segmenters_within_one_byte_when_deciding_then_the_alignment_offset_is_kept_as_agreed() {
        let candidates = [Candidate {
            offset: 5,
            support: 0.9,
        }];
        let outcome = decide(&decision(&[4], &candidates));
        assert_eq!(
            outcome.kept,
            vec![Kept {
                offset: 4,
                agreed: true,
                delta_support: None
            }]
        );
        assert_eq!((outcome.distinct, outcome.shared), (1, 1));
    }

    #[test]
    fn given_a_boundary_only_the_alignment_proposes_when_deciding_then_it_is_kept() {
        let outcome = decide(&decision(&[3], &[]));
        assert_eq!(
            outcome.kept,
            vec![Kept {
                offset: 3,
                agreed: false,
                delta_support: None
            }]
        );
    }

    #[test]
    fn given_a_delta_only_boundary_with_high_support_when_deciding_then_it_is_kept_with_its_support() {
        let candidates = [Candidate {
            offset: 6,
            support: 0.9,
        }];
        let outcome = decide(&decision(&[], &candidates));
        assert_eq!(
            outcome.kept,
            vec![Kept {
                offset: 6,
                agreed: false,
                delta_support: Some(0.9)
            }]
        );
    }

    #[test]
    fn given_a_delta_only_boundary_below_the_keep_share_when_deciding_then_it_is_disputed() {
        let candidates = [Candidate {
            offset: 6,
            support: 0.7,
        }];
        let outcome = decide(&decision(&[], &candidates));
        assert!(outcome.kept.is_empty());
        assert_eq!(outcome.disputed, vec![disputed_at(6, 0.7)]);
    }

    #[test]
    fn given_a_delta_boundary_inside_a_decided_number_when_deciding_then_it_is_disputed() {
        let candidates = [Candidate {
            offset: 6,
            support: 0.95,
        }];
        let numbers = std::iter::once(4..8).collect::<Vec<_>>();
        let mut input = decision(&[4], &candidates);
        input.decided_numbers = &numbers;
        let outcome = decide(&input);
        assert_eq!(outcome.kept.len(), 1);
        assert_eq!(outcome.disputed, vec![disputed_at(6, 0.95)]);
    }

    #[test]
    fn given_a_delta_boundary_inside_a_known_field_when_deciding_then_the_field_is_not_split() {
        let candidates = [Candidate {
            offset: 1,
            support: 1.0,
        }];
        let frozen = std::iter::once(0..2).collect::<Vec<_>>();
        let mut input = decision(&[0], &candidates);
        input.frozen = &frozen;
        let outcome = decide(&input);
        assert!(outcome.kept.iter().all(|kept| kept.offset != 1));
        assert!(outcome.disputed.is_empty());
    }

    #[test]
    fn given_delta_alone_when_deciding_then_alignment_only_boundaries_are_not_kept() {
        let mut input = decision(&[3], &[]);
        input.delta_only = true;
        assert!(decide(&input).kept.is_empty());
    }

    #[test]
    fn given_an_alignment_cut_inside_a_number_delta_sees_whole_when_deciding_then_it_is_disputed() {
        let candidates = [
            Candidate {
                offset: 2,
                support: 0.9,
            },
            Candidate {
                offset: 6,
                support: 0.9,
            },
        ];
        let outcome = decide(&decision(&[4], &candidates));
        assert!(outcome.kept.iter().all(|kept| kept.offset != 4));
        assert_eq!(
            outcome.disputed,
            vec![Disputed {
                offset: 4,
                support: None
            }]
        );
    }

    fn name_messages() -> Vec<Vec<u8>> {
        ["ab", "wxyz", "mnopq", "cdefghi"]
            .iter()
            .map(|name| [&b"\x01"[..], name.as_bytes(), &[0, 9, 9, 7]].concat())
            .collect()
    }

    #[test]
    fn given_a_boundary_before_the_same_byte_in_every_message_when_chaining_then_it_is_a_delimited_cut() {
        let owned = name_messages();
        let messages: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let bounds: Vec<Vec<usize>> = owned.iter().map(|message| vec![message.len() - 4]).collect();
        let regions: Vec<Range<usize>> = owned.iter().map(|message| 1..message.len()).collect();
        let (cuts, disputed) = chain(&messages, &bounds, &regions, 3);
        assert_eq!(cuts.first().map(|cut| cut.kind), Some(CutKind::Delimited(0)));
        assert_eq!(cuts[0].positions, vec![3, 5, 6, 8]);
        assert!(disputed.is_empty());
    }

    #[test]
    fn given_a_boundary_at_the_same_distance_in_every_message_when_chaining_then_it_is_a_leading_cut() {
        let owned = name_messages();
        let messages: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let bounds: Vec<Vec<usize>> = owned.iter().map(|_| vec![3]).collect();
        let regions: Vec<Range<usize>> = owned.iter().map(|message| 1..message.len()).collect();
        let (cuts, _) = chain(&messages, &bounds, &regions, 3);
        assert_eq!(cuts.first().map(|cut| cut.kind), Some(CutKind::Leading(2)));
    }

    #[test]
    fn given_a_boundary_that_fits_neither_form_when_chaining_then_it_is_disputed() {
        let owned = name_messages();
        let messages: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        // Posição variável e byte seguinte diferente em cada mensagem (letras do nome).
        let bounds: Vec<Vec<usize>> = (0..owned.len()).map(|index| vec![2 + index % 2 + index / 2]).collect();
        let regions: Vec<Range<usize>> = owned.iter().map(|message| 1..message.len()).collect();
        let (cuts, disputed) = chain(&messages, &bounds, &regions, 3);
        assert!(cuts.is_empty(), "{cuts:?}");
        assert!(disputed.iter().all(|entry| entry.support.is_some()));
    }

    #[test]
    fn given_a_boundary_rejected_before_a_later_cut_when_chaining_then_it_is_still_disputed() {
        let owned: Vec<Vec<u8>> = (0..10).map(|_| (0x10..0x1c).collect()).collect();
        let messages: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        // Todas as mensagens têm a fronteira 6 (corte aceito); só 7 de 10 têm a 2 (suporte 0,7, recusada).
        let bounds: Vec<Vec<usize>> = (0..10)
            .map(|index| if index < 7 { vec![2, 6] } else { vec![6] })
            .collect();
        let regions: Vec<Range<usize>> = owned.iter().map(|message| 1..message.len()).collect();
        let (cuts, disputed) = chain(&messages, &bounds, &regions, 0);
        assert_eq!(cuts.len(), 1, "{cuts:?}");
        assert_eq!(cuts[0].positions[0], 6);
        assert_eq!(disputed.iter().map(|entry| entry.offset).collect::<Vec<_>>(), vec![2]);
    }
}
