//! Costura do consenso (`segment_delta` + `segment_consensus`) no `infer_type`: refaz as peças das zonas limpas e
//! quebra as regiões de tamanho variável em sub-campos. A decisão em si mora em `segment_consensus`; aqui só se
//! traduz entre colunas do alinhamento, posições por mensagem e peças.

use std::ops::Range;

use camazotz_spec::{BoundaryProposer, DisputedBoundary, Segmentation, SegmentationMethod};

use super::{
    BOUNDARY_STRENGTH, Column, Endianness, FieldLength, KNOWN_STRENGTH, Kind, NUMERIC_WIDTHS, Piece, Segmenter,
    endianness_of,
};
use crate::align::Alignment;
use crate::segment_consensus::{
    Candidate, Cut, CutKind, DELTA_ONLY_FACTOR, Decision, Disputed, ONE_SIDED_FACTOR, chain, decide, project,
};
use crate::segment_delta;

/// Dados por tipo que os dois passos (zonas limpas e regiões variáveis) compartilham.
pub(super) struct Context<'a> {
    pub bytes: &'a [&'a [u8]],
    pub alignment: &'a Alignment,
    /// Fronteiras do `delta` em cada mensagem, em posições absolutas.
    per_message: Vec<Vec<usize>>,
    /// Índice da mensagem que o alinhamento usou como referência (sem lacunas, `consumed[c] == c`).
    pub reference: usize,
    delta_only: bool,
}

impl<'a> Context<'a> {
    pub fn new(bytes: &'a [&'a [u8]], alignment: &'a Alignment, segmenter: Segmenter) -> Self {
        let reference = alignment
            .columns
            .iter()
            .rposition(|columns| columns.iter().all(Option::is_some))
            .unwrap_or(0);
        Context {
            bytes,
            alignment,
            per_message: bytes.iter().map(|message| segment_delta::segment(message)).collect(),
            reference,
            delta_only: segmenter == Segmenter::Delta,
        }
    }
}

/// Contas do tipo: fronteiras distintas, as propostas pelos dois, e as que ficaram em disputa.
#[derive(Default)]
pub(super) struct Tally {
    distinct: usize,
    shared: usize,
    disputed: Vec<Disputed>,
}

impl Tally {
    /// Registro para a especificação; `None` quando nada ficou em disputa. Disputas além do fim do último campo não
    /// cabem na validação da especificação e saem.
    pub fn into_segmentation(self, segmenter: Segmenter, fields_end: usize) -> Option<Segmentation> {
        let method = match segmenter {
            Segmenter::Consensus => SegmentationMethod::Consensus,
            Segmenter::Delta => SegmentationMethod::Delta,
            Segmenter::Alignment => return None,
        };
        let mut disputed: Vec<DisputedBoundary> = self
            .disputed
            .iter()
            .filter(|boundary| boundary.offset < fields_end)
            .map(|boundary| DisputedBoundary {
                offset: boundary.offset,
                proposed_by: if boundary.support.is_some() {
                    BoundaryProposer::Delta
                } else {
                    BoundaryProposer::Alignment
                },
                support: boundary.support,
            })
            .collect();
        disputed.sort_by_key(|boundary| boundary.offset);
        disputed.dedup_by_key(|boundary| boundary.offset);
        if disputed.is_empty() {
            return None;
        }
        let agreement = if self.distinct == 0 {
            1.0
        } else {
            (self.shared as f64 / self.distinct as f64).min(1.0)
        };
        Some(Segmentation {
            method,
            agreement,
            disputed,
        })
    }
}

/// Peça de uma faixa sem passar pelo alinhamento: constante ou variável, como `split_clean` faria com a faixa inteira.
fn plain_piece(range: Range<usize>, columns: &[Column]) -> Piece {
    if columns[range.clone()].iter().all(|column| column.constant.is_some()) {
        Piece {
            notes: vec![format!("same value in every message over {} byte(s)", range.len())],
            range,
            kind: Kind::Constant,
            endianness: Endianness::Big,
            strength: KNOWN_STRENGTH,
            factor: 1.0,
        }
    } else {
        Piece {
            notes: Vec::new(),
            range,
            kind: Kind::Variable,
            endianness: Endianness::Big,
            strength: BOUNDARY_STRENGTH,
            factor: 1.0,
        }
    }
}

/// Zonas limpas: aplica as regras 1, 2, 3 e 5 do consenso e devolve as peças refeitas, com o fator de concordância.
pub(super) fn refine_clean(
    pieces: Vec<Piece>,
    ctx: &Context<'_>,
    columns: &[Column],
    regions: &[Range<usize>],
    tally: &mut Tally,
) -> Vec<Piece> {
    let width = pieces.last().map_or(0, |piece| piece.range.end);
    if width == 0 {
        return pieces;
    }
    let candidates: Vec<Candidate> = project(ctx.bytes, &ctx.per_message, ctx.alignment, regions)
        .into_iter()
        .filter(|candidate| candidate.offset < width)
        .collect();
    let alignment_cuts: Vec<usize> = pieces
        .iter()
        .map(|piece| piece.range.start)
        .filter(|start| *start > 0)
        .collect();
    let frozen: Vec<Range<usize>> = pieces
        .iter()
        .filter(|piece| matches!(piece.kind, Kind::Known | Kind::Open))
        .map(|piece| piece.range.clone())
        .collect();
    let decided_numbers: Vec<Range<usize>> = pieces
        .iter()
        .filter(|piece| piece.kind == Kind::Variable && endianness_of(&piece.range, columns, piece.endianness).1)
        .map(|piece| piece.range.clone())
        .collect();
    let outcome = decide(&Decision {
        alignment_cuts: &alignment_cuts,
        candidates: &candidates,
        frozen: &frozen,
        decided_numbers: &decided_numbers,
        delta_only: ctx.delta_only,
    });
    tally.distinct += outcome.distinct;
    tally.shared += outcome.shared;
    tally.disputed.extend(outcome.disputed.iter().cloned());

    let mut cuts: Vec<usize> = vec![0];
    cuts.extend(
        outcome
            .kept
            .iter()
            .map(|kept| kept.offset)
            .filter(|offset| *offset > 0 && *offset < width),
    );
    cuts.push(width);
    cuts.dedup();
    let agreed = |offset: usize| {
        outcome
            .kept
            .iter()
            .find(|kept| kept.offset == offset)
            .is_none_or(|kept| kept.agreed)
    };
    let mut refined = Vec::with_capacity(cuts.len());
    for pair in cuts.windows(2) {
        let range = pair[0]..pair[1];
        let mut piece = match pieces.iter().find(|piece| piece.range == range) {
            Some(piece) => piece.clone(),
            None => {
                let mut piece = plain_piece(range.clone(), columns);
                piece
                    .notes
                    .push("boundary from the change of bit congruence between neighbouring bytes".to_string());
                piece
            }
        };
        if matches!(piece.kind, Kind::Constant | Kind::Variable) && !(agreed(range.start) && agreed(range.end)) {
            piece.factor = ONE_SIDED_FACTOR;
            piece
                .notes
                .push("only one of the two segmenters proposes an end of this field".to_string());
        }
        refined.push(piece);
    }
    refined
}

/// Sub-campo de uma região variável.
pub(super) struct SubField {
    pub offset: usize,
    pub width: usize,
    pub length: FieldLength,
    pub delimiter: Option<u8>,
    /// Começo do sub-campo em cada mensagem.
    pub starts: Vec<usize>,
    /// Apoio do corte que o fecha (ou, no último, do que o abre).
    pub support: f64,
    /// É o resto da região, que continua de tamanho variável.
    pub is_remainder: bool,
    pub note: String,
}

impl SubField {
    /// Confiança relativa ao campo de alinhamento: o campo só existe pelo `delta`.
    pub fn agreement_factor(&self) -> f32 {
        (DELTA_ONLY_FACTOR * self.support) as f32
    }
}

/// Regra 4: quebra a região variável cujas faixas por mensagem são `spans`. `None` quando nenhum corte cabe.
/// `tail` diz que nada com posição fixa vem depois da região: só então um sub-campo delimitado cabe, porque a
/// leitura da especificação refaz as posições seguintes a partir do delimitador e mantém a folga da referência entre
/// os campos que sobram.
pub(super) fn split_open(
    ctx: &Context<'_>,
    spans: &[Range<usize>],
    delimited_by: Option<Range<usize>>,
    tail: bool,
    tally: &mut Tally,
) -> Option<Vec<SubField>> {
    let (mut cuts, rejected) = chain(ctx.bytes, &ctx.per_message, spans, ctx.reference);
    tally.distinct += cuts.len() + rejected.len();
    tally.disputed.extend(rejected);
    if !tail {
        if let Some(first) = cuts.iter().position(|cut| matches!(cut.kind, CutKind::Delimited(_))) {
            let refused = &cuts[first];
            tally.disputed.push(Disputed {
                offset: refused.positions[ctx.reference],
                support: Some(refused.support),
            });
            cuts.truncate(first);
        }
    }
    let last = cuts.last()?.support;
    let mut previous: Vec<usize> = spans.iter().map(|span| span.start).collect();
    let mut parts = Vec::with_capacity(cuts.len() + 1);
    for cut in &cuts {
        let (width, length, delimiter, note) = shape_of(cut, &previous, ctx.reference);
        parts.push(SubField {
            offset: previous[ctx.reference],
            width,
            length,
            delimiter,
            starts: previous.clone(),
            support: cut.support,
            is_remainder: false,
            note,
        });
        previous.clone_from(&cut.positions);
    }
    let shortest = spans
        .iter()
        .zip(&previous)
        .map(|(span, at)| span.end - at)
        .min()
        .unwrap_or(0);
    parts.push(SubField {
        offset: previous[ctx.reference],
        width: shortest.max(1),
        length: FieldLength::Variable { delimited_by },
        delimiter: None,
        starts: previous,
        support: last,
        is_remainder: true,
        note: "rest of the variable region".to_string(),
    });
    Some(parts)
}

/// Largura, forma e nota do sub-campo que termina no corte.
fn shape_of(cut: &Cut, previous: &[usize], reference: usize) -> (usize, FieldLength, Option<u8>, String) {
    let share = format!("{:.0}% of the messages", cut.support * 100.0);
    match cut.kind {
        CutKind::Leading(width) => (
            width,
            FieldLength::Fixed,
            None,
            format!("fixed width inside a variable region, end found by bit congruence in {share}"),
        ),
        CutKind::Delimited(byte) => {
            // Largura na mensagem de referência: o campo seguinte começa no delimitador, sem folga a repetir nas outras.
            let in_reference = cut.positions[reference] - previous[reference];
            (
                in_reference.max(1),
                FieldLength::Variable { delimited_by: None },
                Some(byte),
                format!("ends before the byte 0x{byte:02x} in {share}"),
            )
        }
    }
}

/// Ordem dos bytes de um sub-campo numérico de largura fixa pelo comportamento dos bytes nas mensagens.
pub(super) fn sub_field_endianness(ctx: &Context<'_>, part: &SubField) -> (Endianness, bool) {
    if part.width < 2 || !NUMERIC_WIDTHS.contains(&part.width) {
        return (Endianness::Big, true);
    }
    let columns: Vec<Column> = (0..part.width)
        .map(|index| {
            let mut seen = [false; 256];
            let mut distinct = 0;
            for (message, start) in ctx.bytes.iter().zip(&part.starts) {
                if let Some(byte) = message.get(start + index) {
                    if !seen[usize::from(*byte)] {
                        seen[usize::from(*byte)] = true;
                        distinct += 1;
                    }
                }
            }
            Column {
                distinct,
                constant: None,
                printable: 0.0,
            }
        })
        .collect();
    endianness_of(&(0..part.width), &columns, Endianness::Big)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::align::identity;

    /// Nomes de tamanho variável terminados em NUL, seguidos de 3 bytes fixos; região variável = depois do opcode.
    fn named_messages() -> Vec<Vec<u8>> {
        ["ab", "wxyz", "mnopq", "cdefghi"]
            .iter()
            .map(|name| [&b"\x01"[..], name.as_bytes(), &[0, 9, 9, 7]].concat())
            .collect()
    }

    fn split(tail: bool) -> (Option<Vec<SubField>>, Tally) {
        let owned = named_messages();
        let bytes: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let spans: Vec<Range<usize>> = owned.iter().map(|message| 1..message.len()).collect();
        let context = Context {
            bytes: &bytes,
            alignment: &identity(&[&[0u8; 1]]),
            per_message: owned.iter().map(|message| vec![message.len() - 4]).collect(),
            reference: 3,
            delta_only: false,
        };
        let mut tally = Tally::default();
        let parts = split_open(&context, &spans, None, tail, &mut tally);
        (parts, tally)
    }

    #[test]
    fn given_a_delimited_cut_in_a_tail_region_when_splitting_then_it_becomes_a_delimited_sub_field() {
        let (parts, tally) = split(true);
        let parts = parts.expect("a cauda aceita o corte delimitado");
        assert_eq!(parts[0].delimiter, Some(0));
        assert!(tally.disputed.is_empty());
    }

    #[test]
    fn given_a_delimited_cut_in_a_middle_region_when_splitting_then_it_is_refused_and_disputed() {
        let (parts, tally) = split(false);
        assert!(parts.is_none());
        assert_eq!(tally.disputed.len(), 1);
        assert_eq!(tally.disputed[0].offset, 8);
    }
}
