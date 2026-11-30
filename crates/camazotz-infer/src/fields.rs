//! Etapa de campos: para cada tipo de mensagem, alinha as mensagens, divide em campos e infere largura e ordem dos
//! bytes de cada um.
//!
//! Colunas: mensagens do mesmo tamanho dispensam o alinhamento (a coluna é a posição); as demais são alinhadas
//! contra a mais longa (`align`). Uma coluna é constante quando todas as mensagens têm o mesmo byte nela.
//!
//! Divisão, em ordem de prioridade:
//! 1. campos já conhecidos (o de tamanho do enquadramento e o de opcode) são campos por construção;
//! 2. regiões com lacunas no alinhamento são campos de tamanho variável (um só por região);
//! 3. no resto, corridas de colunas constantes e de colunas variáveis são campos;
//! 4. uma corrida variável quebra onde o número de valores distintos por coluna muda de tendência: em big-endian o
//!    byte alto varia menos que o baixo, então uma queda marca o início de outro número; em little-endian é o
//!    inverso. Vale a hipótese que dá menos larguras fora de 1, 2, 4 e 8 e, em empate, menos campos.
//! 5. zeros constantes colados a uma corrida variável, na posição natural do número (início múltiplo da largura),
//!    são os bytes altos dela: `00 00 00 xx` é um campo de 4 bytes, não três constantes e um byte.
//!
//! Limite conhecido: uma região variável só é vista onde alguma mensagem tem lacuna, então os bytes dela que
//! existem em todas as mensagens (a parte comum a todas) ficam como campos de tamanho fixo.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use camazotz_capture::Direction;

use camazotz_spec::{Confidence, Field, MessageType, Segmentation, SemanticClass};

use crate::align::{self, Alignment};
use crate::analyze::FlowAnalysis;
use crate::detect_size::{self, PREFIX_WIDTH, PrefixedText};
use crate::fields_text::{self, PieceRole, TextLayout};
use crate::flow::Flow;
use crate::framing::{Endianness, Framing, LengthEncoding, confidence_from_count};
use crate::message_types::{InferredType, TypeAnalysis, framing_field};
use crate::segment_delta;

mod segmentation;

/// Como os tipos binários são divididos em campos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Segmenter {
    /// Alinhamento e `delta`, com as fronteiras em disputa registradas (opt-in: ainda abaixo do alinhamento em
    /// corpora medidos).
    Consensus,
    /// Só o alinhamento: a especificação de antes da segmentação por consenso (padrão).
    #[default]
    Alignment,
    /// Só o `delta` (os campos conhecidos continuam como estão).
    Delta,
}

/// Corrida mínima de colunas imprimíveis para ser tratada como texto.
const MIN_TEXT_COLUMNS: usize = 3;

/// Parcela mínima de bytes imprimíveis em cada coluna de uma corrida de texto.
const MIN_PRINTABLE_SHARE: f32 = 0.9;

/// Menor largura a que o campo de tamanho do enquadramento é reduzido: um tamanho de 1 byte lido mais largo pelo
/// enquadramento quase sempre é de 2, com o byte alto zero porque as mensagens são curtas.
const MIN_TRIMMED_LENGTH_WIDTH: usize = 2;

/// Larguras de número aceitas como campo numérico.
const NUMERIC_WIDTHS: [usize; 4] = [1, 2, 4, 8];

/// A contagem de valores distintos precisa cair (ou subir) por este fator para contar como início de outro campo.
const TREND_FACTOR: usize = 2;

/// Lacunas separadas por menos que isto de colunas limpas são a mesma região de tamanho variável.
const MERGE_GAP_COLUMNS: usize = 3;

/// Quantas mensagens citar como evidência de um campo.
const MAX_EVIDENCE_MESSAGES: usize = 8;

/// Fator da confiança de um campo cuja ordem dos bytes não se distingue.
const AMBIGUOUS_ENDIANNESS_FACTOR: f32 = 0.7;

/// Fator da confiança de uma largura fora de 1, 2, 4 e 8.
const ODD_WIDTH_FACTOR: f32 = 0.8;

/// Confiança base de um campo de tamanho fixo cujas fronteiras vêm da variação por posição.
const BOUNDARY_STRENGTH: f32 = 0.8;

/// Confiança base de uma corrida constante e de um campo conhecido por outra etapa.
const KNOWN_STRENGTH: f32 = 0.9;

/// Confiança base de uma região de tamanho variável.
const VARIABLE_STRENGTH: f32 = 0.6;

/// Como o campo ocupa a mensagem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldLength {
    Fixed,
    /// Tamanho muda entre as mensagens. `width` do campo é o menor tamanho visto. `delimited_by` é o campo de tamanho
    /// do enquadramento quando ele fecha o campo (região que vai até o fim da mensagem).
    Variable {
        delimited_by: Option<Range<usize>>,
    },
}

/// Um campo inferido. `offset` conta bytes desde o início da mensagem de referência do alinhamento; campos
/// depois de uma região variável só têm esse deslocamento em mensagens com o tamanho da referência naquela região
/// (as posições reais, por mensagem, saem de [`TypeFields::starts`]).
#[derive(Debug, Clone, PartialEq)]
pub struct InferredField {
    pub offset: usize,
    pub width: usize,
    pub endianness: Endianness,
    pub length: FieldLength,
    pub confidence: f32,
    pub evidence: Vec<String>,
    /// Índices de mensagem (de `TypeAnalysis::messages`) que sustentam o campo.
    pub messages: Vec<usize>,
    /// Byte que termina o campo quando ele é de largura variável por token (texto); vai para `Field::delimiter`.
    pub delimiter: Option<u8>,
    /// Índice, nesta lista, do campo de comprimento que dá a largura deste; vai para `Field::width_from`.
    pub width_from: Option<usize>,
}

/// Onde um campo de texto fica em relação ao cabeçalho, para casar campos de tipos de layout diferente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenAnchor {
    /// Índice do token e parte, contados do começo.
    FromStart(usize, usize),
    /// Distância do token ao fim e parte.
    FromEnd(usize, usize),
}

/// Os campos de um tipo.
#[derive(Debug, Clone, PartialEq)]
pub struct TypeFields {
    /// `id` do tipo em `TypeAnalysis::types`.
    pub type_id: String,
    pub fields: Vec<InferredField>,
    /// Mensagens analisadas, como índices de mensagem.
    pub members: Vec<usize>,
    /// Houve alinhamento (as mensagens do tipo não têm todas o mesmo tamanho).
    pub aligned: bool,
    /// Onde cada campo começa em cada mensagem: `starts[i][f]` é o início do campo `f` na mensagem `members[i]`.
    starts: Vec<Vec<usize>>,
    /// Só em tipo texto: o token de origem de cada campo (`(token, parte)`, ver `fields_text`); `None` nas peças que
    /// não são token. Vazio fora de tipo texto.
    origins: Vec<Option<(usize, usize)>>,
    /// Só em tipo texto: quantos tokens a mensagem tinha antes de cortar os colados.
    raw_tokens: usize,
    /// Registro das fronteiras em disputa; só com `Consensus` ou `Delta` e ao menos uma disputa.
    pub(crate) segmentation: Option<Segmentation>,
}

impl TypeFields {
    /// Posição do campo `field` relativa ao cabeçalho: a de baixo para cima nos campos depois do token `key_token`
    /// (o número de tokens que faltam até o fim, e a parte), e `None` quando o campo não é token ou o tipo não é
    /// texto. O campo do cabeçalho (até `key_token`, inclusive) vem pelo índice do token; o resto, pela distância ao
    /// fim da mensagem, que não depende de quantos tokens opcionais há no meio.
    pub(crate) fn token_anchor(&self, field: usize, key_token: usize) -> Option<TokenAnchor> {
        let (token, part) = (*self.origins.get(field)?)?;
        Some(if token <= key_token {
            TokenAnchor::FromStart(token, part)
        } else {
            TokenAnchor::FromEnd(self.raw_tokens - token, part)
        })
    }

    /// Quantos tokens o tipo de texto tinha antes de cortar os colados.
    pub(crate) fn raw_tokens(&self) -> usize {
        self.raw_tokens
    }

    /// O tipo foi dividido em tokens de texto.
    pub(crate) fn is_text(&self) -> bool {
        !self.origins.is_empty()
    }

    /// Início de cada campo na mensagem `message` (índice de mensagem), ou `None` se ela não foi analisada.
    pub fn starts(&self, message: usize) -> Option<&[usize]> {
        let position = self.members.iter().position(|member| *member == message)?;
        Some(&self.starts[position])
    }

    /// Os campos no modelo de `camazotz-spec`, todos com classe `Unknown`: a classe semântica é de outra etapa.
    pub fn to_fields(&self) -> Vec<Field> {
        self.fields
            .iter()
            .enumerate()
            .map(|(index, field)| Field {
                name: format!("field_{index:02}"),
                offset: field.offset,
                width: field.width,
                endianness: field.endianness,
                semantics: SemanticClass::Unknown,
                confidence: Confidence::new(f64::from(field.confidence.clamp(0.0, 1.0)))
                    .expect("confiança já limitada a 0..=1"),
                evidence: field.messages.clone(),
                rule: None,
                delimiter: field.delimiter,
                width_from: field.width_from,
            })
            .collect()
    }
}

/// O que a etapa concluiu.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FieldAnalysis {
    /// Na mesma ordem de `TypeAnalysis::types`.
    pub types: Vec<TypeFields>,
    pub warnings: Vec<String>,
}

impl FieldAnalysis {
    /// Os tipos no modelo de `camazotz-spec`, já com os campos.
    pub fn to_message_types(&self, types: &TypeAnalysis) -> Vec<MessageType> {
        types
            .types
            .iter()
            .zip(&self.types)
            .map(|(kind, fields)| {
                let mut message_type = kind.to_message_type();
                message_type.fields = fields.to_fields();
                message_type.segmentation.clone_from(&fields.segmentation);
                message_type
            })
            .collect()
    }
}

/// Estatística de uma coluna do alinhamento.
#[derive(Debug, Clone, Copy)]
struct Column {
    /// Valores distintos entre as mensagens que têm byte na coluna.
    distinct: usize,
    /// O byte, quando todas as mensagens têm o mesmo.
    constant: Option<u8>,
    /// Parcela dos bytes da coluna que são ASCII imprimível.
    printable: f32,
}

fn column_stats(alignment: &Alignment) -> Vec<Column> {
    (0..alignment.width())
        .map(|column| {
            let mut seen = [false; 256];
            let mut distinct = 0;
            let mut first = None;
            let (mut printable, mut present) = (0usize, 0usize);
            for message in &alignment.columns {
                if let Some(byte) = message[column] {
                    first.get_or_insert(byte);
                    present += 1;
                    printable += usize::from((0x20..=0x7e).contains(&byte));
                    if !seen[usize::from(byte)] {
                        seen[usize::from(byte)] = true;
                        distinct += 1;
                    }
                }
            }
            Column {
                distinct,
                constant: if distinct == 1 { first } else { None },
                printable: printable as f32 / present.max(1) as f32,
            }
        })
        .collect()
}

/// Um trecho de colunas ainda sem fronteira final.
#[derive(Debug, Clone)]
struct Piece {
    range: Range<usize>,
    kind: Kind,
    endianness: Endianness,
    strength: f32,
    /// Fator de concordância entre os segmentadores sobre a confiança do campo (1.0 sem consenso).
    factor: f32,
    notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Constant,
    Variable,
    /// Campo conhecido de outra etapa (tamanho do enquadramento, opcode).
    Known,
    /// Região de tamanho variável.
    Open,
}

/// Divide uma corrida de colunas variáveis em números pela tendência da contagem de valores distintos.
/// Devolve as faixas e se a hipótese foi little-endian.
fn split_variable_run(run: &Range<usize>, columns: &[Column]) -> (Vec<Range<usize>>, bool) {
    let cut = |little: bool| -> Vec<Range<usize>> {
        let mut parts = Vec::new();
        let mut start = run.start;
        for index in run.start + 1..run.end {
            let (before, after) = (columns[index - 1].distinct, columns[index].distinct);
            let breaks = if little {
                after >= before * TREND_FACTOR
            } else {
                after * TREND_FACTOR <= before
            };
            if breaks {
                parts.push(start..index);
                start = index;
            }
        }
        parts.push(start..run.end);
        parts
    };
    let score = |parts: &[Range<usize>], little: bool| {
        let odd = parts.iter().filter(|p| !NUMERIC_WIDTHS.contains(&p.len())).count();
        (odd, parts.len(), little)
    };
    let (big, little) = (cut(false), cut(true));
    if score(&little, true) < score(&big, false) {
        (little, true)
    } else {
        (big, false)
    }
}

fn is_text(run: &Range<usize>, columns: &[Column]) -> bool {
    columns[run.clone()]
        .iter()
        .all(|column| column.printable >= MIN_PRINTABLE_SHARE)
}

fn is_zero_column(columns: &[Column], column: usize) -> bool {
    columns[column].constant == Some(0)
}

/// Menor largura numérica maior que a corrida (ou o dobro dela, se já é uma largura numérica) que cabe em 8 bytes.
fn enlarged_width(length: usize) -> Option<usize> {
    NUMERIC_WIDTHS.iter().copied().find(|width| *width > length)
}

/// Divide uma faixa de colunas limpas (sem lacuna) em peças, sem passar pelos campos conhecidos.
fn split_clean(range: Range<usize>, columns: &[Column]) -> Vec<Piece> {
    let mut pieces: Vec<Piece> = Vec::new();
    let mut start = range.start;
    while start < range.end {
        let constant = columns[start].constant.is_some();
        let mut end = start + 1;
        while end < range.end && columns[end].constant.is_some() == constant {
            end += 1;
        }
        if constant {
            pieces.push(Piece {
                range: start..end,
                kind: Kind::Constant,
                endianness: Endianness::Big,
                strength: KNOWN_STRENGTH,
                factor: 1.0,
                notes: vec![format!("same value in every message over {} byte(s)", end - start)],
            });
        } else {
            let run = start..end;
            if run.len() >= MIN_TEXT_COLUMNS && is_text(&run, columns) {
                pieces.push(Piece {
                    range: run,
                    kind: Kind::Variable,
                    endianness: Endianness::Big,
                    strength: BOUNDARY_STRENGTH,
                    factor: 1.0,
                    notes: vec![
                        "printable text: kept as one field, a number's value trend does not split it".to_string(),
                    ],
                });
                start = end;
                continue;
            }
            let (parts, little) = split_variable_run(&run, columns);
            let split = parts.len() > 1;
            for part in parts {
                let mut notes = Vec::new();
                if split {
                    notes.push(
                        "boundary from the change in the number of distinct values per byte position".to_string(),
                    );
                }
                pieces.push(Piece {
                    endianness: if little { Endianness::Little } else { Endianness::Big },
                    range: part,
                    kind: Kind::Variable,
                    strength: BOUNDARY_STRENGTH,
                    factor: 1.0,
                    notes,
                });
            }
        }
        start = end;
    }
    absorb_zeros(&mut pieces, columns);
    pieces
}

/// Passa os zeros constantes vizinhos de uma peça variável para ela quando completam um número em posição natural.
// `usize::is_multiple_of` exige Rust 1.90 e o MSRV do workspace é 1.88: sem a supressão o job msrv não compila.
#[allow(clippy::manual_is_multiple_of)]
fn absorb_zeros(pieces: &mut Vec<Piece>, columns: &[Column]) {
    for index in 0..pieces.len() {
        if pieces[index].kind != Kind::Variable {
            continue;
        }
        let length = pieces[index].range.len();
        let Some(width) = enlarged_width(length) else {
            continue;
        };
        let missing = width - length;
        let range = pieces[index].range.clone();
        // Zeros antes: byte alto de um número big-endian.
        if index > 0
            && pieces[index - 1].kind == Kind::Constant
            && pieces[index - 1].range.len() >= missing
            && range.end >= width
            && (range.end - width) % width == 0
            && (range.end - width..range.start).all(|column| is_zero_column(columns, column))
            && pieces[index - 1].range.end == range.start
        {
            let new_start = range.end - width;
            pieces[index - 1].range.end = new_start;
            pieces[index].range.start = new_start;
            pieces[index].endianness = Endianness::Big;
            pieces[index].notes.push(format!(
                "{missing} leading zero byte(s) belong to this number: reading it as {width} bytes gives the same values"
            ));
            continue;
        }
        // Zeros depois: byte alto de um número little-endian, só quando a corrida já indicava little-endian.
        if pieces[index].endianness == Endianness::Little
            && length > 1
            && index + 1 < pieces.len()
            && pieces[index + 1].kind == Kind::Constant
            && pieces[index + 1].range.len() >= missing
            && range.start % width == 0
            && (range.end..range.start + width).all(|column| is_zero_column(columns, column))
        {
            let new_end = range.start + width;
            pieces[index + 1].range.start = new_end;
            pieces[index].range.end = new_end;
            pieces[index].notes.push(format!(
                "{missing} trailing zero byte(s) belong to this number: reading it as {width} bytes gives the same values"
            ));
        }
    }
    pieces.retain(|piece| !piece.range.is_empty());
}

/// Ordem dos bytes de um número pelo comportamento: o byte mais significativo é o que menos varia.
fn endianness_of(range: &Range<usize>, columns: &[Column], hint: Endianness) -> (Endianness, bool) {
    if range.len() < 2 {
        return (hint, true);
    }
    let first = columns[range.start].distinct;
    let last = columns[range.end - 1].distinct;
    if first * TREND_FACTOR <= last {
        (Endianness::Big, true)
    } else if last * TREND_FACTOR <= first {
        (Endianness::Little, true)
    } else {
        (hint, false)
    }
}

/// Campo conhecido por outra etapa, se cabe inteiro na faixa.
struct KnownField {
    range: Range<usize>,
    endianness: Endianness,
    note: String,
    /// Campo de tamanho do enquadramento: pode ser lido mais estreito (ver `trim_high_zeros`).
    framing: bool,
}

fn known_fields(kind: &InferredType, framing: &Framing, width: usize) -> Vec<KnownField> {
    let mut known = Vec::new();
    let length = framing_field(framing);
    if !length.is_empty() {
        let endianness = match framing {
            Framing::LengthPrefix(prefix) => match prefix.encoding {
                LengthEncoding::Fixed { endianness, .. } => endianness,
                LengthEncoding::Varint => Endianness::Big,
            },
            _ => Endianness::Big,
        };
        known.push(KnownField {
            range: length,
            endianness,
            note: "length field found by the framing stage".to_string(),
            framing: true,
        });
    }
    if let Some(opcode) = kind.opcode {
        known.push(KnownField {
            range: opcode.field.offset..opcode.field.offset + opcode.field.width,
            endianness: opcode.field.endianness,
            note: "opcode field found by the type stage".to_string(),
            framing: false,
        });
    }
    known.retain(|field| field.range.end <= width);
    known.sort_by_key(|field| field.range.start);
    // Dois campos conhecidos que se sobrepõem: fica o primeiro.
    let mut kept: Vec<KnownField> = Vec::new();
    for field in known {
        if kept.last().is_none_or(|last| last.range.end <= field.range.start) {
            kept.push(field);
        }
    }
    kept
}

/// O enquadramento lê o campo de tamanho o mais largo possível (decisão do projeto); aqui os zeros constantes do byte
/// alto saem dele (à esquerda em big-endian, à direita em little-endian), até a menor largura numérica que guarda os
/// bytes restantes. Os bytes retirados viram campo próprio e a leitura larga fica na evidência como equivalente.
fn trim_high_zeros(known: &mut [KnownField], columns: &[Column]) {
    for field in known.iter_mut().filter(|field| field.framing) {
        let little = field.endianness == Endianness::Little;
        let is_zero = |column: &usize| is_zero_column(columns, *column);
        let zeros = if little {
            field.range.clone().rev().take_while(is_zero).count()
        } else {
            field.range.clone().take_while(is_zero).count()
        };
        let remaining = field.range.len() - zeros;
        let Some(width) = NUMERIC_WIDTHS
            .iter()
            .copied()
            .find(|width| *width >= remaining.max(MIN_TRIMMED_LENGTH_WIDTH))
        else {
            continue;
        };
        if width >= field.range.len() {
            continue;
        }
        let wide = field.range.clone();
        if little {
            field.range.end = wide.start + width;
        } else {
            field.range.start = wide.end - width;
        }
        field.note = format!(
            "length field found by the framing stage; its equivalent {}-byte reading at bytes {}..{} has the same values, the {} constant zero byte(s) beside it are a field of their own",
            wide.len(),
            wide.start,
            wide.end,
            wide.len() - width
        );
    }
}

/// Peças de uma faixa limpa, com os campos conhecidos nela como peças próprias.
fn pieces_of_clean(range: Range<usize>, columns: &[Column], known: &[KnownField]) -> Vec<Piece> {
    let mut pieces = Vec::new();
    let mut cursor = range.start;
    for field in known {
        if field.range.start < cursor || field.range.end > range.end {
            continue;
        }
        pieces.extend(split_clean(cursor..field.range.start, columns));
        pieces.push(Piece {
            range: field.range.clone(),
            kind: Kind::Known,
            endianness: field.endianness,
            strength: KNOWN_STRENGTH,
            factor: 1.0,
            notes: vec![field.note.clone()],
        });
        cursor = field.range.end;
    }
    pieces.extend(split_clean(cursor..range.end, columns));
    pieces
}

/// Mínimo e máximo de bytes que as mensagens têm na faixa de colunas.
fn present_range(alignment: &Alignment, range: &Range<usize>) -> (usize, usize) {
    let counts = alignment
        .consumed
        .iter()
        .map(|consumed| consumed[range.end] - consumed[range.start]);
    (counts.clone().min().unwrap_or(0), counts.max().unwrap_or(0))
}

/// Campos de um tipo texto/híbrido: um por token entre separadores (ver `fields_text`).
fn infer_text_type(kind: &InferredType, layout: TextLayout, message_count: usize) -> TypeFields {
    let count_confidence = confidence_from_count(message_count);
    let evidence_messages: Vec<usize> = kind.messages.iter().copied().take(MAX_EVIDENCE_MESSAGES).collect();
    let fields = layout
        .pieces
        .iter()
        .map(|piece| {
            let (strength, role) = match piece.role {
                PieceRole::Token => (
                    BOUNDARY_STRENGTH,
                    format!("text token between 0x{:02x} separators", layout.separator),
                ),
                PieceRole::Separator => (KNOWN_STRENGTH, format!("separator 0x{:02x}", layout.separator)),
                PieceRole::Lead => (
                    KNOWN_STRENGTH,
                    "constant control byte at the start of every message".to_string(),
                ),
                PieceRole::Trail => (
                    KNOWN_STRENGTH,
                    "constant control byte at the end of every message".to_string(),
                ),
            };
            let mut evidence = vec![role];
            let length = match piece.delimiter {
                Some(delimiter) => {
                    evidence.push(format!(
                        "width varies from {} to {} byte(s); ends before the byte 0x{delimiter:02x}",
                        piece.shortest, piece.width
                    ));
                    FieldLength::Variable { delimited_by: None }
                }
                None => FieldLength::Fixed,
            };
            evidence.push(format!("{message_count} message(s) analysed, split by text tokens"));
            InferredField {
                offset: piece.offset,
                width: piece.width,
                endianness: Endianness::Big,
                length,
                confidence: strength * count_confidence,
                evidence,
                messages: evidence_messages.clone(),
                delimiter: piece.delimiter,
                width_from: None,
            }
        })
        .collect();
    TypeFields {
        type_id: kind.id.clone(),
        fields,
        members: kind.messages.clone(),
        aligned: true,
        starts: layout.starts,
        origins: layout.pieces.iter().map(|piece| piece.origin).collect(),
        raw_tokens: layout.raw_token_count,
        segmentation: None,
    }
}

fn infer_type(
    kind: &InferredType,
    bytes: &[&[u8]],
    framing: &Framing,
    glue: &fields_text::Glue,
    segmenter: Segmenter,
) -> TypeFields {
    if kind.opcode.is_none()
        && let Some(layout) = fields_text::tokenize_with_glue(bytes, glue)
    {
        return infer_text_type(kind, layout, bytes.len());
    }
    let known = known_fields(kind, framing, usize::MAX);
    let length_field = framing_field(framing);
    let header_end = known.iter().map(|field| field.range.end).max().unwrap_or(0);
    match detect_size::find_prefixed_text(bytes, header_end) {
        Some(found) => split_prefixed(kind, bytes, known, length_field, segmenter, &found),
        None => infer_binary(kind, bytes, known, length_field, segmenter),
    }
}

/// Divide as mensagens em cabeçalho, comprimento, texto (de largura dada pelo comprimento) e cauda, cada parte fixa
/// analisada à parte. Só entram as mensagens que comportam a leitura.
fn split_prefixed(
    kind: &InferredType,
    bytes: &[&[u8]],
    known: Vec<KnownField>,
    length_field: Range<usize>,
    segmenter: Segmenter,
    found: &PrefixedText,
) -> TypeFields {
    let text_start = found.offset + PREFIX_WIDTH;
    let members: Vec<usize> = found.fitting.iter().map(|(index, _)| kind.messages[*index]).collect();
    let part_of = InferredType {
        messages: members.clone(),
        ..kind.clone()
    };
    let heads: Vec<&[u8]> = found
        .fitting
        .iter()
        .map(|(index, _)| &bytes[*index][..found.offset])
        .collect();
    let tails: Vec<&[u8]> = found
        .fitting
        .iter()
        .map(|(index, length)| &bytes[*index][text_start + length..])
        .collect();
    let mut result = infer_binary(&part_of, &heads, known, length_field.clone(), segmenter);
    // A posição do registro de fronteiras só vale para o alinhamento da mensagem inteira.
    result.segmentation = None;
    result.aligned = true;

    let shortest = found.fitting.iter().map(|(_, length)| *length).min().unwrap_or(1);
    let confidence = BOUNDARY_STRENGTH * confidence_from_count(members.len());
    let evidence_messages: Vec<usize> = members.iter().copied().take(MAX_EVIDENCE_MESSAGES).collect();
    let note = format!(
        "{} of {} message(s) have a {PREFIX_WIDTH}-byte length followed by that many printable bytes",
        members.len(),
        bytes.len()
    );
    let size_index = result.fields.len();
    let size = InferredField {
        offset: found.offset,
        width: PREFIX_WIDTH,
        endianness: Endianness::Big,
        length: FieldLength::Fixed,
        confidence,
        evidence: vec![note.clone()],
        messages: evidence_messages.clone(),
        delimiter: None,
        width_from: None,
    };
    let text = InferredField {
        offset: text_start,
        width: shortest,
        length: FieldLength::Variable { delimited_by: None },
        width_from: Some(size_index),
        ..size.clone()
    };
    result.fields.extend([size, text]);
    for starts in &mut result.starts {
        starts.extend([found.offset, text_start]);
    }

    if tails.iter().any(|tail| !tail.is_empty()) {
        let analysed = tail_members(kind, bytes, found, &tails);
        let tail_kind = InferredType {
            messages: analysed.iter().map(|position| members[*position]).collect(),
            ..kind.clone()
        };
        let tail_bytes: Vec<&[u8]> = analysed.iter().map(|position| tails[*position]).collect();
        let tail = infer_binary(&tail_kind, &tail_bytes, Vec::new(), 0..0, segmenter);
        let tail_width = tail.fields.len();
        result.fields.extend(tail.fields.into_iter().map(|mut field| {
            field.offset += text_start + shortest;
            field
        }));
        let mut tail_starts = analysed.iter().copied().zip(tail.starts).peekable();
        for (position, (starts, (index, length))) in result.starts.iter_mut().zip(&found.fitting).enumerate() {
            match tail_starts.next_if(|(analysed, _)| *analysed == position) {
                Some((_, own)) => starts.extend(own.into_iter().map(|start| text_start + length + start)),
                // Fora da análise da cauda: o início no fim da mensagem tira a mensagem das amostras desses campos.
                None => starts.extend(std::iter::repeat_n(bytes[*index].len(), tail_width)),
            }
        }
    }
    result
}

/// Mínimo de mensagens para analisar a cauda só numa variante do tipo.
const MIN_TAIL_VARIANT: usize = 4;

/// Posições (em `found.fitting`) das mensagens que entram na análise da cauda. Quando o opcode é mascarado, o tipo
/// junta variantes: as que têm um campo binário depois do texto (cauda que começa com byte não imprimível) e se
/// distinguem pelos bytes inteiros do opcode são analisadas sozinhas, senão o campo sairia picado pelas outras. Sem
/// essa separação, entram todas.
fn tail_members(kind: &InferredType, bytes: &[&[u8]], found: &PrefixedText, tails: &[&[u8]]) -> Vec<usize> {
    let all: Vec<usize> = (0..tails.len()).collect();
    let Some(opcode) = kind.opcode.filter(|opcode| opcode.field.mask.is_some()) else {
        return all;
    };
    let range = opcode.field.offset..opcode.field.offset + opcode.field.width;
    let (binary, others): (Vec<usize>, Vec<usize>) = all.iter().copied().partition(|position| {
        tails[*position]
            .first()
            .is_some_and(|byte| !detect_size::is_printable(*byte))
    });
    let opcode_of = |position: &usize| bytes[found.fitting[*position].0].get(range.clone());
    let binary_opcodes: HashSet<Option<&[u8]>> = binary.iter().map(opcode_of).collect();
    let distinct = others
        .iter()
        .all(|position| !binary_opcodes.contains(&opcode_of(position)));
    if binary.len() >= MIN_TAIL_VARIANT && !others.is_empty() && distinct {
        binary
    } else {
        all
    }
}

fn infer_binary(
    kind: &InferredType,
    bytes: &[&[u8]],
    mut known: Vec<KnownField>,
    length_field: Range<usize>,
    segmenter: Segmenter,
) -> TypeFields {
    let sizes_differ = bytes.iter().any(|message| message.len() != bytes[0].len());
    let prefix = known.iter().map(|field| field.range.end).max().unwrap_or(0);
    let alignment = if sizes_differ {
        align::align_after_prefix(bytes, prefix)
    } else {
        align::identity(bytes)
    };
    let columns = column_stats(&alignment);
    let width = alignment.width();
    let count_confidence = confidence_from_count(bytes.len());
    known.retain(|field| field.range.end <= width);
    trim_high_zeros(&mut known, &columns);
    let regions = if sizes_differ {
        align::unstable_regions(&alignment, MERGE_GAP_COLUMNS)
    } else {
        Vec::new()
    };

    // Faixas limpas entre as regiões de tamanho variável.
    let mut pieces: Vec<Piece> = Vec::new();
    let mut cursor = 0;
    for region in regions.iter().chain(std::iter::once(&(width..width))) {
        if cursor < region.start {
            pieces.extend(pieces_of_clean(cursor..region.start, &columns, &known));
        }
        if !region.is_empty() {
            let (shortest, longest) = present_range(&alignment, region);
            let delimited_by = (region.end == width && !length_field.is_empty()).then(|| length_field.clone());
            let mut notes = vec![format!(
                "length varies from {shortest} to {longest} byte(s) across the messages of the type"
            )];
            match &delimited_by {
                Some(field) => notes.push(format!(
                    "runs to the end of the message, whose size is given by the length field at bytes {}..{}",
                    field.start, field.end
                )),
                None => notes.push("no length field delimits it".to_string()),
            }
            pieces.push(Piece {
                range: region.clone(),
                kind: Kind::Open,
                endianness: Endianness::Big,
                strength: VARIABLE_STRENGTH,
                factor: 1.0,
                notes,
            });
        }
        cursor = region.end;
    }

    let context = (segmenter != Segmenter::Alignment).then(|| segmentation::Context::new(bytes, &alignment, segmenter));
    let mut tally = segmentation::Tally::default();
    if let Some(context) = &context {
        pieces = segmentation::refine_clean(pieces, context, &columns, &regions, &mut tally);
    }

    let mut fields = Vec::with_capacity(pieces.len());
    let mut starts: Vec<Vec<usize>> = vec![Vec::with_capacity(pieces.len()); bytes.len()];
    let evidence_messages: Vec<usize> = kind.messages.iter().copied().take(MAX_EVIDENCE_MESSAGES).collect();
    for piece in &pieces {
        if let (Some(context), Kind::Open) = (&context, piece.kind) {
            let spans: Vec<Range<usize>> = alignment
                .consumed
                .iter()
                .zip(bytes)
                .map(|(consumed, message)| {
                    let end = if piece.range.end == width {
                        message.len()
                    } else {
                        consumed[piece.range.end]
                    };
                    consumed[piece.range.start]..end
                })
                .collect();
            let delimited_by = (piece.range.end == width && !length_field.is_empty()).then(|| length_field.clone());
            let tail = piece.range.end == width;
            if let Some(parts) = segmentation::split_open(context, &spans, delimited_by, tail, &mut tally) {
                push_sub_fields(
                    &mut fields,
                    &mut starts,
                    parts,
                    context,
                    count_confidence,
                    bytes.len(),
                    &evidence_messages,
                );
                continue;
            }
        }
        let (endianness, decided) = match piece.kind {
            Kind::Variable => endianness_of(&piece.range, &columns, piece.endianness),
            _ => (piece.endianness, true),
        };
        let mut notes = piece.notes.clone();
        let mut confidence = piece.strength * count_confidence * piece.factor;
        if !decided {
            confidence *= AMBIGUOUS_ENDIANNESS_FACTOR;
            notes.push("byte order is ambiguous: the first and last byte vary alike; big-endian kept".to_string());
        }
        let (shortest, _) = present_range(&alignment, &piece.range);
        let (field_width, length) = match piece.kind {
            Kind::Open => {
                let delimited_by = (piece.range.end == width && !length_field.is_empty()).then(|| length_field.clone());
                (shortest.max(1), FieldLength::Variable { delimited_by })
            }
            _ => (piece.range.len(), FieldLength::Fixed),
        };
        if piece.kind != Kind::Open && !NUMERIC_WIDTHS.contains(&field_width) {
            confidence *= ODD_WIDTH_FACTOR;
            notes.push(format!(
                "{field_width} bytes is not a numeric width: kept as an opaque run"
            ));
        }
        notes.push(format!(
            "{} message(s) analysed{}",
            bytes.len(),
            if sizes_differ {
                ", aligned"
            } else {
                ", all with the same size"
            }
        ));
        for consumed in alignment.consumed.iter().zip(starts.iter_mut()) {
            consumed.1.push(consumed.0[piece.range.start]);
        }
        fields.push(InferredField {
            offset: piece.range.start,
            width: field_width,
            endianness,
            length,
            confidence,
            evidence: notes,
            messages: evidence_messages.clone(),
            delimiter: None,
            width_from: None,
        });
    }
    if let Some(context) = &context {
        let tail_open = pieces
            .last()
            .is_some_and(|piece| piece.kind == Kind::Open && piece.range.end == width);
        let spans: Vec<Range<usize>> = alignment
            .consumed
            .iter()
            .zip(bytes)
            .map(|(consumed, message)| consumed[width]..message.len())
            .collect();
        // Bytes depois do teto do alinhamento: só entram se o `delta` achar fronteiras neles.
        if sizes_differ && !tail_open && spans.iter().any(|span| !span.is_empty()) {
            let delimited_by = Some(length_field.clone()).filter(|field| !field.is_empty());
            if let Some(parts) = segmentation::split_open(context, &spans, delimited_by, true, &mut tally) {
                push_sub_fields(
                    &mut fields,
                    &mut starts,
                    parts,
                    context,
                    count_confidence,
                    bytes.len(),
                    &evidence_messages,
                );
            }
        }
    }
    let fields_end = fields.iter().map(|field| field.offset + field.width).max().unwrap_or(0);
    TypeFields {
        type_id: kind.id.clone(),
        fields,
        members: kind.messages.clone(),
        aligned: sizes_differ,
        starts,
        origins: Vec::new(),
        raw_tokens: 0,
        segmentation: tally.into_segmentation(segmenter, fields_end),
    }
}

/// Acrescenta os sub-campos de uma região variável (regra 4 do consenso) aos campos do tipo.
fn push_sub_fields(
    fields: &mut Vec<InferredField>,
    starts: &mut [Vec<usize>],
    parts: Vec<segmentation::SubField>,
    context: &segmentation::Context<'_>,
    count_confidence: f32,
    message_count: usize,
    evidence_messages: &[usize],
) {
    for part in parts {
        let (endianness, decided) = segmentation::sub_field_endianness(context, &part);
        let strength = if part.is_remainder {
            VARIABLE_STRENGTH
        } else {
            BOUNDARY_STRENGTH
        };
        let mut confidence = strength * count_confidence * part.agreement_factor();
        let mut evidence = vec![part.note.clone()];
        if !decided {
            confidence *= AMBIGUOUS_ENDIANNESS_FACTOR;
            evidence.push("byte order is ambiguous: the first and last byte vary alike; big-endian kept".to_string());
        }
        if part.length == FieldLength::Fixed && !NUMERIC_WIDTHS.contains(&part.width) {
            confidence *= ODD_WIDTH_FACTOR;
            evidence.push(format!(
                "{} bytes is not a numeric width: kept as an opaque run",
                part.width
            ));
        }
        evidence.push(format!("{message_count} message(s) analysed, split without alignment"));
        for (message_starts, start) in starts.iter_mut().zip(&part.starts) {
            message_starts.push(*start);
        }
        fields.push(InferredField {
            offset: part.offset,
            width: part.width,
            endianness,
            length: part.length,
            confidence,
            evidence,
            messages: evidence_messages.to_vec(),
            delimiter: part.delimiter,
            width_from: None,
        });
    }
}

/// Onde cortar tokens colados, por sentido: calculado sobre as mensagens de todos os tipos do sentido (sem opcode), para
/// que um tipo visto uma vez corte como os irmãos.
fn glue_by_direction(flows: &[Flow], types: &TypeAnalysis) -> HashMap<Direction, fields_text::Glue> {
    let mut by_direction: HashMap<Direction, Vec<&[u8]>> = HashMap::new();
    for kind in types.types.iter().filter(|kind| kind.opcode.is_none()) {
        let messages = by_direction.entry(kind.direction).or_default();
        for index in kind.messages.iter().take(align::MAX_ALIGN_MESSAGES) {
            let message = &types.messages[*index];
            messages.push(&flows[message.flow].data[message.range.clone()]);
        }
    }
    by_direction
        .into_iter()
        .map(|(direction, messages)| (direction, fields_text::glue_of(&messages)))
        .collect()
}

/// Infere os campos de cada tipo. `analyses[i]` é a análise de `flows[i]`; `types` vem de `infer_types` sobre os
/// mesmos fluxos. Usa o segmentador `alignment`; o consenso e o `delta` entram por [`infer_fields_with`] (ver [`Segmenter`]).
pub fn infer_fields(flows: &[Flow], analyses: &[FlowAnalysis], types: &TypeAnalysis) -> FieldAnalysis {
    infer_fields_with(flows, analyses, types, Segmenter::default())
}

/// Como [`infer_fields`], com o segmentador dos tipos binários à escolha.
pub fn infer_fields_with(
    flows: &[Flow],
    analyses: &[FlowAnalysis],
    types: &TypeAnalysis,
    segmenter: Segmenter,
) -> FieldAnalysis {
    let mut result = FieldAnalysis::default();
    let glues = glue_by_direction(flows, types);
    for kind in &types.types {
        let Some(first) = kind.messages.first() else {
            // Mantém a ordem de `TypeAnalysis::types`: tipo sem mensagens sai sem campos.
            result.types.push(TypeFields {
                type_id: kind.id.clone(),
                fields: Vec::new(),
                members: Vec::new(),
                aligned: false,
                starts: Vec::new(),
                origins: Vec::new(),
                raw_tokens: 0,
                segmentation: None,
            });
            continue;
        };
        let framing = &analyses[types.messages[*first].flow].framing.framing;
        let capped = &kind.messages[..kind.messages.len().min(align::MAX_ALIGN_MESSAGES)];
        if capped.len() < kind.messages.len() {
            result.warnings.push(format!(
                "type {}: only the first {} of {} messages were analysed",
                kind.id,
                capped.len(),
                kind.messages.len()
            ));
        }
        let bytes: Vec<&[u8]> = capped
            .iter()
            .map(|index| {
                let message = &types.messages[*index];
                &flows[message.flow].data[message.range.clone()]
            })
            .collect();
        let sizes_differ = bytes.iter().any(|message| message.len() != bytes[0].len());
        if sizes_differ && bytes.iter().any(|message| message.len() > align::MAX_ALIGN_BYTES) {
            result.warnings.push(format!(
                "type {}: bytes after the first {} of each message were not analysed",
                kind.id,
                align::MAX_ALIGN_BYTES
            ));
        }
        let mut analysed = kind.clone();
        analysed.messages = capped.to_vec();
        let glue = glues.get(&kind.direction).cloned().unwrap_or_default();
        if segmenter != Segmenter::Alignment
            && bytes
                .iter()
                .any(|message| message.len() > segment_delta::MAX_DELTA_BYTES)
        {
            result.warnings.push(format!(
                "type {}: delta segmentation stopped at {} bytes",
                kind.id,
                segment_delta::MAX_DELTA_BYTES
            ));
        }
        let mut fields = infer_type(&analysed, &bytes, framing, &glue, segmenter);
        if capped.len() == 1 {
            for field in &mut fields.fields {
                field
                    .evidence
                    .push("a single message: no variation to split by".to_string());
            }
        }
        result.types.push(fields);
    }
    result
}
