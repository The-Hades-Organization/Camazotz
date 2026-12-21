//! Campos dinâmicos: regra inferida das gravações (tamanho, contador, eco, timestamp) e recálculo na resposta.

use std::ops::Range;
use std::time::SystemTime;

use camazotz_spec::{ChecksumRule, FieldRule, MessageType, SemanticClass, SessionOrigin, SizeSpan};

use crate::checksum::recompute;
use crate::timestamp::StampLayout;
use crate::wire::{NumberFormat, Place};

/// Menor largura em que um campo de tamanho ou contador todo em dígitos ASCII é lido como decimal em texto. Abaixo
/// disso, dois bytes que por acaso caem em `0x30..=0x39` seriam confundidos com um inteiro binário.
const MIN_DECIMAL_TEXT_WIDTH: usize = 3;

/// Trecho de bytes de uma mensagem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub offset: usize,
    pub width: usize,
}

impl Span {
    fn of(field: &camazotz_spec::Field) -> Self {
        Self {
            offset: field.offset,
            width: field.width,
        }
    }

    fn end(self) -> Option<usize> {
        self.offset.checked_add(self.width)
    }
}

/// O trecho da mensagem que um campo de tamanho mede.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Measure {
    /// A mensagem inteira.
    WholeMessage,
    /// Do fim do campo ao fim da mensagem.
    AfterField,
    /// O campo seguinte, com a largura que ele tem na mensagem em que a regra vale.
    NextField { width: usize },
}

impl Measure {
    /// Comprimento do trecho numa mensagem de `length` bytes em que o campo de tamanho ocupa `place`.
    fn length(self, place: Place, length: usize) -> Option<i64> {
        let bytes = match self {
            Self::WholeMessage => length,
            Self::AfterField => length.checked_sub(place.end()?)?,
            Self::NextField { width } => width,
        };
        i64::try_from(bytes).ok()
    }
}

/// Como um campo dinâmico é recalculado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Valor = (comprimento de `measure` menos `delta`) / `scale`. O `delta` absorve o que o campo não conta (o
    /// cabeçalho, ou o próprio campo); medir o trecho certo é o que mantém o valor exato quando um campo de largura
    /// variável antes dele muda de largura.
    Size {
        place: Place,
        measure: Measure,
        scale: i64,
        delta: i64,
        field: usize,
    },
    /// Valor = `start + step * n`, com `n` mensagens do tipo já emitidas na sessão, dentro da largura do campo.
    Counter {
        place: Place,
        start: u64,
        step: u64,
        field: usize,
    },
    /// Copia do pedido recebido o trecho `source` para o trecho `target` da resposta. Em campo delimitado
    /// (`delimiter`) o valor novo pode ter outra largura que o gravado.
    Echo {
        target: Span,
        source: Span,
        field: usize,
        source_field: usize,
        delimiter: Option<u8>,
    },
    /// Escreve o horário atual no formato do layout; em campo delimitado a largura do layout vale, mesmo que a
    /// gravada fosse outra.
    Timestamp {
        target: Span,
        layout: StampLayout,
        field: usize,
        delimiter: Option<u8>,
    },
    /// Recalcula o checksum/CRC sobre a mensagem pronta; roda depois de todas as outras regras.
    Checksum {
        rule: ChecksumRule,
        target: Span,
        field: usize,
    },
    /// Escreve o id da sessão da conexão (`Context::session_id`); sem id, o campo fica como gravado.
    SessionId {
        target: Span,
        origin: SessionOrigin,
        field: usize,
    },
}

/// O que gerou uma mudança de largura na resposta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteKind {
    Echo,
    Timestamp,
}

impl RewriteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Echo => "echo",
            Self::Timestamp => "timestamp",
        }
    }
}

/// Campo da resposta que saiu com largura diferente da gravada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WidthChange {
    pub field: usize,
    pub kind: RewriteKind,
    pub recorded: usize,
    pub rewritten: usize,
}

/// Mensagem montada: os bytes e os campos que mudaram de largura.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembled {
    pub bytes: Vec<u8>,
    pub rewrites: Vec<WidthChange>,
}

/// O que o recálculo precisa saber além da mensagem gravada.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    /// Quantas mensagens do tipo a sessão já emitiu.
    pub emitted: u64,
    /// O pedido que está sendo respondido; `None` na abertura da sessão, que não responde a pedido nenhum.
    pub request: Option<&'a [u8]>,
    /// O id da sessão da conexão, quando já há um.
    pub session_id: Option<&'a [u8]>,
    pub now: SystemTime,
}

/// A regra não pôde ser aplicada a esta mensagem (valor fora da largura, campo fora da mensagem).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleError;

/// Posição de um campo numérico; o formato decimal em texto só vale quando a amostra mostra dígitos ASCII.
pub(crate) fn place_of(field: &camazotz_spec::Field, sample: Option<&[u8]>) -> Place {
    let mut place = Place {
        offset: field.offset,
        width: field.width,
        endianness: field.endianness,
        format: NumberFormat::Binary,
    };
    let decimal = Place {
        format: NumberFormat::AsciiDecimal,
        ..place
    };
    if field.width >= MIN_DECIMAL_TEXT_WIDTH && sample.is_some_and(|bytes| decimal.read(bytes).is_some()) {
        place = decimal;
    }
    place
}

/// Posições dos campos que variam de um pedido para outro e não contam ao casar com o pedido gravado: tamanho,
/// contador, eco, timestamp e texto volátil. `echoed` são os campos deste tipo (pedido) que alguma resposta ecoa: o
/// valor volta na resposta, então não distingue um pedido gravado de outro.
pub fn dynamic_places(message: &MessageType, echoed: &[usize]) -> Vec<Place> {
    message
        .fields
        .iter()
        .enumerate()
        .filter(|(index, field)| {
            echoed.contains(index)
                || matches!(
                    field.semantics,
                    SemanticClass::Size
                        | SemanticClass::Counter
                        | SemanticClass::Echo
                        | SemanticClass::Timestamp
                        | SemanticClass::Checksum
                        | SemanticClass::SessionId
                        | SemanticClass::Volatile
                )
        })
        .map(|(_, field)| place_of(field, None))
        .collect()
}

/// Posições dos timestamps do tipo: o valor gerado agora nunca é igual ao gravado.
pub fn timestamp_places(message: &MessageType) -> Vec<Place> {
    message
        .fields
        .iter()
        .filter(|field| matches!(field.semantics, SemanticClass::Timestamp))
        .map(|field| place_of(field, None))
        .collect()
}

/// Infere as regras olhando as mensagens gravadas do tipo, em ordem. Só lê as amostras; quem confere se a regra
/// reproduz as gravações é o plano. Campo que a amostra não cobre fica sem regra e segue como gravado. `request` é o
/// tipo de pedido a que este tipo responde, de onde vêm os campos de eco.
pub fn derive_rules(message: &MessageType, samples: &[&[u8]], request: Option<&MessageType>) -> Vec<Rule> {
    let Some(first) = samples.first() else {
        return Vec::new();
    };
    // Em tipo de largura variável os trechos valem para a primeira amostra; `relocate` refaz para cada mensagem.
    let Some(layout) = message.resolved_layout(first) else {
        return Vec::new();
    };
    let mut rules = Vec::new();
    for (index, field) in layout.fields.iter().enumerate() {
        match field.semantics {
            SemanticClass::Size | SemanticClass::Counter => {
                let next_width = layout.fields.get(index + 1).map(|next| next.width);
                rules.extend(numeric_rule(field, index, next_width, samples, first));
            }
            SemanticClass::Echo => rules.extend(echo_rule(field, index, request)),
            SemanticClass::Timestamp => rules.extend(timestamp_rule(field, index, first)),
            SemanticClass::Checksum => rules.extend(checksum_rule(field, index)),
            SemanticClass::SessionId => rules.extend(session_id_rule(field, index)),
            _ => {}
        }
    }
    rules
}

fn numeric_rule(
    field: &camazotz_spec::Field,
    index: usize,
    next_width: Option<usize>,
    samples: &[&[u8]],
    first: &[u8],
) -> Option<Rule> {
    let place = place_of(field, Some(first));
    let start = place.read(first)?;
    if matches!(field.semantics, SemanticClass::Size) {
        return size_rule(field, place, index, next_width, first);
    }
    let step = samples
        .get(1)
        .and_then(|second| place.read(second))
        .map_or(1, |next| wrap_into(place, i128::from(next) - i128::from(start)));
    Some(Rule::Counter {
        place,
        start,
        step,
        field: index,
    })
}

/// O trecho medido e a escala vêm da regra da especificação (sem regra, a mensagem inteira); o `delta` vem da
/// amostra, que é o que o plano confere depois contra as gravações.
fn size_rule(
    field: &camazotz_spec::Field,
    place: Place,
    index: usize,
    next_width: Option<usize>,
    first: &[u8],
) -> Option<Rule> {
    let (span, scale) = match field.rule {
        Some(FieldRule::Size(rule)) => (rule.span, i64::try_from(rule.scale).ok().filter(|scale| *scale > 0)?),
        _ => (SizeSpan::WholeMessage, 1),
    };
    let measure = match span {
        SizeSpan::WholeMessage => Measure::WholeMessage,
        SizeSpan::AfterField => Measure::AfterField,
        SizeSpan::NextField => Measure::NextField { width: next_width? },
    };
    let value = i64::try_from(place.read(first)?).ok()?;
    Some(Rule::Size {
        place,
        measure,
        scale,
        delta: measure.length(place, first.len())? - value.checked_mul(scale)?,
        field: index,
    })
}

/// O eco só tem regra quando o campo do pedido existe e tem a mesma largura do da resposta, ou quando o campo da
/// resposta é delimitado e acompanha a largura do valor que chegar.
fn echo_rule(field: &camazotz_spec::Field, index: usize, request: Option<&MessageType>) -> Option<Rule> {
    let Some(FieldRule::Echo(echo)) = field.rule else {
        return None;
    };
    let source = request?.fields.get(echo.request_field)?;
    (source.width == field.width || field.delimiter.is_some()).then(|| Rule::Echo {
        target: Span::of(field),
        source: Span::of(source),
        field: index,
        source_field: echo.request_field,
        delimiter: field.delimiter,
    })
}

fn checksum_rule(field: &camazotz_spec::Field, index: usize) -> Option<Rule> {
    let Some(FieldRule::Checksum(rule)) = field.rule else {
        return None;
    };
    Some(Rule::Checksum {
        rule,
        target: Span::of(field),
        field: index,
    })
}

fn session_id_rule(field: &camazotz_spec::Field, index: usize) -> Option<Rule> {
    let Some(FieldRule::SessionId(session)) = field.rule else {
        return None;
    };
    Some(Rule::SessionId {
        target: Span::of(field),
        origin: session.origin,
        field: index,
    })
}

fn timestamp_rule(field: &camazotz_spec::Field, index: usize, first: &[u8]) -> Option<Rule> {
    let Some(FieldRule::Timestamp(stamp)) = field.rule else {
        return None;
    };
    let sample = first.get(field.offset..field.offset.checked_add(field.width)?)?;
    let layout = StampLayout::resolve(stamp.format, field.width, sample)?;
    Some(Rule::Timestamp {
        target: Span::of(field),
        layout,
        field: index,
        delimiter: field.delimiter,
    })
}

/// Leva `rule` para o layout de largura variável `layout` (de `request`, no caso do eco): refaz trechos e a largura do
/// campo seguinte, mantendo o `delta` do tamanho. `None` quando um campo da regra não existe.
fn moved(rule: &Rule, layout: &MessageType, request: Option<&MessageType>) -> Option<Rule> {
    let place_at = |place: Place, field: usize| {
        let at = layout.fields.get(field)?;
        Some(Place {
            offset: at.offset,
            width: at.width,
            ..place
        })
    };
    let span = |field: usize| layout.fields.get(field).map(Span::of);
    match *rule {
        Rule::Size {
            place,
            measure,
            scale,
            delta,
            field,
        } => {
            let measure = match measure {
                Measure::NextField { .. } => Measure::NextField {
                    width: layout.fields.get(field + 1)?.width,
                },
                other => other,
            };
            Some(Rule::Size {
                place: place_at(place, field)?,
                measure,
                scale,
                delta,
                field,
            })
        }
        Rule::Counter {
            place,
            start,
            step,
            field,
        } => Some(Rule::Counter {
            place: place_at(place, field)?,
            start,
            step,
            field,
        }),
        Rule::Echo {
            field,
            source_field,
            delimiter,
            ..
        } => Some(Rule::Echo {
            target: span(field)?,
            source: request?.fields.get(source_field).map(Span::of)?,
            field,
            source_field,
            delimiter,
        }),
        Rule::Timestamp {
            layout: stamp,
            field,
            delimiter,
            ..
        } => Some(Rule::Timestamp {
            target: span(field)?,
            layout: stamp,
            field,
            delimiter,
        }),
        Rule::Checksum { rule, field, .. } => Some(Rule::Checksum {
            rule,
            target: span(field)?,
            field,
        }),
        Rule::SessionId { origin, field, .. } => Some(Rule::SessionId {
            target: span(field)?,
            origin,
            field,
        }),
    }
}

/// Refaz os trechos de `rules` para o layout de largura variável de uma mensagem: `layout` é o tipo resolvido contra a
/// mensagem gravada `recorded` e `request` o do pedido respondido. `None` quando um campo da regra não existe.
#[cfg(test)]
fn relocate(rules: &[Rule], layout: &MessageType, request: Option<&MessageType>, recorded: &[u8]) -> Option<Vec<Rule>> {
    relocate_measured(rules, layout, request, recorded, None)
}

/// Como `relocate`, mas o valor gravado do tamanho é lido de `original` (layout e bytes antes de uma troca de largura
/// por identidade): o delta então absorve só o que o campo não conta, e a troca de largura entra no tamanho emitido.
pub fn relocate_measured(
    rules: &[Rule],
    layout: &MessageType,
    request: Option<&MessageType>,
    recorded: &[u8],
    original: Option<(&MessageType, &[u8])>,
) -> Option<Vec<Rule>> {
    rules
        .iter()
        .map(|rule| match moved(rule, layout, request)? {
            // O tamanho gravado vale para a gravada: o delta absorve o que o campo não conta nela.
            Rule::Size {
                place,
                measure,
                scale,
                field,
                ..
            } => {
                let (value, length) = match original {
                    Some((before, bytes)) => {
                        let at = before.fields.get(field)?;
                        let before_place = Place {
                            offset: at.offset,
                            width: at.width,
                            ..place
                        };
                        (before_place.read(bytes)?, bytes.len())
                    }
                    None => (place.read(recorded)?, recorded.len()),
                };
                let value = i64::try_from(value).ok()?;
                Some(Rule::Size {
                    place,
                    measure,
                    scale,
                    delta: measure.length(place, length)? - value.checked_mul(scale)?,
                    field,
                })
            }
            other => Some(other),
        })
        .collect()
}

/// `bytes` sem os trechos dos campos dinâmicos de `layout`, para comparar mensagens que só diferem neles (mesmo quando
/// a largura do campo muda).
#[cfg(test)]
pub fn without_dynamic(layout: &MessageType, bytes: &[u8], echoed: &[usize]) -> Vec<u8> {
    without_dynamic_and(layout, bytes, echoed, &[])
}

/// Como `without_dynamic`, e ainda sem os trechos `extra` (por exemplo, os valores que o pedido escreve no
/// armazenamento do dispositivo).
pub fn without_dynamic_and(layout: &MessageType, bytes: &[u8], echoed: &[usize], extra: &[Range<usize>]) -> Vec<u8> {
    let places = dynamic_places(layout, echoed);
    bytes
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            !extra.iter().any(|range| range.contains(index))
                && !places
                    .iter()
                    .any(|place| place.end().is_some_and(|end| (place.offset..end).contains(index)))
        })
        .map(|(_, byte)| *byte)
        .collect()
}

/// Valor novo de um campo de eco ou de timestamp.
struct Replacement {
    target: Span,
    bytes: Vec<u8>,
    field: usize,
    kind: RewriteKind,
    delimiter: Option<u8>,
}

impl Replacement {
    /// Largura nova só vale em campo delimitado, e o valor não pode conter o próprio delimitador: ele fecharia o campo
    /// antes da hora e deslocaria tudo o que vem depois.
    fn check(&self) -> Result<(), RuleError> {
        match self.delimiter {
            Some(delimiter) if self.bytes.contains(&delimiter) => Err(RuleError),
            None if self.bytes.len() != self.target.width => Err(RuleError),
            _ => Ok(()),
        }
    }
}

/// O valor que `rule` escreve, quando é regra de conteúdo. `None` para tamanho e contador, e para o eco na abertura da
/// sessão (sem pedido, o campo fica como gravado).
fn replacement(rule: &Rule, context: &Context<'_>) -> Result<Option<Replacement>, RuleError> {
    match *rule {
        Rule::Echo {
            target,
            source,
            field,
            delimiter,
            ..
        } => {
            let Some(request) = context.request else {
                return Ok(None);
            };
            let copied = source
                .end()
                .and_then(|end| request.get(source.offset..end))
                .ok_or(RuleError)?;
            Ok(Some(Replacement {
                target,
                bytes: copied.to_vec(),
                field,
                kind: RewriteKind::Echo,
                delimiter,
            }))
        }
        Rule::Timestamp {
            target,
            layout,
            field,
            delimiter,
        } => Ok(Some(Replacement {
            target,
            bytes: layout.render(context.now),
            field,
            kind: RewriteKind::Timestamp,
            delimiter,
        })),
        Rule::Size { .. } | Rule::Counter { .. } | Rule::SessionId { .. } | Rule::Checksum { .. } => Ok(None),
    }
}

/// Recalcula na própria mensagem os campos regidos por `rules`, sem mudar o comprimento dela. Em erro a mensagem pode
/// ter ficado pela metade: o chamador descarta. Para mensagem com campo que muda de largura, `assemble`.
pub fn apply_rules(rules: &[Rule], message: &mut [u8], context: &Context<'_>) -> Result<(), RuleError> {
    for rule in rules {
        if let Some(replaced) = replacement(rule, context)? {
            write_bytes(replaced.target, message, &replaced.bytes)?;
            continue;
        }
        match *rule {
            Rule::Size {
                place,
                measure,
                scale,
                delta,
                ..
            } => {
                let measured = measure.length(place, message.len()).ok_or(RuleError)?;
                let value = measured.checked_sub(delta).ok_or(RuleError)?;
                if scale == 0 || value % scale != 0 {
                    return Err(RuleError);
                }
                write_number(place, message, u64::try_from(value / scale).map_err(|_| RuleError)?)?;
            }
            Rule::Counter { place, start, step, .. } => {
                let advanced = i128::from(start) + i128::from(step) * i128::from(context.emitted);
                let value = wrap_into(place, advanced);
                write_number(place, message, value)?;
            }
            Rule::Echo { .. } | Rule::Timestamp { .. } => {}
            Rule::SessionId { target, .. } => {
                // Sem id na conexão o campo fica como gravado; com id de outra largura, também.
                if let Some(id) = context.session_id.filter(|id| id.len() == target.width) {
                    write_bytes(target, message, id)?;
                }
            }
            Rule::Checksum { .. } => {}
        }
    }
    // O checksum cobre os bytes que as regras acima acabaram de escrever: por último.
    for rule in rules {
        if let Rule::Checksum { rule, target, .. } = *rule {
            recompute(rule, target, message)?;
        }
    }
    Ok(())
}

/// Monta a resposta a partir da gravada `recorded`: escreve o eco e os timestamps com a largura que o valor novo tem,
/// desloca o que vem depois e só então recalcula tamanhos e contadores sobre o resultado. `rules` já está refeito para
/// `recorded` (ver `relocate`) e `layout` é o tipo, sem resolver, a que a mensagem pertence.
pub fn assemble(
    rules: &[Rule],
    layout: &MessageType,
    recorded: &[u8],
    context: &Context<'_>,
) -> Result<Assembled, RuleError> {
    let mut replacements = Vec::new();
    for rule in rules {
        replacements.extend(replacement(rule, context)?);
    }
    replacements.sort_by_key(|replaced| replaced.target.offset);
    let mut bytes = Vec::with_capacity(recorded.len());
    let mut cursor = 0;
    for replaced in &replacements {
        replaced.check()?;
        let end = replaced.target.end().ok_or(RuleError)?;
        bytes.extend_from_slice(recorded.get(cursor..replaced.target.offset).ok_or(RuleError)?);
        bytes.extend_from_slice(&replaced.bytes);
        cursor = end;
        if cursor > recorded.len() {
            return Err(RuleError);
        }
    }
    bytes.extend_from_slice(&recorded[cursor..]);

    let rewrites: Vec<WidthChange> = replacements
        .iter()
        .filter(|replaced| replaced.bytes.len() != replaced.target.width)
        .map(|replaced| WidthChange {
            field: replaced.field,
            kind: replaced.kind,
            recorded: replaced.target.width,
            rewritten: replaced.bytes.len(),
        })
        .collect();
    let numeric: Vec<Rule> = rules
        .iter()
        .filter(|rule| {
            matches!(
                rule,
                Rule::Size { .. } | Rule::Counter { .. } | Rule::SessionId { .. } | Rule::Checksum { .. }
            )
        })
        .copied()
        .collect();
    let numeric = if rewrites.is_empty() {
        numeric
    } else {
        // Os campos depois do que mudou de largura estão em outros offsets: refaz o layout sobre o resultado.
        let resolved = layout.resolved_layout(&bytes).ok_or(RuleError)?;
        let kept = rewrites.iter().all(|change| {
            resolved
                .fields
                .get(change.field)
                .is_some_and(|field| field.width == change.rewritten)
        });
        if !kept {
            return Err(RuleError);
        }
        numeric
            .iter()
            .map(|rule| moved(rule, &resolved, None))
            .collect::<Option<Vec<_>>>()
            .ok_or(RuleError)?
    };
    apply_rules(&numeric, &mut bytes, context)?;
    Ok(Assembled { bytes, rewrites })
}

/// Leva o valor para dentro da largura do campo: binário volta por máscara de bits; decimal ASCII volta em
/// 10^largura (o zero à esquerda é do `write`), e uma máscara de bits corromperia os dígitos.
fn wrap_into(place: Place, value: i128) -> u64 {
    let modulus = i128::from(place.max_value()) + 1;
    let wrapped = if place.format == NumberFormat::AsciiDecimal || place.max_value() == u64::MAX {
        value.rem_euclid(modulus)
    } else {
        value & (modulus - 1)
    };
    u64::try_from(wrapped).unwrap_or(0)
}

fn write_number(place: Place, message: &mut [u8], value: u64) -> Result<(), RuleError> {
    if place.write(message, value) {
        Ok(())
    } else {
        Err(RuleError)
    }
}

fn write_bytes(target: Span, message: &mut [u8], bytes: &[u8]) -> Result<(), RuleError> {
    if bytes.len() != target.width {
        return Err(RuleError);
    }
    let slot = target
        .end()
        .and_then(|end| message.get_mut(target.offset..end))
        .ok_or(RuleError)?;
    slot.copy_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{Confidence, Direction, Endianness, Field, FieldRule, MessageRole};

    use super::*;

    fn emitted(count: u64) -> Context<'static> {
        Context {
            emitted: count,
            request: None,
            session_id: None,
            now: std::time::UNIX_EPOCH,
        }
    }

    fn field(name: &str, offset: usize, width: usize, semantics: SemanticClass) -> Field {
        Field {
            name: name.to_owned(),
            offset,
            width,
            endianness: Endianness::Big,
            semantics,
            confidence: Confidence::new(0.9).unwrap(),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from: None,
        }
    }

    fn message(fields: Vec<Field>) -> MessageType {
        MessageType {
            id: "t".to_owned(),
            opcode: None,
            type_key: None,
            direction: Direction::DeviceToClient,
            role: MessageRole::Response,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields,
        }
    }

    #[test]
    fn size_rule_tracks_the_message_length() {
        let ty = message(vec![field("len", 1, 2, SemanticClass::Size)]);
        // O campo conta o que vem depois dele: tamanho total menos 3.
        let sample = [0x81, 0x00, 0x02, 0xaa, 0xbb];
        let rules = derive_rules(&ty, &[&sample], None);
        let mut longer = vec![0x81, 0x00, 0x00, 1, 2, 3, 4];
        apply_rules(&rules, &mut longer, &emitted(0)).unwrap();
        assert_eq!(longer, [0x81, 0x00, 0x04, 1, 2, 3, 4]);
    }

    #[test]
    fn counter_rule_follows_the_recorded_step() {
        let ty = message(vec![field("seq", 0, 1, SemanticClass::Counter)]);
        let rules = derive_rules(&ty, &[&[10, 0], &[12, 0]], None);
        let mut message = [0u8, 0];
        apply_rules(&rules, &mut message, &emitted(3)).unwrap();
        assert_eq!(message[0], 16);
    }

    #[test]
    fn counter_with_one_sample_steps_by_one() {
        let ty = message(vec![field("seq", 0, 1, SemanticClass::Counter)]);
        let rules = derive_rules(&ty, &[&[5]], None);
        let mut message = [0u8];
        apply_rules(&rules, &mut message, &emitted(2)).unwrap();
        assert_eq!(message[0], 7);
    }

    #[test]
    fn counter_wraps_inside_its_width() {
        let ty = message(vec![field("seq", 0, 1, SemanticClass::Counter)]);
        let rules = derive_rules(&ty, &[&[254], &[255]], None);
        let mut message = [0u8];
        apply_rules(&rules, &mut message, &emitted(2)).unwrap();
        assert_eq!(message[0], 0);
    }

    #[test]
    fn size_that_does_not_fit_the_width_is_an_error() {
        let ty = message(vec![field("len", 0, 1, SemanticClass::Size)]);
        let rules = derive_rules(&ty, &[&[1, 0]], None);
        let mut huge = vec![0u8; 400];
        assert_eq!(apply_rules(&rules, &mut huge, &emitted(0)), Err(RuleError));
    }

    #[test]
    fn a_field_the_sample_does_not_cover_has_no_rule() {
        let ty = message(vec![field("seq", 4, 1, SemanticClass::Counter)]);
        assert!(derive_rules(&ty, &[&[1, 2]], None).is_empty());
    }

    #[test]
    fn without_dynamic_drops_only_the_dynamic_fields() {
        let ty = message(vec![field("seq", 1, 1, SemanticClass::Counter)]);
        assert_eq!(
            without_dynamic(&ty, &[1, 2, 3], &[]),
            without_dynamic(&ty, &[1, 9, 3], &[])
        );
        assert_ne!(
            without_dynamic(&ty, &[1, 2, 3], &[]),
            without_dynamic(&ty, &[1, 2, 4], &[])
        );
        assert_ne!(
            without_dynamic(&ty, &[1, 2], &[]),
            without_dynamic(&ty, &[1, 2, 3], &[])
        );
    }

    #[test]
    fn without_dynamic_also_drops_the_fields_a_response_echoes() {
        let ty = message(vec![
            field("kind", 0, 1, SemanticClass::Unknown),
            field("tag", 1, 1, SemanticClass::Unknown),
        ]);
        assert_ne!(without_dynamic(&ty, &[1, 2], &[]), without_dynamic(&ty, &[1, 9], &[]));
        assert_eq!(without_dynamic(&ty, &[1, 2], &[1]), without_dynamic(&ty, &[1, 9], &[1]));
        assert_ne!(without_dynamic(&ty, &[1, 2], &[1]), without_dynamic(&ty, &[3, 2], &[1]));
    }

    fn ruled(mut field: Field, rule: FieldRule) -> Field {
        field.rule = Some(rule);
        field
    }

    fn pair() -> (MessageType, MessageType) {
        let mut request = message(vec![field("id", 1, 6, SemanticClass::Counter)]);
        request.role = MessageRole::Request;
        request.id = "req".to_owned();
        let mut response = message(vec![ruled(
            field("id", 1, 6, SemanticClass::Echo),
            FieldRule::Echo(camazotz_spec::EchoRule { request_field: 0 }),
        )]);
        response.responds_to = Some("req".to_owned());
        (request, response)
    }

    #[test]
    fn echo_copies_the_field_of_the_request_being_answered() {
        let (request, response) = pair();
        let rules = derive_rules(&response, &[b"\x01000007tail"], Some(&request));
        let mut bytes = b"\x01000007tail".to_vec();
        let context = Context {
            request: Some(b"\x01000042other"),
            session_id: None,
            ..emitted(0)
        };
        apply_rules(&rules, &mut bytes, &context).unwrap();
        assert_eq!(bytes, b"\x01000042tail");
    }

    #[test]
    fn echo_without_a_request_keeps_the_recorded_bytes() {
        let (request, response) = pair();
        let rules = derive_rules(&response, &[b"\x01000007"], Some(&request));
        let mut bytes = b"\x01000007".to_vec();
        apply_rules(&rules, &mut bytes, &emitted(0)).unwrap();
        assert_eq!(bytes, b"\x01000007");
    }

    #[test]
    fn echo_from_a_request_too_short_is_an_error() {
        let (request, response) = pair();
        let rules = derive_rules(&response, &[b"\x01000007"], Some(&request));
        let mut bytes = b"\x01000007".to_vec();
        let context = Context {
            request: Some(b"\x01001"),
            session_id: None,
            ..emitted(0)
        };
        assert_eq!(apply_rules(&rules, &mut bytes, &context), Err(RuleError));
    }

    #[test]
    fn echo_of_a_field_with_another_width_has_no_rule() {
        let (mut request, response) = pair();
        request.fields[0].width = 4;
        assert!(derive_rules(&response, &[b"\x01000007"], Some(&request)).is_empty());
    }

    #[test]
    fn timestamp_is_rewritten_with_the_current_time() {
        let stamp = ruled(
            field("time", 1, 8, SemanticClass::Timestamp),
            FieldRule::Timestamp(camazotz_spec::TimestampRule {
                format: camazotz_spec::TimestampFormat::TimeHms,
            }),
        );
        let ty = message(vec![stamp]);
        let rules = derive_rules(&ty, &[b"\x0112:00:00\x04"], None);
        let mut bytes = b"\x0112:00:00\x04".to_vec();
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(13 * 3600 + 5 * 60 + 9);
        apply_rules(&rules, &mut bytes, &Context { now, ..emitted(0) }).unwrap();
        assert_eq!(bytes, b"\x0113:05:09\x04");
    }

    #[test]
    fn size_written_as_ascii_decimal_is_recomputed_at_fixed_width() {
        let ty = message(vec![field("len", 0, 5, SemanticClass::Size)]);
        let rules = derive_rules(&ty, &[b"00007abc"], None);
        let mut longer = b"00000abcdef".to_vec();
        apply_rules(&rules, &mut longer, &emitted(0)).unwrap();
        assert_eq!(longer, b"00010abcdef");
    }

    #[test]
    fn counter_written_as_ascii_decimal_keeps_counting() {
        let ty = message(vec![field("seq", 0, 6, SemanticClass::Counter)]);
        let rules = derive_rules(&ty, &[b"000009;", b"000010;"], None);
        let mut bytes = b"000009;".to_vec();
        apply_rules(&rules, &mut bytes, &emitted(3)).unwrap();
        assert_eq!(bytes, b"000012;");
    }

    #[test]
    fn decimal_counter_wraps_at_a_power_of_ten_and_keeps_leading_zeros() {
        let ty = message(vec![field("id", 0, 6, SemanticClass::Counter)]);
        let rules = derive_rules(&ty, &[b"999998;", b"999999;"], None);
        let mut bytes = b"999998;".to_vec();
        apply_rules(&rules, &mut bytes, &emitted(2)).unwrap();
        assert_eq!(bytes, b"000000;");
    }

    #[test]
    fn binary_counter_still_wraps_by_bit_mask() {
        let ty = message(vec![field("seq", 0, 1, SemanticClass::Counter)]);
        let rules = derive_rules(&ty, &[&[254], &[255]], None);
        let mut bytes = vec![254];
        apply_rules(&rules, &mut bytes, &emitted(3)).unwrap();
        assert_eq!(bytes, vec![1]);
    }

    #[test]
    fn two_binary_bytes_that_look_like_digits_stay_binary() {
        let ty = message(vec![field("len", 0, 2, SemanticClass::Size)]);
        let rules = derive_rules(&ty, &[&[0x31, 0x32, 9]], None);
        assert!(matches!(rules[0], Rule::Size { place, .. } if place.format == NumberFormat::Binary));
    }

    /// Pedido com o endpoint delimitado e resposta com o tamanho (do fim do campo ao fim), o eco do endpoint e um corpo
    /// de largura fixa depois do separador.
    fn delimited_pair() -> (MessageType, MessageType) {
        let mut endpoint = field("endpoint", 0, 5, SemanticClass::Volatile);
        endpoint.delimiter = Some(b';');
        let mut request = message(vec![endpoint]);
        request.role = MessageRole::Request;
        request.id = "req".to_owned();
        let size = ruled(
            field("len", 0, 5, SemanticClass::Size),
            FieldRule::Size(camazotz_spec::SizeRule {
                span: SizeSpan::AfterField,
                scale: 1,
                delta: 0,
            }),
        );
        let mut echoed = ruled(
            field("endpoint", 5, 5, SemanticClass::Echo),
            FieldRule::Echo(camazotz_spec::EchoRule { request_field: 0 }),
        );
        echoed.delimiter = Some(b';');
        let mut response = message(vec![size, echoed, field("body", 11, 4, SemanticClass::Unknown)]);
        response.responds_to = Some("req".to_owned());
        (request, response)
    }

    const RECORDED: &[u8] = b"0001012345;body";

    fn assemble_echo(request_bytes: &[u8]) -> Result<Assembled, RuleError> {
        let (request, response) = delimited_pair();
        let rules = derive_rules(&response, &[RECORDED], Some(&request));
        let layout = response.resolved_layout(RECORDED).unwrap();
        let request_layout = request.resolved_layout(request_bytes).ok_or(RuleError)?;
        let rules = relocate(&rules, &layout, Some(&request_layout), RECORDED).unwrap();
        let context = Context {
            request: Some(request_bytes),
            ..emitted(0)
        };
        assemble(&rules, &response, RECORDED, &context)
    }

    #[test]
    fn a_shorter_echo_moves_the_rest_and_keeps_the_size_exact() {
        let assembled = assemble_echo(b"12;x").unwrap();
        assert_eq!(assembled.bytes, b"0000712;body");
        assert_eq!(
            assembled.rewrites,
            [WidthChange {
                field: 1,
                kind: RewriteKind::Echo,
                recorded: 5,
                rewritten: 2
            }]
        );
    }

    #[test]
    fn a_longer_echo_moves_the_rest_and_keeps_the_size_exact() {
        let assembled = assemble_echo(b"1234567;x").unwrap();
        assert_eq!(assembled.bytes, b"000121234567;body");
        assert_eq!(assembled.rewrites[0].rewritten, 7);
    }

    #[test]
    fn an_echo_of_the_recorded_width_reports_no_rewrite() {
        let assembled = assemble_echo(b"54321;x").unwrap();
        assert_eq!(assembled.bytes, b"0001054321;body");
        assert!(assembled.rewrites.is_empty());
    }

    #[test]
    fn an_empty_echo_is_written_as_an_empty_token() {
        let assembled = assemble_echo(b";x").unwrap();
        assert_eq!(assembled.bytes, b"00005;body");
    }

    #[test]
    fn an_echo_holding_the_delimiter_is_an_error() {
        // O pedido sem delimitador: o campo vai até o fim e o valor carrega o `;` que fecharia a resposta antes da hora.
        let (_, response) = delimited_pair();
        let (request, _) = delimited_pair();
        let rules = derive_rules(&response, &[RECORDED], Some(&request));
        let layout = response.resolved_layout(RECORDED).unwrap();
        let mut rules = relocate(&rules, &layout, Some(&request), RECORDED).unwrap();
        for rule in &mut rules {
            if let Rule::Echo { source, .. } = rule {
                *source = Span { offset: 0, width: 4 };
            }
        }
        let context = Context {
            request: Some(b"1;23"),
            ..emitted(0)
        };
        assert_eq!(assemble(&rules, &response, RECORDED, &context), Err(RuleError));
    }

    #[test]
    fn a_fixed_field_with_another_width_is_an_error() {
        let (request, mut response) = pair();
        response.fields[0].width = 6;
        let rules = derive_rules(&response, &[b"\x01000007"], Some(&request));
        let mut shorter = request.clone();
        shorter.fields[0].width = 4;
        let layout = response.resolved_layout(b"\x01000007").unwrap();
        let rules = relocate(&rules, &layout, Some(&shorter), b"\x01000007").unwrap();
        let context = Context {
            request: Some(b"\x010004"),
            ..emitted(0)
        };
        assert_eq!(assemble(&rules, &response, b"\x01000007", &context), Err(RuleError));
    }

    #[test]
    fn a_delimited_timestamp_takes_the_width_of_its_layout() {
        let mut stamp = ruled(
            field("time", 1, 8, SemanticClass::Timestamp),
            FieldRule::Timestamp(camazotz_spec::TimestampRule {
                format: camazotz_spec::TimestampFormat::TimeHms,
            }),
        );
        stamp.delimiter = Some(b';');
        let ty = message(vec![stamp, field("tail", 9, 1, SemanticClass::Unknown)]);
        let rules = derive_rules(&ty, &[b"\x0112:00:00;t"], None);
        // Outra gravada do mesmo tipo, com o token mais curto.
        let recorded = b"\x019:00:00;t";
        let layout = ty.resolved_layout(recorded).unwrap();
        let rules = relocate(&rules, &layout, None, recorded).unwrap();
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(13 * 3600 + 5 * 60 + 9);
        let assembled = assemble(&rules, &ty, recorded, &Context { now, ..emitted(0) }).unwrap();
        assert_eq!(assembled.bytes, b"\x0113:05:09;t");
        assert_eq!(assembled.rewrites[0].kind, RewriteKind::Timestamp);
        assert_eq!(
            (assembled.rewrites[0].recorded, assembled.rewrites[0].rewritten),
            (7, 8)
        );
    }

    #[test]
    fn binary_messages_assemble_to_the_same_bytes_as_apply_rules() {
        let (request, response) = pair();
        let rules = derive_rules(&response, &[b"\x01000007tail"], Some(&request));
        let context = Context {
            request: Some(b"\x01000042other"),
            ..emitted(0)
        };
        let assembled = assemble(&rules, &response, b"\x01000007tail", &context).unwrap();
        assert_eq!(assembled.bytes, b"\x01000042tail");
        assert!(assembled.rewrites.is_empty());
    }
}
