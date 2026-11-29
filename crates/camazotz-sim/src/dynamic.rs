//! Campos dinâmicos: regra inferida das gravações (tamanho, contador, eco, timestamp) e recálculo na resposta.

use std::time::SystemTime;

use camazotz_spec::{ChecksumRule, FieldRule, MessageType, SemanticClass, SessionOrigin};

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

/// Como um campo dinâmico é recalculado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Valor = tamanho total da mensagem menos `delta`. O `delta` absorve o que o campo não conta (o cabeçalho, ou o
    /// próprio campo).
    Size { place: Place, delta: i64, field: usize },
    /// Valor = `start + step * n`, com `n` mensagens do tipo já emitidas na sessão, dentro da largura do campo.
    Counter {
        place: Place,
        start: u64,
        step: u64,
        field: usize,
    },
    /// Copia do pedido recebido o trecho `source` para o trecho `target` da resposta.
    Echo {
        target: Span,
        source: Span,
        field: usize,
        source_field: usize,
    },
    /// Escreve o horário atual no formato do layout.
    Timestamp {
        target: Span,
        layout: StampLayout,
        field: usize,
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
    let Some(layout) = message.resolved(first) else {
        return Vec::new();
    };
    let mut rules = Vec::new();
    for (index, field) in layout.fields.iter().enumerate() {
        match field.semantics {
            SemanticClass::Size | SemanticClass::Counter => {
                rules.extend(numeric_rule(field, index, samples, first));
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

fn numeric_rule(field: &camazotz_spec::Field, index: usize, samples: &[&[u8]], first: &[u8]) -> Option<Rule> {
    let place = place_of(field, Some(first));
    let start = place.read(first)?;
    if matches!(field.semantics, SemanticClass::Size) {
        let (total, value) = (i64::try_from(first.len()).ok()?, i64::try_from(start).ok()?);
        return Some(Rule::Size {
            place,
            delta: total - value,
            field: index,
        });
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

/// O eco só tem regra quando o campo do pedido existe e tem a mesma largura do da resposta.
fn echo_rule(field: &camazotz_spec::Field, index: usize, request: Option<&MessageType>) -> Option<Rule> {
    let Some(FieldRule::Echo(echo)) = field.rule else {
        return None;
    };
    let source = request?.fields.get(echo.request_field)?;
    (source.width == field.width).then(|| Rule::Echo {
        target: Span::of(field),
        source: Span::of(source),
        field: index,
        source_field: echo.request_field,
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
    })
}

/// Refaz os trechos de `rules` para o layout de largura variável de uma mensagem: `layout` é o tipo resolvido contra a
/// mensagem gravada `recorded` e `request` o do pedido respondido. `None` quando um campo da regra não existe.
pub fn relocate(
    rules: &[Rule],
    layout: &MessageType,
    request: Option<&MessageType>,
    recorded: &[u8],
) -> Option<Vec<Rule>> {
    let moved = |place: Place, field: usize| {
        let at = layout.fields.get(field)?;
        Some(Place {
            offset: at.offset,
            width: at.width,
            ..place
        })
    };
    let span = |field: usize| layout.fields.get(field).map(Span::of);
    rules
        .iter()
        .map(|rule| match *rule {
            Rule::Size { place, field, .. } => {
                let place = moved(place, field)?;
                // O tamanho gravado vale para a gravada: o delta absorve o que o campo não conta nela.
                let value = i64::try_from(place.read(recorded)?).ok()?;
                let delta = i64::try_from(recorded.len()).ok()? - value;
                Some(Rule::Size { place, delta, field })
            }
            Rule::Counter {
                place,
                start,
                step,
                field,
            } => Some(Rule::Counter {
                place: moved(place, field)?,
                start,
                step,
                field,
            }),
            Rule::Echo {
                field, source_field, ..
            } => Some(Rule::Echo {
                target: span(field)?,
                source: request?.fields.get(source_field).map(Span::of)?,
                field,
                source_field,
            }),
            Rule::Timestamp {
                layout: stamp, field, ..
            } => Some(Rule::Timestamp {
                target: span(field)?,
                layout: stamp,
                field,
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
        })
        .collect()
}

/// `bytes` sem os trechos dos campos dinâmicos de `layout`, para comparar mensagens que só diferem neles (mesmo quando
/// a largura do campo muda).
pub fn without_dynamic(layout: &MessageType, bytes: &[u8], echoed: &[usize]) -> Vec<u8> {
    let places = dynamic_places(layout, echoed);
    bytes
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            !places
                .iter()
                .any(|place| place.end().is_some_and(|end| (place.offset..end).contains(index)))
        })
        .map(|(_, byte)| *byte)
        .collect()
}

/// Recalcula na própria mensagem os campos regidos por `rules`. Em erro a mensagem pode ter ficado pela metade: o
/// chamador descarta.
pub fn apply_rules(rules: &[Rule], message: &mut [u8], context: &Context<'_>) -> Result<(), RuleError> {
    for rule in rules {
        match *rule {
            Rule::Size { place, delta, .. } => {
                let total = i64::try_from(message.len()).map_err(|_| RuleError)?;
                let value = u64::try_from(total - delta).map_err(|_| RuleError)?;
                write_number(place, message, value)?;
            }
            Rule::Counter { place, start, step, .. } => {
                let advanced = i128::from(start) + i128::from(step) * i128::from(context.emitted);
                let value = wrap_into(place, advanced);
                write_number(place, message, value)?;
            }
            Rule::Echo { target, source, .. } => {
                // Na abertura da sessão não há pedido: o campo fica como gravado.
                let Some(request) = context.request else { continue };
                let copied = source
                    .end()
                    .and_then(|end| request.get(source.offset..end))
                    .ok_or(RuleError)?;
                write_bytes(target, message, copied)?;
            }
            Rule::Timestamp { target, layout, .. } => write_bytes(target, message, &layout.render(context.now))?,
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
            fidelity: None,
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
}
