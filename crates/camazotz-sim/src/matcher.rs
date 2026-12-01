//! Casamento de uma mensagem com um tipo da especificação.

use std::collections::BTreeSet;

use camazotz_spec::{
    Direction, Field, MessageRole, MessageType, SemanticClass, Spec, StructureShape, TYPE_KEY_HEADER_REACH, TlvTypeKey,
    first_body_element,
};

use crate::wire::{NumberFormat, Place};

/// Fim do trecho que identifica o tipo: o opcode e os campos constantes.
pub fn signature_len(message: &MessageType) -> usize {
    let opcode_end = message
        .opcode
        .and_then(|op| op.offset.checked_add(op.width))
        .unwrap_or(0);
    // A chave textual pode estar em qualquer ponto do cabeçalho: espera-se o alcance inteiro dele.
    let key_end = message.type_key.as_ref().map_or(0, |_| TYPE_KEY_HEADER_REACH);
    constants(message)
        .map(|(_, end, _)| end)
        .chain([opcode_end, key_end])
        .max()
        .unwrap_or(0)
}

/// Fim da faixa de bytes do tipo que as posições gravadas descrevem para toda mensagem: a primeira lacuna entre campos
/// marca uma região de tamanho variável que a especificação não cobre (nome de domínio, texto livre), e dali em diante
/// os offsets são os da mensagem mais longa do alinhamento, não os da mensagem que chega.
fn stable_end(message: &MessageType) -> usize {
    let mut fields: Vec<&Field> = message.fields.iter().collect();
    fields.sort_by_key(|field| field.offset);
    let Some(first) = fields.first() else { return 0 };
    let mut end = first.offset;
    for field in fields {
        // O que vem depois de um campo medido por outro muda de posição junto com ele.
        if field.offset > end || field.width_from.is_some() {
            break;
        }
        end = end.max(field.offset.saturating_add(field.width));
    }
    end
}

/// Campos constantes com o fim do intervalo e o valor esperado. O campo só responde pela própria largura: um valor
/// gravado mais longo (campo de largura aberta cujas amostras tinham todas os mesmos bytes) é comparado só no trecho
/// que o campo ocupa, senão o pedido legítimo nunca casaria. Constante depois de uma lacuna não entra: a posição dela
/// só vale para a mensagem que a originou (ver `stable_end`).
fn constants(message: &MessageType) -> impl Iterator<Item = (&Field, usize, &[u8])> {
    let stable = stable_end(message);
    message.fields.iter().filter_map(move |field| match &field.semantics {
        SemanticClass::Constant { value } => {
            let compared = &value[..value.len().min(field.width)];
            let end = field.offset.checked_add(compared.len())?;
            (end <= stable).then_some((field, end, compared))
        }
        _ => None,
    })
}

/// O opcode (com máscara) do tipo confere com a mensagem; `None` quando o tipo não declara opcode.
fn opcode_matches(message: &MessageType, bytes: &[u8]) -> Option<bool> {
    let opcode = message.opcode?;
    let place = Place {
        offset: opcode.offset,
        width: opcode.width,
        endianness: opcode.endianness,
        format: NumberFormat::Binary,
    };
    Some(
        place
            .read(bytes)
            .is_some_and(|raw| raw & opcode.mask.unwrap_or(u64::MAX) == opcode.value),
    )
}

/// O tipo casa quando o opcode (com máscara) confere e, com chave textual, ela confere; sem chave, todos os campos
/// constantes conferem. Um tipo sem opcode, chave nem constante não tem como ser reconhecido e nunca casa.
pub fn matches(message: &MessageType, bytes: &[u8]) -> bool {
    if signature_len(message) == 0 {
        return false;
    }
    if opcode_matches(message, bytes) == Some(false) {
        return false;
    }
    // A chave textual identifica o tipo sozinha: em texto de largura variável os campos que vêm depois de um campo
    // maior ou menor que o gravado mudam de posição, e conferir as constantes pelo deslocamento gravado recusaria
    // pedidos legítimos.
    if let Some(key) = &message.type_key {
        return key.matches(bytes);
    }
    constants(message).all(|(field, end, value)| bytes.get(field.offset..end) == Some(value))
}

/// Os bits de flag que a máscara do opcode deixa de fora (o QoS de uma publicação, por exemplo) ficam registrados como
/// enumeração no campo que cobre o opcode: o byte inteiro da mensagem estar entre os valores vistos é evidência de que
/// ela é desse tipo, sem criar um tipo por combinação de flags.
fn flag_bits_match(message: &MessageType, bytes: &[u8]) -> bool {
    let Some(opcode) = message.opcode.filter(|opcode| opcode.mask.is_some()) else {
        return false;
    };
    let place = Place {
        offset: opcode.offset,
        width: opcode.width,
        endianness: opcode.endianness,
        format: NumberFormat::Binary,
    };
    let Some(raw) = place.read(bytes) else { return false };
    message.fields.iter().any(|field| {
        field.offset == opcode.offset
            && field.width == opcode.width
            && matches!(&field.semantics, SemanticClass::Enumeration { values } if values.contains(&raw))
    })
}

/// O byte inteiro do opcode (com os bits de flag) de um tipo cujo opcode é mascarado; `None` sem máscara ou em mensagem
/// curta demais.
pub fn flagged_opcode(message: &MessageType, bytes: &[u8]) -> Option<u64> {
    let opcode = message.opcode.filter(|opcode| opcode.mask.is_some())?;
    Place {
        offset: opcode.offset,
        width: opcode.width,
        endianness: opcode.endianness,
        format: NumberFormat::Binary,
    }
    .read(bytes)
}

/// O tipo de resposta sem assinatura que a estrutura de `bytes` aponta, entre os que respondem a um dos pedidos
/// pendentes `asked`. Sem opcode, chave nem constante o tipo nunca casa sozinho (`matches`): só o pedido pendente e a
/// estrutura o reconhecem. Quem declara blocos de segundo nível exige um deles na mensagem; quem não declara nenhum só
/// vale quando nenhum bloco decide. O primeiro tipo vence o empate.
pub fn classify_reply(spec: &Spec, asked: &[usize], bytes: &[u8]) -> Option<usize> {
    let mut unstructured = None;
    for (index, message) in spec.messages.iter().enumerate() {
        let candidate = message.direction == Direction::DeviceToClient
            && message.role == MessageRole::Response
            && message.initiative.is_none()
            && signature_len(message) == 0
            && spec.tlv_key_of(index).is_none()
            && asked.iter().any(|&request| message.answers(&spec.messages[request].id));
        if !candidate {
            continue;
        }
        match carries_second_level_block(spec, message, bytes) {
            Some(true) => return Some(index),
            Some(false) => {}
            None => unstructured = unstructured.or(Some(index)),
        }
    }
    unstructured
}

/// A mensagem carrega um dos blocos de segundo nível da estrutura TLV do tipo; `None` quando o tipo não declara nenhum.
pub fn carries_second_level_block(spec: &Spec, message: &MessageType, bytes: &[u8]) -> Option<bool> {
    let structure = spec
        .structures
        .iter()
        .find(|structure| structure.message == message.id)?;
    let StructureShape::Tlv { tag, length, nodes, .. } = &structure.shape else {
        return None;
    };
    let region = bytes.get(message.fields.get(structure.field)?.offset..);
    let mut blocks = nodes
        .iter()
        .filter(|node| node.constructed && node.path.matches('/').count() == 2)
        .peekable();
    blocks.peek()?;
    Some(region.is_some_and(|region| {
        blocks.any(|node| {
            let key = TlvTypeKey {
                message: message.id.clone(),
                path: node.path.clone(),
                value: None,
            };
            key.holds(*tag, *length, region)
        })
    }))
}

/// O pedido recebe resposta: sem `answered_opcodes` todo valor do tipo recebe; com a lista, só o byte inteiro do opcode
/// (com os bits de flag) que consta nela. Mensagem curta demais para ler o opcode não recebe.
pub fn is_answered(message: &MessageType, bytes: &[u8]) -> bool {
    let Some(opcode) = message.opcode.filter(|_| !message.answered_opcodes.is_empty()) else {
        return true;
    };
    let place = Place {
        offset: opcode.offset,
        width: opcode.width,
        endianness: opcode.endianness,
        format: NumberFormat::Binary,
    };
    place
        .read(bytes)
        .is_some_and(|raw| message.answered_opcodes.contains(&raw))
}

/// Quantas constantes do tipo conferem com a mensagem, mais um se os bits de flag do opcode são valores já vistos.
fn constants_matching(message: &MessageType, bytes: &[u8]) -> usize {
    constants(message)
        .filter(|(field, end, value)| bytes.get(field.offset..*end) == Some(*value))
        .count()
        + usize::from(flag_bits_match(message, bytes))
}

/// Índice do tipo mais específico (mais bytes de assinatura) que casa com a mensagem no sentido dado; o primeiro vence
/// o empate. Sem casamento estrito, vale o tipo cujo opcode confere e que tem mais constantes conferindo: em mensagem
/// de tamanho variável as constantes depois de um campo variável só valem para o tamanho em que foram gravadas, e o
/// opcode já diz de que tipo a mensagem é.
pub fn classify(messages: &[MessageType], direction: Direction, bytes: &[u8]) -> Option<usize> {
    classify_among(messages, direction, bytes, &|_| false)
}

/// Como `classify`, mas reconhece também os tipos de pedido que dividem a tag externa e se distinguem por um nó TLV de
/// segundo nível (`Spec::tlv_keys`): o tipo com chave casa quando o nó está na mensagem, o opcode (se ele tem um) e as
/// constantes externas conferem; os outros tipos são escolhidos como antes, sem os que têm chave, que só valem pela chave.
pub fn classify_in(spec: &Spec, direction: Direction, bytes: &[u8]) -> Option<usize> {
    if spec.tlv_keys.is_empty() && spec.body_keys.is_empty() {
        return classify(&spec.messages, direction, bytes);
    }
    // Tipos de mesma chave textual: só a subchave do corpo os separa, e eles só valem por ela.
    let element = first_body_element(bytes);
    let by_body = spec.messages.iter().enumerate().find(|(index, message)| {
        message.direction == direction
            && spec
                .body_key_of(*index)
                .is_some_and(|key| element == Some(key.element.as_str()))
            && matches(message, bytes)
    });
    if let Some((index, _)) = by_body {
        return Some(index);
    }
    let keyed = |index: usize| spec.tlv_key_of(index).is_some() || spec.body_key_of(index).is_some();
    let by_key = spec.messages.iter().enumerate().find(|(index, message)| {
        message.direction == direction
            && spec.tlv_key_of(*index).is_some()
            && opcode_matches(message, bytes) != Some(false)
            && outer_constants_match(message, bytes)
            && spec.tlv_key_holds(*index, bytes) == Some(true)
    });
    by_key
        .map(|(index, _)| index)
        .or_else(|| classify_among(&spec.messages, direction, bytes, &keyed))
}

/// Os campos constantes do tipo (fora do nó TLV, que a chave confere) conferem com a mensagem: a chave sozinha não
/// basta para um tipo que também declara constantes externas.
fn outer_constants_match(message: &MessageType, bytes: &[u8]) -> bool {
    constants(message).all(|(field, end, value)| bytes.get(field.offset..end) == Some(value))
}

fn classify_among(
    messages: &[MessageType],
    direction: Direction,
    bytes: &[u8],
    skip: &dyn Fn(usize) -> bool,
) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for (index, message) in messages.iter().enumerate() {
        if skip(index) || message.direction != direction || !matches(message, bytes) {
            continue;
        }
        let specificity = signature_len(message);
        if best.is_none_or(|(_, current)| specificity > current) {
            best = Some((index, specificity));
        }
    }
    if let Some((index, _)) = best {
        return Some(index);
    }
    let mut by_opcode: Option<(usize, usize)> = None;
    for (index, message) in messages.iter().enumerate() {
        if skip(index)
            || message.direction != direction
            || message.type_key.is_some()
            || opcode_matches(message, bytes) != Some(true)
        {
            continue;
        }
        let score = constants_matching(message, bytes);
        // O opcode sozinho não basta num tipo que declara constantes: se nenhuma confere, é um pedido malformado.
        if score == 0 && constants(message).next().is_some() {
            continue;
        }
        if by_opcode.is_none_or(|(_, current)| score > current) {
            by_opcode = Some((index, score));
        }
    }
    by_opcode.map(|(index, _)| index)
}

/// Linha inicial e nomes de cabeçalho de uma mensagem em bloco de texto.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct HeaderShape<'a> {
    pub(crate) start_line: &'a [u8],
    /// Em minúsculas: a caixa do nome não faz outro cabeçalho.
    pub(crate) names: BTreeSet<Vec<u8>>,
}

/// A forma de `bytes` quando é uma linha inicial, linhas `Nome: valor` e uma linha vazia; `None` para o resto. O corpo
/// depois da linha vazia não entra.
pub(crate) fn header_shape(bytes: &[u8]) -> Option<HeaderShape<'_>> {
    let mut lines = bytes
        .split_inclusive(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r\n"));
    let printable = |text: &[u8]| text.iter().all(|byte| matches!(byte, b' '..=b'~'));
    let start_line = lines.next()?.filter(|line| !line.is_empty() && printable(line))?;
    let mut names = BTreeSet::new();
    for line in lines {
        let line = line?;
        if line.is_empty() {
            return Some(HeaderShape { start_line, names });
        }
        let colon = line.iter().position(|byte| *byte == b':')?;
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
            return None;
        }
        names.insert(name.to_ascii_lowercase());
    }
    None
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{Confidence, Endianness, MessageRole, Opcode, TypeKey};

    use super::*;

    fn message(id: &str, opcode: Option<Opcode>, fields: Vec<Field>) -> MessageType {
        MessageType {
            id: id.to_owned(),
            opcode,
            type_key: None,
            direction: Direction::ClientToDevice,
            role: MessageRole::Request,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields,
        }
    }

    fn opcode(offset: usize, width: usize, mask: Option<u64>, value: u64) -> Opcode {
        Opcode {
            offset,
            width,
            endianness: Endianness::Big,
            mask,
            value,
        }
    }

    fn constant(offset: usize, value: &[u8]) -> Field {
        Field {
            name: format!("c{offset}"),
            offset,
            width: value.len(),
            endianness: Endianness::Big,
            semantics: SemanticClass::Constant { value: value.to_vec() },
            confidence: Confidence::new(1.0).unwrap(),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from: None,
        }
    }

    #[test]
    fn a_constant_after_a_sized_field_does_not_decide_the_match() {
        let mut text = constant(2, b"ab");
        text.semantics = SemanticClass::Unknown;
        text.width_from = Some(1);
        let mut length = constant(1, &[2]);
        length.semantics = SemanticClass::Unknown;
        let ty = message("a", None, vec![constant(0, &[7]), length, text, constant(4, &[9])]);
        assert!(matches(&ty, &[7, 4, b'a', b'b', b'c', b'd', 9]));
    }

    #[test]
    fn matches_by_opcode_value() {
        let ty = message("a", Some(opcode(0, 1, None, 0x10)), Vec::new());
        assert!(matches(&ty, &[0x10, 0x99]));
        assert!(!matches(&ty, &[0x11, 0x99]));
    }

    #[test]
    fn a_request_without_answered_opcodes_is_always_answered() {
        let ty = message("a", Some(opcode(0, 1, Some(0xf0), 0x30)), Vec::new());
        assert!(is_answered(&ty, &[0x30]));
        assert!(is_answered(&ty, &[0x32]));
    }

    #[test]
    fn only_the_listed_whole_opcode_values_are_answered() {
        let mut ty = message("a", Some(opcode(0, 1, Some(0xf0), 0x30)), Vec::new());
        ty.answered_opcodes = vec![0x32, 0x33];
        assert!(is_answered(&ty, &[0x32]));
        assert!(!is_answered(&ty, &[0x30]));
        assert!(!is_answered(&ty, &[]));
    }

    #[test]
    fn the_flagged_opcode_keeps_the_bits_the_mask_leaves_out() {
        let masked = message("a", Some(opcode(0, 1, Some(0xf0), 0x30)), Vec::new());
        assert_eq!(flagged_opcode(&masked, &[0x32]), Some(0x32));
        assert_eq!(flagged_opcode(&masked, &[]), None);
        let exact = message("b", Some(opcode(0, 1, None, 0x30)), Vec::new());
        assert_eq!(flagged_opcode(&exact, &[0x30]), None);
    }

    #[test]
    fn mask_ignores_the_flag_bits() {
        let ty = message("a", Some(opcode(0, 1, Some(0xf0), 0x30)), Vec::new());
        assert!(matches(&ty, &[0x3a]));
        assert!(!matches(&ty, &[0x4a]));
    }

    #[test]
    fn a_message_shorter_than_the_signature_does_not_match() {
        let ty = message("a", Some(opcode(2, 2, None, 1)), Vec::new());
        assert!(!matches(&ty, &[0, 0, 0]));
    }

    #[test]
    fn without_opcode_the_constant_fields_identify_the_type() {
        let ty = message("a", None, vec![constant(0, &[0xca, 0xfe])]);
        assert!(matches(&ty, &[0xca, 0xfe, 1]));
        assert!(!matches(&ty, &[0xca, 0xff, 1]));
    }

    #[test]
    fn a_constant_value_longer_than_the_field_width_is_compared_over_the_width_only() {
        let mut wide = constant(1, &[0xaa, 0xbb, 0xcc, 0xdd]);
        wide.width = 1;
        let ty = message("a", None, vec![wide]);
        assert!(matches(&ty, &[0, 0xaa, 0x01, 0x02, 0x03]));
        assert!(!matches(&ty, &[0, 0xab, 0xbb, 0xcc, 0xdd]));
        assert_eq!(signature_len(&ty), 2);
    }

    /// Tipo com opcode no byte 0, uma região sem campo (nome de tamanho variável) e uma constante depois dela.
    fn type_with_a_gap(id: &str, opcode_value: u64) -> MessageType {
        message(
            id,
            Some(opcode(0, 1, None, opcode_value)),
            vec![constant(0, &[opcode_value as u8]), constant(8, &[0xee])],
        )
    }

    #[test]
    fn a_constant_after_a_gap_between_fields_is_not_compared() {
        let ty = type_with_a_gap("a", 0x10);
        // A constante gravada no offset 8 não vale para uma mensagem em que o nome tem outro tamanho.
        assert!(matches(&ty, &[0x10, 1, 2, 3, 0xee]));
    }

    #[test]
    fn classify_picks_the_type_whose_opcode_and_constants_match_across_a_gap() {
        let types = vec![type_with_a_gap("a", 0x10), type_with_a_gap("b", 0x20)];
        assert_eq!(classify(&types, Direction::ClientToDevice, &[0x20, 9, 9]), Some(1));
    }

    #[test]
    fn classify_does_not_accept_an_opcode_alone_when_no_declared_constant_matches() {
        let ty = message(
            "a",
            Some(opcode(0, 1, None, 0x10)),
            vec![constant(1, &[0x02]), constant(2, &[0x03])],
        );
        assert_eq!(classify(&[ty], Direction::ClientToDevice, &[0x10, 0x09, 0x09]), None);
    }

    #[test]
    fn a_type_with_no_signature_never_matches() {
        let ty = message("a", None, Vec::new());
        assert!(!matches(&ty, &[1, 2, 3]));
    }

    #[test]
    fn classify_prefers_the_most_specific_type() {
        let generic = message("generic", Some(opcode(0, 1, None, 1)), Vec::new());
        let specific = message("specific", Some(opcode(0, 1, None, 1)), vec![constant(1, &[7, 7])]);
        let types = [generic, specific];
        assert_eq!(classify(&types, Direction::ClientToDevice, &[1, 7, 7]), Some(1));
        assert_eq!(classify(&types, Direction::ClientToDevice, &[1, 0, 0]), Some(0));
    }

    #[test]
    fn classify_keeps_the_directions_apart() {
        let types = [message("a", Some(opcode(0, 1, None, 1)), Vec::new())];
        assert_eq!(classify(&types, Direction::DeviceToClient, &[1]), None);
    }

    fn keyed(id: &str, value: &str, fields: Vec<Field>) -> MessageType {
        let mut ty = message(id, None, fields);
        ty.type_key = Some(TypeKey {
            index: 1,
            separator: 0,
            value: value.to_owned(),
        });
        ty
    }

    #[test]
    fn a_textual_key_identifies_the_type_without_an_opcode() {
        let ty = keyed("a", "/Sensor/Read", Vec::new());
        assert!(matches(&ty, b"\x01\x00/Sensor/Read\x00rest"));
        assert!(!matches(&ty, b"\x01\x00/Sensor/List\x00rest"));
    }

    #[test]
    fn resources_that_share_a_prefix_are_distinct_types() {
        let types = [keyed("one", "/A/1", Vec::new()), keyed("two", "/A/2", Vec::new())];
        assert_eq!(
            classify(&types, Direction::ClientToDevice, b"\x01\x00/A/2\x00x"),
            Some(1)
        );
        assert_eq!(
            classify(&types, Direction::ClientToDevice, b"\x01\x00/A/1\x00x"),
            Some(0)
        );
        assert_eq!(classify(&types, Direction::ClientToDevice, b"\x01\x00/A\x00x"), None);
    }

    #[test]
    fn the_header_shape_is_the_start_line_and_the_names_before_the_empty_line() {
        let shape = header_shape(b"V 200 OK\r\nSeq: 1\r\nInfo:a=1\r\n\r\nBody: no").unwrap();
        assert_eq!(shape.start_line, b"V 200 OK");
        assert_eq!(shape.names, BTreeSet::from([b"seq".to_vec(), b"info".to_vec()]));
    }

    #[test]
    fn only_a_complete_text_header_block_has_a_shape() {
        for bytes in [
            &b""[..],
            b"V 200 OK\r\nSeq: 1\r\n",
            b"V 200 OK\r\nno colon\r\n\r\n",
            b"V 200 OK\r\n: empty name\r\n\r\n",
            b"\x01\x02\r\n\r\n",
        ] {
            assert_eq!(header_shape(bytes), None, "{bytes:?}");
        }
    }

    #[test]
    fn a_textual_key_does_not_depend_on_where_the_constants_were_recorded() {
        let ty = keyed("a", "/P", vec![constant(9, &[0xaa])]);
        assert!(matches(&ty, b"\x01\x00/P\x00longer than recorded"));
    }
}
