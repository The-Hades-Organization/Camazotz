//! Casa uma mensagem da captura com um tipo da especificação. O casamento do simulador é privado ao `camazotz-sim`
//! (e o `emit-sim` mexe nele); aqui fica a versão mínima para a vista: opcode, chave de texto, constantes, o tipo
//! mais específico.

use camazotz_spec::{Direction, Endianness, MessageType, SemanticClass};

/// Uma mensagem da captura, com o sentido da especificação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    pub direction: Direction,
    pub bytes: Vec<u8>,
}

fn read_uint(bytes: &[u8], offset: usize, width: usize, endianness: Endianness) -> Option<u64> {
    if width == 0 || width > 8 {
        return None;
    }
    let slice = bytes.get(offset..offset.checked_add(width)?)?;
    let fold = |acc: u64, byte: &u8| (acc << 8) | u64::from(*byte);
    Some(match endianness {
        Endianness::Big => slice.iter().fold(0, fold),
        Endianness::Little => slice.iter().rev().fold(0, fold),
    })
}

/// Campos constantes de largura fixa: (início, fim, valor).
fn constants(message: &MessageType) -> impl Iterator<Item = (usize, usize, &[u8])> {
    // Depois de um campo medido por outro as posições mudam de mensagem para mensagem.
    let placed = message.fields.iter().take_while(|field| field.width_from.is_none());
    placed.filter_map(|field| match &field.semantics {
        SemanticClass::Constant { value } if field.delimiter.is_none() => {
            Some((field.offset, field.offset + value.len(), value.as_slice()))
        }
        _ => None,
    })
}

/// Quantos bytes de assinatura o tipo tem; zero quando nada o identifica.
fn signature_len(message: &MessageType) -> usize {
    let opcode = message.opcode.map_or(0, |opcode| opcode.width);
    let key = usize::from(message.type_key.is_some());
    opcode + key + constants(message).map(|(start, end, _)| end - start).sum::<usize>()
}

/// O tipo casa quando o opcode confere e, com chave textual, ela confere; sem chave, as constantes conferem.
pub fn matches(message: &MessageType, bytes: &[u8]) -> bool {
    if signature_len(message) == 0 {
        return false;
    }
    if let Some(opcode) = message.opcode {
        let Some(raw) = read_uint(bytes, opcode.offset, opcode.width, opcode.endianness) else {
            return false;
        };
        if raw & opcode.mask.unwrap_or(u64::MAX) != opcode.value {
            return false;
        }
    }
    if let Some(key) = &message.type_key {
        return key.matches(bytes);
    }
    constants(message).all(|(start, end, value)| bytes.get(start..end) == Some(value))
}

/// Índice do tipo mais específico que casa no sentido dado; o primeiro vence o empate.
pub fn classify(messages: &[MessageType], direction: Direction, bytes: &[u8]) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for (index, message) in messages.iter().enumerate() {
        if message.direction != direction || !matches(message, bytes) {
            continue;
        }
        let specificity = signature_len(message);
        if best.is_none_or(|(_, current)| specificity > current) {
            best = Some((index, specificity));
        }
    }
    best.map(|(index, _)| index)
}
