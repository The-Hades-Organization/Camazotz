//! Campos de texto de largura variável: em mensagens texto/híbridas, cada token entre separadores é um campo, em vez
//! de alinhar byte a byte.
//!
//! Um separador primário só: o primeiro de `SEPARATORS` cuja contagem por mensagem é a mesma em todas as mensagens do
//! tipo. Separadores secundários (`/`, `:`) partiriam data, hora e endereço, que o detector de timestamp e o de
//! volátil esperam inteiros. Bytes de controle constantes no começo e no fim da mensagem (início e fim de quadro) são
//! campos próprios. Sem separador consistente, ou com bytes que não parecem texto, a tokenização não se aplica e a
//! etapa de campos segue pelo alinhamento.

/// Separadores testados, em ordem de preferência.
const SEPARATORS: [u8; 6] = [0x00, b'\t', b' ', b'|', b',', b';'];

/// Parcela mínima de bytes de token que são ASCII imprimível para tratar o tipo como texto.
const MIN_PRINTABLE_SHARE: f32 = 0.95;

/// Menor byte imprimível; abaixo disso é controle.
const FIRST_PRINTABLE: u8 = 0x20;

/// Maior byte imprimível.
const LAST_PRINTABLE: u8 = 0x7e;

/// Papel de uma peça da mensagem tokenizada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PieceRole {
    /// Byte de controle constante no começo da mensagem.
    Lead,
    Token,
    Separator,
    /// Byte de controle constante no fim da mensagem.
    Trail,
}

/// Uma peça (campo) da mensagem tokenizada, medida na mensagem de referência (a mais longa do tipo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TextPiece {
    pub role: PieceRole,
    pub offset: usize,
    pub width: usize,
    /// Menor largura entre as mensagens.
    pub shortest: usize,
    /// Byte que termina o campo quando a largura varia.
    pub delimiter: Option<u8>,
}

/// O tipo tokenizado: as peças e o início de cada uma em cada mensagem (`starts[mensagem][peça]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TextLayout {
    pub separator: u8,
    pub pieces: Vec<TextPiece>,
    pub starts: Vec<Vec<usize>>,
}

/// Byte de controle igual no início (ou no fim) de todas as mensagens e diferente do separador.
fn common_control(messages: &[&[u8]], separator: u8, at_end: bool) -> Option<u8> {
    let pick = |message: &&[u8]| if at_end { message.last() } else { message.first() }.copied();
    let candidate = pick(messages.first()?)?;
    let is_frame_byte = candidate < FIRST_PRINTABLE && candidate != separator;
    (is_frame_byte && messages.iter().all(|message| pick(message) == Some(candidate))).then_some(candidate)
}

/// Os tokens do miolo (sem o byte de início e o de fim) de cada mensagem. Um token vazio (dois separadores seguidos) é
/// um campo opcional ou sem valor e é um token como os outros; o filtro de texto abaixo barra dados binários.
fn tokens_of(body: &[u8], separator: u8) -> Option<Vec<&[u8]>> {
    Some(body.split(|byte| *byte == separator).collect())
}

fn looks_like_text(bodies: &[&[u8]], separator: u8) -> bool {
    let (mut printable, mut total) = (0usize, 0usize);
    for byte in bodies
        .iter()
        .flat_map(|body| body.iter())
        .filter(|byte| **byte != separator)
    {
        total += 1;
        printable += usize::from((FIRST_PRINTABLE..=LAST_PRINTABLE).contains(byte));
    }
    total > 0 && printable as f32 / total as f32 >= MIN_PRINTABLE_SHARE
}

/// Tokeniza as mensagens de um tipo; `None` quando elas não são texto com um separador consistente.
pub(crate) fn tokenize(messages: &[&[u8]]) -> Option<TextLayout> {
    SEPARATORS
        .iter()
        .find_map(|separator| tokenize_with(messages, *separator))
}

fn tokenize_with(messages: &[&[u8]], separator: u8) -> Option<TextLayout> {
    let lead = common_control(messages, separator, false);
    let trail = common_control(messages, separator, true);
    let lead_width = usize::from(lead.is_some());
    let trail_width = usize::from(trail.is_some());
    let bodies: Vec<&[u8]> = messages
        .iter()
        .map(|message| message.get(lead_width..message.len().checked_sub(trail_width)?))
        .collect::<Option<_>>()?;
    let rows: Vec<Vec<&[u8]>> = bodies
        .iter()
        .map(|body| tokens_of(body, separator))
        .collect::<Option<_>>()?;
    let token_count = rows.first()?.len();
    if token_count < 2 || rows.iter().any(|row| row.len() != token_count) || !looks_like_text(&bodies, separator) {
        return None;
    }

    // Largura variável de um token: a largura difere entre as mensagens. O token é fechado pelo separador seguinte ou,
    // o último, pelo byte de fim; sem nenhum dos dois o campo não teria onde terminar.
    let widths = |index: usize| rows.iter().map(move |row| row[index].len());
    // Um endereço:porta é de largura variável por natureza (o cliente de outra sessão tem outra forma e outro tamanho),
    // mesmo que a gravação só mostre um.
    let is_endpoint_column = |index: usize| {
        rows.iter()
            .all(|row| std::str::from_utf8(row[index]).is_ok_and(crate::detect_volatile::is_endpoint))
    };
    let variable: Vec<bool> = (0..token_count)
        .map(|index| {
            let differs = widths(index).any(|width| width != widths(index).next().unwrap_or(0));
            let closable = index + 1 < token_count || trail.is_some();
            differs || (closable && is_endpoint_column(index))
        })
        .collect();
    if variable[token_count - 1] && trail.is_none() {
        return None;
    }

    // Largura do campo no esquema: a maior entre as mensagens (um token opcional vazio na mais longa não pode zerar o
    // campo). Um token vazio em todas as mensagens não vira campo: os dois separadores ficam lado a lado.
    let present: Vec<bool> = (0..token_count)
        .map(|index| widths(index).any(|width| width > 0))
        .collect();
    let mut pieces = Vec::new();
    let mut cursor = 0;
    let mut push = |role, width: usize, shortest: usize, delimiter| {
        pieces.push(TextPiece {
            role,
            offset: cursor,
            width,
            shortest,
            delimiter,
        });
        cursor += width;
    };
    if lead.is_some() {
        push(PieceRole::Lead, 1, 1, None);
    }
    for index in 0..token_count {
        let delimiter = variable[index].then(|| {
            if index + 1 == token_count {
                trail
            } else {
                Some(separator)
            }
        });
        if present[index] {
            push(
                PieceRole::Token,
                widths(index).max().unwrap_or(0),
                widths(index).min().unwrap_or(0),
                delimiter.flatten(),
            );
        }
        if index + 1 < token_count {
            push(PieceRole::Separator, 1, 1, None);
        }
    }
    if trail.is_some() {
        push(PieceRole::Trail, 1, 1, None);
    }

    let starts = rows
        .iter()
        .map(|row| {
            let mut starts = Vec::with_capacity(pieces.len());
            let mut at = 0;
            if lead.is_some() {
                starts.push(at);
                at += 1;
            }
            for (index, token) in row.iter().enumerate() {
                if present[index] {
                    starts.push(at);
                }
                at += token.len();
                if index + 1 < row.len() {
                    starts.push(at);
                    at += 1;
                }
            }
            if trail.is_some() {
                starts.push(at);
            }
            starts
        })
        .collect();
    Some(TextLayout {
        separator,
        pieces,
        starts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(messages: &[&[u8]]) -> Option<TextLayout> {
        tokenize(messages)
    }

    #[test]
    fn given_a_framed_text_type_when_tokenized_then_each_token_and_separator_is_a_piece() {
        let found = layout(&[
            b"\x01000001\x00/A/1\x0012:00:01\x04",
            b"\x01000002\x00/A/1\x0012:00:02\x04",
        ])
        .expect("text");
        let widths: Vec<_> = found.pieces.iter().map(|piece| (piece.role, piece.width)).collect();
        assert_eq!(
            widths,
            vec![
                (PieceRole::Lead, 1),
                (PieceRole::Token, 6),
                (PieceRole::Separator, 1),
                (PieceRole::Token, 4),
                (PieceRole::Separator, 1),
                (PieceRole::Token, 8),
                (PieceRole::Trail, 1),
            ]
        );
        assert!(found.pieces.iter().all(|piece| piece.delimiter.is_none()));
    }

    #[test]
    fn given_a_token_whose_width_varies_then_it_gets_the_separator_as_delimiter() {
        let found = layout(&[b"\x01{}\x00abc\x04", b"\x01{\"k\":1}\x00abc\x04"]).expect("text");
        assert_eq!(found.pieces[1].delimiter, Some(0));
        assert_eq!(found.pieces[1].width, 7);
        assert_eq!(found.pieces[1].shortest, 2);
        assert_eq!(found.starts[0], vec![0, 1, 3, 4, 7]);
        assert_eq!(found.starts[1], vec![0, 1, 8, 9, 12]);
    }

    #[test]
    fn given_an_endpoint_token_of_a_single_width_then_it_still_gets_the_separator_as_delimiter() {
        let found = layout(&[
            b"\x01id1\x0010.0.0.7:5000\x00/a\x04",
            b"\x01id2\x0010.0.0.7:5000\x00/a\x04",
        ])
        .expect("text");
        assert_eq!(found.pieces[3].delimiter, Some(0));
        assert_eq!(found.pieces[1].delimiter, None);
    }

    #[test]
    fn given_a_token_that_is_not_an_endpoint_and_has_a_single_width_then_it_stays_fixed() {
        let found = layout(&[b"\x01id1\x0012:30\x00/a\x04", b"\x01id2\x0012:30\x00/a\x04"]).expect("text");
        assert_eq!(found.pieces[3].delimiter, None);
    }

    #[test]
    fn given_a_variable_last_token_then_the_end_byte_closes_it() {
        let found = layout(&[b"\x01a\x00xx\x04", b"\x01a\x00xxxx\x04"]).expect("text");
        assert_eq!(found.pieces[3].delimiter, Some(4));
    }

    #[test]
    fn given_a_variable_last_token_without_an_end_byte_then_nothing_applies() {
        assert_eq!(layout(&[b"a\x00xx", b"a\x00xxxx"]), None);
    }

    #[test]
    fn given_an_inconsistent_separator_count_then_nothing_applies() {
        assert_eq!(layout(&[b"a\x00b\x00c", b"a\x00b"]), None);
    }

    #[test]
    fn given_an_empty_token_then_it_is_a_variable_width_token() {
        let found = layout(&[b"a\x00\x00c", b"a\x00bb\x00c"]).expect("text");
        assert_eq!(found.pieces[2].delimiter, Some(0));
        assert_eq!(found.pieces[2].shortest, 0);
        assert_eq!(found.starts[0], vec![0, 1, 2, 2, 3]);
    }

    #[test]
    fn given_a_token_empty_in_every_message_then_it_is_not_a_piece() {
        let found = layout(&[b"a\x00\x00c", b"b\x00\x00c"]).expect("text");
        let widths: Vec<_> = found.pieces.iter().map(|piece| (piece.role, piece.width)).collect();
        assert_eq!(
            widths,
            vec![
                (PieceRole::Token, 1),
                (PieceRole::Separator, 1),
                (PieceRole::Separator, 1),
                (PieceRole::Token, 1),
            ]
        );
        assert_eq!(found.starts[0], vec![0, 1, 2, 3]);
    }

    #[test]
    fn given_binary_bytes_then_nothing_applies() {
        assert_eq!(
            layout(&[b"\x00\x01\x00\x02\x03\x04", b"\x00\x05\x00\x06\x07\x08"]),
            None
        );
    }

    #[test]
    fn given_no_nul_then_the_space_separates_tokens() {
        let found = layout(&[b"GET /a 1", b"GET /bb 1"]).expect("text");
        assert_eq!(found.separator, b' ');
        assert_eq!(found.pieces[2].delimiter, Some(b' '));
    }
}
