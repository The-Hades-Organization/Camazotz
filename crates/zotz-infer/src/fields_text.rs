//! Campos de texto de largura variável: em mensagens texto/híbridas, cada token entre separadores é um campo, em vez
//! de alinhar byte a byte.
//!
//! Um separador primário só: o primeiro de `SEPARATORS` cuja contagem por mensagem é a mesma em todas as mensagens do
//! tipo. Separadores secundários (`/`, `:`) partiriam data, hora e endereço, que o detector de timestamp e o de
//! volátil esperam inteiros. Bytes de controle constantes no começo e no fim da mensagem (início e fim de quadro) são
//! campos próprios. Sem separador consistente, ou com bytes que não parecem texto, a tokenização não se aplica e a
//! etapa de campos segue pelo alinhamento.
//!
//! Um token que junta, sem separador, um id de transação ao token seguinte (um serial, um endereço) é cortado nessa
//! fronteira: o id vira campo próprio e o resto fica com a forma dele. O id é uma corrida de dígitos de largura
//! constante, ou uma parte alfanumérica de largura fixa que varia sobre um sufixo constante longo (e o simétrico).

use std::collections::BTreeMap;

/// Separadores testados, em ordem de preferência.
const SEPARATORS: [u8; 6] = [0x00, b'\t', b' ', b'|', b',', b';'];

/// Parcela mínima de bytes de token que são ASCII imprimível para tratar o tipo como texto.
const MIN_PRINTABLE_SHARE: f32 = 0.95;

/// Menor byte imprimível; abaixo disso é controle.
const FIRST_PRINTABLE: u8 = 0x20;

/// Maior byte imprimível.
const LAST_PRINTABLE: u8 = 0x7e;

/// Onde cortar tokens colados: `(separador, índice do token) -> corte`.
pub(crate) type Glue = BTreeMap<(u8, usize), Cut>;

/// Menor largura do sufixo (ou prefixo) constante que ancora um corte por borda.
const MIN_EDGE_ANCHOR: usize = 4;

/// Menor largura da parte variável de um corte por borda quando ela vem no começo do token (um id).
const MIN_HEAD_WIDTH: usize = 5;

/// Menor largura da parte variável de um corte por borda quando ela vem no fim do token.
const MIN_TAIL_WIDTH: usize = 4;

/// Como se reconhece que um token da mensagem tem o corte: o que a parte cortada ou a que fica deve ser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Edge {
    /// A parte inicial são dígitos.
    Digits,
    /// A parte que fica termina neste sufixo constante (a inicial varia, com largura fixa).
    Suffix(Vec<u8>),
    /// A parte inicial é este prefixo constante (a que fica varia, com largura fixa).
    Prefix(Vec<u8>),
}

/// Um corte: a largura da parte inicial e o que a confirma em cada token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cut {
    pub width: usize,
    pub edge: Edge,
}

impl Cut {
    fn applies_to(&self, token: &[u8]) -> bool {
        token.len() > self.width
            && match &self.edge {
                Edge::Digits => token[..self.width].iter().all(u8::is_ascii_digit),
                Edge::Suffix(suffix) => token.ends_with(suffix),
                Edge::Prefix(prefix) => token.starts_with(prefix),
            }
    }
}

/// Quantos tokens do começo da mensagem são examinados à procura de um id colado ao token seguinte.
const MAX_GLUE_COLUMNS: usize = 16;

/// Maior sufixo de dígitos que pode ser do token seguinte (o primeiro octeto de um IPv4).
const MAX_HOST_DIGITS: usize = 3;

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
    /// Token de origem (antes de cortar os colados) e parte dele: `(token, parte)`; `None` nas peças que não são token.
    pub origin: Option<(usize, usize)>,
}

/// O tipo tokenizado: as peças e o início de cada uma em cada mensagem (`starts[mensagem][peça]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TextLayout {
    pub separator: u8,
    pub pieces: Vec<TextPiece>,
    pub starts: Vec<Vec<usize>>,
    /// Quantos tokens a mensagem tinha antes de cortar os colados.
    pub raw_token_count: usize,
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

/// Dígitos ASCII no começo do token.
fn leading_digits(token: &[u8]) -> usize {
    token.iter().take_while(|byte| byte.is_ascii_digit()).count()
}

/// Largura da parte de dígitos que se corta de cada token de uma coluna, ou `None` se a coluna não junta um id de
/// largura constante ao que vem depois.
///
/// Dois casos: o resto começa por outra coisa que não `.` (letras, `::ffff:`), e a corrida de dígitos é o id; ou o
/// resto começa por `.` e o primeiro octeto de um IPv4 foi absorvido pela corrida, caso em que os últimos dígitos
/// iguais em todas as mensagens (até 3) são do endereço, e o resto precisa ter forma de endpoint. Largura que varia
/// entre as mensagens, sem nada depois dos dígitos, ou coluna toda igual: sem corte.
fn digit_glue_width(tokens: &[&[u8]]) -> Option<usize> {
    if tokens.len() < 2 || tokens.windows(2).all(|pair| pair[0] == pair[1]) {
        return None;
    }
    let runs: Vec<usize> = tokens.iter().map(|token| leading_digits(token)).collect();
    if runs
        .iter()
        .zip(tokens)
        .any(|(run, token)| *run < crate::detect::MIN_DECIMAL_TEXT_WIDTH || *run >= token.len())
    {
        return None;
    }
    let dotted = |index: usize| tokens[index][runs[index]] == b'.';
    let plain: Vec<usize> = (0..tokens.len()).filter(|index| !dotted(*index)).collect();
    let hosts: Vec<usize> = (0..tokens.len()).filter(|index| dotted(*index)).collect();
    let width = match plain.first() {
        Some(first) => {
            let width = runs[*first];
            if plain.iter().any(|index| runs[*index] != width) {
                return None;
            }
            width
        }
        None => {
            // Só endereços: o sufixo de dígitos comum é o primeiro octeto.
            let run = runs[0];
            if runs.iter().any(|other| *other != run) {
                return None;
            }
            let common = (1..=MAX_HOST_DIGITS.min(run))
                .take_while(|count| tokens.iter().all(|token| token[run - count] == tokens[0][run - count]))
                .count();
            run.checked_sub(common).filter(|width| common > 0 && *width > 0)?
        }
    };
    if width < crate::detect::MIN_DECIMAL_TEXT_WIDTH {
        return None;
    }
    for index in hosts {
        runs[index]
            .checked_sub(width)
            .filter(|host| (1..=MAX_HOST_DIGITS).contains(host))?;
        let rest = std::str::from_utf8(&tokens[index][width..]).ok()?;
        if !crate::detect_volatile::is_endpoint(rest) {
            return None;
        }
    }
    Some(width)
}

/// Corte por borda: os tokens têm todos a mesma largura, compartilham um sufixo constante longo e diferem só num
/// prefixo alfanumérico de largura fixa (um id colado a um serial ou endereço constante), ou o simétrico, um prefixo
/// constante longo e um sufixo alfanumérico variável de largura fixa. Um token só de uma forma de data ou hora não é
/// cortado: a parte variável precisa ser alfanumérica (sem `:`, `/`, `-`) e larga.
fn edge_cut(tokens: &[&[u8]]) -> Option<Cut> {
    let first = *tokens.first()?;
    let width = first.len();
    if tokens.len() < 2 || tokens.iter().any(|token| token.len() != width) || tokens.windows(2).all(|p| p[0] == p[1]) {
        return None;
    }
    let common_suffix = (0..width)
        .take_while(|back| {
            tokens
                .iter()
                .all(|token| token[width - 1 - back] == first[width - 1 - back])
        })
        .count();
    let common_prefix = (0..width)
        .take_while(|at| tokens.iter().all(|token| token[*at] == first[*at]))
        .count();
    let alnum = |parts: Vec<&[u8]>| parts.iter().all(|part| part.iter().all(u8::is_ascii_alphanumeric));
    if common_suffix >= MIN_EDGE_ANCHOR && width - common_suffix >= MIN_HEAD_WIDTH {
        let head = width - common_suffix;
        if alnum(tokens.iter().map(|token| &token[..head]).collect()) {
            return Some(Cut {
                width: head,
                edge: Edge::Suffix(first[head..].to_vec()),
            });
        }
    }
    if common_prefix >= MIN_EDGE_ANCHOR && width - common_prefix >= MIN_TAIL_WIDTH {
        let anchor = common_prefix;
        if alnum(tokens.iter().map(|token| &token[anchor..]).collect()) {
            return Some(Cut {
                width: anchor,
                edge: Edge::Prefix(first[..anchor].to_vec()),
            });
        }
    }
    None
}

fn glue_cut(tokens: &[&[u8]]) -> Option<Cut> {
    digit_glue_width(tokens)
        .map(|width| Cut {
            width,
            edge: Edge::Digits,
        })
        .or_else(|| edge_cut(tokens))
}

/// Onde cortar tokens colados nas mensagens, para cada separador. Calculado sobre as mensagens de um sentido inteiro,
/// de modo que os tipos dele cortem do mesmo jeito, mesmo o que foi visto uma vez só.
pub(crate) fn glue_of(messages: &[&[u8]]) -> Glue {
    let mut found = Glue::new();
    for separator in SEPARATORS {
        let lead = usize::from(common_control(messages, separator, false).is_some());
        let trail = usize::from(common_control(messages, separator, true).is_some());
        let rows: Vec<Vec<&[u8]>> = messages
            .iter()
            .filter_map(|message| message.get(lead..message.len().checked_sub(trail)?))
            .map(|body| body.split(|byte| *byte == separator).collect())
            .collect();
        for column in 0..MAX_GLUE_COLUMNS {
            let tokens: Vec<&[u8]> = rows.iter().filter_map(|row| row.get(column).copied()).collect();
            if let Some(cut) = glue_cut(&tokens) {
                found.insert((separator, column), cut);
            }
        }
    }
    found
}

/// Tokeniza as mensagens de um tipo; `None` quando elas não são texto com um separador consistente.
#[cfg(test)]
pub(crate) fn tokenize(messages: &[&[u8]]) -> Option<TextLayout> {
    tokenize_with_glue(messages, &glue_of(messages))
}

/// Como `tokenize`, cortando os tokens colados onde `glue` manda (e onde todas as mensagens do tipo têm os dígitos).
pub(crate) fn tokenize_with_glue(messages: &[&[u8]], glue: &Glue) -> Option<TextLayout> {
    SEPARATORS
        .iter()
        .find_map(|separator| tokenize_with(messages, *separator, glue))
}

fn tokenize_with(messages: &[&[u8]], separator: u8, glue: &Glue) -> Option<TextLayout> {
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
    let raw_token_count = rows.first()?.len();
    if raw_token_count < 2 || rows.iter().any(|row| row.len() != raw_token_count) {
        return None;
    }
    // Tokens colados: cortados só se todas as mensagens do tipo trazem os dígitos esperados.
    let mut origin: Vec<(usize, usize)> = Vec::new();
    let mut glued: Vec<bool> = Vec::new();
    let mut split_rows: Vec<Vec<&[u8]>> = vec![Vec::new(); rows.len()];
    for column in 0..raw_token_count {
        let width = glue
            .get(&(separator, column))
            .filter(|cut| rows.iter().all(|row| cut.applies_to(row[column])))
            .map(|cut| cut.width);
        match width {
            Some(width) => {
                for (row, out) in rows.iter().zip(split_rows.iter_mut()) {
                    out.push(&row[column][..width]);
                    out.push(&row[column][width..]);
                }
                origin.extend([(column, 0), (column, 1)]);
                glued.extend([true, false]);
            }
            None => {
                for (row, out) in rows.iter().zip(split_rows.iter_mut()) {
                    out.push(row[column]);
                }
                origin.push((column, 0));
                glued.push(false);
            }
        }
    }
    let rows = split_rows;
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
    let mut push = |role, width: usize, shortest: usize, delimiter, origin| {
        pieces.push(TextPiece {
            role,
            offset: cursor,
            width,
            shortest,
            delimiter,
            origin,
        });
        cursor += width;
    };
    if lead.is_some() {
        push(PieceRole::Lead, 1, 1, None, None);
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
                Some(origin[index]),
            );
        }
        if index + 1 < token_count && !glued[index] {
            push(PieceRole::Separator, 1, 1, None, None);
        }
    }
    if trail.is_some() {
        push(PieceRole::Trail, 1, 1, None, None);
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
                if index + 1 < row.len() && !glued[index] {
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
        raw_token_count,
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

    fn widths(found: &TextLayout) -> Vec<(PieceRole, usize)> {
        found.pieces.iter().map(|piece| (piece.role, piece.width)).collect()
    }

    #[test]
    fn given_a_base62_id_glued_to_a_constant_endpoint_then_the_id_is_its_own_field() {
        let found = layout(&[
            b"\x01770402::ffff:198.51.100.7:40000\x0010.0.0.1:5000\x00/a\x04",
            b"\x0177040p::ffff:198.51.100.7:40000\x0010.0.0.1:5001\x00/a\x04",
            b"\x0177040Q::ffff:198.51.100.7:40000\x0010.0.0.1:5002\x00/a\x04",
            b"\x0177041c::ffff:198.51.100.7:40000\x0010.0.0.1:5003\x00/a\x04",
        ])
        .expect("text");
        assert_eq!(found.pieces[1].width, 6);
        assert_eq!(found.pieces[1].origin, Some((0, 0)));
        assert_eq!(found.pieces[2].width, 25);
        assert_eq!(found.pieces[2].origin, Some((0, 1)));
        assert_eq!(found.raw_token_count, 3);
    }

    #[test]
    fn given_a_base62_id_glued_to_a_serial_ending_in_a_digit_then_the_id_is_its_own_field() {
        let found = layout(&[
            b"\x01770402QWERTYU7Z3\x00/a\x04",
            b"\x0177040pQWERTYU7Z3\x00/a\x04",
            b"\x0177041wQWERTYU7Z3\x00/a\x04",
        ])
        .expect("text");
        assert_eq!(found.pieces[1].width, 6);
        assert_eq!(found.pieces[2].width, 10);
    }

    #[test]
    fn given_a_constant_prefix_and_a_variable_alphanumeric_tail_of_fixed_width_then_it_is_cut() {
        let found = layout(&[b"\x01DEVICE-A1B2\x00/a\x04", b"\x01DEVICE-C3D4\x00/a\x04"]).expect("text");
        assert_eq!(found.pieces[1].width, 7);
        assert_eq!(found.pieces[2].width, 4);
    }

    #[test]
    fn given_dates_and_times_with_a_common_part_then_they_are_not_cut() {
        for pair in [
            (&b"2026/11/28"[..], &b"2027/11/28"[..]),
            (&b"2026-11-28T09:30:01"[..], &b"2026-11-28T09:41:07"[..]),
            (&b"2026-11-28"[..], &b"2026-11-29"[..]),
        ] {
            assert_eq!(edge_cut(&[pair.0, pair.1]), None);
        }
    }

    #[test]
    fn given_tokens_of_different_widths_with_a_common_suffix_then_they_are_not_cut() {
        assert_eq!(edge_cut(&[&b"abcdefSUFFIX1"[..], &b"abcdeSUFFIX1"[..]]), None);
    }

    #[test]
    fn given_a_short_common_suffix_then_the_token_is_not_cut() {
        assert_eq!(edge_cut(&[&b"77040-ab"[..], &b"77041-ab"[..]]), None);
    }

    #[test]
    fn given_an_id_glued_to_a_serial_of_letters_then_the_id_is_its_own_field() {
        let found = layout(&[
            b"\x01000001SER0001X\x00/a\x04",
            b"\x01000002SER0001X\x00/a\x04",
            b"\x01000003SER0001X\x00/a\x04",
        ])
        .expect("text");
        assert_eq!(
            widths(&found),
            vec![
                (PieceRole::Lead, 1),
                (PieceRole::Token, 6),
                (PieceRole::Token, 8),
                (PieceRole::Separator, 1),
                (PieceRole::Token, 2),
                (PieceRole::Trail, 1),
            ]
        );
        // Nenhum separador entre o id e o serial: os dois ficam lado a lado.
        assert_eq!(found.starts[0], vec![0, 1, 7, 15, 16, 18]);
        assert_eq!(found.pieces[1].origin, Some((0, 0)));
        assert_eq!(found.pieces[2].origin, Some((0, 1)));
        assert_eq!(found.raw_token_count, 2);
    }

    #[test]
    fn given_an_id_glued_to_endpoints_of_two_shapes_then_the_endpoint_keeps_its_own_field() {
        let found = layout(&[
            b"\x01000001::ffff:192.0.2.10:4000\x00REQ\x04",
            b"\x01000002192.0.2.10:4000\x00REQ\x04",
            b"\x01000003::ffff:192.0.2.10:4000\x00REQ\x04",
            b"\x01000004192.0.2.10:4000\x00REQ\x04",
        ])
        .expect("text");
        assert_eq!(found.pieces[1].width, 6);
        assert_eq!(found.pieces[2].delimiter, Some(0));
        assert_eq!(found.starts[1][2], 7);
        assert_eq!(found.starts[1][3], 7 + 15);
    }

    #[test]
    fn given_an_id_glued_to_ipv4_endpoints_only_then_the_octet_stays_with_the_endpoint() {
        let found = layout(&[
            b"\x01000001192.0.2.10:4000\x00REQ\x04",
            b"\x01000002192.0.2.10:4000\x00REQ\x04",
            b"\x01000003192.0.2.10:4000\x00REQ\x04",
        ])
        .expect("text");
        assert_eq!(found.pieces[1].width, 6);
        assert_eq!(found.pieces[2].width, 15);
    }

    #[test]
    fn given_digits_and_letters_in_a_token_whose_digit_width_varies_then_it_is_not_cut() {
        let found = layout(&[
            b"\x01123abc\x00/a\x04",
            b"\x014567def\x00/a\x04",
            b"\x0189012ghi\x00/a\x04",
        ])
        .expect("text");
        assert_eq!(found.pieces.len(), 5);
        assert_eq!(found.raw_token_count, 2);
    }

    #[test]
    fn given_a_digit_run_followed_by_nothing_then_it_is_not_cut() {
        let found = layout(&[b"\x01000001\x00/a\x04", b"\x01000002\x00/a\x04"]).expect("text");
        assert_eq!(found.pieces.len(), 5);
    }

    #[test]
    fn given_a_short_digit_prefix_then_it_is_not_cut() {
        let found = layout(&[b"\x0112:30\x00/a\x04", b"\x0113:45\x00/a\x04"]).expect("text");
        assert_eq!(found.pieces.len(), 5);
    }

    #[test]
    fn given_the_same_glued_token_in_every_message_then_it_is_not_cut() {
        let found = layout(&[b"\x01100ms\x00/a\x04", b"\x01100ms\x00/b\x04"]).expect("text");
        assert_eq!(found.pieces.len(), 5);
    }

    #[test]
    fn given_glue_from_the_other_types_of_the_direction_then_a_single_message_is_cut_the_same_way() {
        let family: Vec<&[u8]> = vec![
            b"\x01000001SER0001X\x00/a\x04",
            b"\x01000002SER0001X\x00/a\x04",
            b"\x01000003SER0001X\x00/b\x04",
        ];
        let glue = glue_of(&family);
        let found = tokenize_with_glue(&[b"\x01000004SER0001X\x00/c\x04"], &glue).expect("text");
        assert_eq!(found.pieces.len(), 6);
        assert_eq!(found.pieces[1].width, 6);
    }
}
