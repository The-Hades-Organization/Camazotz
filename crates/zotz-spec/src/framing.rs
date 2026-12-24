use serde::{Deserialize, Serialize};

use crate::error::SpecError;

/// Como as mensagens de um sentido se separam no fluxo TCP, quando o tipo sozinho não basta para o simulador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamFraming {
    /// Linha inicial, cabeçalhos `Nome: valor` terminados por CRLF, linha vazia e corpo. O tamanho do corpo é o valor
    /// decimal do cabeçalho `length_header` (comparado sem diferenciar maiúsculas); sem ele na mensagem, o corpo é
    /// vazio. Sem `length_header`, a mensagem termina na linha vazia.
    HeaderBlock {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length_header: Option<String>,
        /// Cabeçalho que anuncia o corpo em pedaços (ver [`chunked_body`]); vale sobre o `length_header` na mensagem
        /// cujo último valor da lista é `chunked`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transfer_header: Option<String>,
    },
    /// Como `header_block`, com quadros binários intercalados entre os blocos: o byte `marker`, um byte de canal, o
    /// tamanho do conteúdo em 16 bits (ordem de rede) e o conteúdo.
    InterleavedHeaderBlock {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length_header: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transfer_header: Option<String>,
        marker: u8,
    },
    /// Cada mensagem abre com um byte de status (0x80 ou mais) e os bytes de dados são menores que 0x80.
    StatusByte(StatusFraming),
}

/// Maior número de dígitos hexadecimais do tamanho de um pedaço: oito cabem em `usize` e passam de qualquer teto.
const MAX_CHUNK_SIZE_DIGITS: usize = 8;

/// Maior linha de controle de um corpo em pedaços (tamanho com extensões, ou um cabeçalho final).
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;

/// O que a leitura de um corpo em pedaços encontrou.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkedBody {
    /// Faltam bytes para fechar o corpo.
    Incomplete,
    /// Os bytes não têm a forma de um corpo em pedaços, ou o corpo passa do teto.
    Invalid,
    /// Corpo fechado, com este número de bytes (tamanhos, dados, cabeçalhos finais e linha vazia incluídos).
    Complete(usize),
}

/// O valor de um cabeçalho de transferência anuncia corpo em pedaços: `chunked` é o último item da lista, sem
/// diferenciar maiúsculas (RFC 9112, seção 6.1).
pub fn is_chunked_value(value: &[u8]) -> bool {
    value
        .rsplit(|byte| *byte == b',')
        .next()
        .is_some_and(|coding| coding.trim_ascii().eq_ignore_ascii_case(b"chunked"))
}

/// Mede o corpo em pedaços no início de `data` (RFC 9112, seção 7.1): pedaços `<tamanho hex>[;ext]` CRLF, dados e
/// CRLF, até o pedaço de tamanho zero, seguido de cabeçalhos finais opcionais e da linha vazia. `limit` é o maior corpo
/// aceito. A inferência e o simulador cortam o fluxo com esta mesma regra.
pub fn chunked_body(data: &[u8], limit: usize) -> ChunkedBody {
    let mut position = 0;
    loop {
        let line = match chunk_line(&data[position..]) {
            Ok(line) => line,
            Err(outcome) => return outcome,
        };
        let digits = line.iter().take_while(|byte| byte.is_ascii_hexdigit()).count();
        let extension = line[digits..].trim_ascii_start();
        if digits == 0 || digits > MAX_CHUNK_SIZE_DIGITS || !(extension.is_empty() || extension.starts_with(b";")) {
            return ChunkedBody::Invalid;
        }
        let size = line[..digits].iter().fold(0usize, |total, digit| {
            let value = match digit {
                b'0'..=b'9' => digit - b'0',
                _ => digit.to_ascii_lowercase() - b'a' + 10,
            };
            total.saturating_mul(16).saturating_add(usize::from(value))
        });
        position += line.len() + 2;
        if size == 0 {
            break;
        }
        let end = position.saturating_add(size);
        if end.saturating_add(2) > limit {
            return ChunkedBody::Invalid;
        }
        match data.get(end..end + 2) {
            Some(b"\r\n") => position = end + 2,
            Some(_) => return ChunkedBody::Invalid,
            None => return ChunkedBody::Incomplete,
        }
    }
    loop {
        let line = match chunk_line(&data[position..]) {
            Ok(line) => line,
            Err(outcome) => return outcome,
        };
        position += line.len() + 2;
        if position > limit {
            return ChunkedBody::Invalid;
        }
        if line.is_empty() {
            return ChunkedBody::Complete(position);
        }
        if !line.contains(&b':') {
            return ChunkedBody::Invalid;
        }
    }
}

/// A linha no início de `data`, sem o CRLF; `Err` quando ela ainda não fechou ou não é uma linha de controle.
fn chunk_line(data: &[u8]) -> Result<&[u8], ChunkedBody> {
    let window = &data[..data.len().min(MAX_CHUNK_LINE_BYTES + 2)];
    match window.iter().position(|byte| *byte == b'\n') {
        Some(at) => window[..at].strip_suffix(b"\r").ok_or(ChunkedBody::Invalid),
        None if data.len() > MAX_CHUNK_LINE_BYTES => Err(ChunkedBody::Invalid),
        None => Err(ChunkedBody::Incomplete),
    }
}

/// Primeiro valor que um byte de status pode ter; abaixo dele o byte é de dados.
pub const FIRST_STATUS_BYTE: u8 = 0x80;

/// Maior número de bytes de dados que uma regra por status pode declarar.
pub const MAX_STATUS_DATA_BYTES: usize = 1 << 16;

/// Regras do enquadramento por byte de status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusFraming {
    /// Par de status que abre e fecha um bloco sem campo de tamanho.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<StatusBlock>,
    /// Quantos bytes de dados seguem cada status. Um status fora das faixas não tem número fixo: a mensagem vai até o
    /// próximo byte de status.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_bytes: Vec<StatusDataBytes>,
}

impl StatusFraming {
    /// Número fixo de bytes de dados do status, quando há regra.
    pub fn data_bytes_of(&self, status: u8) -> Option<usize> {
        self.data_bytes
            .iter()
            .find(|rule| (rule.from..=rule.to).contains(&status))
            .map(|rule| rule.count)
    }
}

/// Status de início e de fim de um bloco.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusBlock {
    pub start: u8,
    pub end: u8,
}

/// Número de bytes de dados dos status de `from` a `to`, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusDataBytes {
    pub from: u8,
    pub to: u8,
    pub count: usize,
}

fn validate_status(framing: &StatusFraming, direction: &str) -> Result<(), SpecError> {
    let invalid = |what: &str| Err(SpecError::Invalid(format!("framing `{direction}` {what}")));
    if let Some(block) = framing.block
        && (block.start < FIRST_STATUS_BYTE || block.end < FIRST_STATUS_BYTE || block.start == block.end)
    {
        return invalid("needs two distinct status bytes (0x80 or above) to open and close a block");
    }
    for rule in &framing.data_bytes {
        if rule.from < FIRST_STATUS_BYTE || rule.from > rule.to {
            return invalid("has a data rule whose range is not a range of status bytes");
        }
        if rule.count > MAX_STATUS_DATA_BYTES {
            return invalid("has a data rule with too many data bytes");
        }
    }
    Ok(())
}

fn validate_header_names(length: Option<&str>, transfer: Option<&str>, direction: &str) -> Result<(), SpecError> {
    validate_header_name(length, "length", direction)?;
    validate_header_name(transfer, "transfer", direction)?;
    match (length, transfer) {
        (Some(length), Some(transfer)) if length.eq_ignore_ascii_case(transfer) => Err(SpecError::Invalid(format!(
            "framing `{direction}` uses `{length}` as both the length header and the transfer header"
        ))),
        _ => Ok(()),
    }
}

fn validate_header_name(name: Option<&str>, role: &str, direction: &str) -> Result<(), SpecError> {
    let Some(name) = name else {
        return Ok(());
    };
    let token = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if token {
        Ok(())
    } else {
        Err(SpecError::Invalid(format!(
            "framing `{direction}` names the {role} header `{name}`, which is not a header name"
        )))
    }
}

impl StreamFraming {
    fn validate(&self, direction: &str) -> Result<(), SpecError> {
        match self {
            Self::HeaderBlock {
                length_header,
                transfer_header,
            } => validate_header_names(length_header.as_deref(), transfer_header.as_deref(), direction),
            Self::InterleavedHeaderBlock {
                length_header,
                transfer_header,
                marker,
            } => {
                if marker.is_ascii_whitespace() || *marker == 0 {
                    return Err(SpecError::Invalid(format!(
                        "framing `{direction}` uses a blank byte as the interleaved frame marker"
                    )));
                }
                validate_header_names(length_header.as_deref(), transfer_header.as_deref(), direction)
            }
            Self::StatusByte(status) => validate_status(status, direction),
        }
    }
}

/// Enquadramento por sentido. Cada sentido é opcional: o que falta segue pelas regras de cada tipo.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamFramings {
    /// Cliente para dispositivo (os pedidos, quando o dispositivo é o servidor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_device: Option<StreamFraming>,
    /// Dispositivo para cliente (as respostas).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_device: Option<StreamFraming>,
}

impl StreamFramings {
    pub(crate) fn validate(&self) -> Result<(), SpecError> {
        if let Some(framing) = &self.to_device {
            framing.validate("to_device")?;
        }
        if let Some(framing) = &self.from_device {
            framing.validate("from_device")?;
        }
        Ok(())
    }

    /// Nenhum sentido com enquadramento declarado.
    pub fn is_empty(&self) -> bool {
        self.to_device.is_none() && self.from_device.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &[u8] = b"4\r\nabcd\r\n1A;name=x\r\nabcdefghijklmnopqrstuvwxyz\r\n0\r\nCheck: 1\r\n\r\n";

    #[test]
    fn given_chunks_extensions_and_trailers_when_measuring_then_the_body_ends_at_the_empty_line() {
        let followed = [BODY, b"next"].concat();
        assert_eq!(chunked_body(&followed, 1024), ChunkedBody::Complete(BODY.len()));
    }

    #[test]
    fn given_any_cut_of_a_body_when_measuring_then_it_is_incomplete() {
        for cut in 0..BODY.len() {
            assert_eq!(
                chunked_body(&BODY[..cut], 1024),
                ChunkedBody::Incomplete,
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn given_broken_chunks_when_measuring_then_the_body_is_invalid() {
        let broken: [&[u8]; 6] = [
            b"x\r\n",
            b"\r\n",
            b"3 4\r\n",
            b"3\r\nabcd\r\n",
            b"3\nabc\r\n",
            b"0\r\nnot a header\r\n\r\n",
        ];
        for body in broken {
            assert_eq!(chunked_body(body, 1024), ChunkedBody::Invalid, "{body:?}");
        }
    }

    #[test]
    fn given_a_size_beyond_the_limit_when_measuring_then_the_bytes_are_not_waited_for() {
        assert_eq!(chunked_body(b"ffffffff\r\nab", 1024), ChunkedBody::Invalid);
        assert_eq!(chunked_body(b"123456789\r\n", usize::MAX), ChunkedBody::Invalid);
    }

    #[test]
    fn given_a_coding_list_when_checking_then_only_a_final_chunked_counts() {
        assert!(is_chunked_value(b"Chunked"));
        assert!(is_chunked_value(b"gzip, chunked"));
        assert!(!is_chunked_value(b"chunked, gzip"));
        assert!(!is_chunked_value(b""));
    }

    #[test]
    fn given_the_same_name_for_both_headers_when_validating_then_the_spec_is_refused() {
        let framing = StreamFraming::HeaderBlock {
            length_header: Some("Size".to_string()),
            transfer_header: Some("size".to_string()),
        };
        assert!(matches!(framing.validate("to_device"), Err(SpecError::Invalid(_))));
    }

    #[test]
    fn given_a_framing_without_the_transfer_header_when_reading_then_it_defaults_to_none() {
        let framing: StreamFraming = serde_json::from_str(r#"{"kind":"header_block"}"#).expect("read");
        assert_eq!(
            framing,
            StreamFraming::HeaderBlock {
                length_header: None,
                transfer_header: None
            }
        );
    }
}
