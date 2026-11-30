//! Conexão com um alvo e leitura de uma resposta por vez. O enquadramento da resposta é dado por quem chama (vem da
//! inferência de mensagens); todo I/O tem timeout explícito e o tamanho de uma mensagem tem teto.

use std::net::SocketAddr;
use std::time::Duration;

use camazotz_spec::{Endianness, Transport};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::diff_rules::field_value;

/// Janela do cabeçalho em que o separador do campo de tamanho tem de aparecer.
const MAX_SEPARATOR_SCAN: usize = 64;
/// Janela em que o token de dígitos (`DigitToken`) tem de aparecer; o cabeçalho antes dele tem largura variável.
const MAX_TOKEN_SCAN: usize = 512;

/// Como uma resposta termina no fluxo de bytes do alvo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResponseFraming {
    /// Uma resposta por datagrama (UDP).
    Datagram,
    /// Toda resposta tem o mesmo tamanho.
    FixedSize { size: usize },
    /// Um campo da resposta guarda o tamanho; o total é o valor do campo mais `adjust` (cabeçalho incluído ou não).
    LengthPrefix {
        offset: usize,
        width: usize,
        endianness: Endianness,
        adjust: isize,
    },
    /// A resposta termina no delimitador, que faz parte dela.
    Delimiter { bytes: Vec<u8> },
    /// O tamanho do corpo está em dígitos ASCII decimais de largura fixa; o total é o fim do campo, mais o valor, mais
    /// `trailer` bytes constantes depois do corpo.
    AsciiLength {
        anchor: AsciiAnchor,
        digits: usize,
        trailer: usize,
    },
}

/// Onde começa o campo de tamanho em dígitos ASCII, contado desde o início da resposta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AsciiAnchor {
    /// Posição fixa.
    Fixed { offset: usize },
    /// Logo depois da `count`-ésima ocorrência de `byte` (a primeira é `count == 1`).
    AfterSeparator { byte: u8, count: usize },
    /// No primeiro token de exatamente `digits` dígitos logo depois de `byte`, seja qual for o número de separadores
    /// antes dele.
    DigitToken { byte: u8 },
}

/// Início do campo de tamanho; `Ok(None)` enquanto faltam bytes, `Err` quando o separador não aparece onde deveria.
fn ascii_field_start(buffer: &[u8], anchor: AsciiAnchor, digits: usize, max_scan: usize) -> Result<Option<usize>, ()> {
    match anchor {
        AsciiAnchor::Fixed { offset } => Ok(Some(offset)),
        AsciiAnchor::AfterSeparator { byte, count } => {
            let mut seen = 0;
            for (position, value) in buffer.iter().enumerate() {
                if *value == byte {
                    seen += 1;
                    if seen == count {
                        return Ok(Some(position + 1));
                    }
                }
            }
            // Sem o separador dentro da janela de busca o cabeçalho não é o esperado; antes disso, falta dado.
            if buffer.len() >= max_scan { Err(()) } else { Ok(None) }
        }
        AsciiAnchor::DigitToken { byte } => {
            for position in 1..buffer.len() {
                if buffer[position - 1] != byte || !buffer[position].is_ascii_digit() {
                    continue;
                }
                // O token alcança o fim do buffer: ainda faltam bytes para decidir.
                let Some(token) = buffer.get(position..=position + digits) else {
                    return Ok(None);
                };
                let (field, after) = token.split_at(digits);
                if field.iter().all(u8::is_ascii_digit) && !after[0].is_ascii_digit() {
                    return Ok(Some(position));
                }
            }
            if buffer.len() >= max_scan { Err(()) } else { Ok(None) }
        }
    }
}

/// Tamanho total pelo campo decimal ASCII.
fn ascii_total(
    buffer: &[u8],
    anchor: AsciiAnchor,
    digits: usize,
    trailer: usize,
    max_scan: usize,
) -> Result<Option<usize>, ()> {
    let Some(start) = ascii_field_start(buffer, anchor, digits, max_scan)? else {
        return Ok(None);
    };
    let end = start.checked_add(digits).ok_or(())?;
    let Some(field) = buffer.get(start..end) else {
        return Ok(None);
    };
    let mut value = 0usize;
    for byte in field {
        if !byte.is_ascii_digit() {
            return Err(());
        }
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(usize::from(byte - b'0')))
            .ok_or(())?;
    }
    end.checked_add(value)
        .and_then(|v| v.checked_add(trailer))
        .map(Some)
        .ok_or(())
}

/// Alvo de um teste: endereço declarado explicitamente (nada aqui descobre ou varre alvos).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub address: SocketAddr,
    pub transport: Transport,
}

/// Parâmetros de I/O, todos explícitos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkOptions {
    pub framing: ResponseFraming,
    /// Tempo máximo para conectar.
    pub connect_timeout: Duration,
    /// Tempo máximo esperando a resposta de um pedido; passado ele, o alvo conta como em silêncio.
    pub response_timeout: Duration,
    /// Teto do tamanho de uma resposta; acima dele a conexão é tratada como quebrada.
    pub max_message_len: usize,
}

impl LinkOptions {
    pub fn new(framing: ResponseFraming) -> Self {
        Self {
            framing,
            connect_timeout: Duration::from_secs(5),
            response_timeout: Duration::from_secs(2),
            max_message_len: 64 * 1024,
        }
    }
}

/// O que um pedido recebeu de volta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Message(Vec<u8>),
    /// Nada chegou dentro do timeout; a conexão segue aberta.
    Silent,
    /// A conexão fechou ou quebrou (enquadramento inválido, teto de tamanho, erro de I/O): não há mais respostas.
    Closed,
}

#[derive(Debug)]
pub enum LinkError {
    Connect(std::io::Error),
    ConnectTimeout,
    /// Enquadramento incompatível com o transporte (por exemplo datagrama em TCP).
    FramingMismatch,
    /// Falha ao aceitar a conexão do dispositivo que disca para o servidor.
    Accept(std::io::Error),
    /// Nenhum dispositivo discou dentro do tempo.
    AcceptTimeout,
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(error) => write!(f, "could not connect to the target: {error}"),
            Self::ConnectTimeout => write!(f, "timed out connecting to the target"),
            Self::FramingMismatch => write!(f, "response framing does not fit the transport"),
            Self::Accept(error) => write!(f, "could not accept the device connection: {error}"),
            Self::AcceptTimeout => write!(f, "timed out waiting for the device to dial in"),
        }
    }
}

impl std::error::Error for LinkError {}

enum Wire {
    Tcp { stream: TcpStream, pending: Vec<u8> },
    Udp(UdpSocket),
}

/// Sessão com um alvo: dona da conexão, que fecha quando o valor sai de escopo.
pub struct Link {
    wire: Wire,
    options: LinkOptions,
    closed: bool,
}

impl Link {
    pub async fn connect(target: Target, options: LinkOptions) -> Result<Self, LinkError> {
        let datagram = options.framing == ResponseFraming::Datagram;
        let wire = match target.transport {
            Transport::Tcp => {
                if datagram {
                    return Err(LinkError::FramingMismatch);
                }
                let stream = timeout(options.connect_timeout, TcpStream::connect(target.address))
                    .await
                    .map_err(|_| LinkError::ConnectTimeout)?
                    .map_err(LinkError::Connect)?;
                Wire::Tcp {
                    stream,
                    pending: Vec::new(),
                }
            }
            Transport::Udp => {
                if !datagram {
                    return Err(LinkError::FramingMismatch);
                }
                let local: SocketAddr = if target.address.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                }
                .parse()
                .map_err(|_| LinkError::FramingMismatch)?;
                let socket = UdpSocket::bind(local).await.map_err(LinkError::Connect)?;
                socket.connect(target.address).await.map_err(LinkError::Connect)?;
                Wire::Udp(socket)
            }
        };
        Ok(Self {
            wire,
            options,
            closed: false,
        })
    }

    /// Sessão sobre uma conexão que o dispositivo abriu até nós (modo de escuta); só TCP tem conexão para aceitar.
    pub(crate) fn from_accepted(stream: TcpStream, options: LinkOptions) -> Result<Self, LinkError> {
        if options.framing == ResponseFraming::Datagram {
            return Err(LinkError::FramingMismatch);
        }
        Ok(Self {
            wire: Wire::Tcp {
                stream,
                pending: Vec::new(),
            },
            options,
            closed: false,
        })
    }

    /// Sessão sobre um socket UDP já conectado ao dispositivo que mandou o primeiro datagrama (modo de escuta).
    pub(crate) fn from_connected_udp(socket: UdpSocket, options: LinkOptions) -> Self {
        Self {
            wire: Wire::Udp(socket),
            options,
            closed: false,
        }
    }

    /// Envia um pedido e espera uma resposta.
    pub async fn exchange(&mut self, request: &[u8]) -> Reply {
        if self.closed {
            return Reply::Closed;
        }
        let reply = self.exchange_inner(request).await;
        if reply == Reply::Closed {
            self.closed = true;
        }
        reply
    }

    async fn exchange_inner(&mut self, request: &[u8]) -> Reply {
        let options = &self.options;
        match &mut self.wire {
            Wire::Udp(socket) => {
                if socket.send(request).await.is_err() {
                    return Reply::Closed;
                }
                let mut buffer = vec![0u8; options.max_message_len];
                match timeout(options.response_timeout, socket.recv(&mut buffer)).await {
                    Err(_) => Reply::Silent,
                    Ok(Err(_)) => Reply::Closed,
                    Ok(Ok(length)) => {
                        buffer.truncate(length);
                        Reply::Message(buffer)
                    }
                }
            }
            Wire::Tcp { stream, pending } => {
                if stream.write_all(request).await.is_err() {
                    return Reply::Closed;
                }
                read_framed(stream, pending, options).await
            }
        }
    }
}

/// Tamanho total da mensagem que começa em `buffer`, se já dá para saber; `Err` quando o enquadramento é inválido.
fn framed_length(buffer: &[u8], framing: &ResponseFraming) -> Result<Option<usize>, ()> {
    match framing {
        ResponseFraming::Datagram => Err(()),
        ResponseFraming::FixedSize { size } => Ok(Some(*size)),
        ResponseFraming::LengthPrefix {
            offset,
            width,
            endianness,
            adjust,
        } => {
            let Some(value) = field_value(buffer, *offset, *width, *endianness) else {
                return Ok(None);
            };
            let value = isize::try_from(value).map_err(|_| ())?;
            let total = value.checked_add(*adjust).ok_or(())?;
            usize::try_from(total).map(Some).map_err(|_| ())
        }
        ResponseFraming::AsciiLength {
            anchor,
            digits,
            trailer,
        } => {
            let scan = match anchor {
                AsciiAnchor::DigitToken { .. } => MAX_TOKEN_SCAN,
                AsciiAnchor::Fixed { .. } | AsciiAnchor::AfterSeparator { .. } => MAX_SEPARATOR_SCAN,
            };
            ascii_total(buffer, *anchor, *digits, *trailer, scan)
        }
        ResponseFraming::Delimiter { bytes } => {
            if bytes.is_empty() {
                return Err(());
            }
            Ok(buffer
                .windows(bytes.len())
                .position(|window| window == bytes.as_slice())
                .map(|position| position + bytes.len()))
        }
    }
}

async fn read_framed(stream: &mut TcpStream, pending: &mut Vec<u8>, options: &LinkOptions) -> Reply {
    let deadline = tokio::time::Instant::now() + options.response_timeout;
    loop {
        match framed_length(pending, &options.framing) {
            Err(()) => return Reply::Closed,
            Ok(Some(total)) if total == 0 || total > options.max_message_len => return Reply::Closed,
            Ok(Some(total)) if pending.len() >= total => {
                let rest = pending.split_off(total);
                return Reply::Message(std::mem::replace(pending, rest));
            }
            Ok(_) => {}
        }
        if pending.len() > options.max_message_len {
            return Reply::Closed;
        }
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Err(_) => return Reply::Silent,
            Ok(Err(_)) | Ok(Ok(0)) => return Reply::Closed,
            Ok(Ok(count)) => pending.extend_from_slice(&chunk[..count]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `\x01 id \0 length(3) \0 body \x04`: o campo de tamanho vem depois do 2º NUL e o terminador não é contado.
    fn framing() -> ResponseFraming {
        ResponseFraming::AsciiLength {
            anchor: AsciiAnchor::AfterSeparator { byte: 0, count: 2 },
            digits: 3,
            trailer: 2,
        }
    }

    #[test]
    fn ascii_length_gives_the_total_once_the_field_is_complete() {
        let message = b"\x01ab\x00cd\x00005\x00hello\x04";
        assert_eq!(framed_length(message, &framing()), Ok(Some(message.len())));
    }

    #[test]
    fn digit_token_anchor_finds_the_length_after_a_header_of_any_width() {
        let framing = ResponseFraming::AsciiLength {
            anchor: AsciiAnchor::DigitToken { byte: 0 },
            digits: 3,
            trailer: 1,
        };
        let short = b"\x01ab\x00/p\x00005hello\x04";
        let long = b"\x01abcdef\x000\x00::ffff:10.0.0.1:5000\x00/long/path\x00005hello\x04";
        assert_eq!(framed_length(short, &framing), Ok(Some(short.len())));
        assert_eq!(framed_length(long, &framing), Ok(Some(long.len())));
        assert_eq!(framed_length(b"\x01ab\x00/p\x0000", &framing), Ok(None));
    }

    #[test]
    fn ascii_length_waits_for_the_missing_bytes_of_the_header() {
        assert_eq!(framed_length(b"\x01ab\x00cd\x0000", &framing()), Ok(None));
        assert_eq!(framed_length(b"\x01ab", &framing()), Ok(None));
    }

    #[test]
    fn ascii_length_rejects_a_field_that_is_not_decimal() {
        assert_eq!(framed_length(b"\x01ab\x00cd\x00x05\x00", &framing()), Err(()));
    }

    #[test]
    fn ascii_length_with_a_fixed_anchor_reads_the_digits_at_the_offset() {
        let framing = ResponseFraming::AsciiLength {
            anchor: AsciiAnchor::Fixed { offset: 1 },
            digits: 2,
            trailer: 0,
        };
        assert_eq!(framed_length(b"#03abc", &framing), Ok(Some(6)));
    }

    #[test]
    fn ascii_length_gives_up_when_the_separator_never_comes() {
        let buffer = vec![b'a'; MAX_SEPARATOR_SCAN];
        assert_eq!(framed_length(&buffer, &framing()), Err(()));
    }
}
