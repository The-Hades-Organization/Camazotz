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
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(error) => write!(f, "could not connect to the target: {error}"),
            Self::ConnectTimeout => write!(f, "timed out connecting to the target"),
            Self::FramingMismatch => write!(f, "response framing does not fit the transport"),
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
