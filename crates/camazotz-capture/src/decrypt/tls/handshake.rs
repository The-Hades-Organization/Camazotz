//! Leitura das mensagens de handshake TLS em claro: o que o decifrador precisa de `ClientHello` e `ServerHello`.

use super::super::keylog::CLIENT_RANDOM_LEN;
use super::crypto::sha256;

pub const SERVER_HELLO: u8 = 2;

const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_ENCRYPT_THEN_MAC: u16 = 0x0016;
const EXT_EARLY_DATA: u16 = 0x002a;

pub struct ClientHello {
    pub random: [u8; CLIENT_RANDOM_LEN],
    /// A extensão `early_data` está presente: o cliente pode mandar dados 0-RTT.
    pub early_data: bool,
}

pub struct ServerHello {
    pub random: [u8; CLIENT_RANDOM_LEN],
    /// Versão negociada: 0x0304 quando `supported_versions` a escolhe, senão a `legacy_version`.
    pub version: u16,
    pub suite: u16,
    pub compression: u8,
    pub encrypt_then_mac: bool,
    /// `random` fixo de `HelloRetryRequest` (RFC 8446 seção 4.1.3): o `ServerHello` de verdade vem depois.
    pub retry_request: bool,
}

/// Cursor sobre bytes com leitura que falha em vez de entrar em pânico.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u8()?);
        self.take(len)
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }
}

/// Separa as mensagens inteiras de um buffer de handshake; devolve também o resto, uma mensagem ainda incompleta.
pub fn split_messages(data: &[u8]) -> (Vec<(u8, &[u8])>, &[u8]) {
    let mut messages = Vec::new();
    let mut rest = data;
    while let Some(header) = rest.first_chunk::<4>() {
        let len = usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
        let Some(body) = rest.get(4..4 + len) else { break };
        messages.push((header[0], body));
        rest = &rest[4 + len..];
    }
    (messages, rest)
}

pub fn parse_client_hello(body: &[u8]) -> Option<ClientHello> {
    let mut reader = Reader(body);
    reader.take(2)?;
    let random = reader.take(CLIENT_RANDOM_LEN)?.try_into().ok()?;
    reader.vec8()?;
    reader.vec16()?;
    reader.vec8()?;
    let mut early_data = false;
    if let Some(extensions) = reader.vec16() {
        let mut extensions = Reader(extensions);
        while let (Some(kind), Some(_)) = (extensions.u16(), extensions.vec16()) {
            early_data |= kind == EXT_EARLY_DATA;
        }
    }
    Some(ClientHello { random, early_data })
}

pub fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let mut reader = Reader(body);
    let mut version = reader.u16()?;
    let random: [u8; CLIENT_RANDOM_LEN] = reader.take(CLIENT_RANDOM_LEN)?.try_into().ok()?;
    reader.vec8()?;
    let suite = reader.u16()?;
    let compression = reader.u8()?;
    let mut encrypt_then_mac = false;
    if let Some(extensions) = reader.vec16() {
        let mut extensions = Reader(extensions);
        while let (Some(kind), Some(data)) = (extensions.u16(), extensions.vec16()) {
            match kind {
                EXT_SUPPORTED_VERSIONS => {
                    if let Some(selected) = Reader(data).u16() {
                        version = selected;
                    }
                }
                EXT_ENCRYPT_THEN_MAC => encrypt_then_mac = true,
                _ => {}
            }
        }
    }
    let retry_request = random == sha256(b"HelloRetryRequest");
    Some(ServerHello {
        random,
        version,
        suite,
        compression,
        encrypt_then_mac,
        retry_request,
    })
}
