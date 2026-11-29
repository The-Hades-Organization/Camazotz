//! Formato de gravação do `relay` (versão 1).
//!
//! Todos os inteiros são big-endian. O arquivo é um cabeçalho seguido de registros, sem preenchimento:
//!
//! ```text
//! cabeçalho  magic "CMZRELAY" (8 bytes) | versão u8 (=1) | papel u8 (0 = servidor, 1 = cliente)
//! registro   sessão u64 | instante u64 | direção u8 | tamanho u32 | payload (tamanho bytes)
//! ```
//!
//! - `sessão`: identificador da conexão atendida pelo relay, começa em 1 e cresce por conexão aceita.
//! - `instante`: nanossegundos desde a época Unix, em UTC.
//! - `direção`: 0 = `ToDevice`, 1 = `FromDevice`.
//! - `payload`: um bloco de bytes como saiu de um `read`; não é uma mensagem do protocolo, e o limite
//!   por bloco é [`MAX_PAYLOAD`]. Os blocos de uma direção, concatenados na ordem, reproduzem o fluxo.

use std::fmt;
use std::io::{self, Read, Write};

use crate::{DeviceRole, Direction};

const MAGIC: [u8; 8] = *b"CMZRELAY";
const VERSION: u8 = 1;
const HEADER_LEN: usize = MAGIC.len() + 2;
const RECORD_HEAD_LEN: usize = 8 + 8 + 1 + 4;

const ROLE_SERVER: u8 = 0;
const ROLE_CLIENT: u8 = 1;
const DIRECTION_TO_DEVICE: u8 = 0;
const DIRECTION_FROM_DEVICE: u8 = 1;

/// Maior payload aceito num registro, na escrita e na leitura (limita a memória de um arquivo corrompido).
pub const MAX_PAYLOAD: usize = 64 * 1024;

/// Um bloco de bytes gravado pelo relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Conexão de origem, começando em 1.
    pub session: u64,
    /// Nanossegundos desde a época Unix (UTC).
    pub timestamp_ns: u64,
    /// Sentido do bloco em relação ao dispositivo.
    pub direction: Direction,
    /// Bytes exatamente como foram repassados.
    pub payload: Vec<u8>,
}

/// Falha ao ler ou escrever uma gravação.
#[derive(Debug)]
pub enum RecordingError {
    /// Erro de E/S do destino ou da origem.
    Io(io::Error),
    /// O arquivo não começa com o magic do formato.
    BadMagic,
    /// Versão do formato que esta build não conhece.
    UnsupportedVersion(u8),
    /// Byte de papel fora dos valores definidos.
    BadRole(u8),
    /// Byte de direção fora dos valores definidos.
    BadDirection(u8),
    /// O arquivo termina no meio do cabeçalho ou de um registro.
    Truncated,
    /// Payload maior que [`MAX_PAYLOAD`].
    PayloadTooLarge(usize),
}

impl fmt::Display for RecordingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "recording I/O error: {e}"),
            Self::BadMagic => write!(f, "not a relay recording (bad magic)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported recording version {v}"),
            Self::BadRole(b) => write!(f, "invalid device role byte {b}"),
            Self::BadDirection(b) => write!(f, "invalid direction byte {b}"),
            Self::Truncated => write!(f, "recording is truncated"),
            Self::PayloadTooLarge(n) => write!(f, "record payload of {n} bytes exceeds {MAX_PAYLOAD}"),
        }
    }
}

impl std::error::Error for RecordingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for RecordingError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Escreve o cabeçalho e os registros num destino qualquer.
pub struct RecordingWriter<W: Write> {
    out: W,
}

impl<W: Write> RecordingWriter<W> {
    /// Grava o cabeçalho com o papel do dispositivo.
    pub fn new(mut out: W, role: DeviceRole) -> Result<Self, RecordingError> {
        let role_byte = match role {
            DeviceRole::Server => ROLE_SERVER,
            DeviceRole::Client => ROLE_CLIENT,
        };
        out.write_all(&MAGIC)?;
        out.write_all(&[VERSION, role_byte])?;
        Ok(Self { out })
    }

    /// Acrescenta um registro e descarrega o destino.
    pub fn write_record(&mut self, record: &Record) -> Result<(), RecordingError> {
        let len = record.payload.len();
        if len > MAX_PAYLOAD {
            return Err(RecordingError::PayloadTooLarge(len));
        }
        let direction = match record.direction {
            Direction::ToDevice => DIRECTION_TO_DEVICE,
            Direction::FromDevice => DIRECTION_FROM_DEVICE,
        };
        // MAX_PAYLOAD cabe em u32, então a conversão não falha depois da checagem acima.
        let len_u32 = u32::try_from(len).map_err(|_| RecordingError::PayloadTooLarge(len))?;
        let mut head = [0u8; RECORD_HEAD_LEN];
        head[..8].copy_from_slice(&record.session.to_be_bytes());
        head[8..16].copy_from_slice(&record.timestamp_ns.to_be_bytes());
        head[16] = direction;
        head[17..].copy_from_slice(&len_u32.to_be_bytes());
        self.out.write_all(&head)?;
        self.out.write_all(&record.payload)?;
        self.out.flush()?;
        Ok(())
    }

    /// Devolve o destino.
    pub fn into_inner(self) -> W {
        self.out
    }
}

/// Lê uma gravação registro a registro, sem carregar o arquivo inteiro.
pub struct RecordingReader<R: Read> {
    input: R,
    role: DeviceRole,
}

impl<R: Read> RecordingReader<R> {
    /// Valida o cabeçalho.
    pub fn new(mut input: R) -> Result<Self, RecordingError> {
        let mut header = [0u8; HEADER_LEN];
        if !read_exact_or_eof(&mut input, &mut header)? {
            return Err(RecordingError::Truncated);
        }
        if header[..8] != MAGIC {
            return Err(RecordingError::BadMagic);
        }
        if header[8] != VERSION {
            return Err(RecordingError::UnsupportedVersion(header[8]));
        }
        let role = match header[9] {
            ROLE_SERVER => DeviceRole::Server,
            ROLE_CLIENT => DeviceRole::Client,
            other => return Err(RecordingError::BadRole(other)),
        };
        Ok(Self { input, role })
    }

    /// Papel do dispositivo na sessão gravada.
    pub fn role(&self) -> DeviceRole {
        self.role
    }

    /// Próximo registro; `None` no fim limpo do arquivo.
    pub fn next_record(&mut self) -> Result<Option<Record>, RecordingError> {
        let mut head = [0u8; RECORD_HEAD_LEN];
        if !read_exact_or_eof(&mut self.input, &mut head)? {
            return Ok(None);
        }
        let direction = match head[16] {
            DIRECTION_TO_DEVICE => Direction::ToDevice,
            DIRECTION_FROM_DEVICE => Direction::FromDevice,
            other => return Err(RecordingError::BadDirection(other)),
        };
        let len = u32::from_be_bytes([head[17], head[18], head[19], head[20]]) as usize;
        if len > MAX_PAYLOAD {
            return Err(RecordingError::PayloadTooLarge(len));
        }
        let mut payload = vec![0u8; len];
        self.input.read_exact(&mut payload).map_err(truncated_or_io)?;
        Ok(Some(Record {
            session: u64::from_be_bytes([head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7]]),
            timestamp_ns: u64::from_be_bytes([
                head[8], head[9], head[10], head[11], head[12], head[13], head[14], head[15],
            ]),
            direction,
            payload,
        }))
    }
}

impl<R: Read> Iterator for RecordingReader<R> {
    type Item = Result<Record, RecordingError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_record().transpose()
    }
}

fn truncated_or_io(e: io::Error) -> RecordingError {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        RecordingError::Truncated
    } else {
        RecordingError::Io(e)
    }
}

/// Preenche `buf`; `false` se o arquivo acabou antes do primeiro byte, erro se acabou no meio.
fn read_exact_or_eof<R: Read>(input: &mut R, buf: &mut [u8]) -> Result<bool, RecordingError> {
    let mut filled = 0;
    while filled < buf.len() {
        match input.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => return Err(RecordingError::Truncated),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(RecordingError::Io(e)),
        }
    }
    Ok(true)
}
