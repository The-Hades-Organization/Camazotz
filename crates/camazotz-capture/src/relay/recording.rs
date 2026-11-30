//! Formato de gravação do `relay` (versão 3; as versões 1 e 2 continuam sendo lidas, sempre como TCP).
//!
//! Todos os inteiros são big-endian. O arquivo é um cabeçalho seguido de registros, sem preenchimento:
//!
//! ```text
//! cabeçalho  magic "CMZRELAY" (8 bytes) | versão u8 (=3) | papel u8 (0 = servidor, 1 = cliente)
//!            | transporte u8 (0 = tcp, 1 = udp; só na versão 3)
//! registro   sessão u64 | instante u64 | direção u8 | tamanho u32 | payload (tamanho bytes)
//! ```
//!
//! - `sessão`: identificador da conexão atendida pelo relay, começa em 1 e cresce por conexão aceita.
//! - `instante`: nanossegundos desde a época Unix, em UTC.
//! - `direção`: 0 = `ToDevice`, 1 = `FromDevice`, 2 = marca de ação (só na versão 2).
//! - `payload`: um bloco de bytes como saiu de um `read`; não é uma mensagem do protocolo, e o limite
//!   por bloco é [`MAX_PAYLOAD`]. Os blocos de uma direção, concatenados na ordem, reproduzem o fluxo.
//!   Numa gravação UDP cada registro é um datagrama inteiro e `sessão` é a sessão que o relay deu ao par
//!   (número novo depois que o par expira por inatividade).
//!
//! # Marcas de ação (versão 2)
//!
//! Um registro com direção 2 não é tráfego: é um rótulo que o operador pôs durante a gravação
//! (`camazotz mark`). A sessão vale 0 e o payload é o nome da ação em UTF-8 (até [`MAX_ACTION`] bytes). Payload vazio
//! encerra a ação aberta; um nome novo também a encerra e abre a seguinte. Os blocos de tráfego que vêm depois de uma
//! marca, até a próxima, pertencem à ação dela. A versão 2 só acrescenta esse valor de direção ao formato 1: toda
//! gravação da versão 1 é lida igual, sem marcas.

use std::fmt;
use std::io::{self, Read, Write};

use crate::{DeviceRole, Direction};

const MAGIC: [u8; 8] = *b"CMZRELAY";
const VERSION: u8 = 3;
const OLDEST_READABLE_VERSION: u8 = 1;
/// Cabeçalho comum às versões 1 e 2; a versão 3 acrescenta o byte de transporte.
const HEADER_LEN: usize = MAGIC.len() + 2;
/// Primeira versão com o byte de transporte no cabeçalho.
const FIRST_VERSION_WITH_TRANSPORT: u8 = 3;
const TRANSPORT_TCP: u8 = 0;
const TRANSPORT_UDP: u8 = 1;
const RECORD_HEAD_LEN: usize = 8 + 8 + 1 + 4;

const ROLE_SERVER: u8 = 0;
const ROLE_CLIENT: u8 = 1;
const DIRECTION_TO_DEVICE: u8 = 0;
const DIRECTION_FROM_DEVICE: u8 = 1;
const DIRECTION_MARK: u8 = 2;
/// Sessão dos registros de marca: não pertencem a nenhuma conexão.
const MARK_SESSION: u64 = 0;

/// Maior payload aceito num registro, na escrita e na leitura (limita a memória de um arquivo corrompido).
pub const MAX_PAYLOAD: usize = 64 * 1024;

/// Maior nome de ação aceito numa marca, em bytes.
pub const MAX_ACTION: usize = 256;

/// Transporte do canal gravado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordingTransport {
    /// Fluxo de bytes: os blocos de uma direção, concatenados, reproduzem o fluxo.
    Tcp,
    /// Cada registro de dados é um datagrama.
    Udp,
}

/// Rótulo posto pelo operador durante a gravação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    /// Nanossegundos desde a época Unix (UTC) em que o relay recebeu a marca.
    pub timestamp_ns: u64,
    /// Ação que começa; `None` encerra a ação aberta sem abrir outra.
    pub action: Option<String>,
}

/// O que um registro da gravação contém.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// Bloco de tráfego.
    Data(Record),
    /// Marca de ação (só em gravações da versão 2).
    Mark(Mark),
}

/// Valida o nome de uma ação: não vazio, sem controle, até [`MAX_ACTION`] bytes.
pub fn check_action(action: &str) -> Result<(), RecordingError> {
    if action.is_empty() || action.len() > MAX_ACTION || action.chars().any(char::is_control) {
        return Err(RecordingError::InvalidAction);
    }
    Ok(())
}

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
    /// Byte de transporte fora dos valores definidos.
    BadTransport(u8),
    /// Byte de direção fora dos valores definidos.
    BadDirection(u8),
    /// O arquivo termina no meio do cabeçalho ou de um registro.
    Truncated,
    /// Payload maior que [`MAX_PAYLOAD`].
    PayloadTooLarge(usize),
    /// Nome de ação vazio, longo demais, com caractere de controle ou que não é UTF-8.
    InvalidAction,
}

impl fmt::Display for RecordingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "recording I/O error: {e}"),
            Self::BadMagic => write!(f, "not a relay recording (bad magic)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported recording version {v}"),
            Self::BadRole(b) => write!(f, "invalid device role byte {b}"),
            Self::BadTransport(b) => write!(f, "invalid transport byte {b}"),
            Self::BadDirection(b) => write!(f, "invalid direction byte {b}"),
            Self::Truncated => write!(f, "recording is truncated"),
            Self::PayloadTooLarge(n) => write!(f, "record payload of {n} bytes exceeds {MAX_PAYLOAD}"),
            Self::InvalidAction => write!(
                f,
                "invalid action name (must be 1 to {MAX_ACTION} bytes of UTF-8 without control characters)"
            ),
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
    /// Grava o cabeçalho com o papel do dispositivo, para um canal TCP.
    pub fn new(out: W, role: DeviceRole) -> Result<Self, RecordingError> {
        Self::with_transport(out, role, RecordingTransport::Tcp)
    }

    /// Grava o cabeçalho com o papel do dispositivo e o transporte do canal.
    pub fn with_transport(mut out: W, role: DeviceRole, transport: RecordingTransport) -> Result<Self, RecordingError> {
        let role_byte = match role {
            DeviceRole::Server => ROLE_SERVER,
            DeviceRole::Client => ROLE_CLIENT,
        };
        out.write_all(&MAGIC)?;
        let transport_byte = match transport {
            RecordingTransport::Tcp => TRANSPORT_TCP,
            RecordingTransport::Udp => TRANSPORT_UDP,
        };
        out.write_all(&[VERSION, role_byte, transport_byte])?;
        Ok(Self { out })
    }

    /// Acrescenta um registro e descarrega o destino.
    pub fn write_record(&mut self, record: &Record) -> Result<(), RecordingError> {
        let direction = match record.direction {
            Direction::ToDevice => DIRECTION_TO_DEVICE,
            Direction::FromDevice => DIRECTION_FROM_DEVICE,
        };
        self.write_raw(record.session, record.timestamp_ns, direction, &record.payload)
    }

    /// Acrescenta uma marca de ação e descarrega o destino.
    pub fn write_mark(&mut self, mark: &Mark) -> Result<(), RecordingError> {
        let name = match &mark.action {
            Some(action) => {
                check_action(action)?;
                action.as_bytes()
            }
            None => &[],
        };
        self.write_raw(MARK_SESSION, mark.timestamp_ns, DIRECTION_MARK, name)
    }

    /// Acrescenta um registro de qualquer tipo.
    pub fn write_entry(&mut self, entry: &Entry) -> Result<(), RecordingError> {
        match entry {
            Entry::Data(record) => self.write_record(record),
            Entry::Mark(mark) => self.write_mark(mark),
        }
    }

    fn write_raw(
        &mut self,
        session: u64,
        timestamp_ns: u64,
        direction: u8,
        payload: &[u8],
    ) -> Result<(), RecordingError> {
        let len = payload.len();
        if len > MAX_PAYLOAD {
            return Err(RecordingError::PayloadTooLarge(len));
        }
        // MAX_PAYLOAD cabe em u32, então a conversão não falha depois da checagem acima.
        let len_u32 = u32::try_from(len).map_err(|_| RecordingError::PayloadTooLarge(len))?;
        let mut head = [0u8; RECORD_HEAD_LEN];
        head[..8].copy_from_slice(&session.to_be_bytes());
        head[8..16].copy_from_slice(&timestamp_ns.to_be_bytes());
        head[16] = direction;
        head[17..].copy_from_slice(&len_u32.to_be_bytes());
        self.out.write_all(&head)?;
        self.out.write_all(payload)?;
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
    transport: RecordingTransport,
    version: u8,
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
        if !(OLDEST_READABLE_VERSION..=VERSION).contains(&header[8]) {
            return Err(RecordingError::UnsupportedVersion(header[8]));
        }
        let role = match header[9] {
            ROLE_SERVER => DeviceRole::Server,
            ROLE_CLIENT => DeviceRole::Client,
            other => return Err(RecordingError::BadRole(other)),
        };
        // Versões 1 e 2 não têm o byte de transporte: eram sempre TCP.
        let transport = if header[8] >= FIRST_VERSION_WITH_TRANSPORT {
            let mut byte = [0u8; 1];
            if !read_exact_or_eof(&mut input, &mut byte)? {
                return Err(RecordingError::Truncated);
            }
            match byte[0] {
                TRANSPORT_TCP => RecordingTransport::Tcp,
                TRANSPORT_UDP => RecordingTransport::Udp,
                other => return Err(RecordingError::BadTransport(other)),
            }
        } else {
            RecordingTransport::Tcp
        };
        Ok(Self {
            input,
            role,
            transport,
            version: header[8],
        })
    }

    /// Versão do formato do arquivo (1, 2 ou 3).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Transporte do canal gravado (as versões 1 e 2 são TCP).
    pub fn transport(&self) -> RecordingTransport {
        self.transport
    }

    /// Papel do dispositivo na sessão gravada.
    pub fn role(&self) -> DeviceRole {
        self.role
    }

    /// Próximo registro de tráfego; `None` no fim limpo do arquivo. As marcas de ação são puladas: quem precisa delas
    /// usa [`next_entry`](Self::next_entry).
    pub fn next_record(&mut self) -> Result<Option<Record>, RecordingError> {
        loop {
            match self.next_entry()? {
                Some(Entry::Data(record)) => return Ok(Some(record)),
                Some(Entry::Mark(_)) => {}
                None => return Ok(None),
            }
        }
    }

    /// Próximo registro, de tráfego ou marca; `None` no fim limpo do arquivo.
    pub fn next_entry(&mut self) -> Result<Option<Entry>, RecordingError> {
        let mut head = [0u8; RECORD_HEAD_LEN];
        if !read_exact_or_eof(&mut self.input, &mut head)? {
            return Ok(None);
        }
        let direction = match head[16] {
            DIRECTION_TO_DEVICE => Some(Direction::ToDevice),
            DIRECTION_FROM_DEVICE => Some(Direction::FromDevice),
            DIRECTION_MARK if self.version >= 2 => None,
            other => return Err(RecordingError::BadDirection(other)),
        };
        let len = u32::from_be_bytes([head[17], head[18], head[19], head[20]]) as usize;
        if len > MAX_PAYLOAD {
            return Err(RecordingError::PayloadTooLarge(len));
        }
        let mut payload = vec![0u8; len];
        self.input.read_exact(&mut payload).map_err(truncated_or_io)?;
        let timestamp_ns = u64::from_be_bytes([
            head[8], head[9], head[10], head[11], head[12], head[13], head[14], head[15],
        ]);
        let Some(direction) = direction else {
            let action = if payload.is_empty() {
                None
            } else {
                let name = String::from_utf8(payload).map_err(|_| RecordingError::InvalidAction)?;
                check_action(&name)?;
                Some(name)
            };
            return Ok(Some(Entry::Mark(Mark { timestamp_ns, action })));
        };
        Ok(Some(Entry::Data(Record {
            session: u64::from_be_bytes([head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7]]),
            timestamp_ns,
            direction,
            payload,
        })))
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
