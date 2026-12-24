//! Leitura de capturas `pcap` e `pcapng` mapeadas em memória, com iteração preguiçosa: nenhum pacote é copiado e o
//! arquivo inteiro nunca é carregado, então capturas de vários GB cabem.

use std::fmt;
use std::fs::File;
use std::path::Path;

use memmap2::Mmap;

use crate::pcapng::NgPackets;

/// Instante em UTC, contado desde a época Unix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Timestamp {
    /// Segundos desde 1970-01-01T00:00:00Z.
    pub seconds: u64,
    /// Nanossegundos dentro do segundo (sempre menor que 1_000_000_000).
    pub nanos: u32,
}

pub(crate) const NANOS_PER_SECOND: u128 = 1_000_000_000;

impl Timestamp {
    /// Converte um contador de `ticks` numa resolução de `ticks_per_second` para um instante.
    pub(crate) fn from_ticks(ticks: u64, ticks_per_second: u128) -> Self {
        let total_nanos = u128::from(ticks) * NANOS_PER_SECOND / ticks_per_second;
        Self {
            // A divisão por 10^9 de um valor de 64 bits mais folga cabe em u64.
            seconds: u64::try_from(total_nanos / NANOS_PER_SECOND).unwrap_or(u64::MAX),
            nanos: (total_nanos % NANOS_PER_SECOND) as u32,
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:09}", self.seconds, self.nanos)
    }
}

/// Tipo de enlace de uma interface de captura (registro LINKTYPE do formato).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkType {
    /// LINKTYPE_ETHERNET (1).
    Ethernet,
    /// LINKTYPE_RAW (101): o quadro começa direto no cabeçalho IPv4 ou IPv6.
    RawIp,
    /// LINKTYPE_LINUX_SLL (113).
    LinuxSll,
    /// LINKTYPE_LINUX_SLL2 (276).
    LinuxSll2,
    /// Qualquer outro código: os pacotes são lidos, mas não decodificados.
    Other(u32),
}

impl LinkType {
    const ETHERNET: u32 = 1;
    const RAW_IP: u32 = 101;
    const LINUX_SLL: u32 = 113;
    const LINUX_SLL2: u32 = 276;

    /// Código LINKTYPE do formato, o inverso de `from_code`.
    pub(crate) fn code(self) -> u32 {
        match self {
            Self::Ethernet => Self::ETHERNET,
            Self::RawIp => Self::RAW_IP,
            Self::LinuxSll => Self::LINUX_SLL,
            Self::LinuxSll2 => Self::LINUX_SLL2,
            Self::Other(code) => code,
        }
    }

    pub(crate) fn from_code(code: u32) -> Self {
        match code {
            Self::ETHERNET => Self::Ethernet,
            Self::RAW_IP => Self::RawIp,
            Self::LINUX_SLL => Self::LinuxSll,
            Self::LINUX_SLL2 => Self::LinuxSll2,
            other => Self::Other(other),
        }
    }
}

/// Um quadro capturado, emprestado do arquivo mapeado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Instante da captura.
    pub timestamp: Timestamp,
    /// Enlace da interface onde o quadro foi capturado.
    pub link_type: LinkType,
    /// Bytes gravados no arquivo (podem ser menos que `original_len` quando houve limite de captura).
    pub data: &'a [u8],
    /// Tamanho do quadro no fio.
    pub original_len: u32,
}

/// Falhas ao abrir ou percorrer uma captura. Cada variante é um caso distinto para quem consome.
#[derive(Debug)]
pub enum CaptureError {
    /// Falha de E/S ao abrir ou mapear o arquivo.
    Io(std::io::Error),
    /// O arquivo está vazio ou menor que o cabeçalho mínimo.
    TooShort,
    /// Os primeiros bytes não são a assinatura de `pcap` nem de `pcapng`.
    UnknownFormat,
    /// Um registro declara mais bytes do que restam no arquivo.
    TruncatedRecord {
        /// Posição do registro no arquivo.
        offset: usize,
    },
    /// Um registro tem campos incoerentes (tamanho de bloco inválido, interface inexistente, versão desconhecida).
    InvalidRecord {
        /// Posição do registro no arquivo.
        offset: usize,
        /// O que está errado.
        reason: &'static str,
    },
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "cannot read the capture file: {err}"),
            Self::TooShort => f.write_str("capture file is empty or shorter than its header"),
            Self::UnknownFormat => f.write_str("not a pcap or pcapng file"),
            Self::TruncatedRecord { offset } => write!(f, "record at byte {offset} runs past the end of the file"),
            Self::InvalidRecord { offset, reason } => write!(f, "invalid record at byte {offset}: {reason}"),
        }
    }
}

impl std::error::Error for CaptureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::TooShort | Self::UnknownFormat | Self::TruncatedRecord { .. } | Self::InvalidRecord { .. } => None,
        }
    }
}

/// Ordem de bytes do arquivo, decidida pelo número mágico.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    pub(crate) fn u16(self, bytes: &[u8]) -> u16 {
        let raw = [bytes[0], bytes[1]];
        match self {
            Self::Little => u16::from_le_bytes(raw),
            Self::Big => u16::from_be_bytes(raw),
        }
    }

    pub(crate) fn u32(self, bytes: &[u8]) -> u32 {
        let raw = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match self {
            Self::Little => u32::from_le_bytes(raw),
            Self::Big => u32::from_be_bytes(raw),
        }
    }
}

/// Assinatura do `pcapng` (bloco Section Header), igual nas duas ordens de bytes.
pub(crate) const PCAPNG_MAGIC: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];

const PCAP_HEADER_LEN: usize = 24;
const PCAP_RECORD_HEADER_LEN: usize = 16;
const PCAP_MAGIC_MICROS: u32 = 0xA1B2_C3D4;
const PCAP_MAGIC_NANOS: u32 = 0xA1B2_3C4D;
const PCAP_VERSION_MAJOR: u16 = 2;
/// O campo `network` reserva os 4 bits altos para o comprimento do FCS; o código do enlace fica nos demais.
const PCAP_LINKTYPE_MASK: u32 = 0x0FFF_FFFF;

/// Uma captura aberta. Os pacotes são lidos sob demanda de `packets`.
pub struct Capture {
    map: Mmap,
}

impl Capture {
    /// Abre e mapeia o arquivo, conferindo a assinatura. Aceita `pcap` (micro e nanossegundos, qualquer ordem de bytes)
    /// e `pcapng`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        let file = File::open(path.as_ref()).map_err(CaptureError::Io)?;
        let length = file.metadata().map_err(CaptureError::Io)?.len();
        if length < 4 {
            return Err(CaptureError::TooShort);
        }
        // SAFETY: o mapeamento é somente leitura. Se outro processo truncar o arquivo durante a leitura o sistema
        // operacional pode entregar SIGBUS; esse é o risco aceito de qualquer leitor mapeado, e a captura é tratada
        // como imutável enquanto está aberta.
        #[allow(unsafe_code)]
        let map = unsafe { Mmap::map(&file) }.map_err(CaptureError::Io)?;
        let capture = Self { map };
        // Falha cedo se a assinatura ou o cabeçalho forem inválidos.
        capture.packets()?;
        Ok(capture)
    }

    /// Iterador preguiçoso sobre os pacotes, em ordem do arquivo.
    pub fn packets(&self) -> Result<Packets<'_>, CaptureError> {
        Packets::new(&self.map)
    }

    /// Tamanho da captura em bytes.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Verdadeiro se a captura não tem bytes (não ocorre para uma captura aberta com sucesso).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Iterador sobre os pacotes de um `pcap` ou `pcapng`. Após o primeiro erro, termina.
pub struct Packets<'a> {
    inner: Inner<'a>,
}

enum Inner<'a> {
    Classic(ClassicPackets<'a>),
    Ng(NgPackets<'a>),
}

impl<'a> Packets<'a> {
    /// Cria o iterador sobre bytes já em memória, detectando o formato pela assinatura.
    pub fn new(bytes: &'a [u8]) -> Result<Self, CaptureError> {
        if bytes.len() < 4 {
            return Err(CaptureError::TooShort);
        }
        let inner = if bytes[..4] == PCAPNG_MAGIC {
            Inner::Ng(NgPackets::new(bytes)?)
        } else {
            Inner::Classic(ClassicPackets::new(bytes)?)
        };
        Ok(Self { inner })
    }
}

impl<'a> Iterator for Packets<'a> {
    type Item = Result<Packet<'a>, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            Inner::Classic(packets) => packets.next(),
            Inner::Ng(packets) => packets.next(),
        }
    }
}

struct ClassicPackets<'a> {
    bytes: &'a [u8],
    offset: usize,
    order: ByteOrder,
    /// Ticks por segundo da fração de tempo: 10^6 ou 10^9.
    ticks_per_second: u128,
    link_type: LinkType,
    failed: bool,
}

impl<'a> ClassicPackets<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, CaptureError> {
        if bytes.len() < PCAP_HEADER_LEN {
            return Err(CaptureError::TooShort);
        }
        let little = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let (order, ticks_per_second) = match little {
            PCAP_MAGIC_MICROS => (ByteOrder::Little, 1_000_000),
            PCAP_MAGIC_NANOS => (ByteOrder::Little, NANOS_PER_SECOND),
            _ => match u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) {
                PCAP_MAGIC_MICROS => (ByteOrder::Big, 1_000_000),
                PCAP_MAGIC_NANOS => (ByteOrder::Big, NANOS_PER_SECOND),
                _ => return Err(CaptureError::UnknownFormat),
            },
        };
        if order.u16(&bytes[4..6]) != PCAP_VERSION_MAJOR {
            return Err(CaptureError::InvalidRecord {
                offset: 4,
                reason: "unsupported pcap major version",
            });
        }
        let network = order.u32(&bytes[20..24]) & PCAP_LINKTYPE_MASK;
        Ok(Self {
            bytes,
            offset: PCAP_HEADER_LEN,
            order,
            ticks_per_second,
            link_type: LinkType::from_code(network),
            failed: false,
        })
    }

    fn read_record(&mut self) -> Result<Option<Packet<'a>>, CaptureError> {
        let start = self.offset;
        if start == self.bytes.len() {
            return Ok(None);
        }
        let header_end = start + PCAP_RECORD_HEADER_LEN;
        if header_end > self.bytes.len() {
            return Err(CaptureError::TruncatedRecord { offset: start });
        }
        let header = &self.bytes[start..header_end];
        let seconds = u64::from(self.order.u32(&header[0..4]));
        let fraction = u64::from(self.order.u32(&header[4..8]));
        let captured = self.order.u32(&header[8..12]) as usize;
        let original_len = self.order.u32(&header[12..16]);
        let data_end = header_end
            .checked_add(captured)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(CaptureError::TruncatedRecord { offset: start })?;
        if fraction >= self.ticks_per_second as u64 {
            return Err(CaptureError::InvalidRecord {
                offset: start,
                reason: "timestamp fraction out of range",
            });
        }
        let timestamp = Timestamp::from_ticks(seconds * self.ticks_per_second as u64 + fraction, self.ticks_per_second);
        self.offset = data_end;
        Ok(Some(Packet {
            timestamp,
            link_type: self.link_type,
            data: &self.bytes[header_end..data_end],
            original_len,
        }))
    }
}

impl<'a> Iterator for ClassicPackets<'a> {
    type Item = Result<Packet<'a>, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.read_record() {
            Ok(Some(packet)) => Some(Ok(packet)),
            Ok(None) => None,
            Err(err) => {
                self.failed = true;
                Some(Err(err))
            }
        }
    }
}
