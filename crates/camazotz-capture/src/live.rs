//! Captura ao vivo de uma interface de rede, sem eBPF, gravando em `pcapng`.
//!
//! A leitura de pacotes usa a libpcap (crate `pcap`) e só existe com a feature `live`, desligada por padrão para o
//! build comum não exigir a libpcap. O escritor [`PcapngWriter`] não depende dela e é o que garante que o arquivo
//! gravado volta pelo mesmo [`Capture`](crate::Capture) que lê qualquer `pcapng`.

use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::pcap::LinkType;

/// Verdadeiro quando esta build lê interfaces ao vivo (feature `live`).
pub const LIVE_ENABLED: bool = cfg!(feature = "live");

/// Tamanho máximo capturado por pacote quando o usuário não pede outro.
pub const DEFAULT_SNAPLEN: u32 = 65_535;
/// Maior `snaplen` aceito (o do próprio formato `pcap`).
pub const MAX_SNAPLEN: u32 = 262_144;
/// Maior filtro BPF aceito, em bytes: o texto vai a um compilador, então tem teto antes dele.
pub const MAX_FILTER_LEN: usize = 4096;

const BLOCK_SECTION_HEADER: u32 = 0x0A0D_0D0A;
const BLOCK_INTERFACE: u32 = 1;
const BLOCK_ENHANCED_PACKET: u32 = 6;
const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
const OPTION_IF_TSRESOL: u16 = 9;
/// `if_tsresol` = 9: os instantes dos pacotes são em nanossegundos.
const TSRESOL_NANOSECONDS: u8 = 9;

/// Escreve um `pcapng` (uma seção, uma interface, pacotes em blocos enhanced), em little-endian.
pub struct PcapngWriter<W: Write> {
    out: W,
}

impl<W: Write> PcapngWriter<W> {
    /// Grava o Section Header e o Interface Description (instantes em nanossegundos).
    pub fn new(mut out: W, link_type: LinkType, snaplen: u32) -> io::Result<Self> {
        let mut header = Vec::with_capacity(28);
        header.extend_from_slice(&BLOCK_SECTION_HEADER.to_le_bytes());
        header.extend_from_slice(&28u32.to_le_bytes());
        header.extend_from_slice(&BYTE_ORDER_MAGIC.to_le_bytes());
        header.extend_from_slice(&1u16.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        // Tamanho da seção desconhecido (-1), como as ferramentas de captura ao vivo fazem.
        header.extend_from_slice(&(-1i64).to_le_bytes());
        header.extend_from_slice(&28u32.to_le_bytes());
        out.write_all(&header)?;

        let link = u16::try_from(link_type.code())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "link type does not fit in pcapng"))?;
        let mut interface = Vec::with_capacity(32);
        interface.extend_from_slice(&BLOCK_INTERFACE.to_le_bytes());
        interface.extend_from_slice(&32u32.to_le_bytes());
        interface.extend_from_slice(&link.to_le_bytes());
        interface.extend_from_slice(&0u16.to_le_bytes());
        interface.extend_from_slice(&snaplen.to_le_bytes());
        interface.extend_from_slice(&OPTION_IF_TSRESOL.to_le_bytes());
        interface.extend_from_slice(&1u16.to_le_bytes());
        interface.extend_from_slice(&[TSRESOL_NANOSECONDS, 0, 0, 0]);
        interface.extend_from_slice(&[0, 0, 0, 0]);
        interface.extend_from_slice(&32u32.to_le_bytes());
        out.write_all(&interface)?;
        Ok(Self { out })
    }

    /// Acrescenta um pacote. `timestamp_ns`: nanossegundos desde a época Unix (UTC).
    pub fn write_packet(&mut self, timestamp_ns: u64, data: &[u8], original_len: u32) -> io::Result<()> {
        let padded = data.len().div_ceil(4) * 4;
        let total = u32::try_from(32 + padded)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large for a pcapng block"))?;
        let captured = u32::try_from(data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large for a pcapng block"))?;
        let mut block = Vec::with_capacity(32 + padded);
        block.extend_from_slice(&BLOCK_ENHANCED_PACKET.to_le_bytes());
        block.extend_from_slice(&total.to_le_bytes());
        block.extend_from_slice(&0u32.to_le_bytes());
        block.extend_from_slice(&u32::try_from(timestamp_ns >> 32).unwrap_or(u32::MAX).to_le_bytes());
        block.extend_from_slice(&u32::try_from(timestamp_ns & 0xFFFF_FFFF).unwrap_or(0).to_le_bytes());
        block.extend_from_slice(&captured.to_le_bytes());
        block.extend_from_slice(&original_len.to_le_bytes());
        block.extend_from_slice(data);
        block.resize(28 + padded, 0);
        block.extend_from_slice(&total.to_le_bytes());
        self.out.write_all(&block)
    }

    /// Descarrega o destino e o devolve.
    pub fn finish(mut self) -> io::Result<W> {
        self.out.flush()?;
        Ok(self.out)
    }
}

/// O que capturar.
#[derive(Debug, Clone)]
pub struct LiveConfig {
    /// Nome da interface (por exemplo `eth0`, `lo`).
    pub interface: String,
    /// Filtro BPF no texto da libpcap; sem filtro captura tudo o que a interface entrega.
    pub filter: Option<String>,
    /// Bytes capturados por pacote.
    pub snaplen: u32,
    /// Modo promíscuo.
    pub promiscuous: bool,
    /// Para depois de tantos pacotes.
    pub max_packets: Option<u64>,
    /// Para depois desse tempo.
    pub max_duration: Option<Duration>,
}

impl LiveConfig {
    /// Configuração para `interface`, sem filtro, sem promíscuo e sem limite de pacotes ou tempo.
    pub fn new(interface: impl Into<String>) -> Self {
        Self {
            interface: interface.into(),
            filter: None,
            snaplen: DEFAULT_SNAPLEN,
            promiscuous: false,
            max_packets: None,
            max_duration: None,
        }
    }

    /// Confere os valores de entrada, uma vez, antes de abrir qualquer coisa.
    pub fn validate(&self) -> Result<(), LiveError> {
        if self.interface.trim().is_empty() {
            return Err(LiveError::Invalid("the interface name is empty".into()));
        }
        if !(1..=MAX_SNAPLEN).contains(&self.snaplen) {
            return Err(LiveError::Invalid(format!(
                "snaplen must be between 1 and {MAX_SNAPLEN}"
            )));
        }
        if self.filter.as_deref().is_some_and(|f| f.len() > MAX_FILTER_LEN) {
            return Err(LiveError::Invalid(format!(
                "the filter is longer than {MAX_FILTER_LEN} bytes"
            )));
        }
        Ok(())
    }
}

/// Resultado de uma captura.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveSummary {
    /// Pacotes gravados.
    pub packets: u64,
    /// Bytes capturados gravados.
    pub bytes: u64,
    /// Pacotes que o kernel descartou por falta de espaço, quando a libpcap informa.
    pub dropped_by_kernel: Option<u32>,
}

/// Falha da captura ao vivo.
#[derive(Debug)]
pub enum LiveError {
    /// Esta build não tem a feature `live`.
    FeatureDisabled,
    /// Valor de entrada inválido.
    Invalid(String),
    /// A interface não abriu (não existe, sem permissão).
    Open(String),
    /// O filtro BPF não compila.
    Filter(String),
    /// A captura falhou no meio.
    Capture(String),
    /// Erro ao gravar o arquivo.
    Io(io::Error),
}

impl fmt::Display for LiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FeatureDisabled => write!(
                f,
                "live capture is not built into this binary; rebuild with `--features live` (it needs the libpcap \
                 development files, for example `libpcap-dev` or `libpcap`)"
            ),
            Self::Invalid(reason) => write!(f, "{reason}"),
            Self::Open(reason) => write!(
                f,
                "cannot open the interface: {reason} (capturing usually needs root or CAP_NET_RAW)"
            ),
            Self::Filter(reason) => write!(f, "invalid BPF filter: {reason}"),
            Self::Capture(reason) => write!(f, "capture failed: {reason}"),
            Self::Io(e) => write!(f, "cannot write the capture: {e}"),
        }
    }
}

impl std::error::Error for LiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for LiveError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Captura de `config.interface` para `out` (`pcapng`) até `stop` virar verdadeiro, ou até o limite de pacotes ou de
/// tempo. Bloqueia a thread; chame de uma thread própria.
#[cfg(feature = "live")]
pub fn capture_live<W: Write>(config: &LiveConfig, out: W, stop: &AtomicBool) -> Result<LiveSummary, LiveError> {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    /// Quanto o laço de leitura espera por um pacote antes de conferir o pedido de parada.
    const POLL_INTERVAL_MS: i32 = 200;
    const NANOS_PER_SECOND: u64 = 1_000_000_000;
    const NANOS_PER_MICRO: u64 = 1_000;

    config.validate()?;
    let mut capture = ::pcap::Capture::from_device(config.interface.as_str())
        .map_err(|e| LiveError::Open(e.to_string()))?
        .promisc(config.promiscuous)
        .immediate_mode(true)
        .snaplen(i32::try_from(config.snaplen).unwrap_or(i32::MAX))
        .timeout(POLL_INTERVAL_MS)
        .open()
        .map_err(|e| LiveError::Open(e.to_string()))?;
    if let Some(filter) = &config.filter {
        capture
            .filter(filter, true)
            .map_err(|e| LiveError::Filter(e.to_string()))?;
    }
    let link_type = LinkType::from_code(u32::try_from(capture.get_datalink().0).unwrap_or(0));
    let mut writer = PcapngWriter::new(out, link_type, config.snaplen)?;
    let started = Instant::now();
    let mut summary = LiveSummary::default();
    while !stop.load(Ordering::Relaxed) {
        if config.max_packets.is_some_and(|max| summary.packets >= max)
            || config.max_duration.is_some_and(|max| started.elapsed() >= max)
        {
            break;
        }
        match capture.next_packet() {
            Ok(packet) => {
                let seconds = u64::try_from(packet.header.ts.tv_sec).unwrap_or(0);
                let micros = u64::try_from(packet.header.ts.tv_usec).unwrap_or(0);
                let timestamp_ns = seconds
                    .saturating_mul(NANOS_PER_SECOND)
                    .saturating_add(micros.saturating_mul(NANOS_PER_MICRO));
                writer.write_packet(timestamp_ns, packet.data, packet.header.len)?;
                summary.packets += 1;
                summary.bytes += u64::from(packet.header.caplen);
            }
            Err(::pcap::Error::TimeoutExpired) => {}
            Err(e) => return Err(LiveError::Capture(e.to_string())),
        }
    }
    summary.dropped_by_kernel = capture.stats().ok().map(|stats| stats.dropped);
    writer.finish()?;
    Ok(summary)
}

/// Sem a feature `live` a captura não existe: o erro diz como habilitá-la.
#[cfg(not(feature = "live"))]
pub fn capture_live<W: Write>(_config: &LiveConfig, _out: W, _stop: &AtomicBool) -> Result<LiveSummary, LiveError> {
    Err(LiveError::FeatureDisabled)
}
