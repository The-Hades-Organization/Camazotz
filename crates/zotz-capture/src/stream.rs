//! Mensagens direcionadas a partir de uma captura: remontagem TCP em ordem, agrupamento de sessões UDP, filtro e
//! direção em relação ao dispositivo. A leitura é preguiçosa e a memória é limitada pelo estado dos fluxos abertos.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::pcap::{Capture, CaptureError, Packets, Timestamp};
use crate::pcap_decode::{DecodedPacket, Layer4, Skipped, TcpSegment, Transport, decode};
use crate::pcap_filter::Filter;
use crate::stream_tcp::TcpFlow;
use crate::{DeviceRole, Direction};

/// Teto padrão de bytes adiantados guardados por sentido de um fluxo TCP à espera de um buraco ser preenchido.
pub const DEFAULT_MAX_BUFFERED_BYTES: usize = 1 << 20;

/// Identificador de sessão, sequencial na ordem em que a sessão aparece na captura.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

/// Descrição de uma sessão: um fluxo TCP (uma conexão) ou um par de endpoints UDP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: SessionId,
    pub transport: Transport,
    /// Endpoint do dispositivo observado.
    pub device: SocketAddr,
    /// Endpoint do outro lado (o cliente legítimo, ou o servidor quando o dispositivo disca).
    pub peer: SocketAddr,
}

/// O que uma mensagem carrega.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// Bytes entregues. Em TCP, um segmento em ordem; em UDP, um datagrama.
    Data(Vec<u8>),
    /// Bytes TCP que não estão na captura (perda, ou corte pelo limite de captura): o fluxo segue depois deles.
    Gap { missing_bytes: u64 },
}

/// Uma unidade lida da captura, com instante, sessão e direção.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub timestamp: Timestamp,
    pub session: Arc<SessionInfo>,
    pub direction: Direction,
    pub content: Content,
}

/// Opções da leitura de mensagens.
#[derive(Debug, Clone)]
pub struct Options {
    filter: Filter,
    device_role: DeviceRole,
    server_port: Option<u16>,
    max_buffered_bytes: usize,
    udp_idle: Option<Duration>,
}

impl Options {
    /// Opções com o papel do dispositivo, sem filtro e com o teto de buffer padrão.
    pub fn new(device_role: DeviceRole) -> Self {
        Self {
            filter: Filter::new(),
            device_role,
            server_port: None,
            max_buffered_bytes: DEFAULT_MAX_BUFFERED_BYTES,
            udp_idle: None,
        }
    }

    /// Só os pacotes que passam no filtro viram mensagens.
    #[must_use]
    pub fn filter(mut self, filter: Filter) -> Self {
        self.filter = filter;
        self
    }

    /// Porta em que o lado servidor escuta. Decide qual ponta é qual quando a captura não tem o início da conexão.
    #[must_use]
    pub fn server_port(mut self, port: u16) -> Self {
        self.server_port = Some(port);
        self
    }

    /// Divide um par de endpoints UDP em sessões quando o intervalo entre dois datagramas do par passa de `idle`.
    /// Sem isto o par é uma sessão só, do começo ao fim da captura.
    #[must_use]
    pub fn udp_idle(mut self, idle: Duration) -> Self {
        self.udp_idle = Some(idle);
        self
    }

    /// Teto de bytes adiantados guardados por sentido de um fluxo TCP. Com o teto estourado, o buraco à frente é
    /// sinalizado como `Content::Gap` e o fluxo segue.
    #[must_use]
    pub fn max_buffered_bytes(mut self, bytes: usize) -> Self {
        self.max_buffered_bytes = bytes;
        self
    }
}

/// Contagens do que a leitura fez com os pacotes, para que nada seja descartado sem aparecer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Pacotes lidos do arquivo.
    pub packets: u64,
    /// Pacotes decodificados que o filtro recusou.
    pub filtered_out: u64,
    /// Pacotes de enlace ou protocolo que o leitor não entende.
    pub skipped_unsupported: u64,
    /// Fragmentos IP (a remontagem de fragmentos não está implementada).
    pub skipped_fragments: u64,
    /// Pacotes com cabeçalhos incoerentes.
    pub skipped_malformed: u64,
    /// Bytes TCP que repetiam dados já entregues.
    pub retransmitted_bytes: u64,
}

impl Capture {
    /// Iterador preguiçoso de mensagens. Em erro de leitura no meio do arquivo, entrega o que já estava remontado e
    /// por último o erro.
    pub fn messages(&self, options: Options) -> Result<Messages<'_>, CaptureError> {
        Ok(Messages::new(self.packets()?, options))
    }
}

/// Chave de fluxo sem direção: os dois endpoints em ordem canônica.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    transport: Transport,
    low: SocketAddr,
    high: SocketAddr,
}

impl FlowKey {
    fn new(transport: Transport, a: SocketAddr, b: SocketAddr) -> Self {
        let (low, high) = if a <= b { (a, b) } else { (b, a) };
        Self { transport, low, high }
    }
}

/// O que o pacote revela sobre quem é o servidor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hint {
    /// SYN sem ACK: quem envia é o cliente.
    FromClient,
    /// SYN com ACK: quem envia é o servidor.
    FromServer,
    None,
}

/// Sessão UDP aberta de um par de endpoints e o instante do último datagrama dele.
struct UdpPair {
    info: Arc<SessionInfo>,
    last: Timestamp,
}

pub struct Messages<'a> {
    packets: Packets<'a>,
    options: Options,
    queue: VecDeque<Message>,
    tcp: HashMap<FlowKey, TcpFlow>,
    udp: HashMap<FlowKey, UdpPair>,
    next_session: u64,
    stats: Stats,
    finished: bool,
    deferred_error: Option<CaptureError>,
}

impl<'a> Messages<'a> {
    fn new(packets: Packets<'a>, options: Options) -> Self {
        Self {
            packets,
            options,
            queue: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            next_session: 0,
            stats: Stats::default(),
            finished: false,
            deferred_error: None,
        }
    }

    /// Contagens até aqui; ficam completas quando o iterador termina.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    fn process(&mut self, packet: &crate::pcap::Packet<'a>) {
        self.stats.packets += 1;
        let decoded = match decode(packet) {
            Ok(decoded) => decoded,
            Err(Skipped::Unsupported) => {
                self.stats.skipped_unsupported += 1;
                return;
            }
            Err(Skipped::Fragment) => {
                self.stats.skipped_fragments += 1;
                return;
            }
            Err(Skipped::Malformed) => {
                self.stats.skipped_malformed += 1;
                return;
            }
        };
        if !self
            .options
            .filter
            .matches(decoded.source, decoded.destination, decoded.layer4.transport())
        {
            self.stats.filtered_out += 1;
            return;
        }
        match decoded.layer4 {
            Layer4::Tcp(segment) => self.process_tcp(&decoded, &segment, packet.timestamp),
            Layer4::Udp { payload } => self.process_udp(&decoded, payload, packet.timestamp),
        }
    }

    fn new_info(
        &mut self,
        transport: Transport,
        source: SocketAddr,
        destination: SocketAddr,
        hint: Hint,
    ) -> SessionInfo {
        let (client, server) = orient(source, destination, hint, self.options.server_port);
        let (device, peer) = match self.options.device_role {
            DeviceRole::Server => (server, client),
            DeviceRole::Client => (client, server),
        };
        let id = SessionId(self.next_session);
        self.next_session += 1;
        SessionInfo {
            id,
            transport,
            device,
            peer,
        }
    }

    fn process_udp(&mut self, packet: &DecodedPacket<'_>, payload: &[u8], timestamp: Timestamp) {
        let key = FlowKey::new(Transport::Udp, packet.source, packet.destination);
        let idle = self.options.udp_idle;
        let open = self
            .udp
            .get(&key)
            .filter(|pair| !idle.is_some_and(|limit| gap_nanos(pair.last, timestamp) > limit.as_nanos()))
            .map(|pair| Arc::clone(&pair.info));
        let info = match open {
            Some(info) => info,
            // Par novo, ou silêncio acima do limite: sessão nova.
            None => Arc::new(self.new_info(Transport::Udp, packet.source, packet.destination, Hint::None)),
        };
        self.udp.insert(
            key,
            UdpPair {
                info: Arc::clone(&info),
                last: timestamp,
            },
        );
        let direction = direction_of(&info, packet.source);
        self.queue.push_back(Message {
            timestamp,
            session: info,
            direction,
            content: Content::Data(payload.to_vec()),
        });
    }

    fn process_tcp(&mut self, packet: &DecodedPacket<'_>, segment: &TcpSegment<'_>, timestamp: Timestamp) {
        let key = FlowKey::new(Transport::Tcp, packet.source, packet.destination);
        let opens_connection = segment.flags.syn && !segment.flags.ack;
        // Um SYN com número inicial diferente do conhecido é uma conexão nova sobre os mesmos endpoints.
        if opens_connection
            && let Some(flow) = self.tcp.get(&key)
            && flow.client_isn() != Some(segment.sequence)
            && let Some(mut old) = self.tcp.remove(&key)
        {
            old.flush(&mut self.queue, &mut self.stats);
        }
        if !self.tcp.contains_key(&key) {
            // Só SYN ou carga abrem sessão: um ACK solto de uma conexão já encerrada não cria fluxo fantasma.
            if !segment.flags.syn && segment.payload.is_empty() && segment.cut_off == 0 {
                return;
            }
            let hint = match (segment.flags.syn, segment.flags.ack) {
                (true, false) => Hint::FromClient,
                (true, true) => Hint::FromServer,
                (false, _) => Hint::None,
            };
            let info = Arc::new(self.new_info(Transport::Tcp, packet.source, packet.destination, hint));
            self.tcp.insert(key, TcpFlow::new(info));
        }
        let Some(flow) = self.tcp.get_mut(&key) else { return };
        if opens_connection && flow.client_isn().is_none() {
            flow.note_client_syn(segment.sequence);
        }
        let direction = direction_of(&flow.info, packet.source);
        let closed = flow.push(
            direction,
            segment,
            timestamp,
            self.options.max_buffered_bytes,
            &mut self.queue,
            &mut self.stats,
        );
        if closed {
            self.tcp.remove(&key);
        }
    }

    /// Esvazia todos os fluxos abertos, na ordem de aparição.
    fn finish(&mut self) {
        let mut flows: Vec<TcpFlow> = self.tcp.drain().map(|(_, flow)| flow).collect();
        flows.sort_by_key(|flow| flow.info.id);
        for flow in &mut flows {
            flow.flush(&mut self.queue, &mut self.stats);
        }
        self.finished = true;
    }
}

impl Iterator for Messages<'_> {
    type Item = Result<Message, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(message) = self.queue.pop_front() {
                return Some(Ok(message));
            }
            if self.finished {
                return self.deferred_error.take().map(Err);
            }
            match self.packets.next() {
                Some(Ok(packet)) => self.process(&packet),
                Some(Err(err)) => {
                    self.deferred_error = Some(err);
                    self.finish();
                }
                None => self.finish(),
            }
        }
    }
}

fn direction_of(info: &SessionInfo, source: SocketAddr) -> Direction {
    if source == info.device {
        Direction::FromDevice
    } else {
        Direction::ToDevice
    }
}

/// Decide quem é cliente e quem é servidor. Ordem de prova: o handshake; a porta de servidor informada; a porta
/// menor; por fim quem falou primeiro é o cliente. Devolve `(cliente, servidor)`.
fn orient(
    source: SocketAddr,
    destination: SocketAddr,
    hint: Hint,
    server_port: Option<u16>,
) -> (SocketAddr, SocketAddr) {
    match hint {
        Hint::FromClient => return (source, destination),
        Hint::FromServer => return (destination, source),
        Hint::None => {}
    }
    if let Some(port) = server_port {
        match (source.port() == port, destination.port() == port) {
            (true, false) => return (destination, source),
            (false, true) => return (source, destination),
            (true, true) | (false, false) => {}
        }
    }
    if source.port() < destination.port() {
        (destination, source)
    } else {
        (source, destination)
    }
}

/// Intervalo entre dois instantes em nanossegundos; captura fora de ordem não dá intervalo negativo.
fn gap_nanos(earlier: Timestamp, later: Timestamp) -> u128 {
    let to_nanos = |t: Timestamp| u128::from(t.seconds) * 1_000_000_000 + u128::from(t.nanos);
    to_nanos(later).saturating_sub(to_nanos(earlier))
}
