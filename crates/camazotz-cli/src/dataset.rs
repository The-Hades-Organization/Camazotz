//! Carrega uma captura (`pcap`/`pcapng`), uma gravação do `relay` ou uma gravação em JSON lines e entrega os fluxos,
//! a análise de enquadramento e as mensagens na ordem em que aconteceram.
//!
//! A análise de `camazotz-infer` trabalha por fluxo direcional e não guarda o instante das mensagens. Para o
//! simulador e a validação a ordem entre os dois sentidos importa (pedido, depois resposta), então cada fluxo guarda a
//! sequência de chegada dos blocos de bytes e a mensagem herda a sequência do bloco em que começa.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::net::SocketAddr;
use std::ops::Range;
use std::path::Path;
use std::time::Duration;

use camazotz_capture::{
    Capture, Content, DeviceRole, Direction, Options, RecordingReader, SessionId, Stats, Transport,
};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, Decision, Flow, FlowAnalysis, Framing, analyze};
use camazotz_sim::{RecordedMessage, Recording};
use camazotz_spec::Direction as SpecDirection;

use crate::error::CliError;
use crate::profile::Profile;

/// Assinatura do início de uma gravação do `relay`.
const RELAY_MAGIC: &[u8; 8] = b"CMZRELAY";

/// Uma mensagem já separada, com o sentido da especificação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    pub direction: SpecDirection,
    pub bytes: Vec<u8>,
}

/// O que se leu do arquivo e a análise de enquadramento sobre ele.
#[derive(Debug)]
pub struct Dataset {
    pub flows: Vec<Flow>,
    pub analyses: Vec<FlowAnalysis>,
    pub role: DeviceRole,
    /// Mensagens na ordem de chegada, os dois sentidos juntos.
    pub timeline: Vec<Observed>,
    /// Índice (na ordem fluxo por fluxo de `camazotz-infer`) de cada mensagem, na ordem de chegada global.
    pub arrival_order: Vec<usize>,
    /// Contagens da leitura de pacotes; só existe para `pcap`/`pcapng`.
    pub stats: Option<Stats>,
    /// Porta do lado servidor da primeira sessão, quando a captura a mostra.
    pub service_port: Option<u16>,
    /// Instante (ns desde a época Unix) de cada mensagem, na ordem fluxo por fluxo de `camazotz-infer`; vazio quando
    /// a fonte não tem horários.
    pub flow_times_ns: Vec<Option<u64>>,
    /// Instante e sessão de cada mensagem de `timeline`, na mesma ordem dela; vazio quando a fonte não tem horários.
    pub timeline_times_ns: Vec<Option<u64>>,
    pub timeline_sessions: Vec<u64>,
}

pub fn spec_direction(direction: Direction) -> SpecDirection {
    match direction {
        Direction::ToDevice => SpecDirection::ClientToDevice,
        Direction::FromDevice => SpecDirection::DeviceToClient,
    }
}

impl Dataset {
    /// Lê o arquivo, descobrindo o formato pelo começo dele.
    pub fn load(path: &Path, profile: &Profile) -> Result<Self, CliError> {
        let head = read_head(path)?;
        if head.starts_with(RELAY_MAGIC) {
            return Self::from_relay_recording(path);
        }
        if head.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{') {
            return Self::from_json_lines(path, profile.role);
        }
        Self::from_capture(path, profile)
    }

    fn from_capture(path: &Path, profile: &Profile) -> Result<Self, CliError> {
        let capture = Capture::open(path).map_err(|err| CliError::context(path.display(), err))?;
        let mut options = Options::new(profile.role).filter(profile.filter.clone());
        if let Some(port) = profile.port {
            options = options.server_port(port);
        }
        let mut messages = capture
            .messages(options)
            .map_err(|err| CliError::context(path.display(), err))?;
        let mut arrivals = Arrivals::default();
        let mut service_port = None;
        let flows = Flow::collect(
            messages.by_ref().inspect(|item| {
                let Ok(message) = item else { return };
                let flow = arrivals.flow_for(message.session.id, message.direction);
                match &message.content {
                    Content::Data(bytes) => arrivals.data(flow, bytes.len(), Some(nanos(message.timestamp))),
                    Content::Gap { .. } => arrivals.gap(flow, Some(nanos(message.timestamp))),
                }
                service_port
                    .get_or_insert_with(|| server_port(profile.role, message.session.device, message.session.peer));
            }),
            DEFAULT_MAX_FLOW_BYTES,
        )
        .map_err(|err| CliError::context(path.display(), err))?;
        let stats = *messages.stats();
        Self::assemble(path, flows, &arrivals, profile.role, Some(stats), service_port)
    }

    fn from_relay_recording(path: &Path) -> Result<Self, CliError> {
        let file = File::open(path).map_err(|err| CliError::context(path.display(), err))?;
        let reader =
            RecordingReader::new(BufReader::new(file)).map_err(|err| CliError::context(path.display(), err))?;
        let role = reader.role();
        let mut arrivals = Arrivals::default();
        let mut flows: Vec<Flow> = Vec::new();
        for record in reader {
            let record = record.map_err(|err| CliError::context(path.display(), err))?;
            let flow = arrivals.flow_for(SessionId(record.session), record.direction);
            if flow == flows.len() {
                flows.push(Flow::stream(SessionId(record.session), record.direction, Vec::new()));
            }
            arrivals.data(flow, record.payload.len(), Some(record.timestamp_ns));
            let target = &mut flows[flow];
            let room = DEFAULT_MAX_FLOW_BYTES.saturating_sub(target.data.len());
            let take = record.payload.len().min(room);
            target.data.extend_from_slice(&record.payload[..take]);
            target.truncated |= take < record.payload.len();
        }
        Self::assemble(path, flows, &arrivals, role, None, None)
    }

    /// Gravação já separada em mensagens (uma linha JSON por mensagem): não há fluxo a analisar.
    fn from_json_lines(path: &Path, role: DeviceRole) -> Result<Self, CliError> {
        let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
        let recording = Recording::from_json_lines(&text).map_err(|err| CliError::context(path.display(), err))?;
        let timeline = recording
            .messages()
            .iter()
            .map(|message| Observed {
                direction: message.direction,
                bytes: message.bytes.clone(),
            })
            .collect();
        Ok(Self {
            flows: Vec::new(),
            analyses: Vec::new(),
            role,
            timeline,
            arrival_order: Vec::new(),
            stats: None,
            service_port: None,
            flow_times_ns: Vec::new(),
            timeline_times_ns: Vec::new(),
            timeline_sessions: Vec::new(),
        })
    }

    fn assemble(
        path: &Path,
        flows: Vec<Flow>,
        arrivals: &Arrivals,
        role: DeviceRole,
        stats: Option<Stats>,
        service_port: Option<u16>,
    ) -> Result<Self, CliError> {
        if flows.is_empty() {
            return Err(CliError::failure(format!(
                "{}: no messages found; check --filter, --manifest and --role",
                path.display()
            )));
        }
        let analyses = analyze(&flows);
        let (timeline, arrival_order, timed) = timeline(&flows, &analyses, arrivals);
        let mut flow_times_ns = vec![None; arrival_order.len()];
        for (&flow_index, (at, _)) in arrival_order.iter().zip(&timed) {
            flow_times_ns[flow_index] = *at;
        }
        let timeline_times_ns = timed.iter().map(|(at, _)| *at).collect();
        let timeline_sessions = timed.iter().map(|(_, session)| *session).collect();
        Ok(Self {
            flows,
            analyses,
            role,
            timeline,
            arrival_order,
            stats,
            service_port,
            flow_times_ns,
            timeline_times_ns,
            timeline_sessions,
        })
    }

    /// Transporte do primeiro fluxo.
    pub fn transport(&self) -> Option<Transport> {
        self.flows.first().map(|flow| flow.transport)
    }

    /// As mensagens na ordem que `camazotz-infer` usa para citar evidência: fluxo por fluxo.
    pub fn flow_order_messages(&self) -> Vec<&[u8]> {
        self.flows
            .iter()
            .zip(&self.analyses)
            .flat_map(|(flow, analysis)| analysis.messages.iter().map(|range| &flow.data[range.clone()]))
            .collect()
    }

    /// O enquadramento decidido para os fluxos de um sentido: o primeiro com decisão, ou o primeiro que houver.
    pub fn framing(&self, direction: Direction) -> Option<&Decision> {
        let mut of_direction = self.analyses.iter().filter(|analysis| analysis.direction == direction);
        let first = of_direction.next()?;
        if first.framing.framing != Framing::None {
            return Some(&first.framing);
        }
        Some(
            of_direction
                .find(|analysis| analysis.framing.framing != Framing::None)
                .map_or(&first.framing, |analysis| &analysis.framing),
        )
    }

    /// Mensagens de um sentido, na ordem de chegada.
    pub fn observed(&self, direction: SpecDirection) -> impl Iterator<Item = &Observed> {
        self.timeline
            .iter()
            .filter(move |message| message.direction == direction)
    }

    /// A conversa para o simulador.
    pub fn recording(&self) -> Result<Recording, CliError> {
        let messages = self
            .timeline
            .iter()
            .map(|message| RecordedMessage {
                direction: message.direction,
                bytes: message.bytes.clone(),
            })
            .collect();
        let recording = Recording::new(messages).map_err(|err| CliError::failure(err.to_string()))?;
        match self.recorded_delays() {
            Some(delays) => recording
                .with_delays(delays)
                .map_err(|err| CliError::failure(err.to_string())),
            None => Ok(recording),
        }
    }

    /// Tempo entre cada mensagem e a anterior da mesma sessão (zero na primeira); `None` sem horários.
    fn recorded_delays(&self) -> Option<Vec<Duration>> {
        if self.timeline_times_ns.len() != self.timeline.len() || self.timeline_times_ns.iter().all(Option::is_none) {
            return None;
        }
        let mut last: HashMap<u64, u64> = HashMap::new();
        let delays = self
            .timeline_times_ns
            .iter()
            .zip(&self.timeline_sessions)
            .map(|(at, session)| {
                let Some(at) = *at else { return Duration::ZERO };
                let previous = last.insert(*session, at);
                previous.map_or(Duration::ZERO, |previous| {
                    Duration::from_nanos(at.saturating_sub(previous))
                })
            })
            .collect();
        Some(delays)
    }
}

fn server_port(role: DeviceRole, device: SocketAddr, peer: SocketAddr) -> u16 {
    match role {
        DeviceRole::Server => device.port(),
        DeviceRole::Client => peer.port(),
    }
}

fn read_head(path: &Path) -> Result<Vec<u8>, CliError> {
    let file = File::open(path).map_err(|err| CliError::context(path.display(), err))?;
    let mut head = Vec::new();
    file.take(64)
        .read_to_end(&mut head)
        .map_err(|err| CliError::context(path.display(), err))?;
    Ok(head)
}

/// Sequência de chegada dos blocos de bytes de cada fluxo, na mesma ordem em que `Flow::collect` cria os fluxos.
#[derive(Default)]
struct Arrivals {
    index: HashMap<(u64, bool), usize>,
    /// Por fluxo: início do bloco dentro de `Flow::data` e sequência global de chegada.
    chunks: Vec<Vec<(usize, usize)>>,
    offsets: Vec<usize>,
    /// O fluxo parou num buraco: o que vem depois não entra em `Flow::data`.
    sealed: Vec<bool>,
    next_sequence: usize,
    /// Instante de cada bloco, indexado pela sequência global.
    times: Vec<Option<u64>>,
}

impl Arrivals {
    fn flow_for(&mut self, session: SessionId, direction: Direction) -> usize {
        let key = (session.0, direction == Direction::FromDevice);
        let next = self.index.len();
        let flow = *self.index.entry(key).or_insert(next);
        if flow == next {
            self.chunks.push(Vec::new());
            self.offsets.push(0);
            self.sealed.push(false);
        }
        flow
    }

    fn data(&mut self, flow: usize, length: usize, at_ns: Option<u64>) {
        self.times.push(at_ns);
        if !self.sealed[flow] {
            self.chunks[flow].push((self.offsets[flow], self.next_sequence));
            self.offsets[flow] += length;
        }
        self.next_sequence += 1;
    }

    fn gap(&mut self, flow: usize, at_ns: Option<u64>) {
        self.times.push(at_ns);
        self.sealed[flow] = true;
        self.next_sequence += 1;
    }

    /// Sequência do bloco que contém o byte `offset` do fluxo.
    fn sequence_at(&self, flow: usize, offset: usize) -> usize {
        let chunks = &self.chunks[flow];
        let position = chunks.partition_point(|(start, _)| *start <= offset);
        position.checked_sub(1).map_or(0, |found| chunks[found].1)
    }
}

fn nanos(timestamp: camazotz_capture::Timestamp) -> u64 {
    timestamp
        .seconds
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(timestamp.nanos))
}

/// Instante e sessão de uma mensagem da linha do tempo.
type Timed = (Option<u64>, u64);

fn timeline(flows: &[Flow], analyses: &[FlowAnalysis], arrivals: &Arrivals) -> (Vec<Observed>, Vec<usize>, Vec<Timed>) {
    // (sequência, fluxo, início, faixa, índice na ordem fluxo por fluxo)
    let mut entries: Vec<(usize, usize, usize, Range<usize>, usize)> = Vec::new();
    let mut flow_order = 0;
    for (index, analysis) in analyses.iter().enumerate() {
        for range in &analysis.messages {
            entries.push((
                arrivals.sequence_at(index, range.start),
                index,
                range.start,
                range.clone(),
                flow_order,
            ));
            flow_order += 1;
        }
    }
    entries.sort_by_key(|(sequence, flow, start, _, _)| (*sequence, *flow, *start));
    let order = entries.iter().map(|entry| entry.4).collect();
    let timed = entries
        .iter()
        .map(|(sequence, flow, _, _, _)| (arrivals.times.get(*sequence).copied().flatten(), flows[*flow].session.0))
        .collect();
    let observed = entries
        .into_iter()
        .map(|(_, flow, _, range, _)| Observed {
            direction: spec_direction(flows[flow].direction),
            bytes: flows[flow].data[range].to_vec(),
        })
        .collect();
    (observed, order, timed)
}
