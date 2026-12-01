//! Carrega uma captura (`pcap`/`pcapng`), uma gravação do `relay` ou uma gravação em JSON lines e entrega os fluxos,
//! a análise de enquadramento e as mensagens na ordem em que aconteceram.
//!
//! A análise de `camazotz-infer` trabalha por fluxo direcional e não guarda o instante das mensagens. Para o
//! simulador e a validação a ordem entre os dois sentidos importa (pedido, depois resposta), então cada fluxo guarda a
//! sequência de chegada dos blocos de bytes e a mensagem herda a sequência do bloco em que começa.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, Read};
use std::iter::Fuse;
use std::net::SocketAddr;
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use camazotz_capture::{
    Capture, CaptureError, Content, DecryptError, Decryptor, DeviceRole, Direction, Entry, LabelTracker, Message,
    Options, RecordingReader, RecordingTransport, SessionId, SessionInfo, Stats, Timestamp, Transport,
};
use camazotz_infer::{DEFAULT_MAX_FLOW_BYTES, Decision, Flow, FlowAnalysis, Framing, TypeAnalysis, analyze};
use camazotz_spec::{Decryption, Direction as SpecDirection, MessageActions};

use super::decryption;
use super::error::CliError;
use super::profile::Profile;
use crate::{RecordedMessage, Recording};

/// Assinatura do início de uma gravação do `relay`.
const RELAY_MAGIC: &[u8; 8] = b"CMZRELAY";

/// Uma mensagem já separada, com o sentido da especificação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// Sentido em relação ao dispositivo.
    pub direction: SpecDirection,
    /// A mensagem inteira.
    pub bytes: Vec<u8>,
}

/// Ações marcadas numa gravação do `relay`, e a ação de cada bloco de bytes dos fluxos.
#[derive(Debug, Default, Clone)]
pub struct Labels {
    /// Nomes das ações vistas na gravação (inclusive as filtradas fora), sem repetir, na ordem da primeira marca.
    pub actions: Vec<String>,
    /// Por fluxo: início (em `Flow::data`) a partir do qual vale a ação, ou nenhuma. Só guarda as trocas.
    per_flow: Vec<Vec<(usize, Option<usize>)>>,
}

impl Labels {
    fn action_index(&mut self, name: &str) -> usize {
        match self.actions.iter().position(|known| known == name) {
            Some(index) => index,
            None => {
                self.actions.push(name.to_string());
                self.actions.len() - 1
            }
        }
    }

    fn record(&mut self, flow: usize, offset: usize, action: Option<usize>) {
        if self.per_flow.len() <= flow {
            self.per_flow.resize_with(flow + 1, Vec::new);
        }
        let changes = &mut self.per_flow[flow];
        let last = changes.last().and_then(|(_, previous)| *previous);
        if last != action {
            changes.push((offset, action));
        }
    }

    /// Ação do byte `offset` do fluxo `flow`.
    pub fn action_at(&self, flow: usize, offset: usize) -> Option<&str> {
        let changes = self.per_flow.get(flow)?;
        let position = changes.partition_point(|(start, _)| *start <= offset);
        let (_, action) = changes.get(position.checked_sub(1)?)?;
        action.map(|index| self.actions[index].as_str())
    }
}

/// O que se leu do arquivo e a análise de enquadramento sobre ele.
#[derive(Debug)]
pub struct Dataset {
    /// Fluxos de cada sentido de cada sessão.
    pub flows: Vec<Flow>,
    /// Análise de enquadramento de cada fluxo, na ordem de `flows`.
    pub analyses: Vec<FlowAnalysis>,
    /// Papel do dispositivo na leitura.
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
    /// Sessão de cada mensagem de `timeline`, na mesma ordem dela.
    pub timeline_sessions: Vec<u64>,
    /// O `delay_ms` de cada linha de uma gravação em JSON lines, que não tem instantes; vazio nas outras fontes.
    line_delays: Vec<Duration>,
    /// Ações marcadas com `camazotz mark`; vazio fora de gravações do `relay`.
    pub labels: Labels,
    /// Presente quando a leitura passou por um passo de decifração que produziu texto claro.
    pub decryption: Option<Decryption>,
}

/// Passo entre o leitor da captura e a coleta de fluxos: entrega texto claro no lugar do cifrado, cada pedaço com o
/// instante do bloco que o completou. Sem decifrador, repassa as mensagens como estão.
struct Decrypting<'a, I> {
    /// Fundido: depois do fim ele é consultado de novo para o que o decifrador reteve.
    inner: Fuse<I>,
    /// Sessão e instante do último bloco de cada sessão, para o que só sai no fim.
    last_seen: BTreeMap<u64, (Arc<SessionInfo>, Timestamp)>,
    decryptor: Option<&'a mut Decryptor>,
    pending: VecDeque<Message>,
    /// Falha do decifrador; a coleta para e quem chamou a devolve.
    failure: &'a mut Option<DecryptError>,
}

impl<I: Iterator<Item = Result<Message, CaptureError>>> Iterator for Decrypting<'_, I> {
    type Item = Result<Message, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(message) = self.pending.pop_front() {
                return Some(Ok(message));
            }
            let message = match self.inner.next() {
                Some(Ok(message)) => message,
                Some(Err(err)) => return Some(Err(err)),
                None => {
                    self.drain();
                    return self.pending.pop_front().map(Ok);
                }
            };
            let Some(decryptor) = self.decryptor.as_deref_mut() else {
                return Some(Ok(message));
            };
            let Message {
                timestamp,
                session,
                direction,
                content,
            } = message;
            self.last_seen.insert(session.id.0, (session.clone(), timestamp));
            match decryptor.feed(session.id.0, direction, content) {
                Ok(pieces) => self.pending.extend(pieces.into_iter().map(|content| Message {
                    timestamp,
                    session: session.clone(),
                    direction,
                    content,
                })),
                Err(err) => {
                    *self.failure = Some(err);
                    return None;
                }
            }
        }
    }
}

impl<I> Decrypting<'_, I> {
    /// Fim da captura: o que o decifrador reteve entra na fila com a sessão e o instante do último bloco dela.
    fn drain(&mut self) {
        let Some(decryptor) = self.decryptor.as_deref_mut() else {
            return;
        };
        for (id, direction, bytes) in decryptor.drain() {
            if let Some((session, timestamp)) = self.last_seen.get(&id) {
                self.pending.push_back(Message {
                    timestamp: *timestamp,
                    session: session.clone(),
                    direction,
                    content: Content::Data(bytes),
                });
            }
        }
    }
}

/// O sentido da captura no vocabulário da especificação.
pub fn spec_direction(direction: Direction) -> SpecDirection {
    match direction {
        Direction::ToDevice => SpecDirection::ClientToDevice,
        Direction::FromDevice => SpecDirection::DeviceToClient,
    }
}

impl Dataset {
    /// Lê o arquivo, descobrindo o formato pelo começo dele.
    pub fn load(path: &Path, profile: &Profile) -> Result<Self, CliError> {
        Self::load_labelled(path, profile, None)
    }

    /// Como [`load`](Self::load); com `label`, de uma gravação do `relay` só entra o tráfego da ação com esse nome.
    pub fn load_labelled(path: &Path, profile: &Profile, label: Option<&str>) -> Result<Self, CliError> {
        // O filtro de ação corta o tráfego antes do decifrador, que perderia o handshake e a sequência dos registros.
        if label.is_some() && profile.decryption.is_some() {
            return Err(CliError::usage(
                "--label cannot be combined with decryption (--tls-keylog, --decrypt-plugin or the manifest's): the \
                 label filter would drop part of the encrypted stream before it is decrypted; infer without --label",
            ));
        }
        let head = read_head(path)?;
        if head.starts_with(RELAY_MAGIC) {
            return Self::from_relay_recording(path, profile, label);
        }
        if label.is_some() {
            return Err(CliError::usage(format!(
                "{}: --label needs a relay recording; only `camazotz relay` recordings carry action marks",
                path.display()
            )));
        }
        if head.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{') {
            return Self::from_json_lines(path, profile.role);
        }
        Self::from_capture(path, profile)
    }

    fn from_capture(path: &Path, profile: &Profile) -> Result<Self, CliError> {
        let capture = Capture::open(path).map_err(|err| CliError::context(path.display(), err))?;
        let mut options = Options::new(profile.role)
            .filter(profile.filter.clone())
            .udp_idle(profile.udp_idle);
        if let Some(port) = profile.port {
            options = options.server_port(port);
        }
        let mut messages = capture
            .messages(options)
            .map_err(|err| CliError::context(path.display(), err))?;
        let mut decryptor = profile.decryption.as_ref().map(decryption::start).transpose()?;
        let mut failure = None;
        let mut arrivals = Arrivals::default();
        let mut service_port = None;
        let decrypting = Decrypting {
            inner: messages.by_ref().fuse(),
            last_seen: BTreeMap::new(),
            decryptor: decryptor.as_mut(),
            pending: VecDeque::new(),
            failure: &mut failure,
        };
        let collected = Flow::collect(
            decrypting.inspect(|item| {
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
        );
        if let Some(err) = failure {
            return Err(CliError::failure(err.to_string()));
        }
        let flows = collected.map_err(|err| CliError::context(path.display(), err))?;
        let stats = *messages.stats();
        let decrypted = Self::conclude_decryption(profile, decryptor)?;
        let mut dataset = Self::assemble(path, flows, &arrivals, profile.role, Some(stats), service_port)?;
        dataset.decryption = decrypted;
        Ok(dataset)
    }

    /// Fecha o passo de decifração, quando houve, e devolve o registro para a especificação.
    fn conclude_decryption(profile: &Profile, decryptor: Option<Decryptor>) -> Result<Option<Decryption>, CliError> {
        match (profile.decryption.as_ref(), decryptor) {
            (Some(source), Some(decryptor)) => decryption::conclude(source, decryptor),
            _ => Ok(None),
        }
    }

    fn from_relay_recording(path: &Path, profile: &Profile, label: Option<&str>) -> Result<Self, CliError> {
        let file = File::open(path).map_err(|err| CliError::context(path.display(), err))?;
        let mut reader =
            RecordingReader::new(BufReader::new(file)).map_err(|err| CliError::context(path.display(), err))?;
        let role = reader.role();
        let udp = reader.transport() == RecordingTransport::Udp;
        let mut arrivals = Arrivals::default();
        let mut labels = Labels::default();
        let mut tracker = LabelTracker::new();
        let mut flows: Vec<Flow> = Vec::new();
        let mut decryptor = profile.decryption.as_ref().map(decryption::start).transpose()?;
        let mut append =
            |labels: &mut Labels, session: u64, direction, pieces: Vec<Content>, at: (u64, Option<usize>)| {
                let (timestamp_ns, action) = at;
                for piece in pieces {
                    // Uma gravação não tem buracos e o decifrador não os inventa: só texto entra nos fluxos.
                    let Content::Data(payload) = piece else { continue };
                    let flow = arrivals.flow_for(SessionId(session), direction);
                    if flow == flows.len() {
                        // Gravação UDP: cada registro é um datagrama e a fronteira dele se preserva (`Framing::Datagram`).
                        flows.push(if udp {
                            Flow::datagrams(SessionId(session), direction, &[])
                        } else {
                            Flow::stream(SessionId(session), direction, Vec::new())
                        });
                    }
                    labels.record(flow, arrivals.offsets[flow], action);
                    arrivals.data(flow, payload.len(), Some(timestamp_ns));
                    let target = &mut flows[flow];
                    let room = DEFAULT_MAX_FLOW_BYTES.saturating_sub(target.data.len());
                    let take = payload.len().min(room);
                    let start = target.data.len();
                    target.data.extend_from_slice(&payload[..take]);
                    if udp && take > 0 {
                        target.datagrams.push(start..target.data.len());
                    }
                    target.truncated |= take < payload.len();
                }
            };
        // Último bloco de cada sessão: instante e ação do que o decifrador só entrega no fim.
        let mut last_seen: BTreeMap<u64, (u64, Option<usize>)> = BTreeMap::new();
        while let Some(entry) = reader
            .next_entry()
            .map_err(|err| CliError::context(path.display(), err))?
        {
            let record = match entry {
                Entry::Mark(mark) => {
                    if let Some(action) = &mark.action {
                        labels.action_index(action);
                    }
                    tracker.apply(&mark);
                    continue;
                }
                Entry::Data(record) => record,
            };
            // Com --label o tráfego de fora da ação não entra: nem fluxo nem sequência de chegada.
            if label.is_some_and(|wanted| tracker.current() != Some(wanted)) {
                continue;
            }
            let at = (
                record.timestamp_ns,
                tracker.current().map(|name| labels.action_index(name)),
            );
            if decryptor.is_some() {
                last_seen.insert(record.session, at);
            }
            let pieces = match decryptor.as_mut() {
                Some(decryptor) => decryptor
                    .feed(record.session, record.direction, Content::Data(record.payload))
                    .map_err(|err| CliError::failure(err.to_string()))?,
                None => vec![Content::Data(record.payload)],
            };
            append(&mut labels, record.session, record.direction, pieces, at);
        }
        for (session, direction, bytes) in decryptor.as_mut().map(Decryptor::drain).unwrap_or_default() {
            if let Some(at) = last_seen.get(&session) {
                append(&mut labels, session, direction, vec![Content::Data(bytes)], *at);
            }
        }
        if let Some(wanted) = label
            && flows.is_empty()
        {
            let known = if labels.actions.is_empty() {
                "the recording has no action marks (use `camazotz mark` while `camazotz relay` records)".to_string()
            } else {
                format!("actions in this recording: {}", labels.actions.join(", "))
            };
            return Err(CliError::failure(format!(
                "{}: no traffic recorded under the action `{wanted}`; {known}",
                path.display()
            )));
        }
        let decrypted = Self::conclude_decryption(profile, decryptor)?;
        let mut dataset = Self::assemble(path, flows, &arrivals, role, None, None)?;
        dataset.labels = labels;
        dataset.decryption = decrypted;
        Ok(dataset)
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
        let timeline_sessions = (0..recording.messages().len())
            .map(|index| recording.session_of(index))
            .collect();
        let mut line_delays: Vec<Duration> = (0..recording.messages().len())
            .map(|index| recording.delay_before(index))
            .collect();
        if line_delays.iter().all(Duration::is_zero) {
            line_delays.clear();
        }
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
            timeline_sessions,
            line_delays,
            labels: Labels::default(),
            decryption: None,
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
            line_delays: Vec::new(),
            labels: Labels::default(),
            decryption: None,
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

    /// Por tipo de mensagem, as ações em que ele apareceu, na ordem em que apareceram na gravação. Tipos vistos só
    /// fora de qualquer ação, e todos os tipos de uma gravação sem marcas, não geram entrada.
    pub fn actions_by_type(&self, types: &TypeAnalysis) -> Vec<MessageActions> {
        if self.labels.actions.is_empty() {
            return Vec::new();
        }
        types
            .types
            .iter()
            .filter_map(|kind| {
                let mut actions: Vec<String> = Vec::new();
                for index in &kind.messages {
                    let message = types.messages.get(*index)?;
                    if let Some(action) = self.labels.action_at(message.flow, message.range.start)
                        && !actions.iter().any(|known| known == action)
                    {
                        actions.push(action.to_string());
                    }
                }
                (!actions.is_empty()).then(|| MessageActions {
                    message: kind.id.clone(),
                    actions,
                })
            })
            .collect()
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
        let mut recording = Recording::new(messages).map_err(|err| CliError::failure(err.to_string()))?;
        // Só a gravação lida de fluxos conhece a conexão de cada mensagem.
        if self.timeline_sessions.len() == self.timeline.len() {
            recording = recording
                .with_sessions(self.timeline_sessions.clone())
                .map_err(|err| CliError::failure(err.to_string()))?;
        }
        let delays = if self.line_delays.is_empty() {
            self.recorded_delays()
        } else {
            Some(self.line_delays.clone())
        };
        match delays {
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
