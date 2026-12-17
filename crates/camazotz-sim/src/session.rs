//! Sessões em `tokio`: o simulador no papel declarado, servidor que escuta ou cliente que disca.
//!
//! Nos dois papéis o simulador faz o papel do dispositivo: recebe os pedidos (`client_to_device`) e manda as respostas
//! gravadas. Por conta própria só sai o que a especificação marca com `initiative`, na ordem e no ritmo gravados; o
//! resto espera o pedido.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, sleep, sleep_until};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::timeout;

use camazotz_spec::ResponseFidelity;

use crate::error::SimError;
use crate::events::{EventScript, PreparedEvent, prepare};
use crate::hooks::{
    Call, ConnectionUpgrade, Hooks, NoHooks, ReplyEdit, SessionClosed, SessionOpened, StreamCommand, StreamItem,
    StreamSource, UpgradedConnection, WriteDecision,
};
use crate::hooks_apply::apply_edit;
use crate::log::SessionLog;
use crate::plan::{Frame, Plan, Response, SessionState};
use crate::schedule::{Runtime, random_seed, session_seed};
use crate::timing::TimingMode;

const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_MESSAGE_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_UDP_PEERS: usize = 1024;
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Janela de retransmissão quando o modelo não tem tempo de resposta.
const RETRANSMISSION_WINDOW_DEFAULT: Duration = Duration::from_secs(1);
const READ_CHUNK_BYTES: usize = 4096;
const BACKOFF_START: Duration = Duration::from_secs(1);
const BACKOFF_CAP: Duration = Duration::from_secs(30);
/// Fluxo do dispositivo atrasado mais que isto (escrita lenta, peer que lê devagar) recomeça o ritmo de agora, em vez de
/// despejar de uma vez tudo o que devia ter saído.
const STREAM_CATCH_UP: Duration = Duration::from_secs(1);

/// Peer de um servidor UDP: a sessão dele e o último pedido respondido.
struct UdpPeer {
    session: u64,
    state: SessionState,
    runtime: Runtime,
    last_seen: Instant,
    last_exchange: Option<LastExchange>,
}

/// Último pedido respondido de um peer, para reconhecer a retransmissão.
struct LastExchange {
    request: Vec<u8>,
    at: Instant,
    response: Response,
}

/// Limites de uma sessão. Todo I/O que sai do processo tem timeout, e toda entrada tem teto.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Sessão sem nenhum byte do peer por este tempo termina sem erro.
    pub idle_timeout: Duration,
    pub write_timeout: Duration,
    /// Bytes que o peer pode mandar sem fechar uma mensagem (TCP) ou tamanho de um datagrama (UDP).
    pub max_message_bytes: usize,
    /// Peers UDP distintos que o servidor atende ao mesmo tempo; o excedente é ignorado e registrado.
    pub max_udp_peers: usize,
    /// Servidor UDP: peer calado por este tempo tem a sessão encerrada, quando a spec não traz `idle_timeout`.
    pub udp_idle_timeout: Duration,
    /// Como tratar o tempo medido na captura (atraso de resposta, ritmo, silêncio, reconexão).
    pub timing: TimingMode,
    /// Semente do sorteio de tempo; sem ela, uma nova a cada execução (vai para o log).
    pub seed: Option<u64>,
    /// Papel cliente em TCP: disca de novo quando a conexão cai (no ritmo medido, ou com recuo exponencial). Desligado,
    /// a conexão que cai encerra o cliente, a menos que haja modelo de reconexão.
    pub reconnect: bool,
    /// Servidor UDP: janela em que um pedido idêntico ao anterior é retransmissão; sem ela, vale
    /// `max(2 × tempo de resposta gravado, 1 s)`.
    pub udp_retransmit: Option<Duration>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_udp_peers: DEFAULT_MAX_UDP_PEERS,
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            timing: TimingMode::Recorded,
            seed: None,
            reconnect: true,
            udp_retransmit: None,
        }
    }
}

/// Recuo exponencial entre discagens quando não há modelo de reconexão.
#[derive(Debug)]
struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self { next: BACKOFF_START }
    }
}

impl Backoff {
    fn take(&mut self) -> Duration {
        let current = self.next;
        self.next = (current * 2).min(BACKOFF_CAP);
        current
    }

    fn reset(&mut self) {
        self.next = BACKOFF_START;
    }
}

/// A resposta a um pedido e a espera antes dela que um gancho pediu (`None`: a do modelo de tempo).
struct Answer {
    response: Response,
    delay: Option<Duration>,
}

/// A resposta a um pedido (quando há) e o que ela faz com a conexão.
struct Answered {
    answer: Option<Answer>,
    after: AfterReply,
}

/// O que uma resposta pede à conexão depois de sair: o fluxo do dispositivo e a troca de protocolo.
#[derive(Default)]
struct AfterReply {
    stream: StreamCommand,
    upgrade: Option<ConnectionUpgrade>,
}

/// Conexão TCP que trocou de protocolo: os bytes do peer vão para o tratador do gancho, não para a especificação.
struct Upgraded {
    name: String,
    handler: Box<dyn UpgradedConnection>,
}

/// Fluxo do dispositivo em curso numa sessão TCP: a fonte, o nome e o próximo pedaço com a hora em que sai.
struct Streaming {
    name: String,
    source: Box<dyn StreamSource>,
    due: Instant,
    bytes: Vec<u8>,
}

impl Streaming {
    /// Primeiro pedaço da fonte, contado a partir de agora; `None` quando a fonte já nasce vazia.
    fn start(name: String, mut source: Box<dyn StreamSource>) -> Option<Self> {
        let StreamItem { wait, bytes } = source.next_item()?;
        Some(Self {
            name,
            source,
            due: Instant::now() + wait,
            bytes,
        })
    }

    /// Passa ao pedaço seguinte, no ritmo da fonte; `false` quando ela acabou.
    fn advance(&mut self) -> bool {
        let Some(StreamItem { wait, bytes }) = self.source.next_item() else {
            return false;
        };
        let now = Instant::now();
        self.due += wait;
        if self.due + STREAM_CATCH_UP < now {
            self.due = now;
        }
        self.bytes = bytes;
        true
    }
}

/// O peer fechou ou derrubou a conexão.
fn peer_gone(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted
    )
}

/// O que acordou o laço de uma sessão TCP.
enum Wake {
    Read(usize),
    Spontaneous,
    Stream,
    Idle,
}

/// O simulador: um plano de resposta, um log de sessão e os limites. Clonar é barato (compartilha plano e log).
#[derive(Clone)]
pub struct Simulator {
    plan: Arc<Plan>,
    log: Arc<SessionLog>,
    options: Options,
    seed: u64,
    events: Arc<Vec<PreparedEvent>>,
    hooks: Arc<dyn Hooks>,
}

impl Simulator {
    pub fn new(plan: Plan, log: SessionLog, options: Options) -> Self {
        Self {
            plan: Arc::new(plan),
            log: Arc::new(log),
            options,
            seed: options.seed.unwrap_or_else(random_seed),
            events: Arc::new(Vec::new()),
            hooks: Arc::new(NoHooks),
        }
    }

    /// Instala os ganchos de comportamento (N5); sem eles o simulador segue só a especificação.
    pub fn with_hooks(mut self, hooks: Arc<dyn Hooks>) -> Self {
        self.hooks = hooks;
        self
    }

    /// Acrescenta o script de eventos; falha cedo se ele não casa com a especificação.
    pub fn with_events(mut self, script: &EventScript) -> Result<Self, SimError> {
        self.events = Arc::new(prepare(script, &self.plan)?);
        Ok(self)
    }

    /// A semente do sorteio de tempo desta execução.
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Estado e agenda de uma sessão nova; registra a semente no log.
    fn start_session(&self, session: u64) -> Result<(SessionState, Runtime), SimError> {
        let seed = session_seed(self.seed, session);
        let begin = Instant::now();
        let runtime = Runtime::new(&self.plan, self.options.timing, seed, begin, &self.events);
        let mut state = if runtime.drives_periodic() {
            self.plan.new_session_scheduled()
        } else {
            self.plan.new_session()
        };
        self.plan.begin(&mut state, begin.into_std());
        // A semente só importa (e só entra no log) quando há tempo medido ou eventos para sortear.
        if !self.plan.timing().is_empty() || !self.events.is_empty() {
            self.log.seed(session, self.seed, seed)?;
        }
        self.log.session_opened();
        self.hooks.session_opened(SessionOpened { session });
        Ok((state, runtime))
    }

    /// Silêncio do peer que encerra a sessão: o medido (ajustado pelo modo) ou o das opções.
    fn idle_timeout(&self) -> Duration {
        let mode = self.options.timing;
        match self.plan.timing().idle_timeout {
            Some(stats) if mode.follows_recording() => {
                let measured = Duration::try_from_secs_f64(stats.mean_ms / 1000.0).unwrap_or(self.options.idle_timeout);
                mode.apply(measured).max(Duration::from_millis(1))
            }
            _ => self.options.idle_timeout,
        }
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Papel servidor em TCP: atende cada conexão numa tarefa própria até `shutdown` resolver. As sessões em curso
    /// são encerradas junto. Erro de uma sessão vai para o log e não derruba as outras.
    pub async fn serve_tcp(&self, listener: TcpListener, shutdown: impl Future<Output = ()>) -> Result<(), SimError> {
        let mut sessions = JoinSet::new();
        let mut next_session = 0u64;
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                accepted = listener.accept() => {
                    let (stream, _peer) = accepted?;
                    next_session += 1;
                    let simulator = self.clone();
                    let session = next_session;
                    sessions.spawn(async move { simulator.run_logged(session, stream).await });
                }
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
        sessions.shutdown().await;
        Ok(())
    }

    /// Papel servidor sobre conexões que outro aceitou (uma porta dividida entre canais, um proxy): cada fluxo que
    /// chega por `incoming` vira uma sessão, como em [`Simulator::serve_tcp`]. Para quando `shutdown` resolve ou quando
    /// quem manda as conexões fecha o canal; as sessões em curso são encerradas junto.
    pub async fn serve_incoming<S>(
        &self,
        mut incoming: mpsc::Receiver<S>,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), SimError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut sessions = JoinSet::new();
        let mut next_session = 0u64;
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                received = incoming.recv() => {
                    let Some(stream) = received else { break };
                    next_session += 1;
                    let simulator = self.clone();
                    let session = next_session;
                    sessions.spawn(async move { simulator.run_logged(session, stream).await });
                }
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
        sessions.shutdown().await;
        Ok(())
    }

    /// Papel cliente em TCP: disca para `address` e roda uma sessão até o peer fechar ou ficar ocioso.
    pub async fn dial_tcp(&self, address: impl ToSocketAddrs) -> Result<(), SimError> {
        self.dial_tcp_as(1, address).await
    }

    async fn dial_tcp_as(&self, session: u64, address: impl ToSocketAddrs) -> Result<(), SimError> {
        let stream = self.connect_tcp(address).await?;
        self.run_stream(session, stream).await
    }

    async fn connect_tcp(&self, address: impl ToSocketAddrs) -> Result<TcpStream, SimError> {
        let stream = timeout(self.options.write_timeout, TcpStream::connect(address))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
        Ok(stream)
    }

    /// Cliente TCP que disca de novo quando a conexão termina (fechada pelo peer, erro de E/S ou fim da sessão), até
    /// `shutdown` resolver ou `max_sessions` sessões. O atraso é o medido (`reconnect_delay`) ou, sem modelo, um recuo
    /// exponencial de 1 s a 30 s; falha de conexão também é registrada e tentada de novo. Com `Options::reconnect`
    /// desligado, só o modelo de reconexão reabre a conexão, e qualquer falha encerra o cliente.
    pub async fn run_tcp_client<A>(
        &self,
        address: A,
        shutdown: impl Future<Output = ()>,
        max_sessions: Option<u32>,
    ) -> Result<(), SimError>
    where
        A: ToSocketAddrs + Clone,
    {
        // A sessão 0 não existe: a semente dela sorteia só o atraso de reconexão.
        let mut gaps = Runtime::new(
            &self.plan,
            self.options.timing,
            session_seed(self.seed, 0),
            Instant::now(),
            &[],
        );
        let mut backoff = Backoff::default();
        tokio::pin!(shutdown);
        let mut session = 0u64;
        loop {
            let connected = tokio::select! {
                () = &mut shutdown => return Ok(()),
                connected = self.connect_tcp(address.clone()) => connected,
            };
            let delay = match connected {
                Ok(stream) => {
                    session += 1;
                    let opened = Instant::now();
                    let ended = tokio::select! {
                        () = &mut shutdown => return Ok(()),
                        ended = self.run_stream(session, stream) => ended,
                    };
                    if let Err(failure) = ended {
                        if !self.options.reconnect {
                            return Err(failure);
                        }
                        self.log.error(session, &failure.to_string())?;
                    }
                    if max_sessions.is_some_and(|max| session >= u64::from(max)) {
                        return Ok(());
                    }
                    if opened.elapsed() >= BACKOFF_CAP {
                        backoff.reset();
                    }
                    self.redial_delay(&mut gaps, &mut backoff)
                }
                Err(failure) => {
                    if !self.options.reconnect {
                        return Err(failure);
                    }
                    self.log.error(session + 1, &format!("connection failed: {failure}"))?;
                    self.redial_delay(&mut gaps, &mut backoff)
                }
            };
            let Some(delay) = delay else {
                return Ok(());
            };
            self.log.reconnect(session + 1, delay)?;
            tokio::select! {
                () = &mut shutdown => return Ok(()),
                () = sleep(delay) => {}
            }
        }
    }

    /// Espera até a próxima discagem: a medida, ou o recuo; `None` quando não há como discar de novo.
    fn redial_delay(&self, gaps: &mut Runtime, backoff: &mut Backoff) -> Option<Duration> {
        match gaps.reconnect_delay(&self.plan) {
            Some(delay) => Some(delay),
            None => self.options.reconnect.then(|| backoff.take()),
        }
    }

    /// Papel servidor em UDP: cada peer ganha uma sessão. Não há abertura, porque não há peer a quem mandá-la.
    pub async fn serve_udp(&self, socket: UdpSocket, shutdown: impl Future<Output = ()>) -> Result<(), SimError> {
        let mut peers: HashMap<SocketAddr, UdpPeer> = HashMap::new();
        let result = self.udp_server_loop(&socket, &mut peers, shutdown).await;
        // Fecha as sessões dos peers ao sair, para os hooks verem o fim de cada uma.
        let mut open: Vec<_> = peers.into_values().collect();
        open.sort_by_key(|peer| peer.session);
        for peer in &open {
            self.notify_closed(peer.session, &peer.state);
        }
        result
    }

    /// Silêncio que encerra a sessão de um peer UDP: o `idle_timeout` gravado, ou o padrão das opções.
    fn udp_idle_timeout(&self) -> Duration {
        let mode = self.options.timing;
        match self.plan.timing().idle_timeout {
            Some(stats) if mode.follows_recording() => {
                let measured =
                    Duration::try_from_secs_f64(stats.mean_ms / 1000.0).unwrap_or(self.options.udp_idle_timeout);
                mode.apply(measured).max(Duration::from_millis(1))
            }
            _ => self.options.udp_idle_timeout,
        }
    }

    /// Janela em que um pedido idêntico ao anterior é retransmissão: a das opções, ou o dobro do tempo de resposta
    /// gravado do tipo da resposta, nunca abaixo de um segundo (um cliente real retransmite bem depois do tempo médio
    /// de resposta).
    fn retransmission_window(&self, response: &Response) -> Duration {
        if let Some(window) = self.options.udp_retransmit {
            return window;
        }
        self.plan
            .kind_of(&response.type_id)
            .and_then(|kind| self.plan.timing().response.get(&kind))
            .and_then(|stats| Duration::try_from_secs_f64(stats.mean_ms * 2.0 / 1000.0).ok())
            .map_or(RETRANSMISSION_WINDOW_DEFAULT, |twice| {
                twice.max(RETRANSMISSION_WINDOW_DEFAULT)
            })
    }

    /// Fecha a sessão de um peer que ficou calado: resumo no log, gancho `SessionClosed`.
    fn expire_udp_peers(
        &self,
        peers: &mut HashMap<SocketAddr, UdpPeer>,
        now: Instant,
        idle: Duration,
    ) -> Result<(), SimError> {
        let mut expired: Vec<SocketAddr> = peers
            .iter()
            .filter(|(_, peer)| now.saturating_duration_since(peer.last_seen) >= idle)
            .map(|(addr, _)| *addr)
            .collect();
        expired.sort_by_key(|addr| peers.get(addr).map(|peer| peer.session));
        for addr in expired {
            if let Some(peer) = peers.remove(&addr) {
                self.log_summary(peer.session, &peer.state)?;
            }
        }
        Ok(())
    }

    /// Manda as mensagens sem pedido (gravadas, periódicas, de evento) que já estão devidas a cada peer vivo.
    async fn send_udp_unprompted(
        &self,
        socket: &UdpSocket,
        peers: &mut HashMap<SocketAddr, UdpPeer>,
    ) -> Result<(), SimError> {
        let mut order: Vec<SocketAddr> = peers.keys().copied().collect();
        order.sort_by_key(|addr| peers.get(addr).map(|peer| peer.session));
        for addr in order {
            let Some(peer) = peers.get_mut(&addr) else { continue };
            let session = peer.session;
            for mut unprompted in self.plan.due_initiatives(&mut peer.state, Instant::now().into_std()) {
                if self.shape_spontaneous(session, &peer.state, &mut unprompted.response)? {
                    self.log.sent_unprompted(session, &unprompted)?;
                    self.send_datagram(socket, Some(addr), &unprompted.response).await?;
                }
            }
            for mut spontaneous in peer
                .runtime
                .due(&self.plan, &mut peer.state, &self.events, Instant::now())
            {
                if self.shape_spontaneous(session, &peer.state, &mut spontaneous.response)? {
                    self.log.sent_spontaneous(session, &spontaneous)?;
                    self.send_datagram(socket, Some(addr), &spontaneous.response).await?;
                }
            }
        }
        Ok(())
    }

    async fn udp_server_loop(
        &self,
        socket: &UdpSocket,
        peers: &mut HashMap<SocketAddr, UdpPeer>,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), SimError> {
        let mut buffer = vec![0u8; self.options.max_message_bytes];
        let mut next_session = 0u64;
        let mut noted_series = false;
        let idle = self.udp_idle_timeout();
        tokio::pin!(shutdown);
        loop {
            self.expire_udp_peers(peers, Instant::now(), idle)?;
            self.send_udp_unprompted(socket, peers).await?;
            let wake = peers
                .values()
                .flat_map(|peer| [Some(peer.last_seen + idle), self.next_wake(&peer.state, &peer.runtime)])
                .flatten()
                .min();
            let (length, peer_addr) = tokio::select! {
                () = &mut shutdown => return Ok(()),
                received = socket.recv_from(&mut buffer) => received?,
                () = sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => continue,
            };
            let now = Instant::now();
            // O peer que falou depois do silêncio limite abre sessão nova, mesmo que o ciclo ainda não o tenha fechado.
            self.expire_udp_peers(peers, now, idle)?;
            if !peers.contains_key(&peer_addr) {
                if peers.len() >= self.options.max_udp_peers {
                    self.log
                        .error(0, &format!("ignored datagram from {peer_addr}: too many peers"))?;
                    continue;
                }
                next_session += 1;
                let (state, runtime) = self.start_session(next_session)?;
                peers.insert(
                    peer_addr,
                    UdpPeer {
                        session: next_session,
                        state,
                        runtime,
                        last_seen: now,
                        last_exchange: None,
                    },
                );
                if peers.len() > 1 && !noted_series {
                    noted_series = true;
                    self.log.note("UDP peers are served in series")?;
                }
            }
            let Some(peer) = peers.get_mut(&peer_addr) else {
                continue;
            };
            peer.last_seen = now;
            let datagram = &buffer[..length];
            let session = peer.session;
            // Pedido idêntico ao anterior dentro da janela: o cliente retransmitiu, e a resposta se repete sem
            // andar a máquina de estados, os contadores nem os dados guardados. Só vale para tipo com id de pedido
            // ecoado; sem eco, o pedido idêntico é novo e segue o rodízio da spec.
            if let Some(last) = &peer.last_exchange
                && last.request == datagram
                && self
                    .plan
                    .request_type_of(datagram)
                    .is_some_and(|id| self.plan.request_has_echo(id))
                && now.saturating_duration_since(last.at) <= self.retransmission_window(&last.response)
            {
                let response = last.response.clone();
                self.log.retransmission(session, datagram, &response)?;
                self.send_datagram(socket, Some(peer_addr), &response).await?;
                continue;
            }
            if let Some(Answer { response, delay }) = self.answer(session, &mut peer.state, datagram)?.answer {
                // O servidor UDP atende os peers em série: a espera do tempo de resposta atrasa os demais.
                sleep(delay.unwrap_or_else(|| peer.runtime.response_delay(&self.plan, &response))).await;
                self.log.sent(session, &response)?;
                self.send_datagram(socket, Some(peer_addr), &response).await?;
                peer.last_exchange = Some(LastExchange {
                    request: datagram.to_vec(),
                    at: now,
                    response,
                });
            } else {
                peer.last_exchange = None;
            }
        }
    }

    /// Papel cliente em UDP: `socket` já está conectado ao peer. Manda o que a especificação marca como iniciativa do
    /// dispositivo e responde até o peer ficar ocioso.
    pub async fn dial_udp(&self, socket: UdpSocket) -> Result<(), SimError> {
        let session = 1;
        let (mut state, mut runtime) = self.start_session(session)?;
        let result = self.udp_client_loop(session, &mut state, &mut runtime, &socket).await;
        self.log_summary(session, &state)?;
        result
    }

    async fn udp_client_loop(
        &self,
        session: u64,
        state: &mut SessionState,
        runtime: &mut Runtime,
        socket: &UdpSocket,
    ) -> Result<(), SimError> {
        let mut buffer = vec![0u8; self.options.max_message_bytes];
        let idle = self.idle_timeout();
        let mut idle_until = Instant::now() + idle;
        loop {
            for mut unprompted in self.plan.due_initiatives(state, Instant::now().into_std()) {
                if self.shape_spontaneous(session, state, &mut unprompted.response)? {
                    self.log.sent_unprompted(session, &unprompted)?;
                    self.send_datagram(socket, None, &unprompted.response).await?;
                }
            }
            for mut spontaneous in runtime.due(&self.plan, state, &self.events, Instant::now()) {
                if self.shape_spontaneous(session, state, &mut spontaneous.response)? {
                    self.log.sent_spontaneous(session, &spontaneous)?;
                    self.send_datagram(socket, None, &spontaneous.response).await?;
                }
            }
            let wake = self.next_wake(state, runtime);
            let received = tokio::select! {
                received = socket.recv(&mut buffer) => received?,
                () = sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => continue,
                () = sleep_until(idle_until) => return Ok(()),
            };
            idle_until = Instant::now() + idle;
            if let Some(Answer { response, delay }) = self.answer(session, state, &buffer[..received])?.answer {
                sleep(delay.unwrap_or_else(|| runtime.response_delay(&self.plan, &response))).await;
                self.log.sent(session, &response)?;
                self.send_datagram(socket, None, &response).await?;
            }
        }
    }

    /// Resumo do fim da sessão, com o estado final e os desvios quando a spec tem máquina de estados.
    fn log_summary(&self, session: u64, state: &SessionState) -> Result<(), SimError> {
        self.log
            .summary(session, state.unknown_requests(), state.sent_unprompted())?;
        if let Some(current) = state.conversation_state() {
            self.log.state_summary(session, current, state.state_deviations())?;
        }
        self.notify_closed(session, state);
        Ok(())
    }

    fn notify_closed(&self, session: u64, state: &SessionState) {
        self.hooks.session_closed(SessionClosed {
            session,
            unknown_requests: state.unknown_requests(),
            sent_unprompted: state.sent_unprompted(),
            conversation_state: state.conversation_state(),
        });
    }

    /// Quando a próxima mensagem espontânea (gravada, periódica ou de evento) fica devida; `None` se não há.
    fn next_wake(&self, state: &SessionState, runtime: &Runtime) -> Option<Instant> {
        let recorded = self.plan.next_initiative_at(state).map(Instant::from_std);
        [recorded, runtime.next_at()].into_iter().flatten().min()
    }

    /// Uma sessão sobre qualquer fluxo de bytes. Termina quando o peer fecha, fica ocioso ou falha. O resumo da
    /// sessão (pedidos sem gravação, mensagens espontâneas) vai para o log em qualquer desfecho.
    pub async fn run_stream<S>(&self, session: u64, mut stream: S) -> Result<(), SimError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (mut state, mut runtime) = self.start_session(session)?;
        let result = self.stream_loop(session, &mut state, &mut runtime, &mut stream).await;
        self.log_summary(session, &state)?;
        result
    }

    async fn stream_loop<S>(
        &self,
        session: u64,
        state: &mut SessionState,
        runtime: &mut Runtime,
        stream: &mut S,
    ) -> Result<(), SimError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut buffer: Vec<u8> = Vec::new();
        let mut chunk = [0u8; READ_CHUNK_BYTES];
        let idle = self.idle_timeout();
        let mut idle_until = Instant::now() + idle;
        let mut streaming: Option<Streaming> = None;
        let mut upgraded: Option<Upgraded> = None;
        // Cliente de mídia costuma derrubar a conexão logo depois do fim do fluxo (TEARDOWN e reset): também é fim.
        // Numa conexão trocada de protocolo, o reset do peer também é o jeito comum de terminar.
        let mut streamed = false;
        loop {
            for mut unprompted in self.plan.due_initiatives(state, Instant::now().into_std()) {
                if self.shape_spontaneous(session, state, &mut unprompted.response)? {
                    self.log.sent_unprompted(session, &unprompted)?;
                    self.write_bytes(stream, &unprompted.response.bytes).await?;
                }
            }
            for mut spontaneous in runtime.due(&self.plan, state, &self.events, Instant::now()) {
                if self.shape_spontaneous(session, state, &mut spontaneous.response)? {
                    self.log.sent_spontaneous(session, &spontaneous)?;
                    self.write_bytes(stream, &spontaneous.response.bytes).await?;
                }
            }
            let wake = self.next_wake(state, runtime);
            let stream_due = streaming.as_ref().map(|running| running.due);
            // Com o fluxo do dispositivo no ar a sessão não fica ociosa: é o dispositivo que fala.
            let woke = tokio::select! {
                read = stream.read(&mut chunk) => match read {
                    Ok(read) => Wake::Read(read),
                    Err(err) if (streamed || streaming.is_some() || upgraded.is_some()) && peer_gone(&err) => {
                        self.end_connection(session, &mut streaming, &mut upgraded, "the peer closed the connection")?;
                        return Ok(());
                    }
                    Err(err) => return Err(err.into()),
                },
                () = sleep_until(wake.unwrap_or_else(Instant::now)), if wake.is_some() => Wake::Spontaneous,
                () = sleep_until(stream_due.unwrap_or_else(Instant::now)), if stream_due.is_some() => Wake::Stream,
                () = sleep_until(idle_until), if streaming.is_none() => Wake::Idle,
            };
            let read = match woke {
                Wake::Read(read) => read,
                Wake::Spontaneous => continue,
                Wake::Idle => {
                    self.end_connection(session, &mut streaming, &mut upgraded, "the peer went silent")?;
                    return Ok(());
                }
                Wake::Stream => {
                    if let Some(running) = streaming.as_mut() {
                        // O peer que some no meio do fluxo encerra a sessão como um fechamento, não como erro: é o
                        // jeito comum de um cliente de mídia parar.
                        match self.write_bytes(stream, &running.bytes).await {
                            Err(SimError::Io(err)) if peer_gone(&err) => {
                                self.end_connection(
                                    session,
                                    &mut streaming,
                                    &mut upgraded,
                                    "the peer closed the connection",
                                )?;
                                return Ok(());
                            }
                            written => written?,
                        }
                        self.log.streamed(&running.name, running.bytes.len());
                        if !running.advance() {
                            self.end_stream(session, &mut streaming, "the stream source ended")?;
                            idle_until = Instant::now() + idle;
                        }
                    }
                    continue;
                }
            };
            idle_until = Instant::now() + idle;
            if read == 0 {
                if !buffer.is_empty() && upgraded.is_none() {
                    self.handle_stream_message(session, state, runtime, stream, &buffer)
                        .await?;
                }
                self.end_connection(session, &mut streaming, &mut upgraded, "the peer closed the connection")?;
                return Ok(());
            }
            buffer.extend_from_slice(&chunk[..read]);
            // Depois da troca de protocolo nenhuma mensagem é enquadrada pela especificação.
            while upgraded.is_none() {
                let length = match self.plan.next_frame(&buffer) {
                    Frame::Incomplete => break,
                    Frame::Complete(length) => length,
                    Frame::Unrecognized => self.plan.unrecognized_length(&buffer),
                };
                let message: Vec<u8> = buffer.drain(..length).collect();
                let after = match self
                    .handle_stream_message(session, state, runtime, stream, &message)
                    .await
                {
                    Err(SimError::Io(err)) if (streamed || streaming.is_some()) && peer_gone(&err) => {
                        self.end_stream(session, &mut streaming, "the peer closed the connection")?;
                        return Ok(());
                    }
                    handled => handled?,
                };
                self.steer_stream(session, &mut streaming, after.stream)?;
                streamed |= streaming.is_some();
                if let Some(upgrade) = after.upgrade {
                    upgraded = self.start_upgrade(session, upgrade)?;
                }
                // A resposta pode ter esperado (long-poll de um gancho): o silêncio do peer conta a partir dela.
                idle_until = Instant::now() + idle;
            }
            // O que sobrou depois da troca (o peer pode mandar logo atrás do pedido) já é do novo protocolo.
            if let Some(running) = upgraded.as_mut()
                && !buffer.is_empty()
            {
                let reply = running.handler.on_bytes(&mut buffer);
                let written = if reply.bytes.is_empty() {
                    Ok(())
                } else {
                    self.write_bytes(stream, &reply.bytes).await
                };
                match written {
                    Err(SimError::Io(err)) if peer_gone(&err) => {
                        self.end_connection(session, &mut streaming, &mut upgraded, "the peer closed the connection")?;
                        return Ok(());
                    }
                    written => written?,
                }
                if reply.close {
                    self.end_connection(session, &mut streaming, &mut upgraded, "closed by the hook")?;
                    return Ok(());
                }
            }
            if buffer.len() > self.options.max_message_bytes {
                return Err(SimError::MessageTooLarge {
                    limit: self.options.max_message_bytes,
                });
            }
        }
    }

    /// Aplica à sessão o que a resposta pediu ao fluxo do dispositivo. Início e fim do fluxo vão para o log; os
    /// pedaços, só para os contadores.
    fn steer_stream(
        &self,
        session: u64,
        streaming: &mut Option<Streaming>,
        command: StreamCommand,
    ) -> Result<(), SimError> {
        match command {
            StreamCommand::Keep => {}
            StreamCommand::Stop => {
                if streaming.is_some() {
                    self.end_stream(session, streaming, "stopped by a hook")?;
                }
            }
            StreamCommand::Start(started) => {
                if streaming.is_some() {
                    self.end_stream(session, streaming, "replaced by a new stream")?;
                }
                let name = started.name().to_owned();
                let Some(source) = started.take() else {
                    self.log.hook_note(
                        session,
                        &name,
                        "stream not started: another session already took its source",
                    )?;
                    return Ok(());
                };
                *streaming = Streaming::start(name.clone(), source);
                let detail = if streaming.is_some() {
                    "stream started"
                } else {
                    "stream not started: the source is empty"
                };
                self.log.hook_note(session, &name, detail)?;
            }
        }
        Ok(())
    }

    /// Passa a conexão ao tratador da troca de protocolo; `None` quando outra sessão já o tirou.
    fn start_upgrade(&self, session: u64, upgrade: ConnectionUpgrade) -> Result<Option<Upgraded>, SimError> {
        let name = upgrade.name().to_owned();
        let Some(handler) = upgrade.take() else {
            self.log.hook_note(
                session,
                &name,
                "connection not upgraded: another session already took its handler",
            )?;
            return Ok(None);
        };
        self.log.hook_note(session, &name, "connection upgraded")?;
        Ok(Some(Upgraded { name, handler }))
    }

    /// Fim da conexão: encerra o fluxo e a troca de protocolo em curso, cada um com a sua entrada no log.
    fn end_connection(
        &self,
        session: u64,
        streaming: &mut Option<Streaming>,
        upgraded: &mut Option<Upgraded>,
        why: &str,
    ) -> Result<(), SimError> {
        self.end_stream(session, streaming, why)?;
        if let Some(ended) = upgraded.take() {
            self.log
                .hook_note(session, &ended.name, &format!("upgraded connection ended: {why}"))?;
        }
        Ok(())
    }

    fn end_stream(&self, session: u64, streaming: &mut Option<Streaming>, why: &str) -> Result<(), SimError> {
        if let Some(ended) = streaming.take() {
            self.log
                .hook_note(session, &ended.name, &format!("stream ended: {why}"))?;
        }
        Ok(())
    }

    /// Roda a sessão e leva a falha dela para o log, porque ninguém a aguarda.
    async fn run_logged<S>(&self, session: u64, mut stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        // O fluxo só fecha depois do log da falha: quem espera o fechamento já encontra a entrada.
        if let Err(failure) = self.run_stream(session, &mut stream).await
            && let Err(log_failure) = self.log.error(session, &failure.to_string())
        {
            eprintln!("session {session} failed ({failure}) and the session log is unwritable ({log_failure})");
        }
    }

    async fn handle_stream_message<S>(
        &self,
        session: u64,
        state: &mut SessionState,
        runtime: &mut Runtime,
        stream: &mut S,
        message: &[u8],
    ) -> Result<AfterReply, SimError>
    where
        S: AsyncWrite + Unpin,
    {
        let answered = self.answer(session, state, message)?;
        if let Some(Answer { response, delay }) = answered.answer {
            sleep(delay.unwrap_or_else(|| runtime.response_delay(&self.plan, &response))).await;
            self.write_stream(stream, session, &response).await?;
        }
        Ok(answered.after)
    }

    /// Registra a mensagem recebida e decide a resposta e quanto esperar antes dela (`None`: o modelo de tempo).
    fn answer(&self, session: u64, state: &mut SessionState, message: &[u8]) -> Result<Answered, SimError> {
        if let Some(outcome) = self.refuse_write(session, state, message)? {
            return Ok(Answered {
                answer: outcome.map(|response| Answer { response, delay: None }),
                after: AfterReply::default(),
            });
        }
        let reply = self.plan.respond(state, message);
        // Pedido de prova errada não libera as mensagens espontâneas.
        if reply.request_type.is_some() && !self.plan.proof_fails(message) {
            self.plan.note_request(state, Instant::now().into_std());
        }
        // Pedido recusado pela política `strict` não é "sem gravação": o log o registra como recusa.
        let refused = reply.trace.as_ref().is_some_and(|trace| trace.refused);
        // Sem resposta do plano e sem recusa: o gancho `answer_unknown` tem a vez antes do silêncio.
        let hooked = if reply.response.is_none() && !refused && !self.plan.proof_fails(message) {
            let call = Call::new(
                &self.plan,
                (self.log.instance(), session),
                reply.request_type.as_deref().unwrap_or(""),
                state.conversation_state(),
                message,
                &[],
            );
            self.hooks.answer_unknown(&call)
        } else {
            None
        };
        let unanswered = (reply.response.is_none() && !refused && hooked.is_none())
            .then(|| ResponseFidelity::fallback(camazotz_spec::FallbackReason::UnknownRequest));
        match &reply.trace {
            Some(trace) => {
                self.log
                    .received_in_state(session, reply.request_type.as_deref(), message, unanswered, trace)?;
            }
            None => self
                .log
                .received(session, reply.request_type.as_deref(), message, unanswered)?,
        }
        if let Some(hooked) = hooked {
            state.answered_by_hook();
            return Ok(Answered {
                answer: Some(Answer {
                    response: Response {
                        type_id: hooked.message_type,
                        bytes: hooked.bytes,
                        fidelity: ResponseFidelity::at(camazotz_spec::FidelityLevel::Behavior),
                        rewrite_reason: Some("hook: answer_unknown".to_owned()),
                        selection: None,
                        state_step: None,
                    },
                    delay: hooked.delay,
                }),
                after: AfterReply {
                    stream: hooked.stream,
                    upgrade: hooked.upgrade,
                },
            });
        }
        let Some(mut response) = reply.response else {
            return Ok(Answered {
                answer: None,
                after: AfterReply::default(),
            });
        };
        let (kept, after) = self.shape_reply(session, state, message, &mut response)?;
        Ok(Answered {
            answer: kept.map(|delay| Answer { response, delay }),
            after,
        })
    }

    /// Consulta `on_write` quando o pedido é uma escrita. `Some` quando o gancho a recusou: o pedido fica no log, nada
    /// é guardado, a sessão não anda, e o conteúdo é a resposta de recusa do gancho (se ele deu uma).
    fn refuse_write(
        &self,
        session: u64,
        state: &SessionState,
        message: &[u8],
    ) -> Result<Option<Option<Response>>, SimError> {
        let Some(request_type) = self
            .plan
            .request_type_of(message)
            .filter(|id| self.plan.writes_data(id) && !self.plan.proof_fails(message))
        else {
            return Ok(None);
        };
        let call = Call::new(
            &self.plan,
            (self.log.instance(), session),
            request_type,
            state.conversation_state(),
            message,
            &[],
        );
        let WriteDecision::Reject(rejection) = self.hooks.on_write(&call) else {
            return Ok(None);
        };
        self.log
            .refused_by_hook(session, Some(request_type), message, &rejection.reason)?;
        let reply = rejection.reply.map(|(type_id, bytes)| Response {
            type_id,
            bytes,
            fidelity: ResponseFidelity::at(camazotz_spec::FidelityLevel::Behavior),
            rewrite_reason: Some(format!("hook: on_write refused ({})", rejection.reason)),
            selection: None,
            state_step: None,
        });
        Ok(Some(reply))
    }

    /// Deixa o gancho `before_respond` editar a resposta. `None` quando ele a suprimiu; senão, a espera que ele pediu
    /// (`None` dentro: a do modelo de tempo). Junto, o que o gancho pediu à conexão (fluxo, troca de protocolo).
    fn shape_reply(
        &self,
        session: u64,
        state: &SessionState,
        request: &[u8],
        response: &mut Response,
    ) -> Result<(Option<Option<Duration>>, AfterReply), SimError> {
        let call = Call::new(
            &self.plan,
            (self.log.instance(), session),
            &response.type_id,
            state.conversation_state(),
            request,
            &response.bytes,
        );
        let mut edit = ReplyEdit::default();
        self.hooks.before_respond(&call, &mut edit);
        let type_id = response.type_id.clone();
        let kept = self.finish_edit(session, response, Some(request), &edit, "before_respond", &type_id)?;
        let after = AfterReply {
            stream: edit.stream,
            upgrade: edit.upgrade,
        };
        Ok((kept.then_some(edit.delay), after))
    }

    /// Como [`Simulator::shape_reply`], para uma mensagem espontânea (sem pedido).
    fn shape_spontaneous(&self, session: u64, state: &SessionState, response: &mut Response) -> Result<bool, SimError> {
        let call = Call::new(
            &self.plan,
            (self.log.instance(), session),
            &response.type_id,
            state.conversation_state(),
            &[],
            &response.bytes,
        );
        let mut edit = ReplyEdit::default();
        self.hooks.on_spontaneous(&call, &mut edit);
        let type_id = response.type_id.clone();
        self.finish_edit(session, response, None, &edit, "on_spontaneous", &type_id)
    }

    fn finish_edit(
        &self,
        session: u64,
        response: &mut Response,
        request: Option<&[u8]>,
        edit: &ReplyEdit,
        origin: &str,
        type_id: &str,
    ) -> Result<bool, SimError> {
        if edit.suppressed {
            self.log
                .hook_note(session, type_id, &format!("hook {origin} suppressed the message"))?;
            return Ok(false);
        }
        if let Err(reason) = apply_edit(&self.plan, response, request, edit, origin) {
            // Edição que não cabe na mensagem não derruba a sessão: sai o que o simulador montou, e o log diz o porquê.
            self.log
                .hook_note(session, type_id, &format!("hook {origin} edit not applied: {reason}"))?;
        }
        Ok(true)
    }

    async fn write_stream<S>(&self, stream: &mut S, session: u64, response: &Response) -> Result<(), SimError>
    where
        S: AsyncWrite + Unpin,
    {
        // O log vem antes da escrita: quem lê a resposta já encontra a entrada, e uma escrita que falha deixa o erro
        // logo depois dela.
        self.log.sent(session, response)?;
        self.write_bytes(stream, &response.bytes).await
    }

    async fn write_bytes<S>(&self, stream: &mut S, bytes: &[u8]) -> Result<(), SimError>
    where
        S: AsyncWrite + Unpin,
    {
        timeout(self.options.write_timeout, async {
            stream.write_all(bytes).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))??;
        Ok(())
    }

    /// `peer` é `None` quando o socket já está conectado.
    async fn send_datagram(
        &self,
        socket: &UdpSocket,
        peer: Option<SocketAddr>,
        response: &Response,
    ) -> Result<(), SimError> {
        let write = async {
            match peer {
                Some(peer) => socket.send_to(&response.bytes, peer).await,
                None => socket.send(&response.bytes).await,
            }
        };
        timeout(self.options.write_timeout, write)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "send timed out"))??;
        Ok(())
    }
}
