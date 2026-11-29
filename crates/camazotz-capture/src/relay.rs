//! `relay`: proxy TCP entre o cliente legítimo e o dispositivo que grava cada bloco de bytes e repassa sem alterar.
//!
//! O relay escuta em `listen` e, para cada conexão aceita, conecta em `upstream` (o único endereço de saída que ele
//! usa, declarado na configuração). O papel diz quem é quem:
//!
//! - [`DeviceRole::Server`]: o cliente legítimo conecta no relay e o relay conecta no dispositivo (`upstream`).
//! - [`DeviceRole::Client`]: o dispositivo disca para o relay e o relay conecta no servidor real (`upstream`).
//!
//! O formato da gravação está documentado no módulo [`recording`].

#[cfg(unix)]
pub mod control;
#[cfg(not(unix))]
mod control {
    //! Sem socket Unix não há canal de controle: o relay grava, só que sem marcas.
    use std::io;

    use tokio::sync::mpsc;

    use super::{Clock, Entry};

    pub(super) const MAX_CONTROL_CONNECTIONS: usize = 1;
    pub(super) struct ControlListener;
    pub(super) struct Stream;

    impl ControlListener {
        pub(super) async fn accept(&self) -> io::Result<Stream> {
            std::future::pending().await
        }
    }

    pub(super) async fn serve(_stream: Stream, _clock: Clock, _records: mpsc::Sender<Entry>) {}
}
pub mod recording;

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use crate::{DeviceRole, Direction};
pub use recording::{Entry, MAX_ACTION, MAX_PAYLOAD, Mark, Record, RecordingError, RecordingReader, RecordingWriter};

const READ_BLOCK: usize = 16 * 1024;
const RECORD_QUEUE: usize = 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_MAX_SESSIONS: usize = 64;

const _: () = assert!(READ_BLOCK <= MAX_PAYLOAD);

/// Fonte de tempo em nanossegundos desde a época Unix (UTC); injetável para testes determinísticos.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Relógio do sistema. Antes da época vale 0 e depois do ano 2554 satura em `u64::MAX`.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
    })
}

/// Configuração do relay.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Papel do dispositivo na conexão.
    pub role: DeviceRole,
    /// Endereço em que o relay escuta.
    pub listen: SocketAddr,
    /// Único destino a que o relay conecta.
    pub upstream: SocketAddr,
    /// Tempo máximo para conectar no `upstream`.
    pub connect_timeout: Duration,
    /// Tempo máximo sem nenhum byte em qualquer direção (e para uma escrita parada) antes de encerrar a sessão.
    pub idle_timeout: Duration,
    /// Conexões simultâneas; as excedentes são fechadas na hora.
    pub max_sessions: usize,
    /// Socket Unix em que o relay recebe `camazotz mark`; sem ele a gravação não tem marcas. Ver [`control`].
    #[cfg(unix)]
    pub control: Option<PathBuf>,
}

impl RelayConfig {
    /// Configuração com os limites padrão.
    pub fn new(role: DeviceRole, listen: SocketAddr, upstream: SocketAddr) -> Self {
        Self {
            role,
            listen,
            upstream,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_sessions: DEFAULT_MAX_SESSIONS,
            #[cfg(unix)]
            control: None,
        }
    }
}

/// Falha que derruba o relay (falha de uma sessão só entra no [`RelayReport`]).
#[derive(Debug)]
pub enum RelayError {
    /// Não foi possível escutar no endereço pedido.
    Bind(io::Error),
    /// O `accept` falhou.
    Accept(io::Error),
    /// A gravação falhou; sem ela o relay não segue.
    Recording(RecordingError),
    /// `max_sessions` igual a zero.
    NoSessionSlots,
    /// Não foi possível abrir o canal de controle.
    Control(io::Error),
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(e) => write!(f, "cannot listen: {e}"),
            Self::Accept(e) => write!(f, "accept failed: {e}"),
            Self::Recording(e) => write!(f, "recording failed: {e}"),
            Self::NoSessionSlots => write!(f, "max_sessions must be at least 1"),
            Self::Control(e) => write!(f, "cannot open the control socket: {e}"),
        }
    }
}

impl std::error::Error for RelayError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind(e) | Self::Accept(e) | Self::Control(e) => Some(e),
            Self::Recording(e) => Some(e),
            Self::NoSessionSlots => None,
        }
    }
}

/// Contagem final de um [`Relay::run`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayReport {
    /// Conexões aceitas e atendidas.
    pub sessions_accepted: u64,
    /// Sessões que terminaram em erro (upstream inalcançável, reset, inatividade).
    pub sessions_failed: u64,
    /// Conexões fechadas por exceder `max_sessions`.
    pub sessions_rejected: u64,
    /// Descrição do erro da última sessão que falhou, para diagnóstico.
    pub last_failure: Option<String>,
}

/// Motivo do fim anormal de uma sessão.
#[derive(Debug)]
enum SessionError {
    Connect(io::Error),
    ConnectTimeout,
    Io(io::Error),
    Idle,
    /// O escritor da gravação parou: erro fatal para o relay inteiro.
    RecordingClosed,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "cannot connect to upstream: {e}"),
            Self::ConnectTimeout => write!(f, "connecting to upstream timed out"),
            Self::Io(e) => write!(f, "session I/O error: {e}"),
            Self::Idle => write!(f, "session idle timeout"),
            Self::RecordingClosed => write!(f, "recording writer stopped"),
        }
    }
}

/// Relay ligado a uma porta, pronto para [`run`](Relay::run).
pub struct Relay {
    listener: TcpListener,
    config: RelayConfig,
    clock: Clock,
    records: mpsc::Sender<Entry>,
    control: Option<control::ControlListener>,
    writer: JoinHandle<Result<(), RecordingError>>,
}

impl Relay {
    /// Escuta em `config.listen` e grava em `out` (cabeçalho escrito já aqui, para falhar cedo).
    pub async fn bind<W: io::Write + Send + 'static>(config: RelayConfig, out: W) -> Result<Self, RelayError> {
        if config.max_sessions == 0 {
            return Err(RelayError::NoSessionSlots);
        }
        let listener = TcpListener::bind(config.listen).await.map_err(RelayError::Bind)?;
        #[cfg(unix)]
        let control = config
            .control
            .as_deref()
            .map(control::ControlListener::bind)
            .transpose()
            .map_err(RelayError::Control)?;
        #[cfg(not(unix))]
        let control: Option<control::ControlListener> = None;
        let mut recording = RecordingWriter::new(out, config.role).map_err(RelayError::Recording)?;
        let (records, mut queue) = mpsc::channel::<Entry>(RECORD_QUEUE);
        // Escrita síncrona fica fora das tarefas de rede, numa thread própria.
        let writer = tokio::task::spawn_blocking(move || {
            while let Some(entry) = queue.blocking_recv() {
                recording.write_entry(&entry)?;
            }
            Ok(())
        });
        Ok(Self {
            listener,
            config,
            clock: system_clock(),
            records,
            control,
            writer,
        })
    }

    /// Troca o relógio (testes).
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Endereço em que o relay escuta de fato (útil com porta 0).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Atende conexões até `shutdown` completar; encerra as sessões abertas e esvazia a gravação.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<RelayReport, RelayError> {
        let Self {
            listener,
            config,
            clock,
            records,
            control,
            mut writer,
        } = self;
        let slots = Arc::new(Semaphore::new(config.max_sessions));
        let mut sessions: JoinSet<Result<(), SessionError>> = JoinSet::new();
        let mut report = RelayReport::default();
        let mut next_id: u64 = 0;
        let mut fatal: Option<RelayError> = None;
        // O escritor só termina sozinho se falhar (o canal segue aberto por `records`): vigiá-lo evita depender de
        // uma próxima sessão tentar enviar para descobrir a falha.
        let mut writer_outcome = None;
        tokio::pin!(shutdown);
        let control_slots = Arc::new(Semaphore::new(control::MAX_CONTROL_CONNECTIONS));
        let mut control_tasks: JoinSet<()> = JoinSet::new();

        loop {
            tokio::select! {
                () = &mut shutdown => break,
                finished = &mut writer => {
                    writer_outcome = Some(finished);
                    break;
                }
                accepted = listener.accept() => {
                    let stream = match accepted {
                        Ok((stream, _peer)) => stream,
                        Err(e) => { fatal = Some(RelayError::Accept(e)); break; }
                    };
                    let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                        report.sessions_rejected += 1;
                        continue;
                    };
                    next_id += 1;
                    report.sessions_accepted += 1;
                    let ctx = SessionContext {
                        id: next_id,
                        role: config.role,
                        upstream: config.upstream,
                        connect_timeout: config.connect_timeout,
                        idle_timeout: config.idle_timeout,
                        clock: Arc::clone(&clock),
                        records: records.clone(),
                    };
                    sessions.spawn(async move {
                        let outcome = run_session(stream, ctx).await;
                        drop(permit);
                        outcome
                    });
                }
                accepted = accept_control(&control) => {
                    // Falha ao aceitar no canal de controle não derruba a gravação.
                    if let (Ok(stream), Ok(permit)) = (accepted, Arc::clone(&control_slots).try_acquire_owned()) {
                        let (clock, records) = (Arc::clone(&clock), records.clone());
                        control_tasks.spawn(async move {
                            control::serve(stream, clock, records).await;
                            drop(permit);
                        });
                    }
                }
                Some(_) = control_tasks.join_next(), if !control_tasks.is_empty() => {}
                Some(joined) = sessions.join_next(), if !sessions.is_empty() => {
                    match joined {
                        Ok(Ok(())) => {}
                        Ok(Err(SessionError::RecordingClosed)) => break,
                        Ok(Err(cause)) => {
                            report.sessions_failed += 1;
                            report.last_failure = Some(cause.to_string());
                        }
                        Err(cause) => {
                            report.sessions_failed += 1;
                            report.last_failure = Some(cause.to_string());
                        }
                    }
                }
            }
        }

        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
        {
            control_tasks.abort_all();
            while control_tasks.join_next().await.is_some() {}
            // Dono do socket: sai do disco junto com o relay.
            drop(control);
        }
        drop(records);
        let finished = match writer_outcome {
            Some(finished) => finished,
            None => writer.await,
        };
        let written = finished.map_err(|e| RelayError::Recording(RecordingError::Io(io::Error::other(e))))?;
        written.map_err(RelayError::Recording)?;
        match fatal {
            Some(e) => Err(e),
            None => Ok(report),
        }
    }
}

/// Próxima conexão do canal de controle; sem canal, nunca completa.
async fn accept_control(control: &Option<control::ControlListener>) -> io::Result<control::Stream> {
    match control {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

struct SessionContext {
    id: u64,
    role: DeviceRole,
    upstream: SocketAddr,
    connect_timeout: Duration,
    idle_timeout: Duration,
    clock: Clock,
    records: mpsc::Sender<Entry>,
}

/// Estado compartilhado pelas duas direções de uma sessão.
struct Pump {
    session: u64,
    idle_timeout: Duration,
    clock: Clock,
    records: mpsc::Sender<Entry>,
    started: Instant,
    /// Milissegundos desde `started` da última atividade em qualquer direção.
    last_activity_ms: Arc<AtomicU64>,
}

async fn run_session(accepted: TcpStream, ctx: SessionContext) -> Result<(), SessionError> {
    let upstream = tokio::time::timeout(ctx.connect_timeout, TcpStream::connect(ctx.upstream))
        .await
        .map_err(|_| SessionError::ConnectTimeout)?
        .map_err(SessionError::Connect)?;

    // No papel servidor o lado aceito é o cliente; no papel cliente é o dispositivo.
    let (accepted_to_upstream, upstream_to_accepted) = match ctx.role {
        DeviceRole::Server => (Direction::ToDevice, Direction::FromDevice),
        DeviceRole::Client => (Direction::FromDevice, Direction::ToDevice),
    };
    let (accepted_read, accepted_write) = accepted.into_split();
    let (upstream_read, upstream_write) = upstream.into_split();

    let pump = Arc::new(Pump {
        session: ctx.id,
        idle_timeout: ctx.idle_timeout,
        clock: ctx.clock,
        records: ctx.records,
        started: Instant::now(),
        last_activity_ms: Arc::new(AtomicU64::new(0)),
    });
    tokio::try_join!(
        forward(&pump, accepted_read, upstream_write, accepted_to_upstream),
        forward(&pump, upstream_read, accepted_write, upstream_to_accepted),
    )
    .map(|((), ())| ())
}

/// Copia uma direção: lê, grava o bloco, repassa. No fim do fluxo propaga o fechamento de escrita (meio-fechamento).
async fn forward<R, W>(pump: &Pump, mut from: R, mut to: W, direction: Direction) -> Result<(), SessionError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; READ_BLOCK];
    loop {
        let read = match tokio::time::timeout(pump.idle_timeout, from.read(&mut buf)).await {
            Ok(result) => result.map_err(SessionError::Io)?,
            // Esta direção ficou quieta; só encerra se a sessão inteira ficou.
            Err(_) if pump.session_is_idle() => return Err(SessionError::Idle),
            Err(_) => continue,
        };
        if read == 0 {
            // Fechamento já feito pelo outro lado não é falha da sessão.
            return match to.shutdown().await {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
                Err(e) => Err(SessionError::Io(e)),
            };
        }
        pump.touch();
        let block = &buf[..read];
        pump.records
            .send(Entry::Data(Record {
                session: pump.session,
                timestamp_ns: (pump.clock)(),
                direction,
                payload: block.to_vec(),
            }))
            .await
            .map_err(|_| SessionError::RecordingClosed)?;
        tokio::time::timeout(pump.idle_timeout, to.write_all(block))
            .await
            .map_err(|_| SessionError::Idle)?
            .map_err(SessionError::Io)?;
        pump.touch();
    }
}

impl Pump {
    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        self.last_activity_ms.store(self.elapsed_ms(), Ordering::Relaxed);
    }

    fn session_is_idle(&self) -> bool {
        let silent_ms = self
            .elapsed_ms()
            .saturating_sub(self.last_activity_ms.load(Ordering::Relaxed));
        u128::from(silent_ms) >= self.idle_timeout.as_millis()
    }
}
