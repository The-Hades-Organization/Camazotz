//! Várias instâncias num processo: cada uma é um dispositivo simulado com identidade, plano e estado próprios, e todas
//! escrevem no mesmo log de sessão, cada entrada com o número da instância.
//!
//! Papel servidor: uma porta por instância (a base mais o índice, escolhida por quem abre os sockets). Papel cliente:
//! uma conexão por instância, todas discando para o mesmo servidor.

use std::future::Future;
use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::error::SimError;
use crate::events::EventScript;
use crate::identity::Identity;
use crate::log::SessionLog;
use crate::plan::Plan;
use crate::session::{Options, Simulator};

/// O que a frota precisa além do plano e do log.
#[derive(Debug, Clone)]
pub struct FleetConfig {
    /// Uma identidade por instância, na ordem; o tamanho da lista é o número de instâncias.
    pub identities: Vec<Identity>,
    /// Aceita servir um identificador visto na captura.
    pub allow_captured_identity: bool,
    pub options: Options,
    /// Script de eventos que toda instância segue (cada uma sorteia o próprio jitter).
    pub events: Option<EventScript>,
}

/// Quem é a instância, para o ponto de extensão que prepara o plano dela.
#[derive(Debug, Clone, Copy)]
pub struct InstanceInfo<'a> {
    /// Número da instância, a partir de 1 (o mesmo que o log registra).
    pub number: usize,
    pub identity: &'a Identity,
}

/// N dispositivos simulados em um processo.
#[derive(Clone)]
pub struct Fleet {
    simulators: Vec<Simulator>,
}

impl Fleet {
    /// Liga os mesmos hooks a todas as instâncias.
    pub fn with_hooks(mut self, hooks: std::sync::Arc<dyn crate::Hooks>) -> Self {
        self.simulators = self
            .simulators
            .into_iter()
            .map(|simulator| simulator.with_hooks(hooks.clone()))
            .collect();
        self
    }

    /// Monta uma instância por identidade: cada uma com a própria cópia do plano.
    pub fn new(plan: &Plan, log: &SessionLog, config: FleetConfig) -> Result<Self, SimError> {
        Self::with_setup(plan, log, config, |_, plan| Ok(plan))
    }

    /// Como [`Fleet::new`], com um ponto de extensão por instância: `setup` recebe o plano já com a identidade e
    /// devolve o plano que a instância usa (é por aqui que o estado próprio de cada uma, como o armazenamento, entra).
    pub fn with_setup(
        plan: &Plan,
        log: &SessionLog,
        config: FleetConfig,
        mut setup: impl FnMut(InstanceInfo<'_>, Plan) -> Result<Plan, SimError>,
    ) -> Result<Self, SimError> {
        if config.identities.is_empty() {
            return Err(SimError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a fleet needs at least one instance",
            )));
        }
        let mut simulators = Vec::with_capacity(config.identities.len());
        for (index, identity) in config.identities.iter().enumerate() {
            let number = index + 1;
            let own = plan.clone().with_identity(identity, config.allow_captured_identity)?;
            let own = setup(InstanceInfo { number, identity }, own)?;
            // Instâncias com a mesma semente sortearam o mesmo ritmo: a semente de cada uma é a base mais o índice.
            let mut options = config.options;
            options.seed = options.seed.map(|seed| seed.wrapping_add(index as u64));
            let mut simulator = Simulator::new(own, log.for_instance(number), options);
            if let Some(script) = &config.events {
                simulator = simulator.with_events(script)?;
            }
            simulators.push(simulator);
        }
        Ok(Self { simulators })
    }

    pub fn len(&self) -> usize {
        self.simulators.len()
    }

    pub fn is_empty(&self) -> bool {
        self.simulators.is_empty()
    }

    /// O simulador da instância de índice `index` (a partir de 0).
    pub fn simulator(&self, index: usize) -> Option<&Simulator> {
        self.simulators.get(index)
    }

    /// Papel servidor em TCP: o listener `i` serve a instância `i`. Para quando `shutdown` resolve.
    pub async fn serve_tcp(
        &self,
        listeners: Vec<TcpListener>,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), SimError> {
        self.require_one_per_instance(listeners.len(), "listeners")?;
        let (stop, stopped) = watch::channel(false);
        let mut tasks = JoinSet::new();
        for (simulator, listener) in self.simulators.iter().cloned().zip(listeners) {
            let stopped = stopped.clone();
            tasks.spawn(async move { simulator.serve_tcp(listener, wait_for_stop(stopped)).await });
        }
        finish(tasks, stop, shutdown).await
    }

    /// Como [`Fleet::serve_tcp`], com conexões que outro aceitou: o canal `i` serve a instância `i`
    /// ([`Simulator::serve_incoming`]).
    pub async fn serve_incoming<S>(
        &self,
        incoming: Vec<mpsc::Receiver<S>>,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), SimError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.require_one_per_instance(incoming.len(), "connection channels")?;
        let (stop, stopped) = watch::channel(false);
        let mut tasks = JoinSet::new();
        for (simulator, incoming) in self.simulators.iter().cloned().zip(incoming) {
            let stopped = stopped.clone();
            tasks.spawn(async move { simulator.serve_incoming(incoming, wait_for_stop(stopped)).await });
        }
        finish(tasks, stop, shutdown).await
    }

    /// Papel servidor em UDP: o socket `i` serve a instância `i`. Para quando `shutdown` resolve.
    pub async fn serve_udp(&self, sockets: Vec<UdpSocket>, shutdown: impl Future<Output = ()>) -> Result<(), SimError> {
        self.require_one_per_instance(sockets.len(), "sockets")?;
        let (stop, stopped) = watch::channel(false);
        let mut tasks = JoinSet::new();
        for (simulator, socket) in self.simulators.iter().cloned().zip(sockets) {
            let stopped = stopped.clone();
            tasks.spawn(async move { simulator.serve_udp(socket, wait_for_stop(stopped)).await });
        }
        finish(tasks, stop, shutdown).await
    }

    /// Papel cliente em TCP: cada instância abre a própria conexão para `address` e roda até o peer fechar.
    pub async fn dial_tcp(&self, address: SocketAddr) -> Result<(), SimError> {
        let mut tasks = JoinSet::new();
        for simulator in self.simulators.clone() {
            tasks.spawn(async move { simulator.dial_tcp(address).await });
        }
        first_failure(tasks).await
    }

    /// Papel cliente em TCP que reconecta no ritmo medido, até `shutdown` resolver (uma conexão por instância).
    pub async fn run_tcp_client(
        &self,
        address: SocketAddr,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), SimError> {
        let (stop, stopped) = watch::channel(false);
        let mut tasks = JoinSet::new();
        for simulator in self.simulators.clone() {
            let stopped = stopped.clone();
            tasks.spawn(async move { simulator.run_tcp_client(address, wait_for_stop(stopped), None).await });
        }
        finish(tasks, stop, shutdown).await
    }

    /// Papel cliente em UDP: o socket `i`, já conectado ao peer, é da instância `i`.
    pub async fn dial_udp(&self, sockets: Vec<UdpSocket>) -> Result<(), SimError> {
        self.require_one_per_instance(sockets.len(), "sockets")?;
        let mut tasks = JoinSet::new();
        for (simulator, socket) in self.simulators.iter().cloned().zip(sockets) {
            tasks.spawn(async move { simulator.dial_udp(socket).await });
        }
        first_failure(tasks).await
    }

    fn require_one_per_instance(&self, given: usize, what: &str) -> Result<(), SimError> {
        if given == self.simulators.len() {
            return Ok(());
        }
        Err(SimError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{given} {what} for {} instances", self.simulators.len()),
        )))
    }
}

async fn wait_for_stop(mut stopped: watch::Receiver<bool>) {
    // Remetente descartado também significa parar: ninguém mais vai mandar o aviso.
    if stopped.wait_for(|stop| *stop).await.is_err() {
        // Nada a fazer: o canal fechou.
    }
}

/// Espera o aviso de parada, pede a todas as instâncias que parem e devolve a primeira falha.
async fn finish(
    tasks: JoinSet<Result<(), SimError>>,
    stop: watch::Sender<bool>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), SimError> {
    let mut tasks = tasks;
    let mut early: Option<Result<(), SimError>> = None;
    tokio::select! {
        () = shutdown => {}
        // Uma instância que termina sozinha (falha) derruba a frota: seguir meio de pé esconderia o erro.
        Some(joined) = tasks.join_next() => early = Some(unwrap_join(joined)),
    }
    if stop.send(true).is_err() {
        // Todas as tarefas já terminaram: não há quem avisar.
    }
    let mut outcome = early.unwrap_or(Ok(()));
    while let Some(joined) = tasks.join_next().await {
        let result = unwrap_join(joined);
        if outcome.is_ok() {
            outcome = result;
        }
    }
    outcome
}

async fn first_failure(mut tasks: JoinSet<Result<(), SimError>>) -> Result<(), SimError> {
    let mut outcome = Ok(());
    while let Some(joined) = tasks.join_next().await {
        let result = unwrap_join(joined);
        if outcome.is_ok() {
            outcome = result;
        }
    }
    outcome
}

fn unwrap_join(joined: Result<Result<(), SimError>, tokio::task::JoinError>) -> Result<(), SimError> {
    joined.unwrap_or_else(|failure| {
        Err(SimError::Io(io::Error::other(format!(
            "instance task failed: {failure}"
        ))))
    })
}
