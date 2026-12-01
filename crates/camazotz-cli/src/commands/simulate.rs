//! `camazotz simulate`: o dispositivo simulado por replay (N0 a N1).

use std::fs::File;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use camazotz_sim::{
    DEFAULT_DEVICE, DeviceStore, EventScript, Fleet, FleetConfig, Identity, Options, Plan, SessionLog, SimError,
    Simulator, StatePolicy, TimingMode,
};
use camazotz_spec::{Spec, Transport};
use clap::Args;
use tokio::net::{TcpListener, UdpSocket};

use crate::dataset::Dataset;
use crate::error::CliError;
use crate::profile::TargetArgs;

/// Maior janela de retransmissão UDP aceita: uma hora.
const MAX_UDP_RETRANSMIT_MS: u64 = 3_600_000;

#[derive(Debug, Args)]
pub struct SimulateArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Conversation to replay: a capture, a relay recording, or JSON lines of already separated messages.
    #[arg(long, value_name = "FILE")]
    pub recording: PathBuf,
    /// Act as the device and listen on this address.
    #[arg(long, value_name = "ADDR", group = "mode")]
    pub listen: Option<SocketAddr>,
    /// Act as the device and dial this address.
    #[arg(long, value_name = "ADDR", group = "mode")]
    pub connect: Option<SocketAddr>,
    /// Session log (JSON lines). Without it the log goes to stdout.
    #[arg(long, value_name = "FILE")]
    pub log: Option<PathBuf>,
    /// What to do with a request the specification's state machine does not expect in the current state: `lenient`
    /// answers by replay and logs the deviation; `strict` does not answer, logs it, and keeps the loop closed until
    /// the handshake and authentication are done.
    #[arg(long, value_name = "POLICY", default_value = "lenient")]
    pub state_policy: StatePolicy,
    /// How the simulator treats the timing measured in the capture: `recorded` (response delays, rhythm of
    /// device-initiated messages, silence, reconnection), `none` (as fast as possible) or `scaled:F` (F times the
    /// recorded durations).
    #[arg(long, value_name = "MODE", default_value = "recorded")]
    pub timing: TimingMode,
    /// Seed of the timing jitter; the same seed repeats the same run. Without it a new seed is drawn and printed.
    #[arg(long, value_name = "N")]
    pub seed: Option<u64>,
    /// Scripted device-initiated messages (TOML, or JSON when the file ends in `.json`).
    #[arg(long, value_name = "FILE")]
    pub events: Option<PathBuf>,
    /// Directory that keeps the device's data between runs, one editable JSON file per device. Without it the
    /// state lives in memory and is lost on exit.
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// File whose first line is the password of the recorded client. When a request proves the password with a digest
    /// over its own values, the simulator checks that digest and answers a wrong one with the recorded refusal.
    #[arg(long, value_name = "FILE")]
    pub password_file: Option<PathBuf>,
    /// Serial the simulated device reports instead of the recorded one (same width; text).
    #[arg(long, value_name = "SERIAL", conflicts_with = "identity_file")]
    pub serial: Option<String>,
    /// MAC address the simulated device reports instead of the recorded one (12 hex digits, any separator).
    #[arg(long, value_name = "MAC", conflicts_with = "identity_file")]
    pub mac: Option<String>,
    /// JSON file with an identity (`{"serial": ..., "mac": ...}`) or a list of them, one per instance.
    #[arg(long, value_name = "FILE")]
    pub identity_file: Option<PathBuf>,
    /// Seed of the fictitious identity used for whatever the identity does not give (same seed, same identity).
    #[arg(long, value_name = "N", default_value_t = 0)]
    pub identity_seed: u64,
    /// Serve an identifier seen in the capture. Without an identity, serve the recorded one as is.
    #[arg(long)]
    pub allow_captured_identity: bool,
    /// Simulate N devices in this process, each with its own identity and state (server role: one port per instance,
    /// from the listen port up).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..))]
    pub instances: Option<u16>,
    /// UDP server role: an identical request within this many milliseconds of the previous one is a retransmission
    /// and gets the same response (1 to 3600000). Only request types whose responses echo the request id count.
    /// Without it the window is twice the recorded response time, and never under 1 s.
    #[arg(long, value_name = "MS", value_parser = clap::value_parser!(u64).range(1..=MAX_UDP_RETRANSMIT_MS))]
    pub udp_retransmit_ms: Option<u64>,
    /// Client role (`--connect`): do not dial again when the connection ends. By default the simulator redials after
    /// the recorded reconnect delay or, without a timing model, with a 1 s to 30 s exponential backoff, until Ctrl-C.
    #[arg(long)]
    pub no_reconnect: bool,
    #[command(flatten)]
    pub target: TargetArgs,
}

/// As identidades que a linha de comando pede.
enum Identities {
    /// A gravação como está (só com `--allow-captured-identity` e sem identidade dada).
    Recorded,
    /// Um dispositivo, sem `--instances`.
    One(Identity),
    /// Uma frota: `--instances` ou uma lista no arquivo de identidade.
    Many(Vec<Identity>),
}

fn identities(args: &SimulateArgs) -> Result<Identities, CliError> {
    let seed = args.identity_seed;
    let wanted = args.instances.map(usize::from);
    if let Some(path) = &args.identity_file {
        let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
        let list = Identity::from_json(&text, seed).map_err(|err| CliError::context(path.display(), err))?;
        if wanted.is_some_and(|count| count != list.len()) {
            return Err(CliError::usage(format!(
                "--instances {} does not match the {} identities in {}",
                args.instances.unwrap_or_default(),
                list.len(),
                path.display()
            )));
        }
        return Ok(Identities::Many(list));
    }
    let given = args.serial.is_some() || args.mac.is_some();
    let count = wanted.unwrap_or(1);
    if count > 1 && given {
        return Err(CliError::usage(
            "--serial and --mac name one device; use --identity-file to give each of the instances its own",
        ));
    }
    if wanted.is_none() && !given && args.allow_captured_identity {
        return Ok(Identities::Recorded);
    }
    let explicit = |index| {
        Identity::explicit(args.serial.as_deref(), args.mac.as_deref(), seed, index)
            .map_err(|err| CliError::usage(err.to_string()))
    };
    match wanted {
        None => Ok(Identities::One(explicit(0)?)),
        Some(count) if given => Ok(Identities::Many(vec![explicit(0)?; count])),
        Some(count) => Ok(Identities::Many(
            (0..count).map(|index| Identity::derived(seed, index)).collect(),
        )),
    }
}

pub fn load_spec(path: &PathBuf) -> Result<Spec, CliError> {
    let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
    Spec::from_json(&text).map_err(|err| CliError::context(path.display(), err))
}

pub async fn run(args: &SimulateArgs) -> Result<(), CliError> {
    if args.listen.is_none() && args.connect.is_none() {
        return Err(CliError::usage("pass --listen <ADDR> or --connect <ADDR>"));
    }
    let spec = load_spec(&args.spec)?;
    refuse_silent_spec(&spec)?;
    if spec.protocol.decryption.is_some() {
        eprintln!("note: the specification comes from decrypted traffic; the simulator serves plaintext");
    }
    let role = match spec.protocol.device_role {
        camazotz_spec::DeviceRole::Server => camazotz_capture::DeviceRole::Server,
        camazotz_spec::DeviceRole::Client => camazotz_capture::DeviceRole::Client,
    };
    let profile = args.target.resolve(role)?;
    let recording = args
        .timing
        .shape(Dataset::load(&args.recording, &profile)?.recording()?)
        .map_err(|err| CliError::failure(err.to_string()))?;
    let transport = spec.protocol.transport;
    let mut plan = Plan::build(spec, &recording)
        .map_err(|err| CliError::failure(err.to_string()))?
        .with_state_policy(args.state_policy);
    let identities = identities(args)?;
    if let (Some(dir), false) = (&args.state_dir, matches!(identities, Identities::Many(_))) {
        let store = DeviceStore::in_dir(dir, DEFAULT_DEVICE).map_err(|err| CliError::failure(err.to_string()))?;
        plan = plan
            .with_store(Arc::new(store))
            .map_err(|err| CliError::failure(err.to_string()))?;
    }
    if let Some(path) = &args.password_file {
        let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
        let password = text.lines().next().filter(|line| !line.is_empty());
        let password =
            password.ok_or_else(|| CliError::usage(format!("{}: the first line is empty", path.display())))?;
        plan = plan
            .with_password(password.as_bytes())
            .map_err(|err| CliError::failure(err.to_string()))?;
        if !plan.has_recorded_refusal() {
            eprintln!("warning: the recording has no refused request: a wrong password gets no response");
        }
    }
    for warning in plan.warnings() {
        eprintln!("warning: {warning}");
    }
    let unreproduced = plan.unreproduced_types();
    if !unreproduced.is_empty() {
        eprintln!(
            "note: {} response type(s) fall back to replay because the plan did not reproduce them: {}",
            unreproduced.len(),
            unreproduced.join(", ")
        );
    }
    let writer: Box<dyn Write + Send> = match &args.log {
        Some(path) => Box::new(File::create(path).map_err(|err| CliError::context(path.display(), err))?),
        None => Box::new(io::stdout()),
    };
    let log = SessionLog::with_system_clock(writer);
    let allow = args.allow_captured_identity;
    let options = Options {
        timing: args.timing,
        seed: args.seed,
        reconnect: !args.no_reconnect,
        udp_idle_timeout: std::time::Duration::from_millis(args.target.udp_idle_ms),
        udp_retransmit: args.udp_retransmit_ms.map(std::time::Duration::from_millis),
        ..Options::default()
    };
    let events = match &args.events {
        Some(path) => Some(EventScript::load(path).map_err(|err| CliError::context(path.display(), err))?),
        None => None,
    };
    let result = match identities {
        Identities::Recorded => run_single(args, transport, single(plan, log, options, events.as_ref())?).await,
        Identities::One(identity) => {
            let plan = plan
                .with_identity(&identity, allow)
                .map_err(|err| CliError::failure(err.to_string()))?;
            run_single(args, transport, single(plan, log, options, events.as_ref())?).await
        }
        Identities::Many(identities) => {
            let config = FleetConfig {
                identities,
                allow_captured_identity: allow,
                options,
                events,
            };
            // Cada instância tem o próprio armazenamento (data-rw) e a própria sessão/estado (sim-state).
            let dir = args.state_dir.clone();
            let fleet = Fleet::with_setup(&plan, &log, config, |info, plan| {
                own_store(plan, dir.as_deref(), info.number)
            })
            .map_err(|err| CliError::failure(err.to_string()))?;
            for index in 0..fleet.len() {
                if let Some(simulator) = fleet.simulator(index) {
                    eprintln!("seed: {} (instance {})", simulator.seed(), index + 1);
                }
            }
            run_fleet(args, transport, &fleet).await
        }
    };
    result.map_err(CliError::from)
}

/// Um simulador só, com o script de eventos quando há.
fn single(plan: Plan, log: SessionLog, options: Options, events: Option<&EventScript>) -> Result<Simulator, CliError> {
    let mut simulator = Simulator::new(plan, log, options);
    if let Some(script) = events {
        simulator = simulator
            .with_events(script)
            .map_err(|err| CliError::failure(err.to_string()))?;
    }
    eprintln!("seed: {}", simulator.seed());
    Ok(simulator)
}

/// Armazenamento próprio da instância: um arquivo por instância em `--state-dir`, ou memória própria.
fn own_store(plan: Plan, dir: Option<&std::path::Path>, number: usize) -> Result<Plan, SimError> {
    let store = match dir {
        Some(dir) => DeviceStore::in_dir(dir, &format!("instance-{number}"))?,
        None => DeviceStore::in_memory(),
    };
    plan.with_store(Arc::new(store))
}

async fn run_single(args: &SimulateArgs, transport: Transport, simulator: Simulator) -> Result<(), SimOrCli> {
    match (args.listen, args.connect, transport) {
        (Some(address), _, Transport::Tcp) => {
            let listener = bind_tcp(address).await?;
            announce(listener.local_addr(), "tcp")?;
            Ok(simulator.serve_tcp(listener, ctrl_c()).await?)
        }
        (Some(address), _, Transport::Udp) => {
            let socket = bind_udp(address).await?;
            announce(socket.local_addr(), "udp")?;
            Ok(simulator.serve_udp(socket, ctrl_c()).await?)
        }
        (None, Some(address), Transport::Tcp) => Ok(simulator.run_tcp_client(address, ctrl_c(), None).await?),
        (None, Some(address), Transport::Udp) => Ok(simulator.dial_udp(connected_udp(address).await?).await?),
        (None, None, _) => Err(CliError::usage("pass --listen <ADDR> or --connect <ADDR>").into()),
    }
}

async fn run_fleet(args: &SimulateArgs, transport: Transport, fleet: &Fleet) -> Result<(), SimOrCli> {
    match (args.listen, args.connect, transport) {
        (Some(address), _, Transport::Tcp) => {
            let mut listeners = Vec::with_capacity(fleet.len());
            for address in instance_addresses(address, fleet.len())? {
                let listener = bind_tcp(address).await?;
                announce(listener.local_addr(), "tcp")?;
                listeners.push(listener);
            }
            Ok(fleet.serve_tcp(listeners, ctrl_c()).await?)
        }
        (Some(address), _, Transport::Udp) => {
            let mut sockets = Vec::with_capacity(fleet.len());
            for address in instance_addresses(address, fleet.len())? {
                let socket = bind_udp(address).await?;
                announce(socket.local_addr(), "udp")?;
                sockets.push(socket);
            }
            Ok(fleet.serve_udp(sockets, ctrl_c()).await?)
        }
        (None, Some(address), Transport::Tcp) => Ok(fleet.run_tcp_client(address, ctrl_c()).await?),
        (None, Some(address), Transport::Udp) => {
            let mut sockets = Vec::with_capacity(fleet.len());
            for _ in 0..fleet.len() {
                sockets.push(connected_udp(address).await?);
            }
            Ok(fleet.dial_udp(sockets).await?)
        }
        (None, None, _) => Err(CliError::usage("pass --listen <ADDR> or --connect <ADDR>").into()),
    }
}

/// Erro de rede ou de uso na hora de abrir sockets, ou falha do simulador.
enum SimOrCli {
    Cli(CliError),
    Sim(camazotz_sim::SimError),
}

impl From<CliError> for SimOrCli {
    fn from(err: CliError) -> Self {
        Self::Cli(err)
    }
}

impl From<camazotz_sim::SimError> for SimOrCli {
    fn from(err: camazotz_sim::SimError) -> Self {
        Self::Sim(err)
    }
}

impl From<SimOrCli> for CliError {
    fn from(err: SimOrCli) -> Self {
        match err {
            SimOrCli::Cli(err) => err,
            SimOrCli::Sim(err) => Self::failure(err.to_string()),
        }
    }
}

/// O endereço de cada instância: a porta base mais o índice (porta 0 fica 0, o sistema escolhe cada uma).
fn instance_addresses(base: SocketAddr, count: usize) -> Result<Vec<SocketAddr>, CliError> {
    (0..count)
        .map(|index| {
            let port = u16::try_from(index)
                .ok()
                .and_then(|offset| {
                    if base.port() == 0 {
                        Some(0)
                    } else {
                        base.port().checked_add(offset)
                    }
                })
                .ok_or_else(|| CliError::usage(format!("{count} instances do not fit in the ports from {base} up")))?;
            let mut address = base;
            address.set_port(port);
            Ok(address)
        })
        .collect()
}

async fn bind_tcp(address: SocketAddr) -> Result<TcpListener, CliError> {
    TcpListener::bind(address)
        .await
        .map_err(|err| CliError::context(format!("cannot listen on {address}"), err))
}

async fn bind_udp(address: SocketAddr) -> Result<UdpSocket, CliError> {
    UdpSocket::bind(address)
        .await
        .map_err(|err| CliError::context(format!("cannot listen on {address}"), err))
}

/// Socket UDP aberto em qualquer porta local e conectado ao servidor.
async fn connected_udp(address: SocketAddr) -> Result<UdpSocket, CliError> {
    let any: SocketAddr = if address.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(any)
        .await
        .map_err(|err| CliError::context("cannot open a UDP socket", err))?;
    socket
        .connect(address)
        .await
        .map_err(|err| CliError::context(format!("cannot reach {address}"), err))?;
    Ok(socket)
}

fn announce(address: io::Result<SocketAddr>, transport: &str) -> Result<(), CliError> {
    let address = address.map_err(|err| CliError::failure(err.to_string()))?;
    eprintln!("simulator listening on {address} ({transport}); Ctrl-C to stop");
    Ok(())
}

async fn ctrl_c() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        eprintln!("cannot wait for Ctrl-C ({err}); stopping");
    }
}

/// Uma especificação sem tipo de pedido e sem iniciativa do dispositivo deixaria o simulador mudo (ou, pior, a falar
/// o que não deve): recusa subir em vez de aceitar a conexão e não responder.
fn refuse_silent_spec(spec: &camazotz_spec::Spec) -> Result<(), CliError> {
    let has_requests = spec
        .messages
        .iter()
        .any(|message| message.role == camazotz_spec::MessageRole::Request);
    let has_initiative = spec.messages.iter().any(|message| message.initiative.is_some());
    if has_requests || has_initiative {
        return Ok(());
    }
    Err(CliError::failure(
        "the specification has no request type and no device initiative: the simulator would have nothing to send; \
         re-run `camazotz infer` on a capture where requests and responses pair up",
    ))
}

#[cfg(test)]
mod silent_spec_tests {
    use camazotz_spec::{
        DeviceRole, Direction, Initiative, InitiativeBasis, MessageRole, MessageType, Protocol, Spec, Transport,
    };

    use super::refuse_silent_spec;

    fn response(initiative: Option<Initiative>) -> MessageType {
        MessageType {
            id: "from_device.t01".to_string(),
            opcode: None,
            type_key: None,
            direction: Direction::DeviceToClient,
            role: MessageRole::Response,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            initiative,
            fields: Vec::new(),
            segmentation: None,
        }
    }

    fn spec_with(message: MessageType) -> Spec {
        let mut spec = Spec::new(Protocol {
            name: "synthetic".to_string(),
            transport: Transport::Tcp,
            device_role: DeviceRole::Server,
            port: None,
            decryption: None,
        });
        spec.messages.push(message);
        spec
    }

    #[test]
    fn given_no_request_and_no_initiative_then_simulate_refuses_with_a_clear_message() {
        let err = refuse_silent_spec(&spec_with(response(None))).expect_err("especificação muda");
        assert!(err.to_string().contains("no request type and no device initiative"));
    }

    #[test]
    fn given_a_device_initiative_without_requests_then_simulate_starts() {
        let initiative = Initiative {
            basis: InitiativeBasis::UnsolicitedRepeated,
            evidence: Vec::new(),
        };
        assert!(refuse_silent_spec(&spec_with(response(Some(initiative)))).is_ok());
    }
}
