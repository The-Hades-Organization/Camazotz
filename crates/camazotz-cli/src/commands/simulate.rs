//! `camazotz simulate`: o dispositivo simulado por replay (N0 a N1).

use std::fs::File;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use camazotz_sim::{DEFAULT_DEVICE, DeviceStore, Options, Plan, SessionLog, Simulator};
use camazotz_spec::{Spec, Transport};
use clap::Args;
use tokio::net::{TcpListener, UdpSocket};

use crate::dataset::Dataset;
use crate::error::CliError;
use crate::profile::TargetArgs;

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
    /// Directory that keeps the device's data between runs, one editable JSON file per device. Without it the
    /// state lives in memory and is lost on exit.
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    #[command(flatten)]
    pub target: TargetArgs,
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
    let role = match spec.protocol.device_role {
        camazotz_spec::DeviceRole::Server => camazotz_capture::DeviceRole::Server,
        camazotz_spec::DeviceRole::Client => camazotz_capture::DeviceRole::Client,
    };
    let profile = args.target.resolve(role)?;
    let recording = Dataset::load(&args.recording, &profile)?.recording()?;
    let transport = spec.protocol.transport;
    let mut plan = Plan::build(spec, &recording).map_err(|err| CliError::failure(err.to_string()))?;
    if let Some(dir) = &args.state_dir {
        let store = DeviceStore::in_dir(dir, DEFAULT_DEVICE).map_err(|err| CliError::failure(err.to_string()))?;
        plan = plan
            .with_store(Arc::new(store))
            .map_err(|err| CliError::failure(err.to_string()))?;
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
    let simulator = Simulator::new(plan, SessionLog::with_system_clock(writer), Options::default());
    let result = match (args.listen, args.connect, transport) {
        (Some(address), _, Transport::Tcp) => {
            let listener = TcpListener::bind(address)
                .await
                .map_err(|err| CliError::context(format!("cannot listen on {address}"), err))?;
            announce(listener.local_addr(), "tcp")?;
            simulator.serve_tcp(listener, ctrl_c()).await
        }
        (Some(address), _, Transport::Udp) => {
            let socket = UdpSocket::bind(address)
                .await
                .map_err(|err| CliError::context(format!("cannot listen on {address}"), err))?;
            announce(socket.local_addr(), "udp")?;
            simulator.serve_udp(socket, ctrl_c()).await
        }
        (None, Some(address), Transport::Tcp) => simulator.dial_tcp(address).await,
        (None, Some(address), Transport::Udp) => {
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
            simulator.dial_udp(socket).await
        }
        (None, None, _) => return Err(CliError::usage("pass --listen <ADDR> or --connect <ADDR>")),
    };
    result.map_err(|err| CliError::failure(err.to_string()))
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
