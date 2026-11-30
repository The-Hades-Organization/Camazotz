//! `camazotz relay`: proxy gravador entre o cliente legítimo e o dispositivo.

use std::fs::File;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use camazotz_capture::{DeviceRole, RecordingTransport, Relay, RelayConfig, Transport};
use clap::{Args, ValueEnum};

use crate::error::CliError;
use crate::profile::{DEFAULT_UDP_IDLE_MS, MAX_UDP_IDLE_MS, RoleArg, profile_of_channel};

/// Maior número de pares simultâneos que o relay aceita configurar.
const MAX_SESSIONS_LIMIT: u64 = 4096;
const DEFAULT_MAX_SESSIONS: u64 = 64;

/// Transporte do canal relayado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TransportArg {
    Tcp,
    Udp,
}

#[derive(Debug, Args)]
pub struct RelayArgs {
    /// Address the relay listens on.
    #[arg(long, value_name = "ADDR")]
    pub listen: SocketAddr,
    /// The only address the relay connects to.
    #[arg(long, value_name = "ADDR")]
    pub upstream: SocketAddr,
    /// Device role: `server` (the client connects to the device) or `client` (the device dials out).
    #[arg(long, value_enum, required_unless_present = "manifest", conflicts_with = "manifest")]
    pub role: Option<RoleArg>,
    /// Transport of the relayed channel (default: tcp).
    #[arg(long, value_enum, conflicts_with = "manifest")]
    pub transport: Option<TransportArg>,
    /// Target manifest (`manifest.toml`): supplies the device role and the transport.
    #[arg(long, value_name = "FILE")]
    pub manifest: Option<PathBuf>,
    /// Manifest channel to use; needed when the manifest has more than one.
    #[arg(long, value_name = "NAME", requires = "manifest")]
    pub channel: Option<String>,
    /// UDP only: a peer silent for this many milliseconds has its session ended; its next datagram opens a new one.
    #[arg(
        long,
        value_name = "MS",
        default_value_t = DEFAULT_UDP_IDLE_MS,
        value_parser = clap::value_parser!(u64).range(1..=MAX_UDP_IDLE_MS)
    )]
    pub udp_idle_ms: u64,
    /// Peers relayed at once; beyond this a new peer is refused (TCP) or its datagrams are dropped (UDP).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_MAX_SESSIONS,
        value_parser = clap::value_parser!(u64).range(1..=MAX_SESSIONS_LIMIT)
    )]
    pub max_sessions: u64,
    /// Where to write the recording. An existing file is replaced.
    #[arg(short, long, value_name = "FILE")]
    pub output: PathBuf,
    /// Unix socket on which `camazotz mark` reaches this relay (default: the recording path plus `.sock`; mode 0600,
    /// removed on exit).
    #[arg(long, value_name = "PATH")]
    pub control: Option<PathBuf>,
}

pub async fn run(args: &RelayArgs) -> Result<(), CliError> {
    let file = File::create(&args.output).map_err(|err| CliError::context(args.output.display(), err))?;
    let (role, transport) = match &args.manifest {
        Some(path) => {
            let profile = profile_of_channel(path, args.channel.as_deref(), args.udp_idle_ms)?;
            let transport = match profile.transport {
                Some(Transport::Udp) => RecordingTransport::Udp,
                Some(Transport::Tcp) | None => RecordingTransport::Tcp,
            };
            (profile.role, transport)
        }
        None => {
            let role = args
                .role
                .map(DeviceRole::from)
                .ok_or_else(|| CliError::usage("--role is required without --manifest"))?;
            let transport = match args.transport {
                Some(TransportArg::Udp) => RecordingTransport::Udp,
                Some(TransportArg::Tcp) | None => RecordingTransport::Tcp,
            };
            (role, transport)
        }
    };
    let config = RelayConfig {
        transport,
        udp_idle_timeout: Duration::from_millis(args.udp_idle_ms),
        // O limite está dentro de 1..=4096 pelo parser de argumentos.
        max_sessions: usize::try_from(args.max_sessions).unwrap_or(usize::MAX),
        ..RelayConfig::new(role, args.listen, args.upstream)
    };
    #[cfg(unix)]
    let control = args
        .control
        .clone()
        .unwrap_or_else(|| super::mark::default_control_path(&args.output));
    #[cfg(unix)]
    let config = RelayConfig {
        control: Some(control.clone()),
        ..config
    };
    let relay = Relay::bind(config, file)
        .await
        .map_err(|err| CliError::failure(err.to_string()))?;
    let local = relay.local_addr().map_err(|err| CliError::failure(err.to_string()))?;
    eprintln!(
        "relay listening on {local}, forwarding to {}, recording to {} (Ctrl-C to stop)",
        args.upstream,
        args.output.display()
    );
    #[cfg(unix)]
    eprintln!(
        "mark actions with: camazotz mark --control {} \"<action>\"",
        control.display()
    );
    let report = relay
        .run(async {
            if let Err(err) = tokio::signal::ctrl_c().await {
                eprintln!("cannot wait for Ctrl-C ({err}); stopping");
            }
        })
        .await
        .map_err(|err| CliError::failure(err.to_string()))?;
    println!(
        "sessions: {} accepted, {} failed, {} rejected",
        report.sessions_accepted, report.sessions_failed, report.sessions_rejected
    );
    if let Some(failure) = report.last_failure {
        println!("last failure: {failure}");
    }
    Ok(())
}
