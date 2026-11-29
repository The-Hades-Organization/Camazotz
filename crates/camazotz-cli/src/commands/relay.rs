//! `camazotz relay`: proxy gravador entre o cliente legítimo e o dispositivo.

use std::fs::File;
use std::net::SocketAddr;
use std::path::PathBuf;

use camazotz_capture::{DeviceRole, Relay, RelayConfig};
use clap::Args;

use crate::error::CliError;
use crate::profile::RoleArg;

#[derive(Debug, Args)]
pub struct RelayArgs {
    /// Address the relay listens on.
    #[arg(long, value_name = "ADDR")]
    pub listen: SocketAddr,
    /// The only address the relay connects to.
    #[arg(long, value_name = "ADDR")]
    pub upstream: SocketAddr,
    /// Device role: `server` (the client connects to the device) or `client` (the device dials out).
    #[arg(long, value_enum)]
    pub role: RoleArg,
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
    let config = RelayConfig::new(DeviceRole::from(args.role), args.listen, args.upstream);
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
