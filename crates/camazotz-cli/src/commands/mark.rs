//! `camazotz mark`: marca o início de uma ação numa gravação em curso do `relay`.

use std::path::{Path, PathBuf};

use clap::{ArgGroup, Args};

use crate::error::CliError;

/// Extensão do socket de controle que o `relay` abre ao lado da gravação quando `--control` não é dado.
const CONTROL_SUFFIX: &str = ".sock";

/// Caminho padrão do socket de controle de uma gravação: o arquivo da gravação mais `.sock`.
pub fn default_control_path(recording: &Path) -> PathBuf {
    let mut path = recording.as_os_str().to_owned();
    path.push(CONTROL_SUFFIX);
    PathBuf::from(path)
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("relay").required(true).args(["output", "control"])))]
pub struct MarkArgs {
    /// Name of the action that starts now (for example `login` or `read-status`). It ends the previous action.
    #[arg(required_unless_present = "end", conflicts_with = "end", value_name = "ACTION")]
    pub action: Option<String>,
    /// End the open action without starting another.
    #[arg(long)]
    pub end: bool,
    /// The recording the running `relay` writes (`-o` of `relay`); its control socket is that path plus `.sock`.
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Control socket of the running `relay`, when it was started with `--control`.
    #[arg(long, value_name = "PATH")]
    pub control: Option<PathBuf>,
}

#[cfg(unix)]
pub async fn run(args: &MarkArgs) -> Result<(), CliError> {
    use camazotz_capture::{ControlCommand, send_command};

    let socket = match (&args.control, &args.output) {
        (Some(control), _) => control.clone(),
        (None, Some(output)) => default_control_path(output),
        (None, None) => return Err(CliError::usage("give --output or --control to find the running relay")),
    };
    let command = match &args.action {
        Some(action) => ControlCommand::Mark(action.clone()),
        None => ControlCommand::End,
    };
    send_command(&socket, &command)
        .await
        .map_err(|err| CliError::failure(err.to_string()))?;
    match &args.action {
        Some(action) => println!("marked: {action}"),
        None => println!("marked: end of action"),
    }
    Ok(())
}

#[cfg(not(unix))]
pub async fn run(_args: &MarkArgs) -> Result<(), CliError> {
    Err(CliError::failure(
        "`mark` talks to the relay through a Unix socket and is not available on this platform",
    ))
}
