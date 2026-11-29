//! `camazotz state`: ver e zerar o armazenamento de dados que o simulador mantém entre execuções.

use std::path::PathBuf;

use camazotz_sim::{DEFAULT_DEVICE, devices_in, reset_store, show_store};
use clap::{Args, Subcommand};

use crate::error::CliError;

#[derive(Debug, Subcommand)]
pub enum StateCommand {
    /// Print the stored values of a device (all devices when `--device` is not given).
    Show(StateArgs),
    /// Delete the stored values of a device, so the next run starts from the recorded values again.
    Reset(StateArgs),
}

#[derive(Debug, Args)]
pub struct StateArgs {
    /// Directory passed to `simulate --state-dir`.
    #[arg(long, value_name = "DIR")]
    pub state_dir: PathBuf,
    /// Device whose file to use. `show` lists every device in the directory without it; `reset` uses the default.
    #[arg(long, value_name = "NAME")]
    pub device: Option<String>,
}

pub fn run(command: &StateCommand) -> Result<(), CliError> {
    match command {
        StateCommand::Show(args) => show(args),
        StateCommand::Reset(args) => reset(args),
    }
}

fn show(args: &StateArgs) -> Result<(), CliError> {
    let devices = match &args.device {
        Some(device) => vec![device.clone()],
        None => devices_in(&args.state_dir).map_err(failure)?,
    };
    if devices.is_empty() {
        println!("no stored state in {}", args.state_dir.display());
        return Ok(());
    }
    for device in devices {
        let values = show_store(&args.state_dir, &device).map_err(failure)?;
        println!("{device}:");
        if values.is_empty() {
            println!("  (empty)");
        }
        for (key, value) in values {
            println!("  {key} = {value}");
        }
    }
    Ok(())
}

fn reset(args: &StateArgs) -> Result<(), CliError> {
    let device = args.device.as_deref().unwrap_or(DEFAULT_DEVICE);
    let removed = reset_store(&args.state_dir, device).map_err(failure)?;
    if removed {
        println!("state of {device} cleared");
    } else {
        println!("nothing to clear for {device}");
    }
    Ok(())
}

fn failure(err: impl std::fmt::Display) -> CliError {
    CliError::failure(err.to_string())
}
