//! `camazotz simulate`: o dispositivo simulado por replay (N0 a N1). A execução mora em `camazotz_sim::cli`.

pub use camazotz_sim::cli::{SimulateArgs, load_spec};

use crate::error::CliError;

pub async fn run(args: &SimulateArgs) -> Result<(), CliError> {
    camazotz_sim::cli::run(&args.sources.sources(), &args.options, None).await
}
