//! `zotz simulate`: o dispositivo simulado por replay (N0 a N1). A execução mora em `zotz_sim::cli`.

pub use zotz_sim::cli::{SimulateArgs, load_spec};

use crate::error::CliError;

pub async fn run(args: &SimulateArgs) -> Result<(), CliError> {
    zotz_sim::cli::run(&args.sources.sources(), &args.options, None).await
}
