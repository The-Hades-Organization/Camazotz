//! Definição da linha de comando e despacho dos subcomandos.

use clap::{Parser, Subcommand};

use crate::commands::{
    capture, compare, emit, fidelity, infer, mark, mask, relay, review, sims, simulate, state, validate,
};
use crate::error::CliError;

/// Protocol reverse engineering from traffic, and simulators from the result.
///
/// Exit codes: 0 success; 1 failure (unreadable or invalid input, network, output); 2 invalid usage; 3 the command ran
/// but the result did not pass (`accept` session incomplete, or a result below `--min-percent`); 4 `infer` found no
/// request type in a capture with messages in both directions (the specification is still written), or `fidelity`
/// measured no level (also with `--min-percent`, which is then not checked), or `compare` was given a capture with no
/// message in both directions. `compare --fail-on-change` also exits 3 when it found a change of the chosen kind.
#[derive(Debug, Parser)]
#[command(name = "camazotz", version, about, verbatim_doc_comment)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Infer a specification from a capture.
    Infer(infer::InferArgs),
    /// Record a conversation between a legitimate client and a device (a recording proxy).
    Relay(relay::RelayArgs),
    /// Mark the start of an action in the recording a running `relay` is writing.
    Mark(mark::MarkArgs),
    /// Capture a network interface live to a `pcapng` (needs a build with the `live` feature).
    Capture(capture::CaptureArgs),
    /// Serve a specification as a simulated device, answering by replay.
    Simulate(simulate::SimulateArgs),
    /// Send the same requests to two targets and compare the responses field by field.
    Diff(validate::DiffArgs),
    /// Measure how many messages of a capture the specification explains.
    Coverage(validate::CoverageArgs),
    /// Run a client script against a target and check that the session completes.
    Accept(validate::AcceptArgs),
    /// Measure the simulator (levels N0 to N4) against a recording, or two real targets against each other.
    Fidelity(fidelity::FidelityArgs),
    /// Compare two versions of a protocol, from two specifications or two captures, and report what changed.
    Compare(compare::CompareArgs),
    /// Generate outputs from a specification.
    #[command(subcommand)]
    Emit(emit::EmitCommand),
    /// Show a specification over the messages of a capture: bytes coloured by field class and a table of the fields.
    View(review::ViewArgs),
    /// Review a specification over a capture in the terminal: rename, merge, split and reclassify fields.
    Review(review::ReviewArgs),
    /// Replace sensitive values (credentials, serials, MACs, IPs) in a capture, recording or specification.
    Mask(mask::MaskArgs),
    /// Inspect or clear the data a simulated device keeps between runs.
    #[command(subcommand)]
    State(state::StateCommand),
    /// Export a capture in another form (currently: a sanitized `pcap`).
    Export(mask::ExportArgs),
    /// Manage the generated simulators of a folder: build versions, run fleets, save configurations, watch usage;
    /// `sims mcp` serves the same as an MCP server.
    Sims(sims::SimsArgs),
}

pub async fn dispatch(command: &Command) -> Result<(), CliError> {
    match command {
        Command::Infer(args) => infer::run(args),
        Command::Relay(args) => relay::run(args).await,
        Command::Mark(args) => mark::run(args).await,
        Command::Capture(args) => capture::run(args).await,
        Command::Simulate(args) => simulate::run(args).await,
        Command::Diff(args) => validate::diff(args).await,
        Command::Coverage(args) => validate::coverage(args),
        Command::Accept(args) => validate::accept(args).await,
        Command::Fidelity(args) => fidelity::run(args).await,
        Command::Compare(args) => compare::run(args),
        Command::Emit(command) => emit::run(command),
        Command::View(args) => review::view(args),
        Command::Review(args) => review::review(args),
        Command::Mask(args) => mask::mask(args),
        Command::State(command) => state::run(command),
        Command::Export(args) => mask::export(args),
        Command::Sims(args) => sims::run(args),
    }
}
