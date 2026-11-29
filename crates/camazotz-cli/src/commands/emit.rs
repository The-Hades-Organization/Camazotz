//! `camazotz emit report`: o relatório em Markdown da especificação.

use std::path::PathBuf;

use camazotz_capture::DeviceRole as CaptureRole;
use camazotz_emit::{DiagramFormat, EntropyFlag, ReportContext, render_diagram, render_report};
use camazotz_sim::{CapturedMessage, measure_coverage};
use camazotz_spec::DeviceRole;
use clap::{Args, Subcommand, ValueEnum};

use crate::commands::simulate::load_spec;
use crate::dataset::{Dataset, spec_direction};
use crate::describe;
use crate::error::CliError;
use crate::profile::TargetArgs;

#[derive(Debug, Subcommand)]
pub enum EmitCommand {
    /// Write a Markdown report of the specification.
    Report(ReportArgs),
    /// Draw the conversation state machine of the specification (Mermaid or Graphviz DOT).
    Diagram(DiagramArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DiagramFormatArg {
    Mermaid,
    Dot,
}

#[derive(Debug, Args)]
pub struct DiagramArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Diagram language.
    #[arg(long, value_enum, default_value = "mermaid")]
    pub format: DiagramFormatArg,
    /// Where to write the diagram (default: standard output).
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// The capture the specification was inferred from (same filters as `infer`): gives the report its examples,
    /// framing, entropy warnings and unexplained messages.
    #[arg(long, value_name = "FILE")]
    pub capture: PathBuf,
    #[command(flatten)]
    pub target: TargetArgs,
    /// Where to write the report (Markdown).
    #[arg(short, long, value_name = "FILE")]
    pub output: PathBuf,
}

pub fn run(command: &EmitCommand) -> Result<(), CliError> {
    match command {
        EmitCommand::Report(args) => report(args),
        EmitCommand::Diagram(args) => diagram(args),
    }
}

fn diagram(args: &DiagramArgs) -> Result<(), CliError> {
    let spec = load_spec(&args.spec)?;
    let format = match args.format {
        DiagramFormatArg::Mermaid => DiagramFormat::Mermaid,
        DiagramFormatArg::Dot => DiagramFormat::Dot,
    };
    let text = render_diagram(&spec, format).map_err(|err| CliError::failure(err.to_string()))?;
    match &args.output {
        Some(path) => {
            std::fs::write(path, text).map_err(|err| CliError::context(path.display(), err))?;
            println!("Wrote {}", path.display());
        }
        None => print!("{text}"),
    }
    Ok(())
}

fn report(args: &ReportArgs) -> Result<(), CliError> {
    let spec = load_spec(&args.spec)?;
    let role = match spec.protocol.device_role {
        DeviceRole::Server => CaptureRole::Server,
        DeviceRole::Client => CaptureRole::Client,
    };
    let profile = args.target.resolve(role)?;
    let dataset = Dataset::load(&args.capture, &profile)?;
    let context = build_context(&spec, &dataset);
    std::fs::write(&args.output, render_report(&spec, &context))
        .map_err(|err| CliError::context(args.output.display(), err))?;
    println!("Wrote {}", args.output.display());
    Ok(())
}

/// Monta o contexto na ordem de mensagens que a evidência da especificação usa (fluxo por fluxo).
fn build_context(spec: &camazotz_spec::Spec, dataset: &Dataset) -> ReportContext {
    let mut messages = Vec::new();
    let mut captured = Vec::new();
    let mut entropy_flags = Vec::new();
    for (flow, analysis) in dataset.flows.iter().zip(&dataset.analyses) {
        for range in &analysis.messages {
            let index = messages.len();
            let bytes = flow.data[range.clone()].to_vec();
            for span in &analysis.high_entropy {
                let start = span.range.start.max(range.start);
                let end = span.range.end.min(range.end);
                if start < end {
                    entropy_flags.push(EntropyFlag {
                        message: index,
                        range: start - range.start..end - range.start,
                        bits_per_byte: span.bits_per_byte,
                    });
                }
            }
            captured.push(CapturedMessage {
                direction: spec_direction(flow.direction),
                bytes: bytes.clone(),
            });
            messages.push(bytes);
        }
    }
    let unexplained = measure_coverage(spec, &captured)
        .unexplained
        .iter()
        .map(|message| message.index)
        .collect();
    let framing = dataset
        .analyses
        .iter()
        .find(|analysis| analysis.framing.framing != camazotz_infer::Framing::None)
        .map(|analysis| describe::framing(&analysis.framing.framing));
    ReportContext {
        messages,
        framing,
        entropy_flags,
        unexplained,
    }
}
