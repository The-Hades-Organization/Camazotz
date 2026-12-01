//! `camazotz emit`: relatório em Markdown, diagrama de estados, dissector Lua, simulador, gramática de fuzz, descrição
//! Kaitai e crate de parser `nom` da especificação.

use std::path::PathBuf;

use camazotz_capture::{DeviceRole as CaptureRole, Direction as CaptureDirection};
use camazotz_emit::{
    CamazotzSource, DiagramFormat, DissectorAnchor, DissectorFraming, DissectorLength, DissectorOptions, Emitted,
    EntropyFlag, FUZZ_DEFAULT_MAX_DEPTH, FUZZ_MAX_DEPTH_RANGE, FuzzError, FuzzOptions, GeneratedFile, KaitaiError,
    KaitaiOptions, NomError, NomOptions, RecordedMessage, ReportContext, SimulatorOptions, generate_fuzz,
    generate_kaitai, generate_nom, generate_simulator, render_diagram, render_dissector, render_report,
};
use camazotz_infer::{Framing, LengthAnchor, LengthCounts, LengthEncoding};
use camazotz_sim::{CapturedMessage, measure_coverage};
use camazotz_spec::{DeviceRole, Direction as SpecDirection, Spec};
use clap::{Args, Subcommand, ValueEnum};

use crate::commands::simulate::load_spec;
use crate::dataset::{Dataset, spec_direction};
use crate::describe;
use crate::error::CliError;
use crate::hex;
use crate::profile::TargetArgs;

#[derive(Debug, Subcommand)]
pub enum EmitCommand {
    /// Write a Markdown report of the specification.
    Report(ReportArgs),
    /// Draw the conversation state machine of the specification (Mermaid or Graphviz DOT).
    Diagram(DiagramArgs),
    /// Generate a standalone Rust crate of the simulator, with a place for the device's own behavior (hooks).
    Simulator(SimulatorArgs),
    /// Generate a Wireshark dissector (Lua) from the specification.
    Dissector(DissectorArgs),
    /// Write a grammar for grammar-based fuzzers (`grammar.json`, `fixups.json`, `README.md`) from the specification.
    Fuzz(FuzzArgs),
    /// Write a Kaitai Struct description (`.ksy`) of the specification.
    Kaitai(KaitaiArgs),
    /// Generate a standalone Rust crate with a `nom` parser of the specification.
    Nom(NomArgs),
}

#[derive(Debug, Args)]
pub struct NomArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Directory to write the crate into.
    #[arg(short, long, value_name = "DIR")]
    pub output: PathBuf,
    /// Crate name (default: `<protocol>-parser`). Letters, digits, `-` and `_`, starting with a letter.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Capture to take the crate's recorded test messages from (sensitive fields are zeroed).
    #[arg(long, value_name = "FILE")]
    pub capture: Option<PathBuf>,
    #[command(flatten)]
    pub target: TargetArgs,
}

#[derive(Debug, Args)]
pub struct KaitaiArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Kaitai id of the top-level type (default: the protocol name). Letters, digits and `_`, starting with a letter.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Where to write the `.ksy` (default: standard output).
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum FuzzDirectionArg {
    #[value(alias = "client-to-device")]
    ClientToDevice,
    #[value(alias = "device-to-client")]
    DeviceToClient,
}

#[derive(Debug, Args)]
pub struct FuzzArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Directory of the grammar. Created if missing; files the generator does not write are left alone.
    #[arg(short, long, value_name = "DIR")]
    pub output: PathBuf,
    /// Direction of the messages to generate.
    #[arg(long, value_enum, default_value = "client_to_device")]
    pub direction: FuzzDirectionArg,
    /// Depth of nested blocks, 1 to 64.
    #[arg(long, value_name = "N", default_value_t = FUZZ_DEFAULT_MAX_DEPTH)]
    pub max_depth: usize,
}

#[derive(Debug, Args)]
pub struct SimulatorArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Conversation to replay (a capture, a relay recording, or JSON lines); it is stored in the crate as
    /// `recording.jsonl`.
    #[arg(long, value_name = "FILE")]
    pub recording: PathBuf,
    /// Directory of the generated crate. Created if missing; an existing `src/hooks.rs` is kept.
    #[arg(short, long, value_name = "DIR")]
    pub output: PathBuf,
    /// Crate name (letters, digits, `-` and `_`).
    #[arg(long, value_name = "NAME", default_value = "device-simulator")]
    pub name: String,
    /// Root of a local Camazotz checkout (the directory that holds `crates/`); the generated crate depends on it by
    /// path. Without it the crate asks for the published version.
    #[arg(long, value_name = "DIR")]
    pub camazotz_path: Option<String>,
    #[command(flatten)]
    pub target: TargetArgs,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DissectorFormatArg {
    Lua,
}

#[derive(Debug, Args)]
pub struct DissectorArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Dissector language.
    #[arg(long, value_enum, default_value = "lua")]
    pub format: DissectorFormatArg,
    /// Protocol name in Wireshark (default: the name in the specification). Pick another one when it clashes with a
    /// protocol Wireshark already has.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Port to register the dissector on; repeat for several (default: the port in the specification).
    #[arg(long = "port", value_name = "PORT")]
    pub ports: Vec<u16>,
    /// Also register a heuristic dissector that accepts a complete message of a known type on any port.
    #[arg(long)]
    pub heuristic: bool,
    /// The capture the specification was inferred from (same filters as `infer`): the specification does not hold the
    /// framing, so the dissector learns it from here. Without it TCP messages are not reassembled.
    #[arg(long, value_name = "FILE")]
    pub capture: Option<PathBuf>,
    #[command(flatten)]
    pub target: TargetArgs,
    /// Where to write the dissector (default: standard output).
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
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
        EmitCommand::Simulator(args) => simulator(args),
        EmitCommand::Dissector(args) => dissector(args),
        EmitCommand::Fuzz(args) => fuzz(args),
        EmitCommand::Kaitai(args) => kaitai(args),
        EmitCommand::Nom(args) => nom(args),
    }
}

/// Escreve os arquivos gerados sob `output`, sem tocar no que o usuário acrescentou.
fn write_generated(output: &std::path::Path, files: Vec<GeneratedFile>) -> Result<(), CliError> {
    for file in files {
        let path = output.join(&file.path);
        if file.write_once && path.exists() {
            println!("Kept {} (yours)", path.display());
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| CliError::context(parent.display(), err))?;
        }
        std::fs::write(&path, file.contents).map_err(|err| CliError::context(path.display(), err))?;
        println!("Wrote {}", path.display());
    }
    Ok(())
}

/// A linha de stderr de cada gerador: quantas partes ficaram só como documentação. As chaves de segundo nível TLV
/// entram na conta porque os geradores não as leem: tipos que dividem a tag externa saem como o primeiro deles.
fn report_kept(command: &str, spec: &Spec, emitted: &Emitted) {
    let machines = match emitted.machines_kept {
        0 => String::new(),
        1 => " and 1 state machine".to_owned(),
        n => format!(" and {n} state machines"),
    };
    let tlv_keys = match spec.tlv_keys.len() {
        0 => String::new(),
        1 => " and 1 second-level TLV key".to_owned(),
        n => format!(" and {n} second-level TLV keys"),
    };
    eprintln!(
        "{command}: {} rule(s){machines}{tlv_keys} kept as documentation only",
        emitted.rules_kept
    );
}

fn kaitai(args: &KaitaiArgs) -> Result<(), CliError> {
    let spec = load_spec(&args.spec)?;
    let options = KaitaiOptions {
        name: args.name.clone(),
    };
    let emitted = generate_kaitai(&spec, &options).map_err(|err| match err {
        KaitaiError::InvalidName(_) => CliError::usage(err.to_string()),
        KaitaiError::NoMessage => CliError::failure(err.to_string()),
    })?;
    report_kept("kaitai", &spec, &emitted);
    let Some(file) = emitted.files.into_iter().next() else {
        return Err(CliError::failure("kaitai: no file generated".to_owned()));
    };
    match &args.output {
        Some(path) => {
            std::fs::write(path, file.contents).map_err(|err| CliError::context(path.display(), err))?;
            println!("Wrote {}", path.display());
        }
        None => print!("{}", file.contents),
    }
    Ok(())
}

fn nom(args: &NomArgs) -> Result<(), CliError> {
    let spec = load_spec(&args.spec)?;
    let recorded = match &args.capture {
        Some(capture) => recorded_messages(&spec, capture, &args.target)?,
        None => Vec::new(),
    };
    let options = NomOptions {
        name: args.name.clone(),
        recorded,
    };
    let emitted = generate_nom(&spec, &options).map_err(|err| match err {
        NomError::InvalidName(_) => CliError::usage(err.to_string()),
        NomError::NoMessage | NomError::UnknownType(_) => CliError::failure(err.to_string()),
    })?;
    report_kept("nom", &spec, &emitted);
    write_generated(&args.output, emitted.files)
}

/// Mensagens da captura que a especificação explica, cada uma com o tipo que lhe cabe; as demais ficam de fora.
fn recorded_messages(
    spec: &camazotz_spec::Spec,
    capture: &std::path::Path,
    target: &TargetArgs,
) -> Result<Vec<RecordedMessage>, CliError> {
    let role = match spec.protocol.device_role {
        DeviceRole::Server => CaptureRole::Server,
        DeviceRole::Client => CaptureRole::Client,
    };
    let profile = target.resolve(role)?;
    let dataset = Dataset::load(capture, &profile)?;
    let mut recorded = Vec::new();
    for observed in &dataset.timeline {
        let message = CapturedMessage {
            direction: observed.direction,
            bytes: observed.bytes.clone(),
        };
        let coverage = measure_coverage(spec, std::slice::from_ref(&message));
        if let Some(entry) = coverage.by_type.first() {
            recorded.push(RecordedMessage {
                direction: message.direction,
                type_id: entry.message_type.clone(),
                bytes: message.bytes,
            });
        }
    }
    Ok(recorded)
}

fn fuzz(args: &FuzzArgs) -> Result<(), CliError> {
    if !FUZZ_MAX_DEPTH_RANGE.contains(&args.max_depth) {
        return Err(CliError::usage(FuzzError::MaxDepth(args.max_depth).to_string()));
    }
    let spec = load_spec(&args.spec)?;
    let options = FuzzOptions {
        direction: match args.direction {
            FuzzDirectionArg::ClientToDevice => SpecDirection::ClientToDevice,
            FuzzDirectionArg::DeviceToClient => SpecDirection::DeviceToClient,
        },
        max_depth: args.max_depth,
    };
    let emitted = generate_fuzz(&spec, &options).map_err(|err| CliError::failure(err.to_string()))?;
    report_kept("fuzz", &spec, &emitted);
    write_generated(&args.output, emitted.files)
}

fn simulator(args: &SimulatorArgs) -> Result<(), CliError> {
    let spec_text = std::fs::read_to_string(&args.spec).map_err(|err| CliError::context(args.spec.display(), err))?;
    let spec = load_spec(&args.spec)?;
    let role = match spec.protocol.device_role {
        DeviceRole::Server => CaptureRole::Server,
        DeviceRole::Client => CaptureRole::Client,
    };
    let profile = args.target.resolve(role)?;
    let manifest = match &args.target.manifest {
        Some(path) => Some(std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?),
        None => None,
    };
    let recording = Dataset::load(&args.recording, &profile)?.recording()?;
    let mut lines = String::new();
    let several_sessions =
        (0..recording.messages().len()).any(|index| recording.session_of(index) != recording.session_of(0));
    for (index, message) in recording.messages().iter().enumerate() {
        let direction = serde_json::to_value(message.direction).map_err(|err| CliError::failure(err.to_string()))?;
        let mut line = serde_json::json!({ "direction": direction, "hex": hex::encode(&message.bytes) });
        let delay = recording.delay_before(index);
        if !delay.is_zero() {
            line["delay_ms"] = serde_json::json!(u64::try_from(delay.as_millis()).unwrap_or(u64::MAX));
        }
        if several_sessions {
            line["session"] = serde_json::json!(recording.session_of(index));
        }
        lines.push_str(&line.to_string());
        lines.push('\n');
    }
    let options = SimulatorOptions {
        name: args.name.clone(),
        camazotz: match &args.camazotz_path {
            Some(path) => CamazotzSource::Path(path.clone()),
            None => CamazotzSource::Version(env!("CARGO_PKG_VERSION").to_owned()),
        },
        recording: lines,
        manifest,
    };
    let files = generate_simulator(&spec_text, &options).map_err(|err| CliError::usage(err.to_string()))?;
    for file in files {
        let path = args.output.join(&file.path);
        if file.write_once && path.exists() {
            println!("Kept {} (yours)", path.display());
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| CliError::context(parent.display(), err))?;
        }
        std::fs::write(&path, file.contents).map_err(|err| CliError::context(path.display(), err))?;
        println!("Wrote {}", path.display());
    }
    Ok(())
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

fn dissector(args: &DissectorArgs) -> Result<(), CliError> {
    let DissectorFormatArg::Lua = args.format;
    let spec = load_spec(&args.spec)?;
    let mut options = DissectorOptions {
        name: args.name.clone(),
        ports: args.ports.clone(),
        heuristic: args.heuristic,
        ..DissectorOptions::default()
    };
    match &args.capture {
        Some(capture) => {
            let role = match spec.protocol.device_role {
                DeviceRole::Server => CaptureRole::Server,
                DeviceRole::Client => CaptureRole::Client,
            };
            let profile = args.target.resolve(role)?;
            let dataset = Dataset::load(capture, &profile)?;
            options.to_device = dataset
                .framing(CaptureDirection::ToDevice)
                .and_then(|decision| dissector_framing(&decision.framing));
            options.from_device = dataset
                .framing(CaptureDirection::FromDevice)
                .and_then(|decision| dissector_framing(&decision.framing));
        }
        None => eprintln!("No --capture: the framing is unknown, so TCP messages are not reassembled."),
    }
    let text = render_dissector(&spec, &options).map_err(|err| CliError::failure(err.to_string()))?;
    match &args.output {
        Some(path) => {
            std::fs::write(path, text).map_err(|err| CliError::context(path.display(), err))?;
            println!("Wrote {}", path.display());
        }
        None => print!("{text}"),
    }
    Ok(())
}

/// Enquadramento detectado traduzido para o do dissector; `None` quando a análise não achou nenhum.
fn dissector_framing(framing: &Framing) -> Option<DissectorFraming> {
    Some(match framing {
        // O dissector ainda não sabe separar bloco de cabeçalhos nem byte de status: sem enquadramento declarado.
        Framing::None | Framing::HeaderBlock(_) | Framing::StatusByte(_) => return None,
        Framing::Datagram => DissectorFraming::Datagram,
        Framing::FixedSize { size } => DissectorFraming::FixedSize { size: *size },
        Framing::Delimiter { delimiter } => DissectorFraming::Delimiter {
            bytes: delimiter.clone(),
        },
        Framing::LengthPrefix(prefix) => DissectorFraming::LengthPrefix {
            offset: prefix.offset,
            length: match prefix.encoding {
                LengthEncoding::Varint => DissectorLength::Varint,
                LengthEncoding::Fixed { width, endianness } => DissectorLength::Fixed { width, endianness },
            },
            counts_whole: prefix.counts == LengthCounts::WholeMessage,
        },
        Framing::AsciiLength(length) => DissectorFraming::AsciiLength {
            anchor: match length.anchor {
                LengthAnchor::Fixed { offset } => DissectorAnchor::Fixed { offset },
                LengthAnchor::AfterSeparator { byte, count } => DissectorAnchor::AfterSeparator { byte, count },
                LengthAnchor::DigitToken { byte } => DissectorAnchor::DigitToken { byte },
            },
            digits: usize::from(length.digits),
            trailer: length.trailer,
        },
    })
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
