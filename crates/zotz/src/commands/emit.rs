//! `zotz emit`: relatório em Markdown, diagrama de estados, dissector Lua, simulador, gramática de fuzz, descrição
//! Kaitai e crate de parser `nom` da especificação.

use std::collections::HashMap;
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use zotz_capture::{DeviceRole as CaptureRole, Direction as CaptureDirection};
use zotz_emit::{
    ChannelsSimulatorOptions, DiagramFormat, DissectorAnchor, DissectorFraming, DissectorLength, DissectorOptions,
    Emitted, EntropyFlag, FUZZ_DEFAULT_MAX_DEPTH, FUZZ_MAX_DEPTH_RANGE, FuzzError, FuzzOptions, GeneratedFile,
    KaitaiError, KaitaiOptions, NomError, NomOptions, RecordedMessage, ReportContext, SimulatorChannel,
    SimulatorOptions, ZotzSource, generate_channels_simulator, generate_fuzz, generate_kaitai, generate_nom,
    generate_simulator, render_diagram, render_dissector, render_report,
};
use zotz_infer::{Framing, LengthAnchor, LengthCounts, LengthEncoding};
use zotz_sim::cli::manifest::Manifest;
use zotz_sim::{CapturedMessage, measure_coverage};
use zotz_spec::{DeviceRole, Direction as SpecDirection, Spec};

use crate::commands::emit_build::{BuildPlan, build};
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
    /// Specification (JSON) produced by `infer`. With a manifest of several channels and no `--channel`, repeat it as
    /// `<channel>=FILE`, one per channel.
    #[arg(long, value_name = "[CHANNEL=]FILE", required = true)]
    pub spec: Vec<PathBuf>,
    /// Conversation to replay (a capture, a relay recording, or JSON lines); it is stored in the crate as
    /// `recording.jsonl`. Repeated as `<channel>=FILE` in the same case as `--spec`; the same capture may serve
    /// several channels.
    #[arg(long, value_name = "[CHANNEL=]FILE", required = true)]
    pub recording: Vec<PathBuf>,
    /// Directory of the generated crate. Created if missing; existing hooks files are kept.
    #[arg(short, long, value_name = "DIR")]
    pub output: PathBuf,
    /// Crate name (letters, digits, `-` and `_`).
    #[arg(long, value_name = "NAME", default_value = "device-simulator")]
    pub name: String,
    /// Root of a local Zotz checkout (the directory that holds `crates/`); the generated crate depends on it by
    /// path. One of `--zotz-path` and `--zotz-git` is required.
    #[arg(long, alias = "camazotz-path", value_name = "DIR", conflicts_with = "zotz_git")]
    pub zotz_path: Option<String>,
    /// Git repository of Zotz the generated crate depends on; needs `--zotz-rev`. Exclusive with
    /// `--zotz-path`.
    #[arg(long, alias = "camazotz-git", value_name = "URL", requires = "zotz_rev")]
    pub zotz_git: Option<String>,
    /// Revision (commit or tag) of `--zotz-git`.
    #[arg(long, alias = "camazotz-rev", value_name = "REV", requires = "zotz_git")]
    pub zotz_rev: Option<String>,
    /// Compile the generated crate with `cargo build` and copy the executable to `<output>/bin/<name>`. `CARGO_TARGET_DIR`
    /// is honoured; without it the crate builds in its own `target/`.
    #[arg(long)]
    pub build: bool,
    /// With `--build`, build in release mode.
    #[arg(long, requires = "build")]
    pub release: bool,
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
            // Ganchos escritos quando os crates se chamavam `camazotz-*` não compilam com o `Cargo.toml` novo.
            if std::fs::read_to_string(&path).is_ok_and(|text| text.contains("camazotz_")) {
                eprintln!(
                    "warning: {} uses the old crate names: replace `camazotz_` with `zotz_` or the crate will not build",
                    path.display()
                );
            }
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
    spec: &zotz_spec::Spec,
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

/// Com um manifesto de vários canais e sem `--channel`, o executável serve todos; senão, um canal só.
fn simulator(args: &SimulatorArgs) -> Result<(), CliError> {
    let zotz = zotz_source(args)?;
    let manifest = match &args.target.manifest {
        Some(path) => Some((
            std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?,
            Manifest::from_path(path).map_err(|err| CliError::failure(err.to_string()))?,
        )),
        None => None,
    };
    let files = match manifest {
        Some((text, parsed)) if args.target.channel.is_none() && parsed.channels.len() > 1 => {
            let options = ChannelsSimulatorOptions {
                name: args.name.clone(),
                zotz,
                manifest: text,
                channels: simulator_channels(args, &parsed)?,
            };
            generate_channels_simulator(&options)
        }
        manifest => {
            let (spec_path, recording_path) = match (args.spec.as_slice(), args.recording.as_slice()) {
                ([spec], [recording]) => (spec, recording),
                _ => {
                    return Err(CliError::usage(
                        "one channel takes one --spec and one --recording; several need a --manifest of several \
                         channels and no --channel",
                    ));
                }
            };
            let (spec, recording) = embedded(spec_path, recording_path, &args.target)?;
            let options = SimulatorOptions {
                name: args.name.clone(),
                zotz,
                recording,
                manifest: manifest.map(|(text, _)| text),
            };
            generate_simulator(&spec, &options)
        }
    };
    let files = files.map_err(|err| CliError::usage(err.to_string()))?;
    write_generated(&args.output, files)?;
    if args.build {
        let plan = BuildPlan {
            crate_dir: &args.output,
            name: &args.name,
            release: args.release,
        };
        let executable = build(&plan)?;
        println!("Built {}", executable.display());
    }
    Ok(())
}

/// De onde o crate gerado tira o Zotz; o git vai para o `Cargo.toml` entre aspas, então não aceita o que o quebraria.
fn zotz_source(args: &SimulatorArgs) -> Result<ZotzSource, CliError> {
    match (&args.zotz_path, &args.zotz_git, &args.zotz_rev) {
        (Some(path), None, _) => Ok(ZotzSource::Path(path.clone())),
        (None, Some(url), Some(rev)) => {
            for (flag, value) in [("--zotz-git", url), ("--zotz-rev", rev)] {
                if value.is_empty()
                    || value
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
                {
                    return Err(CliError::usage(format!(
                        "{flag} {value:?}: it must not be empty nor hold spaces, quotes or backslashes"
                    )));
                }
            }
            Ok(ZotzSource::Git {
                url: url.clone(),
                rev: rev.clone(),
            })
        }
        (None, Some(_), None) => Err(CliError::usage("--zotz-git needs --zotz-rev")),
        (Some(_), Some(_), _) => Err(CliError::usage("--zotz-path and --zotz-git are exclusive")),
        // Sem origem não há o que pôr no `Cargo.toml`: os nomes não estão registrados no crates.io, e uma dependência
        // por versão rodaria o código de quem os registrasse.
        (None, None, _) => Err(CliError::usage(
            "the generated crate needs a source for `zotz-sim` and `zotz-spec`, which are not published on \
             crates.io: pass --zotz-path DIR (a local checkout), or --zotz-git URL with --zotz-rev REV",
        )),
    }
}

/// Spec e gravação de cada canal do manifesto, na ordem dele.
fn simulator_channels(args: &SimulatorArgs, manifest: &Manifest) -> Result<Vec<SimulatorChannel>, CliError> {
    if !args.target.filter.is_empty() {
        // O filtro explícito substitui o do canal, e os canais passariam a ler os mesmos pacotes.
        return Err(CliError::usage(
            "--filter replaces each channel's port filter: use it with --channel",
        ));
    }
    let names: Vec<&str> = manifest.channels.iter().map(|channel| channel.name.as_str()).collect();
    let mut specs = by_channel("--spec", &args.spec, &names)?;
    let mut recordings = by_channel("--recording", &args.recording, &names)?;
    names
        .iter()
        .map(|&name| {
            let missing = |flag: &str| CliError::usage(format!("channel `{name}` needs {flag} {name}=FILE"));
            let spec = specs.remove(name).ok_or_else(|| missing("--spec"))?;
            let recording = recordings.remove(name).ok_or_else(|| missing("--recording"))?;
            let mut target = args.target.clone();
            target.channel = Some(name.to_owned());
            let (spec, recording) = embedded(&spec, &recording, &target)?;
            Ok(SimulatorChannel {
                name: name.to_owned(),
                spec,
                recording,
            })
        })
        .collect()
}

/// Os valores `<canal>=<arquivo>` de uma flag.
fn by_channel(flag: &str, values: &[PathBuf], names: &[&str]) -> Result<HashMap<String, PathBuf>, CliError> {
    let mut files = HashMap::new();
    for value in values {
        let (name, file) = value
            .to_str()
            .and_then(|text| text.split_once('='))
            .filter(|(name, _)| names.contains(name))
            .ok_or_else(|| {
                CliError::usage(format!(
                    "{flag} {}: the manifest has several channels, write {flag} <channel>=FILE (channels: {})",
                    value.display(),
                    names.join(", ")
                ))
            })?;
        if files.insert(name.to_owned(), PathBuf::from(file)).is_some() {
            return Err(CliError::usage(format!("{flag} is given twice for channel `{name}`")));
        }
    }
    Ok(files)
}

/// O texto da spec e a gravação em JSON lines, como o crate os embute.
fn embedded(
    spec_path: &PathBuf,
    recording_path: &std::path::Path,
    target: &TargetArgs,
) -> Result<(String, String), CliError> {
    let spec_text = std::fs::read_to_string(spec_path).map_err(|err| CliError::context(spec_path.display(), err))?;
    let spec = load_spec(spec_path)?;
    let role = match spec.protocol.device_role {
        DeviceRole::Server => CaptureRole::Server,
        DeviceRole::Client => CaptureRole::Client,
    };
    let profile = target.resolve(role)?;
    let recording = Dataset::load(recording_path, &profile)?.recording()?;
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
    Ok((spec_text, lines))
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
fn build_context(spec: &zotz_spec::Spec, dataset: &Dataset) -> ReportContext {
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
        .find(|analysis| analysis.framing.framing != zotz_infer::Framing::None)
        .map(|analysis| describe::framing(&analysis.framing.framing));
    ReportContext {
        messages,
        framing,
        entropy_flags,
        unexplained,
    }
}
