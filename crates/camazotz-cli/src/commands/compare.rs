//! `camazotz compare`: o que mudou entre duas versões de um protocolo, a partir de duas especificações ou capturas.

use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use camazotz_capture::{DeviceRole as CaptureRole, Direction};
use camazotz_infer::TypeAnalysis;
use camazotz_spec::{Change, ChangeKind, Comparison, Spec, compare};
use clap::{Args, ValueEnum};
use serde_json::{Value, json};

use crate::commands::infer::{InferOptions, Inferred, infer_spec, lacks_request_type, no_request_type_error};
use crate::dataset::Dataset;
use crate::error::CliError;
use crate::profile::{Profile, TargetArgs};

/// Nome do formato do JSON de saída e a versão do layout dele (chaves novas não sobem a versão).
const JSON_FORMAT: &str = "camazotz-compare";
const JSON_VERSION: u32 = 1;
/// Quantos bytes do começo do arquivo bastam para ver se ele abre com `{`.
const HEAD_BYTES: usize = 256;

/// Que mudança faz o comando sair com o código 3 (`--fail-on-change`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    /// Qualquer mudança.
    Any,
    /// Só mudança que quebra um cliente.
    Breaking,
}

#[derive(Debug, Args)]
pub struct CompareArgs {
    /// The earlier version: a specification (`.json`) or a capture (`pcap`, `pcapng`, relay recording).
    #[arg(long, value_name = "FILE")]
    pub old: PathBuf,
    /// The later version, in the same forms.
    #[arg(long, value_name = "FILE")]
    pub new: PathBuf,
    #[command(flatten)]
    pub target: TargetArgs,
    /// Write the JSON form instead of text.
    #[arg(long)]
    pub json: bool,
    /// Exit 3 when there is any change (`any`) or any breaking change (`breaking`).
    #[arg(long, value_enum, value_name = "KIND")]
    pub fail_on_change: Option<FailOn>,
    /// Where to write the result (default: standard output).
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

/// De onde veio uma das versões.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Specification,
    Capture,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Self::Specification => "specification",
            Self::Capture => "capture",
        }
    }
}

/// Uma versão já lida: a especificação e de onde ela veio.
struct Version<'a> {
    path: &'a Path,
    source: Source,
    spec: Spec,
}

pub fn run(args: &CompareArgs) -> Result<(), CliError> {
    let profile = args.target.resolve(CaptureRole::Server)?;
    let old = load_version(&args.old, &profile)?;
    let new = load_version(&args.new, &profile)?;
    let comparison = compare(&old.spec, &new.spec).map_err(|err| CliError::failure(err.to_string()))?;
    let rendered = if args.json {
        render_json(&old, &new, &comparison)?
    } else {
        render_text(&comparison)
    };
    write_output(args.output.as_deref(), &rendered)?;
    check_failure(args.fail_on_change, &comparison)
}

/// Detecta pelo conteúdo: objeto JSON é especificação (e tem de carregar como uma), o resto é captura.
fn load_version<'a>(path: &'a Path, profile: &Profile) -> Result<Version<'a>, CliError> {
    if starts_with_brace(path)? {
        let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
        let spec = Spec::from_json(&text)
            .map_err(|err| CliError::failure(format!("{}: not a specification: {err}", path.display())))?;
        return Ok(Version {
            path,
            source: Source::Specification,
            spec,
        });
    }
    let dataset = Dataset::load(path, profile)?;
    let Inferred { spec, types } = infer_spec(&dataset, profile, &InferOptions::default())?;
    if lacks_traffic_in_both_directions(&types) || lacks_request_type(&spec, &types) {
        return Err(no_request_type_error(false));
    }
    Ok(Version {
        path,
        source: Source::Capture,
        spec,
    })
}

/// Sem mensagem em um dos sentidos não há o que comparar: não existe pedido pareado com resposta.
fn lacks_traffic_in_both_directions(types: &TypeAnalysis) -> bool {
    [Direction::ToDevice, Direction::FromDevice]
        .iter()
        .any(|side| types.messages.iter().all(|message| message.direction != *side))
}

fn starts_with_brace(path: &Path) -> Result<bool, CliError> {
    let mut head = Vec::with_capacity(HEAD_BYTES);
    File::open(path)
        .and_then(|file| file.take(HEAD_BYTES as u64).read_to_end(&mut head))
        .map_err(|err| CliError::context(path.display(), err))?;
    Ok(head.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'))
}

fn render_json(old: &Version<'_>, new: &Version<'_>, comparison: &Comparison) -> Result<String, CliError> {
    let side = |version: &Version<'_>| {
        json!({
            "path": version.path.display().to_string(),
            "source": version.source.as_str(),
            "protocol": version.spec.protocol.name,
        })
    };
    let document: Value = json!({
        "format": JSON_FORMAT,
        "version": JSON_VERSION,
        "old": side(old),
        "new": side(new),
        "summary": comparison.summary,
        "changes": comparison.changes,
    });
    let mut text = serde_json::to_string_pretty(&document).map_err(|err| CliError::failure(err.to_string()))?;
    text.push('\n');
    Ok(text)
}

/// Um bloco por chave de tipo, com as quebras primeiro (a ordem já vem da biblioteca); o enquadramento e as transições
/// no fim.
fn render_text(comparison: &Comparison) -> String {
    let summary = &comparison.summary;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "compare: {} type(s) changed, {} added, {} removed; {} breaking, {} uncertain",
        summary.types_changed, summary.types_added, summary.types_removed, summary.breaking, summary.uncertain
    );
    let (untyped, typed): (Vec<&Change>, Vec<&Change>) =
        comparison.changes.iter().partition(|change| change.type_ref.is_none());
    for block in blocks(&typed) {
        render_block(&mut out, &block);
    }
    let (framing, transitions): (Vec<&Change>, Vec<&Change>) = untyped
        .into_iter()
        .partition(|change| change.kind == ChangeKind::FramingChanged);
    if !framing.is_empty() {
        out.push_str("framing\n");
        for change in framing {
            let _ = writeln!(out, "  {}: {}{}", change.place, change.what, marks(change, ""));
        }
    }
    if !transitions.is_empty() {
        out.push_str("transitions\n");
        for change in transitions {
            let _ = writeln!(out, "  {}{}", change.place, marks(change, change_word(change.kind)));
        }
    }
    out
}

/// Agrupa mudanças vizinhas do mesmo tipo (a lista já vem agrupada por tipo).
fn blocks<'a>(changes: &[&'a Change]) -> Vec<Vec<&'a Change>> {
    let mut blocks: Vec<Vec<&Change>> = Vec::new();
    for change in changes {
        match blocks.last_mut() {
            Some(block) if block[0].type_ref == change.type_ref => block.push(change),
            _ => blocks.push(vec![change]),
        }
    }
    blocks
}

fn render_block(out: &mut String, block: &[&Change]) {
    let Some(type_ref) = block[0].type_ref.as_ref() else {
        return;
    };
    let presence = block
        .iter()
        .find(|change| matches!(change.kind, ChangeKind::TypeAdded | ChangeKind::TypeRemoved));
    if let Some(change) = presence {
        let _ = writeln!(out, "{type_ref}{}", marks(change, change_word(change.kind)));
        return;
    }
    let _ = writeln!(out, "{type_ref}");
    for change in block {
        let line = if change.place.is_empty() {
            change.what.clone()
        } else {
            format!("{}: {}", change.place, change.what)
        };
        let _ = writeln!(out, "  {line}{}", marks(change, ""));
    }
}

fn change_word(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::TypeAdded | ChangeKind::TransitionAdded => "added",
        ChangeKind::TypeRemoved | ChangeKind::TransitionRemoved => "removed",
        _ => "",
    }
}

/// O fim da linha de uma mudança: a palavra (`added`) e as marcas `[breaking]` e `[uncertain]`.
fn marks(change: &Change, word: &str) -> String {
    let mut tail = String::new();
    for text in [
        word,
        if change.breaking { "[breaking]" } else { "" },
        if change.uncertain { "[uncertain]" } else { "" },
    ] {
        if !text.is_empty() {
            tail.push_str("  ");
            tail.push_str(text);
        }
    }
    tail
}

fn write_output(output: Option<&Path>, text: &str) -> Result<(), CliError> {
    match output {
        Some(path) => std::fs::write(path, text).map_err(|err| CliError::context(path.display(), err)),
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

fn check_failure(fail_on: Option<FailOn>, comparison: &Comparison) -> Result<(), CliError> {
    let (count, kind) = match fail_on {
        None => return Ok(()),
        Some(FailOn::Any) => (comparison.changes.len(), "change(s)"),
        Some(FailOn::Breaking) => (comparison.summary.breaking, "breaking change(s)"),
    };
    if count == 0 {
        return Ok(());
    }
    Err(CliError::check_failed(format!(
        "found {count} {kind} between the two versions"
    )))
}
