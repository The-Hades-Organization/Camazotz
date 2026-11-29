//! `camazotz mask` e `camazotz export --sanitize`: saneamento de capturas, gravações e especificações.

use std::path::{Path, PathBuf};

use camazotz_capture::{
    Capture, ExportSummary, MaskReport, MaskRules, Masker, export_sanitized, is_recording_file, mask_spec, random_seed,
    register_field_literals, sanitize_capture, sanitize_recording, write_pcap,
};
use camazotz_spec::Spec;
use clap::Args;
use serde_json::json;

use crate::commands::simulate::load_spec;
use crate::error::CliError;

/// Opções de máscara comuns a `mask` e `export`.
#[derive(Debug, Args)]
pub struct MaskOptions {
    /// Mask file: one rule per line (`type.field`, a JSON path, or `re:<byte regex>`).
    #[arg(long, value_name = "FILE")]
    pub mask_file: Option<PathBuf>,
    /// Specification (JSON) whose fields marked sensitive are masked too.
    #[arg(long, value_name = "FILE")]
    pub spec: Option<PathBuf>,
    /// Seed of the pseudonym mapping (random when omitted). Use the same seed to get the same output twice.
    #[arg(long, value_name = "N")]
    pub seed: Option<u64>,
    /// Print the report of what was masked as JSON (counts per class, never values).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MaskArgs {
    /// A capture (`pcap`/`pcapng`), a relay recording (`CMZRELAY`) or a specification (JSON).
    #[arg(value_name = "INPUT")]
    pub input: PathBuf,
    /// Where to write the masked result (same kind as the input).
    #[arg(short, long, value_name = "FILE")]
    pub output: PathBuf,
    #[command(flatten)]
    pub options: MaskOptions,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// A capture (`pcap`/`pcapng`) or a relay recording (`CMZRELAY`).
    #[arg(value_name = "CAPTURE")]
    pub input: PathBuf,
    /// Write a sanitized `pcap`, ready to share (required: it is the only export mode).
    #[arg(long)]
    pub sanitize: bool,
    /// Where to write the sanitized `pcap`.
    #[arg(short, long, value_name = "FILE")]
    pub output: PathBuf,
    #[command(flatten)]
    pub options: MaskOptions,
}

/// Monta as regras e o mascarador; com `--spec`, registra antes os valores constantes dos campos marcados.
fn build_masker(options: &MaskOptions) -> Result<(MaskRules, Masker), CliError> {
    let mut rules = MaskRules::builtin();
    if let Some(path) = &options.mask_file {
        let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
        rules
            .add_file(&text)
            .map_err(|err| CliError::context(path.display(), err))?;
    }
    let mut masker = Masker::new(rules.clone(), options.seed.unwrap_or_else(random_seed));
    if let Some(path) = &options.spec {
        let spec = load_spec(path)?;
        register_field_literals(&spec, &rules, &mut masker);
    }
    Ok((rules, masker))
}

fn print_report(report: &MaskReport, as_json: bool) -> Result<(), CliError> {
    if !as_json {
        print!("{}", report.render());
        return Ok(());
    }
    let by_kind: serde_json::Map<String, serde_json::Value> = report
        .by_kind
        .iter()
        .map(|(kind, count)| {
            (
                kind.as_str().to_string(),
                json!({ "occurrences": count.occurrences, "distinct": count.distinct }),
            )
        })
        .collect();
    let text = serde_json::to_string_pretty(&json!({ "total": report.total(), "masked": by_kind }))
        .map_err(|err| CliError::failure(err.to_string()))?;
    println!("{text}");
    Ok(())
}

fn summarize(summary: &ExportSummary) -> String {
    let stats = &summary.frames;
    format!(
        "Wrote {} frame(s), dropped {} that could not be masked safely.",
        stats.frames_out, stats.frames_dropped
    )
}

pub fn mask(args: &MaskArgs) -> Result<(), CliError> {
    let (rules, mut masker) = build_masker(&args.options)?;
    let input = args.input.as_path();
    let message = if is_recording_file(input) {
        let summary = sanitize_recording(input, &args.output, &mut masker).map_err(sanitize_failure(input))?;
        format!("Wrote {} record(s).", summary.records)
    } else if let Ok(capture) = Capture::open(input) {
        let sanitized = sanitize_capture(&capture, &mut masker).map_err(sanitize_failure(input))?;
        let file = std::fs::File::create(&args.output).map_err(|err| CliError::context(args.output.display(), err))?;
        write_pcap(
            &mut std::io::BufWriter::new(file),
            sanitized.link_type,
            &sanitized.frames,
        )
        .map_err(|err| CliError::context(args.output.display(), err))?;
        summarize(&ExportSummary {
            frames: sanitized.stats,
            records: 0,
        })
    } else {
        let mut spec = load_spec(&args.input).map_err(|_| {
            CliError::failure(format!(
                "{}: not a capture, a recording or a specification",
                input.display()
            ))
        })?;
        mask_spec(&mut spec, &rules, &mut masker);
        write_spec(&spec, &args.output)?;
        "Wrote the masked specification.".to_string()
    };
    println!("{message}");
    print_report(&masker.report(), args.options.json)
}

pub fn export(args: &ExportArgs) -> Result<(), CliError> {
    if !args.sanitize {
        return Err(CliError::usage("pass --sanitize: it is the only export mode"));
    }
    let (_, mut masker) = build_masker(&args.options)?;
    let summary =
        export_sanitized(&args.input, &args.output, &mut masker).map_err(sanitize_failure(args.input.as_path()))?;
    println!("{}", summarize(&summary));
    print_report(&masker.report(), args.options.json)
}

fn write_spec(spec: &Spec, output: &Path) -> Result<(), CliError> {
    let text = spec.to_json().map_err(|err| CliError::context(output.display(), err))?;
    std::fs::write(output, text).map_err(|err| CliError::context(output.display(), err))
}

/// Erro de saneamento com o caminho da entrada à frente; a mensagem de origem não carrega valores da captura.
fn sanitize_failure(input: &Path) -> impl Fn(camazotz_capture::SanitizeError) -> CliError + '_ {
    move |err| CliError::context(input.display(), err)
}
