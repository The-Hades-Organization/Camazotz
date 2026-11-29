//! `camazotz view` e `camazotz review`: a especificação sobre as mensagens da captura, em texto ou na interface de
//! terminal; o `review` também edita os campos e grava os ajustes na especificação.

use std::io::IsTerminal;
use std::path::PathBuf;

use camazotz_capture::DeviceRole as CaptureRole;
use camazotz_review::{Captured, ReviewState, render_plain, run_review, run_view};
use camazotz_spec::DeviceRole;
use clap::{Args, ValueEnum};

use crate::commands::simulate::load_spec;
use crate::dataset::Dataset;
use crate::error::CliError;
use crate::profile::TargetArgs;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Args)]
pub struct ViewArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Capture, relay recording or JSON lines to show.
    pub capture: PathBuf,
    #[command(flatten)]
    pub target: TargetArgs,
    /// Print text instead of opening the terminal interface (the default when there is no terminal).
    #[arg(long)]
    pub plain: bool,
    /// Show only messages explained by this message type.
    #[arg(long = "type", value_name = "ID")]
    pub type_id: Option<String>,
    /// Show only this message of the capture (1 is the first).
    #[arg(long, value_name = "N")]
    pub message: Option<usize>,
    /// Messages shown per type in the text view (default 3).
    #[arg(long, value_name = "N", default_value_t = 3)]
    pub samples: usize,
    /// Colour the bytes by field class in the text view.
    #[arg(long, value_enum, default_value_t = ColorMode::Auto)]
    pub color: ColorMode,
}

#[derive(Debug, Args)]
pub struct ReviewArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Capture, relay recording or JSON lines to review against.
    pub capture: PathBuf,
    #[command(flatten)]
    pub target: TargetArgs,
    /// Where to save the reviewed specification (default: overwrite `--spec`).
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

fn load(
    spec: &PathBuf,
    capture: &PathBuf,
    target: &TargetArgs,
) -> Result<(camazotz_spec::Spec, Vec<Captured>), CliError> {
    let spec = load_spec(spec)?;
    let role = match spec.protocol.device_role {
        DeviceRole::Server => CaptureRole::Server,
        DeviceRole::Client => CaptureRole::Client,
    };
    let profile = target.resolve(role)?;
    let dataset = Dataset::load(capture, &profile)?;
    let messages = dataset
        .timeline
        .iter()
        .map(|message| Captured {
            direction: message.direction,
            bytes: message.bytes.clone(),
        })
        .collect();
    Ok((spec, messages))
}

pub fn view(args: &ViewArgs) -> Result<(), CliError> {
    let (spec, messages) = load(&args.spec, &args.capture, &args.target)?;
    if let Some(id) = &args.type_id {
        if !spec.messages.iter().any(|ty| &ty.id == id) {
            return Err(CliError::usage(format!(
                "--type: the specification has no message type `{id}`"
            )));
        }
    }
    let interactive = !args.plain && std::io::stdout().is_terminal() && std::io::stdin().is_terminal();
    let state = ReviewState::new(spec, messages, false);
    if interactive {
        return run_view(state).map_err(|err| CliError::context("terminal", err));
    }
    let color = match args.color {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => std::io::stdout().is_terminal(),
    };
    let type_of = |index: usize| state.matched[index].map(|ty| state.spec.messages[ty].id.as_str());
    let mut shown_per_type: Vec<(Option<&str>, usize)> = Vec::new();
    let mut picked = Vec::new();
    for (index, message) in state.messages.iter().enumerate() {
        if args.message.is_some_and(|number| number != index + 1) {
            continue;
        }
        let ty = type_of(index);
        if args.type_id.as_deref().is_some_and(|wanted| ty != Some(wanted)) {
            continue;
        }
        if args.message.is_none() {
            let count = match shown_per_type.iter_mut().find(|(known, _)| *known == ty) {
                Some((_, count)) => count,
                None => {
                    shown_per_type.push((ty, 0));
                    &mut shown_per_type.last_mut().expect("just pushed").1
                }
            };
            if *count >= args.samples {
                continue;
            }
            *count += 1;
        }
        picked.push((index + 1, message, state.matched[index]));
    }
    if picked.is_empty() {
        return Err(CliError::failure("no message of the capture matches the selection"));
    }
    print!("{}", render_plain(&state.spec, &picked, color));
    Ok(())
}

pub fn review(args: &ReviewArgs) -> Result<(), CliError> {
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        return Err(CliError::usage(
            "review needs a terminal; use `view --plain` to look without one",
        ));
    }
    let (spec, messages) = load(&args.spec, &args.capture, &args.target)?;
    let state = run_review(ReviewState::new(spec, messages, true)).map_err(|err| CliError::context("terminal", err))?;
    if !state.changed {
        println!("No changes; nothing written.");
        return Ok(());
    }
    let output = args.output.as_ref().unwrap_or(&args.spec);
    let json = state.spec.to_json().map_err(|err| CliError::failure(err.to_string()))?;
    std::fs::write(output, json).map_err(|err| CliError::context(output.display(), err))?;
    println!(
        "Wrote {} ({} override(s); `infer` reapplies them when it runs over this file)",
        output.display(),
        state.spec.overrides.len()
    );
    Ok(())
}
