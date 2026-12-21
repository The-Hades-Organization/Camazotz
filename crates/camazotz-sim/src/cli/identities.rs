//! De que identidade cada instância simulada se apresenta.

use super::args::SimulateOptions;
use super::error::CliError;
use crate::Identity;

/// As identidades que a linha de comando pede.
pub(super) enum Identities {
    /// A gravação como está (só com `--allow-captured-identity` e sem identidade dada).
    Recorded,
    /// Um dispositivo, sem `--instances`.
    One(Identity),
    /// Uma frota: `--instances` ou uma lista no arquivo de identidade.
    Many(Vec<Identity>),
}

pub(super) fn identities(args: &SimulateOptions) -> Result<Identities, CliError> {
    let seed = args.identity_seed;
    let wanted = args
        .instances
        .map(|count| usize::try_from(count).map_err(|_| CliError::usage(format!("--instances {count} is too many"))))
        .transpose()?;
    if let Some(path) = &args.identity_file {
        let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
        let list = Identity::from_json(&text, seed).map_err(|err| CliError::context(path.display(), err))?;
        if wanted.is_some_and(|count| count != list.len()) {
            return Err(CliError::usage(format!(
                "--instances {} does not match the {} identities in {}",
                args.instances.unwrap_or_default(),
                list.len(),
                path.display()
            )));
        }
        return Ok(Identities::Many(list));
    }
    let given = args.serial.is_some() || args.mac.is_some();
    let count = wanted.unwrap_or(1);
    if count > 1 && given {
        return Err(CliError::usage(
            "--serial and --mac name one device; use --identity-file to give each of the instances its own",
        ));
    }
    if wanted.is_none() && !given && args.allow_captured_identity {
        return Ok(Identities::Recorded);
    }
    let explicit = |index| {
        Identity::explicit(args.serial.as_deref(), args.mac.as_deref(), seed, index)
            .map_err(|err| CliError::usage(err.to_string()))
    };
    match wanted {
        None => Ok(Identities::One(explicit(0)?)),
        Some(count) if given => Ok(Identities::Many(vec![explicit(0)?; count])),
        Some(count) => Ok(Identities::Many(
            (0..count).map(|index| Identity::derived(seed, index)).collect(),
        )),
    }
}
