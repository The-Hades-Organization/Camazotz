//! `emit simulator --build`: compila o crate gerado e copia o executável para `<out>/bin/<nome>`.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::CliError;

/// O que compilar e como.
pub struct BuildPlan<'a> {
    /// Diretório do crate gerado.
    pub crate_dir: &'a Path,
    /// `[package] name` do crate; o executável tem o mesmo nome.
    pub name: &'a str,
    pub release: bool,
    /// A dependência é a versão publicada: se o build falhar, a causa provável é o crate não estar publicado.
    pub published_dependency: bool,
}

/// A linha de comando que o usuário rodaria à mão.
pub fn reproduce_command(plan: &BuildPlan<'_>) -> String {
    let release = if plan.release { " --release" } else { "" };
    format!("cd {} && cargo build{release}", plan.crate_dir.display())
}

/// Onde o cargo põe o `target/`: o `CARGO_TARGET_DIR` do ambiente (relativo ao diretório atual) ou o do próprio crate.
fn target_dir(plan: &BuildPlan<'_>, from_env: Option<OsString>) -> Result<PathBuf, CliError> {
    match from_env.filter(|value| !value.is_empty()) {
        Some(value) => {
            let path = PathBuf::from(value);
            if path.is_absolute() {
                return Ok(path);
            }
            let cwd = std::env::current_dir().map_err(|err| CliError::context("current directory", err))?;
            Ok(cwd.join(path))
        }
        None => Ok(plan.crate_dir.join("target")),
    }
}

/// Compila o crate, repassando a saída do cargo, e devolve o caminho do executável copiado para `<out>/bin`.
pub fn build(plan: &BuildPlan<'_>) -> Result<PathBuf, CliError> {
    // O cargo roda dentro do crate: um `-o` relativo faria o alvo e o executável apontarem para lugares diferentes.
    let crate_dir =
        std::path::absolute(plan.crate_dir).map_err(|err| CliError::context(plan.crate_dir.display(), err))?;
    let plan = &BuildPlan {
        crate_dir: &crate_dir,
        ..*plan
    };
    let target = target_dir(plan, std::env::var_os("CARGO_TARGET_DIR"))?;
    let mut command = Command::new("cargo");
    command.arg("build");
    if plan.release {
        command.arg("--release");
    }
    // O alvo vai já resolvido: o cargo roda dentro do crate e leria um caminho relativo a partir dali.
    command.current_dir(plan.crate_dir).env("CARGO_TARGET_DIR", &target);
    // Saída herdada: o usuário vê o progresso e os erros do cargo como se o tivesse chamado.
    let status = command.status().map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            CliError::failure(format!(
                "`cargo` not found in PATH: the crate was generated in {}; install Rust and run `{}`",
                plan.crate_dir.display(),
                reproduce_command(plan)
            ))
        } else {
            CliError::context("cargo", err)
        }
    })?;
    if !status.success() {
        let hint = if plan.published_dependency {
            "; the crate may not be published yet: use --camazotz-path or --camazotz-git"
        } else {
            ""
        };
        return Err(CliError::failure(format!(
            "the build failed ({status}){hint}. Reproduce with: {}",
            reproduce_command(plan)
        )));
    }
    let profile = if plan.release { "release" } else { "debug" };
    let built = target.join(profile).join(plan.name);
    let bin_dir = plan.crate_dir.join("bin");
    std::fs::create_dir_all(&bin_dir).map_err(|err| CliError::context(bin_dir.display(), err))?;
    let installed = bin_dir.join(plan.name);
    std::fs::copy(&built, &installed)
        .map_err(|err| CliError::context(format!("{} -> {}", built.display(), installed.display()), err))?;
    Ok(installed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(release: bool) -> BuildPlan<'static> {
        BuildPlan {
            crate_dir: Path::new("/out/sim"),
            name: "device",
            release,
            published_dependency: false,
        }
    }

    #[test]
    fn given_release_when_reproducing_then_the_command_carries_the_flag() {
        assert_eq!(reproduce_command(&plan(false)), "cd /out/sim && cargo build");
        assert_eq!(reproduce_command(&plan(true)), "cd /out/sim && cargo build --release");
    }

    #[test]
    fn given_no_environment_target_then_the_crate_target_is_used() {
        assert_eq!(target_dir(&plan(false), None).unwrap(), Path::new("/out/sim/target"));
        let empty = Some(OsString::new());
        assert_eq!(target_dir(&plan(false), empty).unwrap(), Path::new("/out/sim/target"));
    }

    #[test]
    fn given_an_absolute_environment_target_then_it_wins() {
        let target = target_dir(&plan(false), Some("/shared/target".into())).unwrap();
        assert_eq!(target, Path::new("/shared/target"));
    }

    #[test]
    fn given_a_relative_environment_target_then_it_is_resolved_against_the_current_directory() {
        let target = target_dir(&plan(false), Some("rel".into())).unwrap();
        assert!(target.is_absolute() && target.ends_with("rel"));
    }
}
