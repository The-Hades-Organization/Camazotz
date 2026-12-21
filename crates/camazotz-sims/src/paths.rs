//! Onde o gerenciador lê os simuladores e guarda o que é dele.

use std::path::{Path, PathBuf};

/// Variável com a pasta de simuladores.
pub const ROOT_ENV: &str = "CAMAZOTZ_SIMS_ROOT";

/// As pastas do gerenciador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// A pasta de simuladores (um diretório por pacote).
    pub root: PathBuf,
    /// As configurações salvas (`<config>/camazotz/sims/configs`).
    pub configs: PathBuf,
    /// As execuções em curso e os logs delas (`<state>/camazotz/sims/runs`).
    pub runs: PathBuf,
}

impl Paths {
    /// As pastas a partir de uma raiz e das pastas de configuração e de estado do usuário.
    pub fn new(root: impl Into<PathBuf>, config_home: &Path, state_home: &Path) -> Self {
        Self {
            root: root.into(),
            configs: config_home.join("camazotz").join("sims").join("configs"),
            runs: state_home.join("camazotz").join("sims").join("runs"),
        }
    }

    /// As pastas do ambiente: a raiz dada ou `CAMAZOTZ_SIMS_ROOT` (sem as duas, a pasta atual), e as pastas XDG de
    /// configuração e de estado (`~/.config`, `~/.local/state`).
    pub fn from_env(root: Option<PathBuf>) -> Self {
        let env = |name: &str| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        let root = root.or_else(|| env(ROOT_ENV)).unwrap_or_else(|| PathBuf::from("."));
        let home = env("HOME").unwrap_or_else(|| PathBuf::from("."));
        let config = env("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        let state = env("XDG_STATE_HOME").unwrap_or_else(|| home.join(".local").join("state"));
        Self::new(root, &config, &state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_the_user_folders_when_building_paths_then_configs_and_runs_live_under_camazotz_sims() {
        let paths = Paths::new("/sims", Path::new("/home/u/.config"), Path::new("/home/u/.local/state"));
        assert_eq!(paths.configs, Path::new("/home/u/.config/camazotz/sims/configs"));
        assert_eq!(paths.runs, Path::new("/home/u/.local/state/camazotz/sims/runs"));
    }
}
