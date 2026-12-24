//! Onde o gerenciador lê os simuladores e guarda o que é dele.

use std::path::{Path, PathBuf};

/// Variável com a pasta de simuladores.
pub const ROOT_ENV: &str = "ZOTZ_SIMS_ROOT";

/// O nome da variável quando o projeto se chamava Camazotz; vale se a nova não estiver definida.
const LEGACY_ROOT_ENV: &str = "CAMAZOTZ_SIMS_ROOT";

/// `<home>/zotz/sims`, ou `<home>/camazotz/sims` de quem já usava o gerenciador com o nome antigo e ainda não tem a
/// pasta nova: as configurações salvas e as frotas em curso continuam visíveis.
fn sims_dir(home: &Path) -> PathBuf {
    let current = home.join("zotz").join("sims");
    let legacy = home.join("camazotz").join("sims");
    if !current.exists() && legacy.exists() {
        legacy
    } else {
        current
    }
}

/// A pasta de simuladores do ambiente, pelo nome novo da variável ou pelo antigo.
fn root_from_env(env: impl Fn(&str) -> Option<PathBuf>) -> Option<PathBuf> {
    env(ROOT_ENV).or_else(|| env(LEGACY_ROOT_ENV))
}

/// As pastas do gerenciador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// A pasta de simuladores (um diretório por pacote).
    pub root: PathBuf,
    /// As configurações salvas (`<config>/zotz/sims/configs`).
    pub configs: PathBuf,
    /// As execuções em curso e os logs delas (`<state>/zotz/sims/runs`).
    pub runs: PathBuf,
}

impl Paths {
    /// As pastas a partir de uma raiz e das pastas de configuração e de estado do usuário.
    pub fn new(root: impl Into<PathBuf>, config_home: &Path, state_home: &Path) -> Self {
        Self {
            root: root.into(),
            configs: sims_dir(config_home).join("configs"),
            runs: sims_dir(state_home).join("runs"),
        }
    }

    /// As pastas do ambiente: a raiz dada ou `ZOTZ_SIMS_ROOT` (sem as duas, a pasta atual), e as pastas XDG de
    /// configuração e de estado (`~/.config`, `~/.local/state`).
    pub fn from_env(root: Option<PathBuf>) -> Self {
        let env = |name: &str| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        let root = root
            .or_else(|| root_from_env(env))
            .unwrap_or_else(|| PathBuf::from("."));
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
    fn given_the_user_folders_when_building_paths_then_configs_and_runs_live_under_zotz_sims() {
        let paths = Paths::new("/sims", Path::new("/home/u/.config"), Path::new("/home/u/.local/state"));
        assert_eq!(paths.configs, Path::new("/home/u/.config/zotz/sims/configs"));
        assert_eq!(paths.runs, Path::new("/home/u/.local/state/zotz/sims/runs"));
    }

    #[test]
    fn given_only_the_folder_of_the_old_name_when_building_paths_then_it_is_used_until_the_new_one_exists() {
        let home = std::env::temp_dir().join(format!("zotz-sims-paths-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("camazotz/sims/configs")).unwrap();
        assert_eq!(
            Paths::new("/sims", &home, &home).configs,
            home.join("camazotz/sims/configs")
        );
        std::fs::create_dir_all(home.join("zotz/sims")).unwrap();
        assert_eq!(
            Paths::new("/sims", &home, &home).configs,
            home.join("zotz/sims/configs")
        );
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn given_the_variable_of_the_old_name_when_reading_the_root_then_it_counts_only_without_the_new_one() {
        let old = |name: &str| (name == "CAMAZOTZ_SIMS_ROOT").then(|| PathBuf::from("/old"));
        assert_eq!(root_from_env(old), Some(PathBuf::from("/old")));
        let both = |name: &str| Some(PathBuf::from(if name == "ZOTZ_SIMS_ROOT" { "/new" } else { "/old" }));
        assert_eq!(root_from_env(both), Some(PathBuf::from("/new")));
        assert_eq!(root_from_env(|_| None), None);
    }
}
