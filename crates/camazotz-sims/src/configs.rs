//! Configurações de execução salvas com nome, e o resumo do que cada uma muda em relação ao padrão.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::catalog::Version;
use crate::error::SimsError;
use crate::options::{OptionKind, OptionSpec};
use crate::paths::Paths;
use crate::run::{ChannelPorts, RunConfig};

/// Maior nome de configuração aceito.
const MAX_NAME: usize = 64;

/// Uma configuração salva.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedConfig {
    /// O nome dado.
    pub name: String,
    /// Uma nota livre.
    #[serde(default)]
    pub description: String,
    /// `pacote@versão`.
    pub version: String,
    /// Quando foi salva (segundos desde 1970).
    pub saved: u64,
    /// A configuração.
    pub run: RunConfig,
}

/// Um valor que a configuração define diferente do padrão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// A opção (`instances`, `--timing`, `PMV_PROFILE`...).
    pub key: String,
    /// O valor padrão, quando há.
    pub default: Option<String>,
    /// O valor da configuração.
    pub value: String,
}

/// O que `run` muda em relação ao padrão de `version`, na ordem: instâncias, endereço, portas dos canais, opções do
/// simulador e opções do pacote.
pub fn summary(run: &RunConfig, version: &Version, common: &[OptionSpec]) -> Vec<Change> {
    let base = RunConfig::default();
    let mut changes = Vec::new();
    if run.instances != base.instances {
        changes.push(Change {
            key: "instances".to_owned(),
            default: Some(base.instances.to_string()),
            value: run.instances.to_string(),
        });
    }
    if run.listen != base.listen {
        changes.push(Change {
            key: "listen".to_owned(),
            default: Some(base.listen.to_string()),
            value: run.listen.to_string(),
        });
    }
    if run.channel_ports != base.channel_ports && !version.channels.is_empty() {
        changes.push(Change {
            key: "channel ports".to_owned(),
            default: Some("shared".to_owned()),
            value: match run.channel_ports {
                ChannelPorts::Shared => "shared",
                ChannelPorts::Separate => "separate",
            }
            .to_owned(),
        });
    }
    for (name, value) in &run.options {
        let spec = common.iter().find(|option| option.name == *name);
        let default = match spec {
            Some(spec) if spec.kind == OptionKind::Flag => Some("off".to_owned()),
            Some(spec) => spec.default.clone(),
            None => None,
        };
        let shown = match spec.map(|spec| spec.kind) {
            Some(OptionKind::Flag) if matches!(value.as_str(), "true" | "yes" | "1" | "") => "on".to_owned(),
            Some(OptionKind::Flag) => "off".to_owned(),
            _ => value.clone(),
        };
        if default.as_deref() != Some(shown.as_str()) {
            changes.push(Change {
                key: format!("--{name}"),
                default,
                value: shown,
            });
        }
    }
    for (name, value) in &run.env {
        let default = version
            .extra
            .iter()
            .find(|option| option.name == *name)
            .and_then(|option| option.default.clone());
        if default.as_deref() != Some(value.as_str()) {
            changes.push(Change {
                key: name.clone(),
                default,
                value: value.clone(),
            });
        }
    }
    changes
}

/// Salva `run` de `version` com o nome `name`, trocando a que já tiver o mesmo nome.
pub fn save(
    paths: &Paths,
    name: &str,
    description: &str,
    version: &str,
    run: &RunConfig,
) -> Result<SavedConfig, SimsError> {
    let file = file_of(paths, name)?;
    let saved = SavedConfig {
        name: name.trim().to_owned(),
        description: description.to_owned(),
        version: version.to_owned(),
        saved: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        run: run.clone(),
    };
    fs::create_dir_all(&paths.configs).map_err(|err| SimsError::io(&paths.configs, err))?;
    let text = toml::to_string_pretty(&saved).map_err(|err| SimsError::format(&file, err))?;
    let temporary = file.with_extension("toml.tmp");
    fs::write(&temporary, text).map_err(|err| SimsError::io(&temporary, err))?;
    fs::rename(&temporary, &file).map_err(|err| SimsError::io(&file, err))?;
    Ok(saved)
}

/// A configuração `name`.
pub fn load(paths: &Paths, name: &str) -> Result<SavedConfig, SimsError> {
    let file = file_of(paths, name)?;
    if !file.is_file() {
        return Err(SimsError::Unknown(format!("no saved configuration `{}`", name.trim())));
    }
    read(&file)
}

/// As configurações salvas, em ordem de nome.
pub fn list(paths: &Paths) -> Result<Vec<SavedConfig>, SimsError> {
    if !paths.configs.is_dir() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(&paths.configs).map_err(|err| SimsError::io(&paths.configs, err))? {
        let path = entry.map_err(|err| SimsError::io(&paths.configs, err))?.path();
        if path.extension().is_some_and(|extension| extension == "toml") {
            found.push(read(&path)?);
        }
    }
    found.sort_by_key(|saved| saved.name.to_lowercase());
    Ok(found)
}

/// Apaga a configuração `name`.
pub fn delete(paths: &Paths, name: &str) -> Result<(), SimsError> {
    let file = file_of(paths, name)?;
    fs::remove_file(&file).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => SimsError::Unknown(format!("no saved configuration `{}`", name.trim())),
        _ => SimsError::io(&file, err),
    })
}

/// A configuração como fica no arquivo (TOML).
pub fn render(saved: &SavedConfig) -> Result<String, SimsError> {
    toml::to_string_pretty(saved).map_err(|err| SimsError::Invalid(err.to_string()))
}

fn read(path: &PathBuf) -> Result<SavedConfig, SimsError> {
    let text = fs::read_to_string(path).map_err(|err| SimsError::io(path, err))?;
    toml::from_str(&text).map_err(|err| SimsError::format(path, err))
}

/// O arquivo do nome: letras, dígitos, espaço, `-`, `_` e `.`, em minúsculas e com `-` no lugar do espaço.
fn file_of(paths: &Paths, name: &str) -> Result<PathBuf, SimsError> {
    let name = name.trim();
    let valid = !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'));
    if !valid {
        return Err(SimsError::Invalid(format!(
            "a configuration name has 1 to {MAX_NAME} letters, digits, spaces, `-`, `_` or `.`: `{name}`"
        )));
    }
    let slug: String = name
        .chars()
        .map(|c| if c == ' ' { '-' } else { c })
        .flat_map(char::to_lowercase)
        .collect();
    Ok(paths.configs.join(format!("{slug}.toml")))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::catalog::ExtraOption;
    use crate::options::common_options;

    fn paths(name: &str) -> Paths {
        let dir = std::env::temp_dir().join(format!("camazotz-sims-configs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Paths::new("/sims", &dir.join("config"), &dir.join("state"))
    }

    fn version() -> Version {
        Version {
            package: "sensor".to_owned(),
            name: "v1.0.0".to_owned(),
            dir: PathBuf::from("/sims/sensor/v1.0.0"),
            crate_dir: None,
            binary_name: None,
            prebuilt: None,
            channels: Vec::new(),
            extra: vec![ExtraOption {
                name: "SENSOR_PROFILE".to_owned(),
                help: String::new(),
                default: Some("a".to_owned()),
                choices: vec!["a".to_owned(), "b".to_owned()],
                simple: true,
            }],
        }
    }

    #[test]
    fn given_a_config_when_summarizing_then_only_values_that_differ_from_the_default_are_listed() {
        let mut run = RunConfig {
            instances: 500,
            ..RunConfig::default()
        };
        run.options.insert("timing".to_owned(), "recorded".to_owned());
        run.options.insert("log-detail".to_owned(), "errors".to_owned());
        run.options.insert("loose-match".to_owned(), "true".to_owned());
        run.env.insert("SENSOR_PROFILE".to_owned(), "a".to_owned());
        let changes = summary(&run, &version(), &common_options());
        let keys: Vec<&str> = changes.iter().map(|change| change.key.as_str()).collect();
        assert_eq!(keys, ["instances", "--log-detail", "--loose-match"]);
        assert_eq!(changes[1].default.as_deref(), Some("full"));
        assert_eq!(changes[2].value, "on");
    }

    #[test]
    fn given_a_saved_config_when_listing_and_loading_then_it_comes_back_the_same() {
        let paths = paths("roundtrip");
        let mut run = RunConfig {
            instances: 10,
            ..RunConfig::default()
        };
        run.env.insert("SENSOR_PROFILE".to_owned(), "b".to_owned());
        save(&paths, "Night shift", "slow timing", "sensor@v1.0.0", &run).unwrap();
        save(&paths, "baseline", "", "sensor@v1.0.0", &RunConfig::default()).unwrap();
        let names: Vec<String> = list(&paths).unwrap().into_iter().map(|saved| saved.name).collect();
        assert_eq!(names, ["baseline", "Night shift"]);
        let loaded = load(&paths, "night shift").unwrap();
        assert_eq!(loaded.run, run);
        assert_eq!(loaded.description, "slow timing");
        delete(&paths, "Night shift").unwrap();
        assert!(load(&paths, "Night shift").is_err());
        let _ = fs::remove_dir_all(paths.configs.parent().unwrap().parent().unwrap().parent().unwrap());
    }

    #[test]
    fn given_a_name_with_a_path_when_saving_then_it_is_refused() {
        let paths = paths("names");
        for bad in ["../x", "a/b", "", ".hidden"] {
            assert!(
                save(&paths, bad, "", "sensor@v1", &RunConfig::default()).is_err(),
                "{bad}"
            );
        }
        assert!(!Path::new(&paths.configs).join("..").join("x.toml").exists());
    }
}
