//! Os pacotes e versões de simulador de uma pasta.

use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::SimsError;

/// Arquivo opcional de cada versão com as opções próprias do pacote.
pub const OPTIONS_FILE: &str = "sims.toml";

/// Os pacotes de uma pasta de simuladores, em ordem de nome.
#[derive(Debug, Clone, Serialize)]
pub struct Catalog {
    /// A pasta lida.
    pub root: PathBuf,
    /// Os pacotes, cada um com ao menos uma versão.
    pub packages: Vec<Package>,
}

/// Um simulador, com as versões que a pasta tem.
#[derive(Debug, Clone, Serialize)]
pub struct Package {
    /// O nome da pasta do pacote.
    pub name: String,
    /// As versões, da mais antiga para a mais nova.
    pub versions: Vec<Version>,
}

/// Uma versão de um simulador.
#[derive(Debug, Clone, Serialize)]
pub struct Version {
    /// O pacote a que pertence.
    pub package: String,
    /// O nome da pasta da versão (`v0.5.0`).
    pub name: String,
    /// A pasta da versão.
    pub dir: PathBuf,
    /// A pasta do crate gerado (`src/`), quando há.
    pub crate_dir: Option<PathBuf>,
    /// O nome do executável que o crate produz.
    pub binary_name: Option<String>,
    /// O executável que veio pronto em `bin/`, quando há.
    pub prebuilt: Option<PathBuf>,
    /// Os canais embutidos (`src/channels/<nome>`); vazio num simulador de um canal só.
    pub channels: Vec<String>,
    /// As opções próprias do pacote, de `sims.toml`.
    pub extra: Vec<ExtraOption>,
}

/// Uma opção própria de um pacote, passada ao simulador como variável de ambiente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraOption {
    /// O nome da variável.
    pub name: String,
    /// O que ela faz.
    #[serde(default)]
    pub help: String,
    /// O valor que o simulador usa sem ela.
    #[serde(default)]
    pub default: Option<String>,
    /// Os valores aceitos, quando são poucos.
    #[serde(default)]
    pub choices: Vec<String>,
    /// Aparece no modo simples da interface.
    #[serde(default)]
    pub simple: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OptionsFile {
    #[serde(default)]
    env: Vec<ExtraOption>,
}

impl Version {
    /// O executável compilado a partir do crate (`src/target/release/<nome>`), quando já existe.
    pub fn built(&self) -> Option<PathBuf> {
        let path = self.build_output()?;
        path.is_file().then_some(path)
    }

    /// Onde o build do crate deixa o executável.
    pub fn build_output(&self) -> Option<PathBuf> {
        let name = self.binary_name.as_ref()?;
        Some(self.crate_dir.as_ref()?.join("target").join("release").join(name))
    }

    /// O executável a usar: o compilado, ou o que veio pronto.
    pub fn binary(&self) -> Option<PathBuf> {
        self.built().or_else(|| self.prebuilt.clone())
    }

    /// `pacote@versão`.
    pub fn id(&self) -> String {
        format!("{}@{}", self.package, self.name)
    }
}

impl Catalog {
    /// Lê a pasta `root`. Uma subpasta é pacote quando tem ao menos uma versão: uma pasta com `src/Cargo.toml` ou com
    /// um executável em `bin/`.
    pub fn scan(root: &Path) -> Result<Self, SimsError> {
        let mut packages = Vec::new();
        for entry in sorted_dirs(root)? {
            let name = file_name(&entry);
            let mut versions = Vec::new();
            for dir in sorted_dirs(&entry)? {
                if let Some(version) = read_version(&name, &dir)? {
                    versions.push(version);
                }
            }
            if !versions.is_empty() {
                versions.sort_by(|a, b| compare_versions(&a.name, &b.name));
                packages.push(Package { name, versions });
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
            packages,
        })
    }

    /// A versão `version` do pacote `package`; `latest` ou nenhuma versão dá a mais nova.
    pub fn find(&self, package: &str, version: Option<&str>) -> Result<&Version, SimsError> {
        let found = self
            .packages
            .iter()
            .find(|candidate| candidate.name == package)
            .ok_or_else(|| {
                SimsError::Unknown(format!("no simulator package `{package}` in {}", self.root.display()))
            })?;
        match version.filter(|version| *version != "latest") {
            None => found
                .versions
                .last()
                .ok_or_else(|| SimsError::Unknown(format!("`{package}` has no versions"))),
            Some(wanted) => found
                .versions
                .iter()
                .find(|candidate| candidate.name == wanted || candidate.name.trim_start_matches('v') == wanted)
                .ok_or_else(|| SimsError::Unknown(format!("`{package}` has no version `{wanted}`"))),
        }
    }

    /// Lê `pacote@versão` (ou só `pacote`, a mais nova).
    pub fn find_id(&self, id: &str) -> Result<&Version, SimsError> {
        match id.split_once('@') {
            Some((package, version)) => self.find(package, Some(version)),
            None => self.find(id, None),
        }
    }
}

fn read_version(package: &str, dir: &Path) -> Result<Option<Version>, SimsError> {
    let crate_dir = dir.join("src");
    let manifest = crate_dir.join("Cargo.toml");
    let (crate_dir, binary_name) = if manifest.is_file() {
        (Some(crate_dir), Some(binary_name(&manifest)?))
    } else {
        (None, None)
    };
    let prebuilt = first_file(&dir.join("bin"))?;
    if crate_dir.is_none() && prebuilt.is_none() {
        return Ok(None);
    }
    let channels = match &crate_dir {
        Some(src) if src.join("channels").is_dir() => sorted_dirs(&src.join("channels"))?
            .iter()
            .map(|channel| file_name(channel))
            .collect(),
        _ => Vec::new(),
    };
    Ok(Some(Version {
        package: package.to_owned(),
        name: file_name(dir),
        dir: dir.to_path_buf(),
        crate_dir,
        binary_name,
        prebuilt,
        channels,
        extra: read_extra(&dir.join(OPTIONS_FILE))?,
    }))
}

/// O nome do executável de um crate: o primeiro `[[bin]]` ou o nome do pacote.
fn binary_name(manifest: &Path) -> Result<String, SimsError> {
    let text = fs::read_to_string(manifest).map_err(|err| SimsError::io(manifest, err))?;
    let value: toml::Value = toml::from_str(&text).map_err(|err| SimsError::format(manifest, err))?;
    let from_bin = value
        .get("bin")
        .and_then(|bins| bins.as_array())
        .and_then(|bins| bins.first())
        .and_then(|bin| bin.get("name"))
        .and_then(|name| name.as_str());
    let from_package = value
        .get("package")
        .and_then(|package| package.get("name"))
        .and_then(|name| name.as_str());
    from_bin
        .or(from_package)
        .map(str::to_owned)
        .ok_or_else(|| SimsError::format(manifest, "no package name"))
}

fn read_extra(path: &Path) -> Result<Vec<ExtraOption>, SimsError> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).map_err(|err| SimsError::io(path, err))?;
    let file: OptionsFile = toml::from_str(&text).map_err(|err| SimsError::format(path, err))?;
    Ok(file.env)
}

fn sorted_dirs(dir: &Path) -> Result<Vec<PathBuf>, SimsError> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| SimsError::io(dir, err))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir() && !file_name(path).starts_with('.'))
        .collect();
    dirs.sort();
    Ok(dirs)
}

fn first_file(dir: &Path) -> Result<Option<PathBuf>, SimsError> {
    if !dir.is_dir() {
        return Ok(None);
    }
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| SimsError::io(dir, err))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    files.sort();
    Ok(files.into_iter().next())
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Ordem de versões `vX.Y.Z[-pré]`: numérica, com a pré-versão antes da versão; nomes fora do formato vão depois, em
/// ordem alfabética.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    match (parse_version(a), parse_version(b)) {
        (Some(left), Some(right)) => left.cmp(&right),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

/// Números e, para a ordem, `(sem pré-versão, pré-versão)`: a versão final vem depois das pré-versões.
fn parse_version(name: &str) -> Option<(Vec<u64>, bool, String)> {
    let name = name.strip_prefix('v').unwrap_or(name);
    let (numbers, pre) = match name.split_once('-') {
        Some((numbers, pre)) => (numbers, Some(pre)),
        None => (name, None),
    };
    let numbers: Vec<u64> = numbers.split('.').map(str::parse).collect::<Result<_, _>>().ok()?;
    Some((numbers, pre.is_none(), pre.unwrap_or_default().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn sample(root: &Path) {
        write(
            &root.join("sensor/v0.2.0/src/Cargo.toml"),
            "[package]\nname = \"sensor\"\nversion = \"0.2.0\"\n",
        );
        write(
            &root.join("sensor/v0.10.0/src/Cargo.toml"),
            "[package]\nname = \"sensor-sim\"\n[[bin]]\nname = \"sensor\"\npath = \"src/main.rs\"\n",
        );
        fs::create_dir_all(root.join("sensor/v0.10.0/src/channels/web")).unwrap();
        fs::create_dir_all(root.join("sensor/v0.10.0/src/channels/media")).unwrap();
        write(
            &root.join("sensor/v0.10.0/sims.toml"),
            "[[env]]\nname = \"SENSOR_PROFILE\"\nhelp = \"panel model\"\ndefault = \"a\"\nchoices = [\"a\", \"b\"]\n\
             simple = true\n",
        );
        write(&root.join("sensor/v0.3.0-dev/bin/sensor"), "");
        write(&root.join("gateway/v1.0.0/bin/gateway"), "");
        fs::create_dir_all(root.join("notes/drafts")).unwrap();
    }

    fn root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("camazotz-sims-catalog-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn given_a_folder_of_packages_when_scanning_then_versions_are_in_numeric_order_and_empty_folders_are_skipped() {
        let dir = root("scan");
        sample(&dir);
        let catalog = Catalog::scan(&dir).unwrap();
        let names: Vec<&str> = catalog.packages.iter().map(|package| package.name.as_str()).collect();
        assert_eq!(names, ["gateway", "sensor"]);
        let versions: Vec<&str> = catalog.packages[1]
            .versions
            .iter()
            .map(|version| version.name.as_str())
            .collect();
        assert_eq!(versions, ["v0.2.0", "v0.3.0-dev", "v0.10.0"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn given_a_version_with_channels_and_options_when_scanning_then_both_are_read() {
        let dir = root("channels");
        sample(&dir);
        let catalog = Catalog::scan(&dir).unwrap();
        let latest = catalog.find("sensor", None).unwrap();
        assert_eq!(latest.name, "v0.10.0");
        assert_eq!(latest.channels, ["media", "web"]);
        assert_eq!(latest.binary_name.as_deref(), Some("sensor"));
        assert_eq!(latest.extra[0].name, "SENSOR_PROFILE");
        assert_eq!(latest.extra[0].choices, ["a", "b"]);
        assert!(latest.extra[0].simple);
        assert_eq!(latest.binary(), None);
        let prebuilt = catalog.find_id("sensor@0.3.0-dev").unwrap();
        assert_eq!(prebuilt.binary(), Some(dir.join("sensor/v0.3.0-dev/bin/sensor")));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn given_an_unknown_package_or_version_when_finding_then_the_error_names_it() {
        let dir = root("unknown");
        sample(&dir);
        let catalog = Catalog::scan(&dir).unwrap();
        assert!(catalog.find("pump", None).unwrap_err().to_string().contains("`pump`"));
        assert!(catalog.find_id("sensor@v9").unwrap_err().to_string().contains("`v9`"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn given_an_options_file_with_an_unknown_key_when_scanning_then_it_is_refused() {
        let dir = root("bad");
        write(&dir.join("sensor/v1/bin/sensor"), "");
        write(
            &dir.join("sensor/v1/sims.toml"),
            "[[env]]\nname = \"X\"\ncolour = \"red\"\n",
        );
        assert!(matches!(Catalog::scan(&dir), Err(SimsError::Format { .. })));
        fs::remove_dir_all(&dir).unwrap();
    }
}
