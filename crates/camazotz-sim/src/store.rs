//! Armazenamento do estado dos dados de um dispositivo simulado (N3): um arquivo JSON editável por dispositivo, ou a
//! memória do processo quando não há diretório.
//!
//! Formato do arquivo: `{"values": {"<tipo de leitura> <caminho JSON | field N>": valor}}`. O arquivo é relido a cada
//! leitura, então editá-lo muda a resposta seguinte; a escrita grava um arquivo temporário e o renomeia.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Nome do dispositivo quando o chamador não dá outro.
pub const DEFAULT_DEVICE: &str = "device";

const FILE_EXTENSION: &str = "json";

/// Valores guardados, por chave de leitura.
pub type Values = BTreeMap<String, Value>;

#[derive(Debug, Default, Serialize, Deserialize)]
struct StateFile {
    #[serde(default)]
    values: Values,
}

/// Falha ao ler ou gravar o armazenamento.
#[derive(Debug)]
pub enum StoreError {
    /// O nome do dispositivo não vira um nome de arquivo seguro (só letras, dígitos, `-` e `_`).
    InvalidDevice(String),
    Io {
        path: PathBuf,
        source: io::Error,
    },
    /// O arquivo existe mas não é um estado válido.
    Malformed {
        path: PathBuf,
        reason: String,
    },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDevice(name) => {
                write!(f, "invalid device name `{name}`: use only letters, digits, `-` and `_`")
            }
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Malformed { path, reason } => write!(f, "{}: not a valid state file: {reason}", path.display()),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidDevice(_) | Self::Malformed { .. } => None,
        }
    }
}

#[derive(Debug)]
enum Backing {
    Memory(Mutex<Values>),
    File(PathBuf),
}

/// Estado dos dados de um dispositivo.
#[derive(Debug)]
pub struct DeviceStore {
    backing: Backing,
    /// Serializa leitura-modificação-gravação do arquivo dentro do processo.
    guard: Mutex<()>,
}

impl DeviceStore {
    /// Estado só na memória, perdido ao fim do processo.
    pub fn in_memory() -> Self {
        Self {
            backing: Backing::Memory(Mutex::new(Values::new())),
            guard: Mutex::new(()),
        }
    }

    /// Estado em `<dir>/<device>.json`. O diretório é criado se faltar.
    pub fn in_dir(dir: &Path, device: &str) -> Result<Self, StoreError> {
        if device.is_empty()
            || !device
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(StoreError::InvalidDevice(device.to_owned()));
        }
        fs::create_dir_all(dir).map_err(|source| StoreError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        Ok(Self {
            backing: Backing::File(dir.join(format!("{device}.{FILE_EXTENSION}"))),
            guard: Mutex::new(()),
        })
    }

    /// Todos os valores guardados; arquivo ausente é estado vazio.
    pub fn load(&self) -> Result<Values, StoreError> {
        match &self.backing {
            Backing::Memory(values) => Ok(lock(values).clone()),
            Backing::File(path) => read_file(path),
        }
    }

    /// Guarda `updates` por cima dos valores atuais.
    pub fn put(&self, updates: Values) -> Result<(), StoreError> {
        self.merge(updates, true)
    }

    /// Preenche só as chaves que faltam (estado inicial); o que já existe, inclusive editado à mão, é mantido.
    pub fn seed(&self, initial: &Values) -> Result<(), StoreError> {
        self.merge(initial.clone(), false)
    }

    fn merge(&self, updates: Values, overwrite: bool) -> Result<(), StoreError> {
        let _serial = lock(&self.guard);
        match &self.backing {
            Backing::Memory(values) => {
                let mut current = lock(values);
                apply(&mut current, updates, overwrite);
            }
            Backing::File(path) => {
                let mut current = read_file(path)?;
                let before = current.clone();
                apply(&mut current, updates, overwrite);
                if current != before || !path.exists() {
                    write_file(path, &current)?;
                }
            }
        }
        Ok(())
    }
}

fn apply(current: &mut Values, updates: Values, overwrite: bool) {
    for (key, value) in updates {
        if overwrite {
            current.insert(key, value);
        } else {
            current.entry(key).or_insert(value);
        }
    }
}

/// Um `Mutex` envenenado só indica que outra thread entrou em pânico; os dados continuam utilizáveis.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn read_file(path: &Path) -> Result<Values, StoreError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Values::new()),
        Err(source) => {
            return Err(StoreError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    serde_json::from_str::<StateFile>(&text)
        .map(|file| file.values)
        .map_err(|err| StoreError::Malformed {
            path: path.to_path_buf(),
            reason: err.to_string(),
        })
}

fn write_file(path: &Path, values: &Values) -> Result<(), StoreError> {
    let io_error = |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = StateFile { values: values.clone() };
    let mut text = serde_json::to_string_pretty(&file).map_err(|err| StoreError::Malformed {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    text.push('\n');
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, text).map_err(io_error)?;
    fs::rename(&temporary, path).map_err(io_error)
}

/// Nomes dos dispositivos que têm arquivo em `dir`, em ordem.
pub fn devices_in(dir: &Path) -> Result<Vec<String>, StoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(StoreError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };
    let mut names = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|source| StoreError::Io {
                path: dir.to_path_buf(),
                source,
            })?
            .path();
        if path.extension().is_some_and(|ext| ext == FILE_EXTENSION)
            && let Some(stem) = path.file_stem().and_then(|stem| stem.to_str())
        {
            names.push(stem.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// Apaga o arquivo de `device` em `dir`; `false` quando não havia. O próximo `simulate` regenera o estado inicial.
pub fn reset(dir: &Path, device: &str) -> Result<bool, StoreError> {
    let store = DeviceStore::in_dir(dir, device)?;
    let Backing::File(path) = &store.backing else {
        return Ok(false);
    };
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(StoreError::Io {
            path: path.clone(),
            source,
        }),
    }
}

/// Lê o estado de `device` em `dir` sem criar nada (para `state show`).
pub fn show(dir: &Path, device: &str) -> Result<Values, StoreError> {
    if device.is_empty()
        || !device
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(StoreError::InvalidDevice(device.to_owned()));
    }
    read_file(&dir.join(format!("{device}.{FILE_EXTENSION}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("camazotz-store-{name}-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok(); // diretório de teste, pode não existir
        dir
    }

    fn one(key: &str, value: Value) -> Values {
        Values::from([(key.to_owned(), value)])
    }

    #[test]
    fn given_a_put_when_loading_then_the_value_is_back_and_survives_a_new_handle() {
        let dir = scratch("roundtrip");
        let store = DeviceStore::in_dir(&dir, "unit-1").unwrap();
        store.put(one("get $.setpoint", Value::from(25))).unwrap();
        let reopened = DeviceStore::in_dir(&dir, "unit-1").unwrap();
        assert_eq!(reopened.load().unwrap(), one("get $.setpoint", Value::from(25)));
        fs::remove_dir_all(&dir).ok(); // limpeza do diretório de teste
    }

    #[test]
    fn given_an_edited_file_when_seeding_then_the_edit_is_kept_and_only_missing_keys_are_added() {
        let dir = scratch("seed");
        let store = DeviceStore::in_dir(&dir, "unit-1").unwrap();
        store.put(one("a", Value::from(1))).unwrap();
        let mut initial = one("a", Value::from(99));
        initial.insert("b".to_owned(), Value::from(2));
        store.seed(&initial).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded["a"], Value::from(1));
        assert_eq!(loaded["b"], Value::from(2));
        fs::remove_dir_all(&dir).ok(); // limpeza do diretório de teste
    }

    #[test]
    fn given_a_device_name_with_a_path_separator_when_opening_then_it_is_refused() {
        let dir = scratch("name");
        for name in ["../escape", "a/b", "", "dot.name"] {
            assert!(matches!(
                DeviceStore::in_dir(&dir, name),
                Err(StoreError::InvalidDevice(_))
            ));
        }
    }

    #[test]
    fn given_a_corrupted_file_when_loading_then_the_error_names_the_file() {
        let dir = scratch("corrupt");
        let store = DeviceStore::in_dir(&dir, "unit-1").unwrap();
        fs::write(dir.join("unit-1.json"), "{not json").unwrap();
        assert!(matches!(store.load(), Err(StoreError::Malformed { .. })));
        fs::remove_dir_all(&dir).ok(); // limpeza do diretório de teste
    }

    #[test]
    fn given_a_reset_when_loading_then_the_state_is_empty_and_a_second_reset_finds_nothing() {
        let dir = scratch("reset");
        let store = DeviceStore::in_dir(&dir, "unit-1").unwrap();
        store.put(one("a", Value::from(1))).unwrap();
        assert!(reset(&dir, "unit-1").unwrap());
        assert!(store.load().unwrap().is_empty());
        assert!(!reset(&dir, "unit-1").unwrap());
        fs::remove_dir_all(&dir).ok(); // limpeza do diretório de teste
    }

    #[test]
    fn given_the_memory_backing_when_putting_then_values_accumulate() {
        let store = DeviceStore::in_memory();
        store.put(one("a", Value::from(1))).unwrap();
        store.put(one("b", Value::from(2))).unwrap();
        assert_eq!(store.load().unwrap().len(), 2);
    }
}
