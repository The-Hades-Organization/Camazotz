//! Manifesto de alvo (`manifest.toml`): descreve um alvo de teste para que todos passem pela mesma rotina.
//! O formato está em `docs/targets.md`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use camazotz_capture::{MAX_PLUGIN_TIMEOUT_MS, MIN_PLUGIN_TIMEOUT_MS};
use serde::Deserialize;

/// Maior nível de fidelidade aceito em `expected_level` (N0 a N5, ver `docs/fidelity.md`).
const MAX_LEVEL: u8 = 5;

/// Papel do dispositivo no canal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// O dispositivo disca para fora.
    Client,
    /// O dispositivo escuta.
    Server,
}

/// Transporte do canal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// Transporte TCP.
    Tcp,
    /// Transporte UDP.
    Udp,
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "tcp"),
            Self::Udp => write!(f, "udp"),
        }
    }
}

/// Nível de fidelidade esperado, de N0 a N5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Level(u8);

impl Level {
    /// Número do nível, de 0 a 5.
    pub fn number(self) -> u8 {
        self.0
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "N{}", self.0)
    }
}

/// Canal de comunicação do alvo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Channel {
    /// Nome do canal, único no manifesto.
    pub name: String,
    /// Papel do dispositivo.
    pub role: Role,
    /// Transporte.
    pub transport: Transport,
    /// Porta do lado servidor.
    pub port: u16,
    /// Nível de fidelidade que se espera medir.
    pub expected_level: Level,
    /// Observação livre.
    pub notes: Option<String>,
    /// Como decifrar a captura deste canal, quando ela é cifrada.
    pub decryption: Option<ChannelDecryption>,
}

/// Decifração declarada no manifesto; os caminhos são relativos à pasta do manifesto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelDecryption {
    /// Decifrar TLS com este key log.
    TlsKeylog(PathBuf),
    /// Decifrar com um plugin de cifra.
    Plugin {
        /// Executável do plugin.
        path: PathBuf,
        /// Argumentos do plugin, em ordem.
        args: Vec<String>,
        /// Prazo por resposta; sem ele vale o padrão, e a flag vence os dois.
        timeout_ms: Option<u64>,
    },
}

/// Roteiro de ações executadas pelo cliente legítimo durante a gravação.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Script {
    /// Nomes das ações, em ordem.
    pub actions: Vec<String>,
}

/// Manifesto validado de um alvo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Id neutro do alvo.
    pub id: String,
    /// Descrição livre.
    pub description: Option<String>,
    /// Canais, ao menos um.
    pub channels: Vec<Channel>,
    /// Roteiro de ações.
    pub script: Script,
}

/// Falha ao ler ou validar um manifesto.
#[derive(Debug)]
pub enum ManifestError {
    /// Não foi possível ler o arquivo.
    Io {
        /// Caminho do manifesto.
        path: String,
        /// Erro do sistema.
        source: std::io::Error,
    },
    /// O texto não é TOML válido ou não tem o formato esperado.
    Parse(String),
    /// `id` vazio.
    EmptyId,
    /// Nenhum `[[channel]]`.
    NoChannels,
    /// Canal com `name` vazio.
    EmptyChannelName {
        /// Posição do canal, contando de 1.
        index: usize,
    },
    /// Nome de canal repetido.
    DuplicateChannelName {
        /// Nome repetido.
        name: String,
    },
    /// `role` desconhecido.
    InvalidRole {
        /// Nome do canal.
        channel: String,
        /// Valor recusado.
        value: String,
    },
    /// `transport` desconhecido.
    InvalidTransport {
        /// Nome do canal.
        channel: String,
        /// Valor recusado.
        value: String,
    },
    /// `expected_level` fora de N0 a N5.
    InvalidLevel {
        /// Nome do canal.
        channel: String,
        /// Valor recusado.
        value: String,
    },
    /// Porta fora de 1 a 65535.
    InvalidPort {
        /// Nome do canal.
        channel: String,
        /// Valor recusado.
        value: i64,
    },
    /// Dois canais na mesma porta e transporte.
    DuplicatePort {
        /// Transporte em conflito.
        transport: Transport,
        /// Porta em conflito.
        port: u16,
        /// Canal que declarou a porta primeiro.
        first: String,
        /// Canal que a repetiu.
        second: String,
    },
    /// Ação do roteiro vazia.
    EmptyAction {
        /// Posição da ação, contando de 1.
        index: usize,
    },
    /// `tls_keylog` e `decrypt_plugin` no mesmo canal.
    BothDecryptions {
        /// Nome do canal.
        channel: String,
    },
    /// Caminho de decifração vazio.
    EmptyDecryptionPath {
        /// Nome do canal.
        channel: String,
        /// Chave do manifesto com o caminho vazio.
        key: &'static str,
    },
    /// Prazo do plugin fora da faixa.
    InvalidPluginTimeout {
        /// Nome do canal.
        channel: String,
        /// Valor recusado.
        value: u64,
    },
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "cannot read manifest {path}: {source}"),
            Self::Parse(message) => write!(f, "invalid manifest: {message}"),
            Self::EmptyId => write!(f, "`id` must not be empty"),
            Self::NoChannels => write!(f, "the manifest needs at least one [[channel]]"),
            Self::EmptyChannelName { index } => write!(f, "channel #{index} has an empty `name`"),
            Self::DuplicateChannelName { name } => write!(f, "channel name `{name}` is used more than once"),
            Self::InvalidRole { channel, value } => {
                write!(
                    f,
                    "channel `{channel}`: invalid role `{value}`, expected `client` or `server`"
                )
            }
            Self::InvalidTransport { channel, value } => {
                write!(
                    f,
                    "channel `{channel}`: invalid transport `{value}`, expected `tcp` or `udp`"
                )
            }
            Self::InvalidLevel { channel, value } => {
                write!(
                    f,
                    "channel `{channel}`: invalid expected_level `{value}`, expected N0 to N5"
                )
            }
            Self::InvalidPort { channel, value } => {
                write!(f, "channel `{channel}`: invalid port {value}, expected 1 to 65535")
            }
            Self::DuplicatePort {
                transport,
                port,
                first,
                second,
            } => {
                write!(
                    f,
                    "port {port}/{transport} is used by both channel `{first}` and channel `{second}`"
                )
            }
            Self::EmptyAction { index } => write!(f, "script action #{index} is empty"),
            Self::BothDecryptions { channel } => {
                write!(
                    f,
                    "channel `{channel}`: `tls_keylog` and `decrypt_plugin` cannot be used together"
                )
            }
            Self::EmptyDecryptionPath { channel, key } => {
                write!(f, "channel `{channel}`: `{key}` must not be empty")
            }
            Self::InvalidPluginTimeout { channel, value } => {
                write!(
                    f,
                    "channel `{channel}`: invalid decrypt_plugin.timeout_ms {value}, \
                     expected {MIN_PLUGIN_TIMEOUT_MS} to {MAX_PLUGIN_TIMEOUT_MS}"
                )
            }
        }
    }
}

impl std::error::Error for ManifestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

// Formato bruto do arquivo: campos de domínio ficam como texto/inteiro para que a validação
// produza mensagens próprias em vez das do serde.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    id: String,
    description: Option<String>,
    #[serde(default, rename = "channel")]
    channels: Vec<RawChannel>,
    script: Option<RawScript>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChannel {
    name: String,
    role: String,
    transport: String,
    port: i64,
    expected_level: String,
    notes: Option<String>,
    tls_keylog: Option<String>,
    decrypt_plugin: Option<RawDecryptPlugin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDecryptPlugin {
    path: String,
    #[serde(default)]
    args: Vec<String>,
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScript {
    #[serde(default)]
    actions: Vec<String>,
}

impl Manifest {
    /// Lê e valida o manifesto de um arquivo.
    pub fn from_path(path: &Path) -> Result<Self, ManifestError> {
        let text = std::fs::read_to_string(path).map_err(|source| ManifestError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse(&text)
    }

    /// Interpreta e valida o texto TOML de um manifesto.
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        let raw: RawManifest = toml::from_str(text).map_err(|e| ManifestError::Parse(e.to_string()))?;
        raw.validate()
    }
}

impl RawManifest {
    fn validate(self) -> Result<Manifest, ManifestError> {
        if self.id.trim().is_empty() {
            return Err(ManifestError::EmptyId);
        }
        if self.channels.is_empty() {
            return Err(ManifestError::NoChannels);
        }

        let mut names = HashSet::new();
        // A mesma porta em TCP e em UDP não conflita; só o par (transporte, porta).
        let mut ports: HashMap<(Transport, u16), String> = HashMap::new();
        let mut channels = Vec::with_capacity(self.channels.len());
        for (index, raw) in self.channels.into_iter().enumerate() {
            let channel = raw.validate(index + 1)?;
            if !names.insert(channel.name.clone()) {
                return Err(ManifestError::DuplicateChannelName { name: channel.name });
            }
            if let Some(first) = ports.get(&(channel.transport, channel.port)) {
                return Err(ManifestError::DuplicatePort {
                    transport: channel.transport,
                    port: channel.port,
                    first: first.clone(),
                    second: channel.name,
                });
            }
            ports.insert((channel.transport, channel.port), channel.name.clone());
            channels.push(channel);
        }

        let actions = self.script.map(|s| s.actions).unwrap_or_default();
        if let Some(index) = actions.iter().position(|a| a.trim().is_empty()) {
            return Err(ManifestError::EmptyAction { index: index + 1 });
        }

        Ok(Manifest {
            id: self.id,
            description: self.description,
            channels,
            script: Script { actions },
        })
    }
}

impl RawChannel {
    /// `index` conta a partir de 1, para mensagens de canal sem nome.
    fn validate(self, index: usize) -> Result<Channel, ManifestError> {
        if self.name.trim().is_empty() {
            return Err(ManifestError::EmptyChannelName { index });
        }
        let channel = self.name;
        let role = match self.role.as_str() {
            "client" => Role::Client,
            "server" => Role::Server,
            _ => {
                return Err(ManifestError::InvalidRole {
                    channel,
                    value: self.role,
                });
            }
        };
        let transport = match self.transport.as_str() {
            "tcp" => Transport::Tcp,
            "udp" => Transport::Udp,
            _ => {
                return Err(ManifestError::InvalidTransport {
                    channel,
                    value: self.transport,
                });
            }
        };
        let port = match u16::try_from(self.port) {
            Ok(port) if port != 0 => port,
            _ => {
                return Err(ManifestError::InvalidPort {
                    channel,
                    value: self.port,
                });
            }
        };
        let expected_level = parse_level(&self.expected_level).ok_or_else(|| ManifestError::InvalidLevel {
            channel: channel.clone(),
            value: self.expected_level,
        })?;
        let decryption = match (self.tls_keylog, self.decrypt_plugin) {
            (Some(_), Some(_)) => return Err(ManifestError::BothDecryptions { channel }),
            (Some(path), None) if path.trim().is_empty() => {
                return Err(ManifestError::EmptyDecryptionPath {
                    channel,
                    key: "tls_keylog",
                });
            }
            (Some(path), None) => Some(ChannelDecryption::TlsKeylog(PathBuf::from(path))),
            (None, Some(plugin)) if plugin.path.trim().is_empty() => {
                return Err(ManifestError::EmptyDecryptionPath {
                    channel,
                    key: "decrypt_plugin.path",
                });
            }
            (None, Some(plugin)) => {
                let range = MIN_PLUGIN_TIMEOUT_MS..=MAX_PLUGIN_TIMEOUT_MS;
                if let Some(value) = plugin.timeout_ms.filter(|value| !range.contains(value)) {
                    return Err(ManifestError::InvalidPluginTimeout { channel, value });
                }
                Some(ChannelDecryption::Plugin {
                    path: PathBuf::from(plugin.path),
                    args: plugin.args,
                    timeout_ms: plugin.timeout_ms,
                })
            }
            (None, None) => None,
        };
        Ok(Channel {
            name: channel,
            role,
            transport,
            port,
            expected_level,
            notes: self.notes,
            decryption,
        })
    }
}

/// Aceita `N0` a `N5` (maiúsculo); qualquer outra forma é inválida.
fn parse_level(text: &str) -> Option<Level> {
    let digits = text.strip_prefix('N')?;
    if digits.len() != 1 {
        return None;
    }
    let number: u8 = digits.parse().ok()?;
    (number <= MAX_LEVEL).then_some(Level(number))
}
