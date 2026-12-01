//! Perfil do alvo na linha de comando: papel do dispositivo, porta, transporte e filtro de pacotes, vindos de flags
//! ou do manifesto.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use camazotz_capture::{
    DEFAULT_PLUGIN_TIMEOUT_MS, DeviceRole, Filter, MAX_PLUGIN_TIMEOUT_MS, MIN_PLUGIN_TIMEOUT_MS, Transport,
};
use clap::{Args, ValueEnum};

use super::error::CliError;
use super::manifest::{Channel, ChannelDecryption, Manifest, Role, Transport as ManifestTransport};

/// Papel do dispositivo na linha de comando.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RoleArg {
    /// O cliente conecta no dispositivo.
    Server,
    /// O dispositivo disca para o servidor.
    Client,
}

impl From<RoleArg> for DeviceRole {
    fn from(role: RoleArg) -> Self {
        match role {
            RoleArg::Server => DeviceRole::Server,
            RoleArg::Client => DeviceRole::Client,
        }
    }
}

/// Um critério de `--filter`: `ip=<endereço>`, `port=<porta>` ou `transport=tcp|udp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterTerm {
    /// `ip=<endereço>`.
    Ip(IpAddr),
    /// `port=<porta>`.
    Port(u16),
    /// `transport=tcp|udp`.
    Transport(Transport),
}

impl FromStr for FilterTerm {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (key, value) = text
            .split_once('=')
            .ok_or_else(|| format!("expected ip=<address>, port=<port> or transport=tcp|udp, got `{text}`"))?;
        match key {
            "ip" => value
                .parse()
                .map(Self::Ip)
                .map_err(|_| format!("`{value}` is not an IP address")),
            "port" => value
                .parse()
                .map(Self::Port)
                .map_err(|_| format!("`{value}` is not a port (1 to 65535)")),
            "transport" => match value {
                "tcp" => Ok(Self::Transport(Transport::Tcp)),
                "udp" => Ok(Self::Transport(Transport::Udp)),
                _ => Err(format!("unknown transport `{value}`, expected tcp or udp")),
            },
            _ => Err(format!("unknown filter `{key}`, expected ip, port or transport")),
        }
    }
}

/// Flags que dizem de que alvo é a captura. Compartilhadas por `infer`, `simulate`, `coverage`, `diff` e `emit`.
#[derive(Debug, Clone, Args)]
pub struct TargetArgs {
    /// Keep only packets matching the term; repeat to combine (terms of different kinds are ANDed, repeated terms of
    /// one kind are alternatives): `ip=<address>`, `port=<port>`, `transport=tcp|udp`.
    #[arg(long, value_name = "TERM")]
    pub filter: Vec<FilterTerm>,
    /// Target manifest (`manifest.toml`): supplies the device role, port and transport.
    #[arg(long, value_name = "FILE")]
    pub manifest: Option<PathBuf>,
    /// Manifest channel to use; needed when the manifest has more than one.
    #[arg(long, value_name = "NAME", requires = "manifest")]
    pub channel: Option<String>,
    /// Device role when there is no manifest: `server` (the client connects to it) or `client` (it dials out).
    #[arg(long, value_enum, conflicts_with = "manifest")]
    pub role: Option<RoleArg>,
    /// UDP captures: a gap above this many milliseconds between two datagrams of the same endpoint pair starts a new
    /// session (1 to 3600000).
    #[arg(
        long,
        value_name = "MS",
        default_value_t = DEFAULT_UDP_IDLE_MS,
        value_parser = clap::value_parser!(u64).range(1..=MAX_UDP_IDLE_MS)
    )]
    pub udp_idle_ms: u64,
    /// Decrypt TLS sessions with this key log (`SSLKEYLOGFILE` format).
    #[arg(long, value_name = "FILE")]
    pub tls_keylog: Option<PathBuf>,
    /// Decrypt with this cipher plugin (a program that talks JSON lines on its standard input and output).
    #[arg(long, value_name = "EXECUTABLE", conflicts_with = "tls_keylog")]
    pub decrypt_plugin: Option<PathBuf>,
    /// One argument for the plugin, in order; repeat for several.
    #[arg(long, value_name = "ARG", requires = "decrypt_plugin", allow_hyphen_values = true)]
    pub decrypt_plugin_arg: Vec<String>,
    /// Longest wait for one plugin answer, in milliseconds (100 to 600000, default 5000); overrides the manifest.
    #[arg(
        long,
        value_name = "MS",
        value_parser = clap::value_parser!(u64).range(MIN_PLUGIN_TIMEOUT_MS..=MAX_PLUGIN_TIMEOUT_MS)
    )]
    pub decrypt_plugin_timeout_ms: Option<u64>,
}

/// De onde vêm os segredos ou a cifra que decifra a captura.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptionSource {
    /// Key log de TLS.
    TlsKeylog(PathBuf),
    /// Plugin de cifra.
    Plugin {
        /// Executável do plugin.
        path: PathBuf,
        /// Argumentos do plugin, em ordem.
        args: Vec<String>,
        /// Maior espera por uma resposta.
        timeout: Duration,
    },
}

/// Silêncio padrão que separa duas sessões UDP do mesmo par de endpoints.
pub const DEFAULT_UDP_IDLE_MS: u64 = 60_000;
/// Maior valor aceito para o silêncio de sessão UDP: uma hora.
pub const MAX_UDP_IDLE_MS: u64 = 3_600_000;

/// O alvo já resolvido.
#[derive(Debug, Clone)]
pub struct Profile {
    /// Id do manifesto, quando há.
    pub name: Option<String>,
    /// Papel do dispositivo.
    pub role: DeviceRole,
    /// Transporte, quando o manifesto ou o filtro o dizem.
    pub transport: Option<Transport>,
    /// Porta do serviço, quando há uma só.
    pub port: Option<u16>,
    /// Que pacotes entram.
    pub filter: Filter,
    /// Silêncio que divide um par UDP de uma captura em sessões.
    pub udp_idle: Duration,
    /// Decifração pedida por flag ou pelo manifesto; `None` lê a captura como está.
    pub decryption: Option<DecryptionSource>,
}

impl TargetArgs {
    /// Recusa as flags que só servem para ler uma captura: uma gravação embutida as ignoraria em silêncio.
    pub(super) fn refuse_capture_flags(&self) -> Result<(), CliError> {
        let given = [
            ("--filter", !self.filter.is_empty()),
            ("--manifest", self.manifest.is_some()),
            ("--channel", self.channel.is_some()),
            ("--role", self.role.is_some()),
            ("--tls-keylog", self.tls_keylog.is_some()),
            ("--decrypt-plugin", self.decrypt_plugin.is_some()),
            ("--decrypt-plugin-timeout-ms", self.decrypt_plugin_timeout_ms.is_some()),
        ];
        match given.iter().find(|(_, present)| *present) {
            Some((flag, _)) => Err(CliError::usage(format!(
                "{flag} reads a capture and the recording is built in"
            ))),
            None => Ok(()),
        }
    }

    /// `default_role` vale quando nem o manifesto nem `--role` dizem o papel.
    pub fn resolve(&self, default_role: DeviceRole) -> Result<Profile, CliError> {
        self.resolve_with(None, default_role)
    }

    /// Como [`resolve`](Self::resolve), com o manifesto embutido no executável, que vale quando `--manifest` não é dado.
    /// Os caminhos relativos de um manifesto embutido valem em relação à pasta corrente.
    pub fn resolve_with(&self, built_in: Option<&str>, default_role: DeviceRole) -> Result<Profile, CliError> {
        let built_in = built_in.filter(|_| self.manifest.is_none());
        // O clap só barra `--role` contra a flag `--manifest`; contra o embutido, ignorar em silêncio enganaria.
        if built_in.is_some() && self.role.is_some() {
            return Err(CliError::usage("--role conflicts with the built-in manifest"));
        }
        let from_manifest = match (&self.manifest, built_in) {
            (Some(path), _) => Some(self.profile_from_manifest(path)?),
            (None, Some(text)) => {
                let manifest = Manifest::parse(text).map_err(|err| CliError::context("built-in manifest", err))?;
                let channel = self.channel.as_deref();
                Some(profile_of_manifest(
                    &manifest,
                    Path::new(""),
                    channel,
                    self.udp_idle_ms,
                )?)
            }
            // Só se chega aqui com `--channel` quando o executável soltou o `requires` do clap.
            (None, None) if self.channel.is_some() => return Err(CliError::usage("--channel needs a manifest")),
            (None, None) => None,
        };
        let mut profile = match from_manifest {
            Some(profile) => profile,
            None => Profile {
                name: None,
                role: self.role.map_or(default_role, Into::into),
                transport: None,
                port: None,
                filter: Filter::new(),
                udp_idle: Duration::from_millis(self.udp_idle_ms),
                decryption: None,
            },
        };
        if let Some(from_flags) = self.decryption_from_flags() {
            // Como `--role` com manifesto: a flag não convive com a chave do manifesto.
            if profile.decryption.is_some() {
                return Err(CliError::usage(
                    "--tls-keylog and --decrypt-plugin conflict with `tls_keylog` and `decrypt_plugin` in the manifest",
                ));
            }
            profile.decryption = Some(from_flags);
        }
        if let Some(from_flag) = self.decrypt_plugin_timeout_ms {
            let Some(DecryptionSource::Plugin { timeout, .. }) = &mut profile.decryption else {
                return Err(CliError::usage(
                    "--decrypt-plugin-timeout-ms needs --decrypt-plugin or `decrypt_plugin` in the manifest",
                ));
            };
            *timeout = Duration::from_millis(from_flag);
        }
        if self.filter.is_empty() {
            return Ok(profile);
        }
        // Filtro explícito vale no lugar do que o manifesto sugere.
        let mut filter = Filter::new();
        let mut ports = Vec::new();
        let mut transport = None;
        for term in &self.filter {
            match term {
                FilterTerm::Ip(ip) => filter = filter.ip(*ip),
                FilterTerm::Port(port) => {
                    filter = filter.port(*port);
                    ports.push(*port);
                }
                FilterTerm::Transport(wanted) => {
                    filter = filter.transport(*wanted);
                    transport = Some(*wanted);
                }
            }
        }
        profile.filter = filter;
        profile.port = if let [only] = ports.as_slice() {
            Some(*only)
        } else {
            None
        };
        profile.transport = transport.or(profile.transport);
        Ok(profile)
    }

    fn decryption_from_flags(&self) -> Option<DecryptionSource> {
        if let Some(path) = &self.tls_keylog {
            return Some(DecryptionSource::TlsKeylog(path.clone()));
        }
        self.decrypt_plugin.as_ref().map(|path| DecryptionSource::Plugin {
            path: path.clone(),
            args: self.decrypt_plugin_arg.clone(),
            timeout: Duration::from_millis(DEFAULT_PLUGIN_TIMEOUT_MS),
        })
    }

    fn profile_from_manifest(&self, path: &Path) -> Result<Profile, CliError> {
        profile_of_channel(path, self.channel.as_deref(), self.udp_idle_ms)
    }
}

/// O alvo descrito por um canal do manifesto (o único, ou o que `channel` nomeia).
pub fn profile_of_channel(path: &Path, channel: Option<&str>, udp_idle_ms: u64) -> Result<Profile, CliError> {
    let manifest = Manifest::from_path(path).map_err(|err| CliError::failure(err.to_string()))?;
    profile_of_manifest(&manifest, path, channel, udp_idle_ms)
}

/// Como [`profile_of_channel`], com o manifesto já lido; `path` só resolve os caminhos relativos dele.
fn profile_of_manifest(
    manifest: &Manifest,
    path: &Path,
    channel: Option<&str>,
    udp_idle_ms: u64,
) -> Result<Profile, CliError> {
    let channel = pick_channel(manifest, channel)?;
    let transport = match channel.transport {
        ManifestTransport::Tcp => Transport::Tcp,
        ManifestTransport::Udp => Transport::Udp,
    };
    Ok(Profile {
        name: Some(manifest.id.clone()),
        role: match channel.role {
            Role::Server => DeviceRole::Server,
            Role::Client => DeviceRole::Client,
        },
        transport: Some(transport),
        port: Some(channel.port),
        filter: Filter::new().port(channel.port).transport(transport),
        udp_idle: Duration::from_millis(udp_idle_ms),
        decryption: channel
            .decryption
            .as_ref()
            .map(|decryption| decryption_of_channel(path, decryption)),
    })
}

/// Caminhos do manifesto valem em relação à pasta dele.
fn decryption_of_channel(manifest_path: &Path, decryption: &ChannelDecryption) -> DecryptionSource {
    let base = manifest_path.parent().unwrap_or_else(|| Path::new(""));
    match decryption {
        ChannelDecryption::TlsKeylog(path) => DecryptionSource::TlsKeylog(base.join(path)),
        ChannelDecryption::Plugin { path, args, timeout_ms } => DecryptionSource::Plugin {
            // Nome sem diretório e sem pasta de manifesto: `./` evita a busca no PATH.
            path: if base.as_os_str().is_empty() && path.components().count() == 1 && path.is_relative() {
                Path::new(".").join(path)
            } else {
                base.join(path)
            },
            args: args.clone(),
            timeout: Duration::from_millis(timeout_ms.unwrap_or(DEFAULT_PLUGIN_TIMEOUT_MS)),
        },
    }
}

fn pick_channel<'a>(manifest: &'a Manifest, name: Option<&str>) -> Result<&'a Channel, CliError> {
    let names = || {
        manifest
            .channels
            .iter()
            .map(|channel| channel.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match name {
        Some(name) => manifest
            .channels
            .iter()
            .find(|channel| channel.name == name)
            .ok_or_else(|| CliError::usage(format!("the manifest has no channel `{name}` (channels: {})", names()))),
        None => match manifest.channels.as_slice() {
            [only] => Ok(only),
            _ => Err(CliError::usage(format!(
                "the manifest has several channels, pick one with --channel (channels: {})",
                names()
            ))),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_each_kind_of_filter_term() {
        assert_eq!("port=502".parse(), Ok(FilterTerm::Port(502)));
        assert_eq!("transport=udp".parse(), Ok(FilterTerm::Transport(Transport::Udp)));
        assert!(matches!("ip=10.0.0.1".parse::<FilterTerm>(), Ok(FilterTerm::Ip(_))));
    }

    #[test]
    fn rejects_malformed_filter_terms() {
        assert!("502".parse::<FilterTerm>().is_err());
        assert!("port=70000".parse::<FilterTerm>().is_err());
        assert!("transport=sctp".parse::<FilterTerm>().is_err());
        assert!("host=a".parse::<FilterTerm>().is_err());
    }

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        target: TargetArgs,
    }

    fn plugin_timeout(test: &str, extra: &[&str]) -> Duration {
        let dir = std::env::temp_dir().join(format!("camazotz-profile-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join("manifest.toml");
        std::fs::write(
            &manifest,
            "id = \"target-01\"\n[[channel]]\nname = \"bus\"\nrole = \"server\"\ntransport = \"tcp\"\nport = 7600\n\
             expected_level = \"N1\"\ndecrypt_plugin = { path = \"plugin.py\", timeout_ms = 750 }\n",
        )
        .unwrap();
        let mut args = vec!["test", "--manifest", manifest.to_str().unwrap()];
        args.extend_from_slice(extra);
        let cli = <Cli as clap::Parser>::try_parse_from(args).unwrap();
        let profile = cli.target.resolve(DeviceRole::Server).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        match profile.decryption {
            Some(DecryptionSource::Plugin { timeout, .. }) => timeout,
            other => panic!("expected a plugin, got {other:?}"),
        }
    }

    #[test]
    fn given_a_timeout_in_the_manifest_when_resolving_then_it_applies() {
        assert_eq!(plugin_timeout("manifest", &[]), Duration::from_millis(750));
    }

    #[test]
    fn given_a_manifest_timeout_and_a_flag_when_resolving_then_the_flag_wins() {
        let timeout = plugin_timeout("flag", &["--decrypt-plugin-timeout-ms", "900"]);
        assert_eq!(timeout, Duration::from_millis(900));
    }

    const BUILT_IN: &str = "id = \"target-01\"\n[[channel]]\nname = \"bus\"\nrole = \"client\"\n\
                            transport = \"tcp\"\nport = 7600\nexpected_level = \"N1\"\n";

    fn resolve_built_in(extra: &[&str]) -> Result<Profile, CliError> {
        let args = std::iter::once("test").chain(extra.iter().copied());
        let cli = <Cli as clap::Parser>::try_parse_from(args).unwrap();
        cli.target.resolve_with(Some(BUILT_IN), DeviceRole::Server)
    }

    #[test]
    fn given_a_built_in_manifest_when_resolving_then_it_supplies_the_target() {
        let profile = resolve_built_in(&[]).unwrap();
        assert_eq!((profile.role, profile.port), (DeviceRole::Client, Some(7600)));
    }

    #[test]
    fn given_a_built_in_manifest_and_a_role_flag_when_resolving_then_it_is_a_usage_error() {
        let err = resolve_built_in(&["--role", "server"]).unwrap_err();
        assert_eq!(err.code(), crate::cli::error::EXIT_USAGE);
    }

    #[derive(clap::Parser)]
    #[command(mut_arg("channel", |arg| arg.requires(clap::builder::Resettable::Reset)))]
    struct BuiltInCli {
        #[command(flatten)]
        target: TargetArgs,
    }

    const TWO_CHANNELS: &str = "id = \"target-01\"\n\
        [[channel]]\nname = \"bus\"\nrole = \"client\"\ntransport = \"tcp\"\nport = 7600\nexpected_level = \"N1\"\n\
        [[channel]]\nname = \"mgmt\"\nrole = \"server\"\ntransport = \"udp\"\nport = 7601\nexpected_level = \"N1\"\n";

    #[test]
    fn given_a_built_in_manifest_of_two_channels_when_the_requirement_is_lifted_then_channel_picks_one() {
        let cli = <BuiltInCli as clap::Parser>::try_parse_from(["test", "--channel", "mgmt"]).unwrap();
        let profile = cli.target.resolve_with(Some(TWO_CHANNELS), DeviceRole::Server).unwrap();
        assert_eq!(profile.port, Some(7601));
    }

    #[test]
    fn given_a_channel_without_any_manifest_when_resolving_then_it_is_a_usage_error() {
        let cli = <BuiltInCli as clap::Parser>::try_parse_from(["test", "--channel", "bus"]).unwrap();
        let err = cli.target.resolve(DeviceRole::Server).unwrap_err();
        assert_eq!(err.code(), crate::cli::error::EXIT_USAGE);
    }
}
