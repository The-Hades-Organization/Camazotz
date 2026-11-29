//! Perfil do alvo na linha de comando: papel do dispositivo, porta, transporte e filtro de pacotes, vindos de flags
//! ou do manifesto.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use camazotz_capture::{DeviceRole, Filter, Transport};
use clap::{Args, ValueEnum};

use crate::error::CliError;
use crate::manifest::{Channel, Manifest, Role, Transport as ManifestTransport};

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
    Ip(IpAddr),
    Port(u16),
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
}

/// O alvo já resolvido.
#[derive(Debug, Clone)]
pub struct Profile {
    /// Id do manifesto, quando há.
    pub name: Option<String>,
    pub role: DeviceRole,
    pub transport: Option<Transport>,
    pub port: Option<u16>,
    pub filter: Filter,
}

impl TargetArgs {
    /// `default_role` vale quando nem o manifesto nem `--role` dizem o papel.
    pub fn resolve(&self, default_role: DeviceRole) -> Result<Profile, CliError> {
        let mut profile = match &self.manifest {
            Some(path) => self.profile_from_manifest(path)?,
            None => Profile {
                name: None,
                role: self.role.map_or(default_role, Into::into),
                transport: None,
                port: None,
                filter: Filter::new(),
            },
        };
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

    fn profile_from_manifest(&self, path: &Path) -> Result<Profile, CliError> {
        let manifest = Manifest::from_path(path).map_err(|err| CliError::failure(err.to_string()))?;
        let channel = pick_channel(&manifest, self.channel.as_deref())?;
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
        })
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
}
