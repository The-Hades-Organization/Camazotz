//! De onde vêm a especificação, a gravação e o manifesto: arquivo ou conteúdo embutido no executável.

use std::path::PathBuf;

use camazotz_spec::Spec;

use super::dataset::Dataset;
use super::error::CliError;
use super::profile::Profile;
use crate::Recording;

/// Uma fonte de texto ou de bytes do simulador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Um arquivo, lido na hora de rodar.
    File(PathBuf),
    /// Conteúdo embutido no executável (`include_str!`).
    Embedded(&'static str),
}

/// O que o simulador precisa ler antes de montar o plano.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sources {
    /// A especificação em JSON.
    pub spec: Source,
    /// A conversa a repetir. Em arquivo: captura, gravação do `relay` ou JSON lines; embutida: só JSON lines.
    pub recording: Source,
    /// Manifesto (TOML) embutido, que vale quando `--manifest` não é dado.
    pub manifest: Option<&'static str>,
}

/// Lê e interpreta a especificação de um arquivo.
pub fn load_spec(path: &PathBuf) -> Result<Spec, CliError> {
    let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
    Spec::from_json(&text).map_err(|err| CliError::context(path.display(), err))
}

impl Source {
    pub(super) fn spec(&self) -> Result<Spec, CliError> {
        match self {
            Self::File(path) => load_spec(path),
            Self::Embedded(text) => {
                Spec::from_json(text).map_err(|err| CliError::context("built-in specification", err))
            }
        }
    }

    /// O arquivo passa pelo mesmo leitor dos demais comandos; os dois caminhos preservam `delay_ms` e `session`.
    pub(super) fn recording(&self, profile: &Profile) -> Result<Recording, CliError> {
        match self {
            Self::File(path) => Dataset::load(path, profile)?.recording(),
            Self::Embedded(text) => {
                Recording::from_json_lines(text).map_err(|err| CliError::context("built-in recording", err))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use camazotz_capture::{DeviceRole, Filter};

    use super::*;

    #[test]
    fn given_a_json_lines_file_with_delays_when_loading_then_each_delay_is_kept() {
        let path = std::env::temp_dir().join(format!("camazotz-source-delays-{}.jsonl", std::process::id()));
        // O primeiro atraso não é zero: a conta a partir de instantes o perderia.
        let text = "{\"direction\":\"device_to_client\",\"hex\":\"01\",\"delay_ms\":40}\n\
                    {\"direction\":\"client_to_device\",\"hex\":\"02\"}\n\
                    {\"direction\":\"device_to_client\",\"hex\":\"03\",\"delay_ms\":250}\n";
        std::fs::write(&path, text).expect("grava a conversa");
        let profile = Profile {
            name: None,
            role: DeviceRole::Server,
            transport: None,
            port: None,
            filter: Filter::new(),
            udp_idle: Duration::from_secs(60),
            decryption: None,
        };

        let recording = Source::File(path.clone()).recording(&profile);
        std::fs::remove_file(&path).ok(); // sobra em temp não muda o resultado do teste

        let recording = recording.expect("JSON lines válido");
        let delays: Vec<u128> = (0..3).map(|index| recording.delay_before(index).as_millis()).collect();
        assert_eq!(delays, [40, 0, 250]);
    }
}
