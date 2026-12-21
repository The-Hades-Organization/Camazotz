//! As opções que todo simulador gerado aceita, lidas da própria definição da linha de comando do simulador: o que o
//! gerenciador oferece é o que o simulador entende.

use std::path::Path;
use std::process::{Command as Process, Stdio};

use camazotz_sim::cli::SimulateOptions;
use clap::{ArgAction, Args, Command};
use serde::Serialize;

use crate::catalog::Version;

/// Opções que o gerenciador monta ele mesmo (endereço e número de instâncias) ou que um executável com a gravação
/// embutida recusa (as que só servem para ler uma captura).
const MANAGED: [&str; 12] = [
    "listen",
    "connect",
    "instances",
    "filter",
    "manifest",
    "channel",
    "role",
    "udp-idle-ms",
    "tls-keylog",
    "decrypt-plugin",
    "decrypt-plugin-arg",
    "decrypt-plugin-timeout-ms",
];

/// Opções que aparecem no modo simples da interface.
const SIMPLE: [&str; 6] = ["timing", "log-detail", "seed", "loose-match", "state-dir", "stats"];

/// Valores aceitos das opções cujo tipo não os lista para o `clap`.
const CHOICES: [(&str, &[&str]); 3] = [
    ("timing", &["recorded", "none", "scaled:0.5", "scaled:2"]),
    ("state-policy", &["lenient", "strict"]),
    ("log-detail", &["full", "sessions", "errors"]),
];

/// Uma opção do simulador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OptionSpec {
    /// O nome longo, sem `--`.
    pub name: String,
    /// O texto de ajuda do simulador.
    pub help: String,
    /// Liga ou recebe valor.
    pub kind: OptionKind,
    /// O valor que o simulador usa sem a opção.
    pub default: Option<String>,
    /// Valores sugeridos (para `timing`, exemplos: o modo `scaled:F` aceita qualquer F).
    pub choices: Vec<String>,
    /// Aparece no modo simples.
    pub simple: bool,
    /// Rótulo do valor no `--help` (`FILE`, `N`, `MS`...).
    pub value_name: Option<String>,
}

/// Se a opção liga um comportamento ou recebe um valor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionKind {
    /// Liga um comportamento (`--loose-match`).
    Flag,
    /// Recebe um valor (`--timing none`).
    Value,
    /// Recebe um valor e pode se repetir.
    Repeated,
}

/// As opções que o gerenciador oferece para todo simulador, na ordem do `--help`.
pub fn common_options() -> Vec<OptionSpec> {
    let command = SimulateOptions::augment_args(Command::new("simulator"));
    command
        .get_arguments()
        .filter_map(|arg| {
            let name = arg.get_long()?.to_owned();
            if MANAGED.contains(&name.as_str()) {
                return None;
            }
            let kind = match arg.get_action() {
                ArgAction::SetTrue => OptionKind::Flag,
                ArgAction::Append => OptionKind::Repeated,
                _ => OptionKind::Value,
            };
            let default = arg
                .get_default_values()
                .first()
                .map(|value| value.to_string_lossy().into_owned());
            let mut choices: Vec<String> = arg
                .get_possible_values()
                .iter()
                .map(|value| value.get_name().to_owned())
                .collect();
            if let Some((_, known)) = CHOICES.iter().find(|(option, _)| *option == name) {
                choices = known.iter().map(|value| (*value).to_owned()).collect();
            }
            Some(OptionSpec {
                help: arg.get_help().map(ToString::to_string).unwrap_or_default(),
                kind,
                default: default.filter(|_| kind != OptionKind::Flag),
                choices,
                simple: SIMPLE.contains(&name.as_str()),
                value_name: arg
                    .get_value_names()
                    .and_then(|names| names.first())
                    .map(ToString::to_string),
                name,
            })
        })
        .collect()
}

/// As opções comuns que a versão aceita. Um executável de uma versão antiga do Camazotz não conhece as opções mais
/// novas: as que o `--help` dele não cita ficam de fora. Sem executável, ou sem ajuda legível, valem todas.
pub fn for_version(version: &Version) -> Vec<OptionSpec> {
    let common = common_options();
    match version.binary() {
        Some(binary) => supported_by(&binary, common),
        None => common,
    }
}

/// `options` menos as que o `--help` de `program` não cita.
pub fn supported_by(program: &Path, options: Vec<OptionSpec>) -> Vec<OptionSpec> {
    let help = Process::new(program)
        .arg("--help")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok());
    let Some(help) = help else {
        return options;
    };
    let named: std::collections::HashSet<&str> = help
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '=' | '<'))
        .filter_map(|word| word.strip_prefix("--"))
        .collect();
    options
        .into_iter()
        .filter(|option| named.contains(option.name.as_str()))
        .collect()
}

/// A opção `name`, se está em `options`.
pub fn find<'a>(options: &'a [OptionSpec], name: &str) -> Option<&'a OptionSpec> {
    options.iter().find(|option| option.name == name)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use camazotz_sim::{LogDetail, StatePolicy, TimingMode};

    use super::*;

    #[test]
    fn given_the_simulator_definition_when_listing_options_then_the_managed_ones_are_left_out() {
        let options = common_options();
        let names: Vec<&str> = options.iter().map(|option| option.name.as_str()).collect();
        for managed in MANAGED {
            assert!(!names.contains(&managed), "{managed} is set by the manager");
        }
        for expected in [
            "timing",
            "seed",
            "state-dir",
            "loose-match",
            "log-detail",
            "stats",
            "identity-seed",
        ] {
            assert!(names.contains(&expected), "{expected} is missing");
        }
    }

    #[test]
    fn given_an_option_with_a_default_when_listing_then_the_default_and_kind_come_from_the_simulator() {
        let options = common_options();
        let timing = find(&options, "timing").unwrap();
        assert_eq!(timing.default.as_deref(), Some("recorded"));
        assert_eq!(timing.kind, OptionKind::Value);
        assert!(timing.simple);
        let loose = find(&options, "loose-match").unwrap();
        assert_eq!(loose.kind, OptionKind::Flag);
        assert_eq!(loose.default, None);
        assert!(!loose.help.is_empty());
    }

    #[test]
    fn given_the_known_choices_when_parsing_them_then_the_simulator_accepts_each_one() {
        for value in CHOICES[0].1 {
            assert!(TimingMode::from_str(value).is_ok(), "timing {value}");
        }
        for value in CHOICES[1].1 {
            assert!(StatePolicy::from_str(value).is_ok(), "state-policy {value}");
        }
        for value in CHOICES[2].1 {
            assert!(LogDetail::from_str(value).is_ok(), "log-detail {value}");
        }
    }

    #[test]
    fn given_every_simple_option_when_listing_then_the_simulator_has_it() {
        let options = common_options();
        for name in SIMPLE {
            assert!(find(&options, name).is_some(), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn given_an_older_executable_when_filtering_options_then_the_ones_its_help_does_not_name_are_left_out() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("camazotz-sims-help-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("old-sim");
        std::fs::write(
            &program,
            "#!/bin/sh\necho '      --timing <MODE>  Pacing'\necho '      --seed <N>'\necho '  -h, --help'\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let kept: Vec<String> = supported_by(&program, common_options())
            .into_iter()
            .map(|option| option.name)
            .collect();
        assert_eq!(kept, ["timing", "seed"]);
        let missing = supported_by(&dir.join("absent"), common_options());
        assert_eq!(missing.len(), common_options().len());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
