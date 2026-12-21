//! O que a janela mostra e faz, sem a janela: fila de compilação, leitura das execuções e montagem da configuração a
//! partir do formulário.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use camazotz_sims::monitor::{self, CpuMeter, Usage};
use camazotz_sims::options::{OptionKind, OptionSpec};
use camazotz_sims::run::{self, ChannelPorts, Invocation, RunStatus};
use camazotz_sims::{Catalog, Paths, RunConfig};

/// Linhas de saída guardadas por compilação.
const BUILD_LINES: usize = 400;

/// O estado de uma compilação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildState {
    /// Esperando a vez.
    Queued,
    /// Compilando.
    Building,
    /// Terminou.
    Done,
    /// Falhou, com o motivo.
    Failed(String),
}

impl BuildState {
    /// O nome curto do estado.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Building => "building",
            Self::Done => "done",
            Self::Failed(_) => "failed",
        }
    }
}

/// Uma versão na fila de compilação.
#[derive(Debug, Clone)]
pub struct BuildJob {
    /// `pacote@versão`.
    pub version: String,
    /// O estado.
    pub state: BuildState,
    /// As últimas linhas da saída do cargo.
    pub lines: Vec<String>,
}

/// A fila de compilação: uma versão por vez, numa thread própria.
#[derive(Debug, Clone, Default)]
pub struct BuildQueue {
    jobs: Arc<Mutex<Vec<BuildJob>>>,
}

impl BuildQueue {
    /// Uma cópia dos trabalhos, na ordem em que entraram.
    pub fn jobs(&self) -> Vec<BuildJob> {
        self.jobs.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Há trabalho esperando ou em andamento.
    pub fn busy(&self) -> bool {
        self.jobs()
            .iter()
            .any(|job| matches!(job.state, BuildState::Queued | BuildState::Building))
    }

    /// Tira da lista o que terminou.
    pub fn clear_finished(&self) {
        self.jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|job| matches!(job.state, BuildState::Queued | BuildState::Building));
    }

    /// Põe as versões na fila (as que já estão esperando ou compilando ficam onde estão) e começa, se parada.
    pub fn enqueue(&self, root: &std::path::Path, versions: impl IntoIterator<Item = String>) {
        let start = {
            let mut jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
            let was_busy = jobs
                .iter()
                .any(|job| matches!(job.state, BuildState::Queued | BuildState::Building));
            for version in versions {
                let waiting = jobs.iter().any(|job| {
                    job.version == version && matches!(job.state, BuildState::Queued | BuildState::Building)
                });
                if !waiting {
                    jobs.retain(|job| job.version != version);
                    jobs.push(BuildJob {
                        version,
                        state: BuildState::Queued,
                        lines: Vec::new(),
                    });
                }
            }
            !was_busy
        };
        if start {
            let jobs = Arc::clone(&self.jobs);
            let root = root.to_path_buf();
            thread::spawn(move || work(&jobs, &root));
        }
    }
}

fn work(jobs: &Mutex<Vec<BuildJob>>, root: &std::path::Path) {
    loop {
        let next = {
            let mut list = jobs.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(job) = list.iter_mut().find(|job| job.state == BuildState::Queued) else {
                return;
            };
            job.state = BuildState::Building;
            job.version.clone()
        };
        let update = |change: &dyn Fn(&mut BuildJob)| {
            let mut list = jobs.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(job) = list.iter_mut().find(|job| job.version == next) {
                change(job);
            }
        };
        let result = Catalog::scan(root).and_then(|catalog| {
            let version = catalog.find_id(&next)?.clone();
            camazotz_sims::build::build(&version, None, |line| {
                update(&|job: &mut BuildJob| {
                    if job.lines.len() == BUILD_LINES {
                        job.lines.remove(0);
                    }
                    job.lines.push(line.to_owned());
                });
            })
        });
        update(&|job: &mut BuildJob| {
            job.state = match &result {
                Ok(_) => BuildState::Done,
                Err(err) => BuildState::Failed(err.to_string()),
            };
        });
    }
}

/// Uma execução com o consumo medido.
#[derive(Debug, Clone)]
pub struct RunRow {
    /// O registro e se roda.
    pub status: RunStatus,
    /// O consumo agora.
    pub usage: Option<Usage>,
    /// CPU desde a leitura anterior, em porcentagem de um núcleo.
    pub cpu_percent: Option<f64>,
}

/// Lê as execuções e calcula a CPU entre leituras.
#[derive(Debug, Default)]
pub struct RunsMonitor {
    meters: HashMap<String, CpuMeter>,
}

impl RunsMonitor {
    /// As execuções agora.
    pub fn read(&mut self, paths: &Paths) -> Result<Vec<RunRow>, String> {
        let now = Instant::now();
        let runs = run::list(paths).map_err(|err| err.to_string())?;
        self.meters
            .retain(|id, _| runs.iter().any(|status| status.record.id == *id && status.alive));
        Ok(runs
            .into_iter()
            .map(|status| {
                let usage = status.alive.then(|| monitor::usage(status.record.pid)).flatten();
                let cpu_percent = usage.and_then(|usage| {
                    self.meters
                        .entry(status.record.id.clone())
                        .or_default()
                        .sample(now, usage.cpu_seconds)
                });
                RunRow {
                    status,
                    usage,
                    cpu_percent,
                }
            })
            .collect())
    }
}

/// O formulário de execução, como texto, do jeito que a janela guarda.
#[derive(Debug, Clone, Default)]
pub struct RunForm {
    /// Instâncias.
    pub instances: String,
    /// Endereço da primeira instância.
    pub listen: String,
    /// Canais em portas separadas.
    pub separate_ports: bool,
    /// Opções do simulador com valor, pelo nome.
    pub values: BTreeMap<String, String>,
    /// Opções do simulador que ligam, pelo nome.
    pub flags: BTreeMap<String, bool>,
    /// Opções do pacote.
    pub env: BTreeMap<String, String>,
}

impl RunForm {
    /// O formulário de uma configuração.
    pub fn from_config(config: &RunConfig, options: &[OptionSpec]) -> Self {
        let mut form = Self {
            instances: config.instances.to_string(),
            listen: config.listen.to_string(),
            separate_ports: config.channel_ports == ChannelPorts::Separate,
            env: config.env.clone(),
            ..Self::default()
        };
        for (name, value) in &config.options {
            let flag = options
                .iter()
                .find(|option| option.name == *name)
                .is_some_and(|option| option.kind == OptionKind::Flag);
            if flag {
                form.flags
                    .insert(name.clone(), matches!(value.as_str(), "true" | "yes" | "1" | ""));
            } else {
                // Uma opção repetível guarda um valor por linha; no campo de uma linha, separados por `;`.
                form.values.insert(name.clone(), value.replace('\n', "; "));
            }
        }
        form
    }

    /// A configuração do formulário. Campos vazios ficam no padrão; o erro diz qual campo não serve.
    pub fn to_config(&self, options: &[OptionSpec]) -> Result<RunConfig, String> {
        let defaults = RunConfig::default();
        let instances = match self.instances.trim() {
            "" => defaults.instances,
            text => text
                .replace(['_', '.', ' '], "")
                .parse::<u32>()
                .ok()
                .filter(|count| *count > 0)
                .ok_or_else(|| format!("instances: `{text}` is not a number from 1 to 4294967295"))?,
        };
        let listen = match self.listen.trim() {
            "" => defaults.listen,
            text => text
                .parse::<SocketAddr>()
                .map_err(|_| format!("listen: `{text}` is not an address such as 127.0.0.1:20000"))?,
        };
        let mut config = RunConfig {
            instances,
            listen,
            channel_ports: if self.separate_ports {
                ChannelPorts::Separate
            } else {
                ChannelPorts::Shared
            },
            ..defaults
        };
        for (name, value) in &self.values {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let repeated = options
                .iter()
                .find(|option| option.name == *name)
                .is_some_and(|option| option.kind == OptionKind::Repeated);
            let value = if repeated {
                value
                    .split(';')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                value.to_owned()
            };
            config.options.insert(name.clone(), value);
        }
        for (name, on) in &self.flags {
            if *on {
                config.options.insert(name.clone(), "true".to_owned());
            }
        }
        for (name, value) in &self.env {
            if !value.trim().is_empty() {
                config.env.insert(name.clone(), value.trim().to_owned());
            }
        }
        Ok(config)
    }
}

/// A linha de comando para colar num terminal, com aspas onde precisa.
pub fn shell_line(invocation: &Invocation) -> String {
    let mut parts: Vec<String> = invocation
        .env
        .iter()
        .map(|(name, value)| format!("{name}={}", quote(value)))
        .collect();
    parts.push(quote(&invocation.program.to_string_lossy()));
    parts.extend(invocation.args.iter().map(|arg| quote(arg)));
    parts.join(" ")
}

fn quote(text: &str) -> String {
    let plain = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@,+%".contains(c));
    if plain {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// Bytes em KiB, MiB ou GiB.
pub fn bytes(count: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = count as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{count} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Um número com separador de milhar.
pub fn count(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(if crate::i18n::current() == crate::i18n::Lang::Pt {
                '.'
            } else {
                ','
            });
        }
        out.push(digit);
    }
    out
}

/// Há quanto tempo a execução começou, como `hh:mm:ss` (ou `Nd hh:mm`).
pub fn uptime(started: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(started);
    let seconds = now.saturating_sub(started);
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3600 % 24, seconds / 60 % 60);
    if days > 0 {
        format!("{days}d {hours:02}:{minutes:02}")
    } else {
        format!("{hours:02}:{minutes:02}:{:02}", seconds % 60)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use camazotz_sims::options::common_options;

    use super::*;

    #[test]
    fn given_a_filled_form_when_converting_then_empty_fields_keep_the_defaults_and_flags_become_true() {
        let mut form = RunForm {
            instances: "10_000".to_owned(),
            ..RunForm::default()
        };
        form.values.insert("timing".to_owned(), "none".to_owned());
        form.values.insert("seed".to_owned(), " ".to_owned());
        form.flags.insert("loose-match".to_owned(), true);
        form.flags.insert("no-reconnect".to_owned(), false);
        form.env.insert("SENSOR_PROFILE".to_owned(), "b".to_owned());
        let config = form.to_config(&common_options()).unwrap();
        assert_eq!(config.instances, 10_000);
        assert_eq!(config.listen, RunConfig::default().listen);
        assert_eq!(
            config.options.into_iter().collect::<Vec<_>>(),
            [
                ("loose-match".to_owned(), "true".to_owned()),
                ("timing".to_owned(), "none".to_owned())
            ]
        );
        assert_eq!(config.env["SENSOR_PROFILE"], "b");
    }

    #[test]
    fn given_bad_fields_when_converting_then_the_error_names_the_field() {
        let form = RunForm {
            instances: "0".to_owned(),
            ..RunForm::default()
        };
        assert!(form.to_config(&[]).unwrap_err().starts_with("instances"));
        let form = RunForm {
            listen: "localhost".to_owned(),
            ..RunForm::default()
        };
        assert!(form.to_config(&[]).unwrap_err().starts_with("listen"));
    }

    #[test]
    fn given_a_config_when_loading_it_into_the_form_and_back_then_it_is_the_same() {
        let options = common_options();
        let mut config = RunConfig {
            instances: 300,
            channel_ports: ChannelPorts::Separate,
            ..RunConfig::default()
        };
        config.options.insert("loose-match".to_owned(), "true".to_owned());
        config.options.insert("timing".to_owned(), "scaled:2".to_owned());
        let form = RunForm::from_config(&config, &options);
        assert!(form.flags["loose-match"]);
        assert_eq!(form.to_config(&options).unwrap(), config);
    }

    #[test]
    fn given_an_invocation_when_making_a_shell_line_then_only_odd_words_are_quoted() {
        let mut env = BTreeMap::new();
        env.insert("SENSOR_PROFILE".to_owned(), "a b".to_owned());
        let line = shell_line(&Invocation {
            program: PathBuf::from("/sims/sensor/bin/sensor"),
            args: vec!["--listen".to_owned(), "127.0.0.1:20000".to_owned(), "it's".to_owned()],
            env,
        });
        assert_eq!(
            line,
            r"SENSOR_PROFILE='a b' /sims/sensor/bin/sensor --listen 127.0.0.1:20000 'it'\''s'"
        );
    }

    #[test]
    fn given_numbers_when_formatting_then_units_and_separators_are_used() {
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(5 * 1024 * 1024 + 512 * 1024), "5.5 MiB");
        assert_eq!(count(10_000), "10,000");
        assert_eq!(count(999), "999");
        assert_eq!(count(4_294_967_295), "4,294,967,295");
    }
}
