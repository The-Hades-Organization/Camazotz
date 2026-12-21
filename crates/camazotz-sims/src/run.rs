//! Executar uma frota: o plano de endereços, a linha de comando do simulador, o processo e o registro dele.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use camazotz_sim::addresses::{self, Segment};
use serde::{Deserialize, Serialize};

use crate::catalog::Version;
use crate::error::SimsError;
use crate::options::{OptionKind, OptionSpec};
use crate::paths::Paths;
use crate::ports;

/// Quanto esperar o simulador sair depois do pedido de parada, antes de encerrá-lo à força.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// Como executar uma versão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunConfig {
    /// Quantos dispositivos o processo simula.
    pub instances: u32,
    /// O endereço da primeira instância; as outras seguem pela porta e, quando as portas acabam, pelo próximo IP.
    pub listen: SocketAddr,
    /// Num simulador de vários canais, se eles dividem as portas.
    #[serde(default)]
    pub channel_ports: ChannelPorts,
    /// Opções do simulador pelo nome longo, sem `--`; numa opção que liga, `true`.
    #[serde(default)]
    pub options: BTreeMap<String, String>,
    /// Opções próprias do pacote (variáveis de ambiente).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            instances: 1,
            listen: SocketAddr::from(([127, 0, 0, 1], 20_000)),
            channel_ports: ChannelPorts::default(),
            options: BTreeMap::new(),
            env: BTreeMap::new(),
        }
    }
}

/// Como os canais de um simulador de vários canais ocupam as portas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelPorts {
    /// Todos os canais na mesma porta de cada instância; o simulador reconhece o protocolo da conexão.
    #[default]
    Shared,
    /// Cada canal no próprio intervalo de portas, um depois do outro no mesmo IP.
    Separate,
}

/// Onde as instâncias de um canal escutam.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPlan {
    /// O canal; `None` num simulador de um canal só.
    pub channel: Option<String>,
    /// O endereço da primeira instância.
    pub base: SocketAddr,
    /// Os trechos por IP.
    pub segments: Vec<PlannedSegment>,
}

/// Um trecho do plano: `count` instâncias a partir de `first`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedSegment {
    /// O primeiro endereço do trecho.
    pub first: SocketAddr,
    /// Quantas instâncias, em portas seguidas.
    pub count: u32,
}

impl PlannedSegment {
    fn last_port(&self) -> u32 {
        u32::from(self.first.port()) + self.count.saturating_sub(1)
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.first.ip() == other.first.ip()
            && self.first.port() != 0
            && other.first.port() != 0
            && u32::from(self.first.port()) <= other.last_port()
            && u32::from(other.first.port()) <= self.last_port()
    }
}

impl From<Segment> for PlannedSegment {
    fn from(segment: Segment) -> Self {
        Self {
            first: SocketAddr::new(segment.ip, segment.first_port),
            count: segment.count,
        }
    }
}

/// O programa, os argumentos e as variáveis com que o simulador é iniciado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invocation {
    /// O executável.
    pub program: PathBuf,
    /// Os argumentos.
    pub args: Vec<String>,
    /// As variáveis de ambiente acrescentadas.
    pub env: BTreeMap<String, String>,
}

/// Uma execução iniciada pelo gerenciador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecord {
    /// O identificador da execução.
    pub id: String,
    /// `pacote@versão`.
    pub version: String,
    /// O processo.
    pub pid: u32,
    /// Quando começou (segundos desde 1970).
    pub started: u64,
    /// Como foi iniciado.
    pub invocation: Invocation,
    /// A configuração usada.
    pub config: RunConfig,
    /// A configuração salva de onde veio, quando veio de uma.
    pub saved_as: Option<String>,
    /// Onde as instâncias escutam.
    pub plan: Vec<ChannelPlan>,
    /// A saída do processo (avisos, erros, endereços abertos).
    pub output: PathBuf,
    /// Os logs de sessão, um por canal.
    pub logs: Vec<PathBuf>,
}

/// Uma execução registrada e se o processo dela ainda roda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunStatus {
    /// O registro.
    #[serde(flatten)]
    pub record: RunRecord,
    /// O processo ainda roda.
    pub alive: bool,
}

/// Onde as instâncias de cada canal vão escutar.
pub fn plan(version: &Version, config: &RunConfig) -> Result<Vec<ChannelPlan>, SimsError> {
    if config.instances == 0 {
        return Err(SimsError::Invalid("a run needs at least one instance".to_owned()));
    }
    let channels: Vec<Option<String>> = if version.channels.is_empty() {
        vec![None]
    } else {
        version.channels.iter().cloned().map(Some).collect()
    };
    let mut plans = Vec::with_capacity(channels.len());
    for (index, channel) in channels.into_iter().enumerate() {
        let base = match config.channel_ports {
            ChannelPorts::Shared => config.listen,
            ChannelPorts::Separate => separate_base(config, index)?,
        };
        let segments = addresses::segments(base, config.instances)
            .map_err(|err| SimsError::Invalid(err.to_string()))?
            .into_iter()
            .map(PlannedSegment::from)
            .collect();
        plans.push(ChannelPlan {
            channel,
            base,
            segments,
        });
    }
    Ok(plans)
}

/// A base do canal `index` com portas separadas: o intervalo dele começa onde o do canal anterior termina, no mesmo
/// IP.
fn separate_base(config: &RunConfig, index: usize) -> Result<SocketAddr, SimsError> {
    if config.listen.port() == 0 {
        return Ok(config.listen);
    }
    let offset = u64::from(config.instances) * index as u64;
    let last = u64::from(config.listen.port()) + offset + u64::from(config.instances) - 1;
    let port = u16::try_from(u64::from(config.listen.port()) + offset)
        .ok()
        .filter(|_| last <= u64::from(u16::MAX))
        .ok_or_else(|| {
            SimsError::Invalid(format!(
                "{} instances per channel do not fit in separate port ranges from {}; share the ports between \
                 channels or use fewer instances",
                config.instances, config.listen
            ))
        })?;
    let mut base = config.listen;
    base.set_port(port);
    Ok(base)
}

/// Os conflitos de `plan` com as execuções em curso: cada endereço já ocupado, por execução.
pub fn conflicts(plan: &[ChannelPlan], running: &[RunStatus]) -> Vec<String> {
    let mut found = Vec::new();
    for other in running.iter().filter(|status| status.alive) {
        let taken = plan.iter().flat_map(|channel| &channel.segments).any(|segment| {
            other
                .record
                .plan
                .iter()
                .flat_map(|channel| &channel.segments)
                .any(|busy| segment.overlaps(busy))
        });
        if taken {
            found.push(format!(
                "{} ({}) already listens there",
                other.record.id, other.record.version
            ));
        }
    }
    found
}

/// A linha de comando de `config` para `version`, com os logs de sessão em `logs` (um por canal).
pub fn invocation(
    version: &Version,
    config: &RunConfig,
    common: &[OptionSpec],
    logs: &[PathBuf],
) -> Result<Invocation, SimsError> {
    let program = version
        .binary()
        .ok_or_else(|| SimsError::Invalid(format!("{} has no executable yet: build it first", version.id())))?;
    Ok(Invocation {
        program,
        args: arguments(version, config, common, logs)?,
        env: config.env.clone(),
    })
}

/// Os argumentos de `config` para `version`. Recusa opção que o simulador ou o pacote não têm, e valor que não serve
/// à opção; não precisa do executável.
pub fn arguments(
    version: &Version,
    config: &RunConfig,
    common: &[OptionSpec],
    logs: &[PathBuf],
) -> Result<Vec<String>, SimsError> {
    let plans = plan(version, config)?;
    let mut args = Vec::new();
    for channel in &plans {
        args.push("--listen".to_owned());
        args.push(match &channel.channel {
            Some(name) => format!("{name}={}", channel.base),
            None => channel.base.to_string(),
        });
    }
    if config.instances > 1 {
        args.push("--instances".to_owned());
        args.push(config.instances.to_string());
    }
    if !config.options.contains_key("log") {
        for (channel, log) in plans.iter().zip(logs) {
            args.push("--log".to_owned());
            args.push(match &channel.channel {
                Some(name) => format!("{name}={}", log.display()),
                None => log.display().to_string(),
            });
        }
    }
    for (name, value) in &config.options {
        let spec = if name == "log" {
            None
        } else {
            Some(
                common
                    .iter()
                    .find(|option| option.name == *name)
                    .ok_or_else(|| SimsError::Invalid(format!("the simulator has no option --{name}")))?,
            )
        };
        match spec.map(|spec| spec.kind) {
            Some(OptionKind::Flag) => match value.as_str() {
                "true" | "yes" | "1" | "" => args.push(format!("--{name}")),
                "false" | "no" | "0" => {}
                other => {
                    return Err(SimsError::Invalid(format!("--{name} is on or off, not `{other}`")));
                }
            },
            Some(OptionKind::Repeated) => {
                for item in value.lines().filter(|item| !item.is_empty()) {
                    args.push(format!("--{name}"));
                    args.push(item.to_owned());
                }
            }
            Some(OptionKind::Value) | None => {
                if value.is_empty() {
                    return Err(SimsError::Invalid(format!("--{name} needs a value")));
                }
                args.push(format!("--{name}"));
                args.push(value.clone());
            }
        }
    }
    for name in config.env.keys() {
        if !version.extra.iter().any(|option| option.name == *name) {
            return Err(SimsError::Invalid(format!("{} has no option {name}", version.id())));
        }
    }
    Ok(args)
}

/// Inicia `config` de `version` em segundo plano, num grupo de processos próprio (um Ctrl-C no terminal que o pediu
/// não o derruba), e registra a execução em `paths.runs`. Recusa um plano que cruza o de uma execução em curso.
pub fn start(
    paths: &Paths,
    version: &Version,
    config: &RunConfig,
    common: &[OptionSpec],
    saved_as: Option<&str>,
) -> Result<RunRecord, SimsError> {
    let planned = plan(version, config)?;
    let busy = conflicts(&planned, &list(paths)?);
    if !busy.is_empty() {
        return Err(SimsError::Invalid(busy.join("; ")));
    }
    if ports::taken(&planned).1 > 0 {
        let check = ports::availability(version, config, &list(paths)?)?;
        if !check.clear() {
            return Err(SimsError::Invalid(check.explain()));
        }
    }
    fs::create_dir_all(&paths.runs).map_err(|err| SimsError::io(&paths.runs, err))?;
    let started = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let id = format!("{}-{}-{}", version.package, version.name, started.as_millis());
    let logs: Vec<PathBuf> = planned
        .iter()
        .map(|channel| match &channel.channel {
            Some(name) => paths.runs.join(format!("{id}.{name}.jsonl")),
            None => paths.runs.join(format!("{id}.jsonl")),
        })
        .collect();
    let invocation = invocation(version, config, common, &logs)?;
    let output = paths.runs.join(format!("{id}.out"));
    let out = fs::File::create(&output).map_err(|err| SimsError::io(&output, err))?;
    let err = out.try_clone().map_err(|err| SimsError::io(&output, err))?;
    let mut command = Command::new(&invocation.program);
    command
        .args(&invocation.args)
        .envs(&invocation.env)
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let child = command.spawn().map_err(|err| SimsError::io(&invocation.program, err))?;
    let record = RunRecord {
        id,
        version: version.id(),
        pid: child.id(),
        started: started.as_secs(),
        invocation,
        config: config.clone(),
        saved_as: saved_as.map(str::to_owned),
        plan: planned,
        output,
        logs,
    };
    write_record(paths, &record)?;
    Ok(record)
}

fn record_path(paths: &Paths, id: &str) -> PathBuf {
    paths.runs.join(format!("{id}.json"))
}

fn write_record(paths: &Paths, record: &RunRecord) -> Result<(), SimsError> {
    let path = record_path(paths, &record.id);
    let text = serde_json::to_string_pretty(record).map_err(|err| SimsError::format(&path, err))?;
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, text).map_err(|err| SimsError::io(&temporary, err))?;
    fs::rename(&temporary, &path).map_err(|err| SimsError::io(&path, err))
}

/// As execuções registradas, das mais antigas para as mais novas, com o estado do processo de cada uma.
pub fn list(paths: &Paths) -> Result<Vec<RunStatus>, SimsError> {
    if !paths.runs.is_dir() {
        return Ok(Vec::new());
    }
    let mut runs = Vec::new();
    for entry in fs::read_dir(&paths.runs).map_err(|err| SimsError::io(&paths.runs, err))? {
        let path = entry.map_err(|err| SimsError::io(&paths.runs, err))?.path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let text = fs::read_to_string(&path).map_err(|err| SimsError::io(&path, err))?;
        let record: RunRecord = serde_json::from_str(&text).map_err(|err| SimsError::format(&path, err))?;
        let alive = alive(record.pid, &record.invocation.program);
        runs.push(RunStatus { record, alive });
    }
    runs.sort_by(|a, b| (a.record.started, &a.record.id).cmp(&(b.record.started, &b.record.id)));
    Ok(runs)
}

/// A execução `id`.
pub fn get(paths: &Paths, id: &str) -> Result<RunStatus, SimsError> {
    list(paths)?
        .into_iter()
        .find(|status| status.record.id == id)
        .ok_or_else(|| SimsError::Unknown(format!("no run `{id}`")))
}

/// Para a execução `id`: pede a saída (como um Ctrl-C), espera até 5 s e encerra à força o que sobrar. O registro sai
/// da lista; os logs ficam.
pub fn stop(paths: &Paths, id: &str) -> Result<(), SimsError> {
    let status = get(paths, id)?;
    let (pid, program) = (status.record.pid, &status.record.invocation.program);
    if status.alive {
        signal("INT", pid)?;
        let deadline = Instant::now() + STOP_GRACE;
        while alive(pid, program) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        if alive(pid, program) {
            signal("KILL", pid)?;
        }
    }
    forget(paths, id)
}

/// Tira da lista a execução `id`, sem tocar no processo.
pub fn forget(paths: &Paths, id: &str) -> Result<(), SimsError> {
    let path = record_path(paths, id);
    fs::remove_file(&path).map_err(|err| SimsError::io(&path, err))
}

/// Tira da lista as execuções cujo processo já saiu; devolve quantas.
pub fn clean(paths: &Paths) -> Result<usize, SimsError> {
    let ended: Vec<String> = list(paths)?
        .into_iter()
        .filter(|status| !status.alive)
        .map(|status| status.record.id)
        .collect();
    for id in &ended {
        forget(paths, id)?;
    }
    Ok(ended.len())
}

/// As últimas `lines` linhas da saída do processo da execução.
pub fn output_tail(record: &RunRecord, lines: usize) -> Result<Vec<String>, SimsError> {
    tail(&record.output, lines)
}

/// As últimas `lines` linhas de um arquivo de texto.
pub fn tail(path: &Path, lines: usize) -> Result<Vec<String>, SimsError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(SimsError::io(path, err)),
    };
    let all: Vec<&str> = text.lines().collect();
    Ok(all[all.len().saturating_sub(lines)..]
        .iter()
        .map(|line| (*line).to_owned())
        .collect())
}

/// O processo `pid` existe e é o executável registrado (um pid reaproveitado por outro programa não conta).
pub fn alive(pid: u32, program: &Path) -> bool {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    if Path::new("/proc/self").exists() {
        let Ok(cmdline) = fs::read(proc_dir.join("cmdline")) else {
            return false;
        };
        // O executável é o primeiro argumento; num script, o segundo (depois do interpretador).
        let name = |path: &[u8]| path.rsplit(|byte| *byte == b'/').next().map(<[u8]>::to_vec);
        let wanted = program.to_string_lossy();
        let matches = cmdline
            .split(|byte| *byte == 0)
            .take(2)
            .any(|arg| name(arg) == name(wanted.as_bytes()));
        return matches && !zombie(&proc_dir);
    }
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn zombie(proc_dir: &Path) -> bool {
    fs::read_to_string(proc_dir.join("stat"))
        .ok()
        .and_then(|stat| {
            stat.rsplit_once(')')
                .map(|(_, rest)| rest.trim_start().starts_with('Z'))
        })
        .unwrap_or(false)
}

fn signal(name: &str, pid: u32) -> Result<(), SimsError> {
    let status = Command::new("kill")
        .args([format!("-{name}"), pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .map_err(|err| SimsError::io("kill", err))?;
    if status.success() {
        Ok(())
    } else {
        Err(SimsError::Failed(format!("cannot send {name} to process {pid}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::ExtraOption;
    use crate::options::common_options;

    fn version(channels: &[&str]) -> Version {
        Version {
            package: "sensor".to_owned(),
            name: "v1.0.0".to_owned(),
            dir: PathBuf::from("/sims/sensor/v1.0.0"),
            crate_dir: None,
            binary_name: None,
            prebuilt: Some(PathBuf::from("/sims/sensor/v1.0.0/bin/sensor")),
            channels: channels.iter().map(|channel| (*channel).to_owned()).collect(),
            extra: vec![ExtraOption {
                name: "SENSOR_PROFILE".to_owned(),
                help: String::new(),
                default: None,
                choices: Vec::new(),
                simple: false,
            }],
        }
    }

    fn config(instances: u32, listen: &str) -> RunConfig {
        RunConfig {
            instances,
            listen: listen.parse().unwrap(),
            ..RunConfig::default()
        }
    }

    #[test]
    fn given_a_single_channel_run_when_building_the_command_then_listen_instances_log_and_options_are_passed() {
        let mut run = config(3, "127.0.0.1:20000");
        run.options.insert("timing".to_owned(), "none".to_owned());
        run.options.insert("loose-match".to_owned(), "true".to_owned());
        run.env.insert("SENSOR_PROFILE".to_owned(), "b".to_owned());
        let call = invocation(
            &version(&[]),
            &run,
            &common_options(),
            &[PathBuf::from("/runs/a.jsonl")],
        )
        .unwrap();
        assert_eq!(
            call.args,
            [
                "--listen",
                "127.0.0.1:20000",
                "--instances",
                "3",
                "--log",
                "/runs/a.jsonl",
                "--loose-match",
                "--timing",
                "none"
            ]
        );
        assert_eq!(call.env["SENSOR_PROFILE"], "b");
    }

    #[test]
    fn given_two_channels_on_separate_ports_when_planning_then_the_second_range_follows_the_first() {
        let mut run = config(100, "127.0.0.1:20000");
        run.channel_ports = ChannelPorts::Separate;
        let planned = plan(&version(&["media", "web"]), &run).unwrap();
        assert_eq!(planned[0].base, "127.0.0.1:20000".parse().unwrap());
        assert_eq!(planned[1].base, "127.0.0.1:20100".parse().unwrap());
        let logs = [PathBuf::from("/r/m.jsonl"), PathBuf::from("/r/w.jsonl")];
        let call = invocation(&version(&["media", "web"]), &run, &common_options(), &logs).unwrap();
        assert_eq!(
            &call.args[..4],
            ["--listen", "media=127.0.0.1:20000", "--listen", "web=127.0.0.1:20100"]
        );
        assert!(call.args.contains(&"web=/r/w.jsonl".to_owned()));
    }

    #[test]
    fn given_more_instances_than_ports_when_planning_then_the_plan_continues_on_the_next_ip() {
        let planned = plan(&version(&[]), &config(10_000, "127.0.0.1:60000")).unwrap();
        let segments = &planned[0].segments;
        assert_eq!(segments.len(), 2);
        assert_eq!(segments[0].count, 5536);
        assert_eq!(segments[1].first, "127.0.0.2:60000".parse().unwrap());
        assert_eq!(segments[1].count, 4464);
    }

    #[test]
    fn given_unknown_options_when_building_the_command_then_they_are_refused() {
        let mut run = config(1, "127.0.0.1:20000");
        run.options.insert("colour".to_owned(), "red".to_owned());
        assert!(invocation(&version(&[]), &run, &common_options(), &[]).is_err());
        let mut run = config(1, "127.0.0.1:20000");
        run.env.insert("OTHER".to_owned(), "1".to_owned());
        assert!(invocation(&version(&[]), &run, &common_options(), &[]).is_err());
        let mut run = config(1, "127.0.0.1:20000");
        run.options.insert("loose-match".to_owned(), "maybe".to_owned());
        assert!(invocation(&version(&[]), &run, &common_options(), &[]).is_err());
    }

    #[test]
    fn given_a_running_fleet_when_planning_an_overlapping_one_then_the_conflict_is_reported() {
        let busy = plan(&version(&[]), &config(100, "127.0.0.1:20000")).unwrap();
        let running = RunStatus {
            record: RunRecord {
                id: "sensor-v1.0.0-1".to_owned(),
                version: "sensor@v1.0.0".to_owned(),
                pid: 1,
                started: 1,
                invocation: Invocation {
                    program: PathBuf::from("/bin/sensor"),
                    args: Vec::new(),
                    env: BTreeMap::new(),
                },
                config: config(100, "127.0.0.1:20000"),
                saved_as: None,
                plan: busy,
                output: PathBuf::new(),
                logs: Vec::new(),
            },
            alive: true,
        };
        let overlapping = plan(&version(&[]), &config(10, "127.0.0.1:20099")).unwrap();
        assert_eq!(conflicts(&overlapping, std::slice::from_ref(&running)).len(), 1);
        let after = plan(&version(&[]), &config(10, "127.0.0.1:20100")).unwrap();
        assert!(conflicts(&after, std::slice::from_ref(&running)).is_empty());
        let other_ip = plan(&version(&[]), &config(10, "127.0.0.2:20000")).unwrap();
        assert!(conflicts(&other_ip, &[running]).is_empty());
    }

    #[test]
    fn given_a_version_without_an_executable_when_building_the_command_then_it_asks_for_a_build() {
        let mut unbuilt = version(&[]);
        unbuilt.prebuilt = None;
        let refused = invocation(&unbuilt, &config(1, "127.0.0.1:20000"), &common_options(), &[]).unwrap_err();
        assert!(refused.to_string().contains("build it first"));
    }
}
