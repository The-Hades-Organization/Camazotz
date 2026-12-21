//! `camazotz sims`: o gerenciador global dos simuladores gerados (catálogo, build, execução, configurações salvas,
//! consumo) e o servidor MCP dele.

use std::net::SocketAddr;
use std::path::PathBuf;

use camazotz_sims::configs::{self, Change};
use camazotz_sims::mcp::Server;
use camazotz_sims::options::{self, OptionKind};
use camazotz_sims::run::{self, ChannelPorts, RunConfig};
use camazotz_sims::{Catalog, Paths, SimsError, Version, build, monitor, ports};
use clap::{Args, Subcommand};

use crate::error::CliError;

#[derive(Debug, Args)]
pub struct SimsArgs {
    /// Folder of simulator packages: one directory per package, one per version inside it, each with the generated
    /// crate in `src/` or an executable in `bin/`. Defaults to `CAMAZOTZ_SIMS_ROOT`, then the current directory.
    #[arg(long, value_name = "DIR", global = true)]
    pub root: Option<PathBuf>,
    #[command(subcommand)]
    pub command: SimsCommand,
}

#[derive(Debug, Subcommand)]
pub enum SimsCommand {
    /// List the packages and versions of the folder, and which are built.
    List(JsonArgs),
    /// List every option a version accepts: the simulator's own and the package's (`sims.toml`).
    Options(VersionArgs),
    /// Build versions in release (`cargo build --release` in each generated crate).
    Build(BuildArgs),
    /// Show what a run would do without starting it: addresses, conflicts, command line and changes from the defaults.
    Plan(RunArgs),
    /// Start a fleet of a version in the background.
    Run(RunArgs),
    /// List the runs: process alive, CPU time, memory, instances and addresses.
    Ps(JsonArgs),
    /// Stop a run (interrupt, then kill after 5 s), or every run with `--all`.
    Stop(StopArgs),
    /// Print the last lines of a run's output, or of its session log.
    Logs(LogsArgs),
    /// Remove from the list the runs whose process has exited.
    Clean,
    /// Manage saved run configurations.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Serve the manager as an MCP server on standard input and output (JSON-RPC, one message per line).
    Mcp,
}

#[derive(Debug, Args)]
pub struct JsonArgs {
    /// Print JSON instead of a table.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct VersionArgs {
    /// `package@version`, or a package for its newest version.
    pub version: String,
    /// Print JSON instead of a table.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BuildArgs {
    /// `package@version` (or a package for its newest version), one or more.
    #[arg(required = true)]
    pub versions: Vec<String>,
    /// Parallel compiler jobs.
    #[arg(long, value_name = "N")]
    pub jobs: Option<u32>,
    /// Delete the build instead (the crate's `target` folder); a ready executable in `bin/` stays.
    #[arg(long, conflicts_with = "jobs")]
    pub delete: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// `package@version`, or a package for its newest version. Optional with `--config`.
    pub version: Option<String>,
    /// Start from a saved configuration; the flags below change it.
    #[arg(long, value_name = "NAME")]
    pub config: Option<String>,
    /// Devices in the process (1 to 4294967295).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    pub instances: Option<u32>,
    /// Address of the first instance; the others follow by port and, when the ports run out, by IP.
    #[arg(long, value_name = "ADDR")]
    pub listen: Option<SocketAddr>,
    /// With several channels, give each one its own port range instead of sharing the ports.
    #[arg(long)]
    pub separate_ports: bool,
    /// A simulator option by its long name, `name=value` (`timing=none`); a flag takes `true` or `false`. Repeat for
    /// several. See `camazotz sims options`.
    #[arg(long = "set", value_name = "NAME=VALUE")]
    pub set: Vec<String>,
    /// A package option (environment variable), `NAME=VALUE`. Repeat for several.
    #[arg(long = "env", value_name = "NAME=VALUE")]
    pub env: Vec<String>,
    /// Also save the configuration under this name.
    #[arg(long, value_name = "NAME")]
    pub save: Option<String>,
    /// Note kept with the saved configuration (`--save`, or `config save`).
    #[arg(long, value_name = "TEXT")]
    pub description: Option<String>,
    /// Print JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct StopArgs {
    /// The run id (from `camazotz sims ps`).
    #[arg(required_unless_present = "all")]
    pub id: Option<String>,
    /// Stop every run.
    #[arg(long, conflicts_with = "id")]
    pub all: bool,
}

#[derive(Debug, Args)]
pub struct LogsArgs {
    /// The run id.
    pub id: String,
    /// How many lines.
    #[arg(long, value_name = "N", default_value_t = 50)]
    pub lines: usize,
    /// The session log (first channel) instead of the process output.
    #[arg(long)]
    pub session: bool,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// List the saved configurations, each with what it changes from the defaults.
    List(JsonArgs),
    /// Show one saved configuration.
    Show(ConfigNameArgs),
    /// Save a configuration (the same flags as `run`).
    Save(SaveArgs),
    /// Delete a saved configuration.
    Delete(ConfigNameArgs),
}

#[derive(Debug, Args)]
pub struct ConfigNameArgs {
    /// The configuration name.
    pub name: String,
    /// Print JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SaveArgs {
    /// The name to save under.
    pub name: String,
    #[command(flatten)]
    pub run: RunArgs,
}

pub fn run(args: &SimsArgs) -> Result<(), CliError> {
    let paths = Paths::from_env(args.root.clone());
    match &args.command {
        SimsCommand::List(json) => list(&paths, json.json),
        SimsCommand::Options(args) => show_options(&paths, args),
        SimsCommand::Build(args) => build_versions(&paths, args),
        SimsCommand::Plan(args) => plan(&paths, args),
        SimsCommand::Run(args) => start(&paths, args),
        SimsCommand::Ps(json) => ps(&paths, json.json),
        SimsCommand::Stop(args) => stop(&paths, args),
        SimsCommand::Logs(args) => logs(&paths, args),
        SimsCommand::Clean => {
            let removed = run::clean(&paths).map_err(error)?;
            println!("{removed} ended run(s) removed");
            Ok(())
        }
        SimsCommand::Config(command) => config(&paths, command),
        SimsCommand::Mcp => Server::new(paths)
            .serve(std::io::stdin().lock(), std::io::stdout().lock())
            .map_err(|err| CliError::failure(err.to_string())),
    }
}

fn error(err: SimsError) -> CliError {
    match err {
        SimsError::Unknown(_) | SimsError::Invalid(_) => CliError::usage(err.to_string()),
        _ => CliError::failure(err.to_string()),
    }
}

fn print_json(value: &impl serde::Serialize) -> Result<(), CliError> {
    let text = serde_json::to_string_pretty(value).map_err(|err| CliError::failure(err.to_string()))?;
    println!("{text}");
    Ok(())
}

fn list(paths: &Paths, json: bool) -> Result<(), CliError> {
    let catalog = Catalog::scan(&paths.root).map_err(error)?;
    if json {
        return print_json(&catalog);
    }
    if catalog.packages.is_empty() {
        println!("no simulator packages in {}", catalog.root.display());
    }
    for package in &catalog.packages {
        println!("{}", package.name);
        for version in &package.versions {
            let state = match (version.built(), &version.prebuilt, &version.crate_dir) {
                (Some(_), _, _) => "built",
                (None, Some(_), _) => "prebuilt",
                (None, None, Some(_)) => "not built",
                (None, None, None) => "-",
            };
            let channels = if version.channels.is_empty() {
                String::new()
            } else {
                format!("  channels: {}", version.channels.join(", "))
            };
            println!("  {:<14} {state:<10}{channels}", version.name);
        }
    }
    Ok(())
}

fn show_options(paths: &Paths, args: &VersionArgs) -> Result<(), CliError> {
    let catalog = Catalog::scan(&paths.root).map_err(error)?;
    let version = catalog.find_id(&args.version).map_err(error)?;
    let common = options::for_version(version);
    if args.json {
        return print_json(
            &serde_json::json!({ "common": common, "package": version.extra, "channels": version.channels }),
        );
    }
    println!("{} — simulator options (--set NAME=VALUE):", version.id());
    for option in &common {
        let value = match option.kind {
            OptionKind::Flag => "on/off".to_owned(),
            _ => option.value_name.clone().unwrap_or_else(|| "VALUE".to_owned()),
        };
        let default = option
            .default
            .as_ref()
            .map(|default| format!(" (default {default})"))
            .unwrap_or_default();
        let simple = if option.simple { " [simple]" } else { "" };
        println!("  {:<26} {value}{default}{simple}", option.name);
    }
    if !version.extra.is_empty() {
        println!("package options (--env NAME=VALUE):");
        for option in &version.extra {
            let default = option
                .default
                .as_ref()
                .map(|default| format!(" (default {default})"))
                .unwrap_or_default();
            let choices = if option.choices.is_empty() {
                String::new()
            } else {
                format!(" [{}]", option.choices.join("|"))
            };
            println!("  {:<26} {}{default}{choices}", option.name, option.help);
        }
    }
    Ok(())
}

fn build_versions(paths: &Paths, args: &BuildArgs) -> Result<(), CliError> {
    let catalog = Catalog::scan(&paths.root).map_err(error)?;
    let versions: Vec<&Version> = args
        .versions
        .iter()
        .map(|id| catalog.find_id(id))
        .collect::<Result<_, _>>()
        .map_err(error)?;
    if args.delete {
        for version in versions {
            let freed = build::remove(paths, version).map_err(error)?;
            println!("{}: build deleted, {} MiB freed", version.id(), freed / (1024 * 1024));
        }
        return Ok(());
    }
    for version in versions {
        eprintln!("building {}", version.id());
        let executable = build::build(version, args.jobs, |line| eprintln!("  {line}")).map_err(error)?;
        println!("{}: {}", version.id(), executable.display());
    }
    Ok(())
}

/// A versão e a configuração pedidas: a salva, quando há, com as flags por cima.
fn resolve(paths: &Paths, args: &RunArgs) -> Result<(String, RunConfig, Option<String>), CliError> {
    let saved = args
        .config
        .as_deref()
        .map(|name| configs::load(paths, name))
        .transpose()
        .map_err(error)?;
    let version = args
        .version
        .clone()
        .or_else(|| saved.as_ref().map(|saved| saved.version.clone()))
        .ok_or_else(|| CliError::usage("name a version, or a saved configuration with --config"))?;
    let mut config = saved.as_ref().map(|saved| saved.run.clone()).unwrap_or_default();
    if let Some(instances) = args.instances {
        config.instances = instances;
    }
    if let Some(listen) = args.listen {
        config.listen = listen;
    }
    if args.separate_ports {
        config.channel_ports = ChannelPorts::Separate;
    }
    for (name, value) in pairs(&args.set, "--set")? {
        config.options.insert(name, value);
    }
    for (name, value) in pairs(&args.env, "--env")? {
        config.env.insert(name, value);
    }
    Ok((version, config, saved.map(|saved| saved.name)))
}

fn pairs(items: &[String], flag: &str) -> Result<Vec<(String, String)>, CliError> {
    items
        .iter()
        .map(|item| {
            item.split_once('=')
                .map(|(name, value)| (name.trim().trim_start_matches("--").to_owned(), value.to_owned()))
                .ok_or_else(|| CliError::usage(format!("{flag} takes NAME=VALUE, not `{item}`")))
        })
        .collect()
}

fn print_changes(changes: &[Change]) {
    if changes.is_empty() {
        println!("  (all defaults)");
    }
    for change in changes {
        match &change.default {
            Some(default) => println!("  {} = {} (default {default})", change.key, change.value),
            None => println!("  {} = {}", change.key, change.value),
        }
    }
}

fn print_plan(plans: &[run::ChannelPlan]) {
    for channel in plans {
        let name = channel.channel.as_deref().unwrap_or("listen");
        let segments: Vec<String> = channel
            .segments
            .iter()
            .map(|segment| {
                let last = u32::from(segment.first.port()) + segment.count.saturating_sub(1);
                if segment.first.port() == 0 {
                    format!("{} ×{}", segment.first, segment.count)
                } else {
                    format!("{}–{last} ({})", segment.first, segment.count)
                }
            })
            .collect();
        println!("  {name}: {}", segments.join(", "));
    }
}

fn plan(paths: &Paths, args: &RunArgs) -> Result<(), CliError> {
    let (version_id, config, _) = resolve(paths, args)?;
    let catalog = Catalog::scan(&paths.root).map_err(error)?;
    let version = catalog.find_id(&version_id).map_err(error)?;
    let common = options::for_version(version);
    let planned = run::plan(version, &config).map_err(error)?;
    let running = run::list(paths).map_err(error)?;
    let busy = run::conflicts(&planned, &running);
    let free = ports::availability(version, &config, &running).map_err(error)?;
    let arguments = run::arguments(version, &config, &common, &[]).map_err(error)?;
    let changes = configs::summary(&config, version, &common);
    if args.json {
        return print_json(&serde_json::json!({
            "version": version.id(), "plan": planned, "conflicts": busy, "ports": free, "arguments": arguments,
            "env": config.env, "changes": changes, "executable": version.binary()
        }));
    }
    println!("{} — {} instance(s)", version.id(), config.instances);
    print_plan(&planned);
    println!("changes:");
    print_changes(&changes);
    let env: String = config
        .env
        .iter()
        .map(|(name, value)| format!("{name}={value} "))
        .collect();
    match version.binary() {
        Some(binary) => println!("command: {env}{} {}", binary.display(), arguments.join(" ")),
        None => println!("command: (not built yet) {env}{}", arguments.join(" ")),
    }
    for conflict in &busy {
        println!("conflict: {conflict}");
    }
    if !free.clear() {
        println!("in use: {}", free.explain());
    }
    if let Some((low, high)) = free.ephemeral {
        println!(
            "warning: the plan enters the system's ephemeral port range {low}-{high}; outgoing connections may take ports in it"
        );
    }
    if let Some(listen) = free.suggestion {
        println!("suggestion: --listen {listen}");
    }
    Ok(())
}

fn start(paths: &Paths, args: &RunArgs) -> Result<(), CliError> {
    let (version_id, config, saved_as) = resolve(paths, args)?;
    let catalog = Catalog::scan(&paths.root).map_err(error)?;
    let version = catalog.find_id(&version_id).map_err(error)?;
    let common = options::for_version(version);
    run::arguments(version, &config, &common, &[]).map_err(error)?;
    let mut origin = saved_as;
    if let Some(name) = &args.save {
        let description = args.description.as_deref().unwrap_or_default();
        configs::save(paths, name, description, &version.id(), &config).map_err(error)?;
        origin = Some(name.clone());
    }
    let record = run::start(paths, version, &config, &common, origin.as_deref()).map_err(error)?;
    if args.json {
        return print_json(&record);
    }
    println!(
        "started {} (pid {}) — {} instance(s)",
        record.id, record.pid, config.instances
    );
    print_plan(&record.plan);
    println!("output: {}", record.output.display());
    Ok(())
}

fn ps(paths: &Paths, json: bool) -> Result<(), CliError> {
    let runs = run::list(paths).map_err(error)?;
    if json {
        let rows: Vec<serde_json::Value> = runs
            .iter()
            .map(|status| {
                let usage = status.alive.then(|| monitor::usage(status.record.pid)).flatten();
                serde_json::json!({ "run": status, "usage": usage })
            })
            .collect();
        return print_json(&rows);
    }
    if runs.is_empty() {
        println!("no runs");
    }
    for status in &runs {
        let usage = status.alive.then(|| monitor::usage(status.record.pid)).flatten();
        let state = if status.alive { "running" } else { "exited" };
        let resources = usage
            .map(|usage| {
                format!(
                    "cpu {:.1} s  rss {:.1} MiB  threads {}",
                    usage.cpu_seconds,
                    usage.rss_bytes as f64 / 1_048_576.0,
                    usage.threads
                )
            })
            .unwrap_or_default();
        println!(
            "{}  {}  {state}  pid {}  {} instance(s)  {resources}",
            status.record.id, status.record.version, status.record.pid, status.record.config.instances
        );
    }
    Ok(())
}

fn stop(paths: &Paths, args: &StopArgs) -> Result<(), CliError> {
    let ids: Vec<String> = match &args.id {
        Some(id) => vec![id.clone()],
        None => run::list(paths)
            .map_err(error)?
            .into_iter()
            .map(|status| status.record.id)
            .collect(),
    };
    for id in ids {
        run::stop(paths, &id).map_err(error)?;
        println!("stopped {id}");
    }
    Ok(())
}

fn logs(paths: &Paths, args: &LogsArgs) -> Result<(), CliError> {
    let status = run::get(paths, &args.id).map_err(error)?;
    let lines = match status.record.logs.first().filter(|_| args.session) {
        Some(log) => run::tail(log, args.lines),
        None => run::output_tail(&status.record, args.lines),
    }
    .map_err(error)?;
    for line in lines {
        println!("{line}");
    }
    Ok(())
}

fn config(paths: &Paths, command: &ConfigCommand) -> Result<(), CliError> {
    match command {
        ConfigCommand::List(json) => {
            let saved = configs::list(paths).map_err(error)?;
            let catalog = Catalog::scan(&paths.root).ok();
            let changes_of = |saved: &camazotz_sims::SavedConfig| {
                catalog
                    .as_ref()
                    .and_then(|catalog| catalog.find_id(&saved.version).ok())
                    .map(|version| configs::summary(&saved.run, version, &options::for_version(version)))
                    .unwrap_or_default()
            };
            if json.json {
                let rows: Vec<serde_json::Value> = saved
                    .iter()
                    .map(|saved| serde_json::json!({ "config": saved, "changes": changes_of(saved) }))
                    .collect();
                return print_json(&rows);
            }
            if saved.is_empty() {
                println!("no saved configurations");
            }
            for item in &saved {
                let note = if item.description.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", item.description)
                };
                println!("{} ({}){note}", item.name, item.version);
                print_changes(&changes_of(item));
            }
            Ok(())
        }
        ConfigCommand::Show(args) => {
            let saved = configs::load(paths, &args.name).map_err(error)?;
            if args.json {
                return print_json(&saved);
            }
            let text = configs::render(&saved).map_err(error)?;
            print!("{text}");
            Ok(())
        }
        ConfigCommand::Save(args) => {
            let (version_id, config, _) = resolve(paths, &args.run)?;
            let catalog = Catalog::scan(&paths.root).map_err(error)?;
            let version = catalog.find_id(&version_id).map_err(error)?;
            let common = options::for_version(version);
            run::arguments(version, &config, &common, &[]).map_err(error)?;
            let description = args.run.description.as_deref().unwrap_or_default();
            let saved = configs::save(paths, &args.name, description, &version.id(), &config).map_err(error)?;
            println!("saved {} ({})", saved.name, saved.version);
            print_changes(&configs::summary(&config, version, &common));
            Ok(())
        }
        ConfigCommand::Delete(args) => {
            configs::delete(paths, &args.name).map_err(error)?;
            println!("deleted {}", args.name);
            Ok(())
        }
    }
}
