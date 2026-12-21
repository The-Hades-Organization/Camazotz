//! O gerenciador como servidor MCP (Model Context Protocol) no stdio: JSON-RPC 2.0, uma mensagem por linha. As
//! ferramentas fazem o mesmo que a CLI `camazotz sims`. Com a interface gráfica aberta, build e execução passam por
//! ela (pelo socket de [`control`]): a fila, o formulário e a frota aparecem na tela enquanto o agente trabalha.

use std::io::{BufRead, Write};

use serde_json::{Value, json};

use crate::build;
use crate::catalog::Catalog;
use crate::configs;
use crate::control;
use crate::error::SimsError;
use crate::monitor;
use crate::options;
use crate::paths::Paths;
use crate::ports;
use crate::run::{self, RunConfig};

/// A versão do protocolo MCP que o servidor fala.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// Linhas da saída de um build devolvidas ao cliente.
const BUILD_TAIL: usize = 40;

/// Linhas de log devolvidas quando o pedido não diz quantas.
const DEFAULT_LOG_LINES: usize = 50;

/// O servidor: as pastas do gerenciador.
#[derive(Debug, Clone)]
pub struct Server {
    paths: Paths,
}

impl Server {
    /// Um servidor sobre estas pastas.
    pub fn new(paths: Paths) -> Self {
        Self { paths }
    }

    /// Atende pedidos linha a linha até o fim da entrada. Uma notificação não recebe resposta.
    pub fn serve(&self, input: impl BufRead, mut output: impl Write) -> std::io::Result<()> {
        for line in input.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let reply = match serde_json::from_str::<Value>(&line) {
                Ok(request) => self.handle(&request),
                Err(err) => Some(error_reply(&Value::Null, -32700, &format!("parse error: {err}"))),
            };
            if let Some(reply) = reply {
                writeln!(output, "{reply}")?;
                output.flush()?;
            }
        }
        Ok(())
    }

    /// A resposta a um pedido; `None` para uma notificação (sem `id`).
    pub fn handle(&self, request: &Value) -> Option<Value> {
        let id = request.get("id")?.clone();
        let method = request.get("method").and_then(Value::as_str).unwrap_or_default();
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "camazotz-sims", "version": env!("CARGO_PKG_VERSION") },
                "instructions": "Build, run and watch the device simulators of a folder. Start with sims_list. When the \
                    desktop interface is open (sims_ui_status), builds and runs go through it, so the person sees them."
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tools() })),
            "tools/call" => Ok(self.call(&params)),
            _ => Err((-32601, format!("unknown method `{method}`"))),
        };
        Some(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, message)) => error_reply(&id, code, &message),
        })
    }

    /// Uma chamada de ferramenta: o resultado em JSON, como texto e como conteúdo estruturado; o erro, com `isError`.
    fn call(&self, params: &Value) -> Value {
        let name = params.get("name").and_then(Value::as_str).unwrap_or_default();
        let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
        match self.tool(name, &arguments) {
            Ok(result) => json!({
                "content": [{ "type": "text", "text": result.to_string() }],
                "structuredContent": result,
                "isError": false
            }),
            Err(err) => json!({
                "content": [{ "type": "text", "text": err.to_string() }],
                "isError": true
            }),
        }
    }

    /// Manda o pedido à interface aberta, a menos que o chamador peça `"interface": false`.
    fn interface(&self, arguments: &Value, request: Value) -> Result<Option<Value>, SimsError> {
        if arguments.get("interface").and_then(Value::as_bool) == Some(false) {
            return Ok(None);
        }
        control::request(&self.paths, &request)
    }

    fn tool(&self, name: &str, arguments: &Value) -> Result<Value, SimsError> {
        let catalog = || Catalog::scan(&self.paths.root);
        let text = |key: &str| arguments.get(key).and_then(Value::as_str);
        let required = |key: &str| text(key).ok_or_else(|| SimsError::Invalid(format!("`{key}` is required")));
        match name {
            "sims_ui_status" => Ok(match control::request(&self.paths, &json!({ "action": "status" }))? {
                Some(state) => json!({ "connected": true, "interface": state }),
                None => json!({ "connected": false }),
            }),
            "sims_ui_show" => {
                let screen = required("screen")?;
                self.interface(arguments, json!({ "action": "show", "screen": screen }))?
                    .map(|state| json!({ "interface": state }))
                    .ok_or_else(not_connected)
            }
            "sims_ui_form" => {
                let catalog = catalog()?;
                let (version_id, config, saved_as) = self.resolve_config(arguments)?;
                let version = catalog.find_id(&version_id)?;
                let common = options::for_version(version);
                run::arguments(version, &config, &common, &[])?;
                let request = json!({
                    "action": "form",
                    "version": version.id(),
                    "config": config,
                    "name": text("save_as").or(saved_as.as_deref()),
                    "description": text("description"),
                });
                let state = self.interface(arguments, request)?.ok_or_else(not_connected)?;
                Ok(json!({ "interface": state, "changes": configs::summary(&config, version, &common) }))
            }
            "sims_list" => {
                let catalog = catalog()?;
                let packages: Vec<Value> = catalog
                    .packages
                    .iter()
                    .map(|package| {
                        json!({
                            "name": package.name,
                            "versions": package.versions.iter().map(|version| json!({
                                "id": version.id(),
                                "name": version.name,
                                "buildable": version.crate_dir.is_some(),
                                "built": version.built().is_some(),
                                "executable": version.binary(),
                                "channels": version.channels,
                            })).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                Ok(json!({ "root": catalog.root, "packages": packages }))
            }
            "sims_options" => {
                let catalog = catalog()?;
                let version = catalog.find_id(required("version")?)?;
                Ok(
                    json!({ "common": options::for_version(version), "package": version.extra, "channels": version.channels }),
                )
            }
            "sims_build" => {
                let catalog = catalog()?;
                let version = catalog.find_id(required("version")?)?;
                if let Some(state) =
                    self.interface(arguments, json!({ "action": "build", "versions": [version.id()] }))?
                {
                    return Ok(json!({
                        "queued_in_interface": version.id(),
                        "interface": state,
                        "next": "the interface builds it in its queue; follow it with sims_ui_status"
                    }));
                }
                let jobs = arguments
                    .get("jobs")
                    .and_then(Value::as_u64)
                    .and_then(|jobs| u32::try_from(jobs).ok());
                let mut lines = Vec::new();
                let built = build::build(version, jobs, |line| lines.push(line.to_owned()));
                let tail = lines[lines.len().saturating_sub(BUILD_TAIL)..].to_vec();
                match built {
                    Ok(executable) => Ok(json!({ "executable": executable, "output": tail })),
                    Err(err) => Err(SimsError::Failed(format!("{err}\n{}", tail.join("\n")))),
                }
            }
            "sims_build_delete" => {
                let catalog = catalog()?;
                let version = catalog.find_id(required("version")?)?;
                let freed = build::remove(&self.paths, version)?;
                // A interface aberta relê a pasta para tirar a marca de compilado na hora.
                let _ = control::request(&self.paths, &json!({ "action": "rescan" }));
                Ok(json!({ "deleted": version.id(), "freed_bytes": freed }))
            }
            "sims_plan" | "sims_run" => {
                let catalog = catalog()?;
                let (version_id, config, saved_as) = self.resolve_config(arguments)?;
                let version = catalog.find_id(&version_id)?;
                let common = options::for_version(version);
                if name == "sims_plan" {
                    let planned = run::plan(version, &config)?;
                    let running = run::list(&self.paths)?;
                    let busy = run::conflicts(&planned, &running);
                    let ports = ports::availability(version, &config, &running)?;
                    let invocation = run::invocation(version, &config, &common, &[]).ok();
                    return Ok(json!({
                        "version": version.id(),
                        "plan": planned,
                        "conflicts": busy,
                        "ports": ports,
                        "changes": configs::summary(&config, version, &common),
                        "invocation": invocation,
                    }));
                }
                run::arguments(version, &config, &common, &[])?;
                let build_first = arguments.get("build").and_then(Value::as_bool) == Some(true);
                let request = json!({
                    "action": "run",
                    "version": version.id(),
                    "config": config,
                    "name": text("save_as").or(saved_as.as_deref()),
                    "description": text("description"),
                    "save": text("save_as").is_some(),
                    "build": build_first,
                });
                if let Some(state) = self.interface(arguments, request)? {
                    return Ok(json!({ "through_interface": true, "interface": state }));
                }
                let rebuilt;
                let version = if build_first && version.crate_dir.is_some() {
                    build::build(version, None, |_| {})?;
                    rebuilt = Catalog::scan(&self.paths.root)?;
                    rebuilt.find_id(&version.id())?
                } else {
                    version
                };
                if let Some(save_as) = text("save_as") {
                    configs::save(
                        &self.paths,
                        save_as,
                        text("description").unwrap_or_default(),
                        &version.id(),
                        &config,
                    )?;
                }
                let record = run::start(
                    &self.paths,
                    version,
                    &config,
                    &common,
                    saved_as.as_deref().or(text("save_as")),
                )?;
                Ok(serde_json::to_value(record).unwrap_or(Value::Null))
            }
            "sims_status" => {
                let runs: Vec<Value> = run::list(&self.paths)?
                    .into_iter()
                    .map(|status| {
                        let usage = status.alive.then(|| monitor::usage(status.record.pid)).flatten();
                        json!({
                            "id": status.record.id,
                            "version": status.record.version,
                            "alive": status.alive,
                            "pid": status.record.pid,
                            "instances": status.record.config.instances,
                            "plan": status.record.plan,
                            "saved_as": status.record.saved_as,
                            "started": status.record.started,
                            "usage": usage,
                        })
                    })
                    .collect();
                Ok(json!({ "runs": runs }))
            }
            "sims_stop" => {
                if arguments.get("all").and_then(Value::as_bool) == Some(true) {
                    let ids: Vec<String> = run::list(&self.paths)?
                        .into_iter()
                        .map(|status| status.record.id)
                        .collect();
                    for id in &ids {
                        run::stop(&self.paths, id)?;
                    }
                    return Ok(json!({ "stopped": ids }));
                }
                let id = required("id")?;
                run::stop(&self.paths, id)?;
                Ok(json!({ "stopped": [id] }))
            }
            "sims_logs" => {
                let status = run::get(&self.paths, required("id")?)?;
                let lines = arguments
                    .get("lines")
                    .and_then(Value::as_u64)
                    .and_then(|lines| usize::try_from(lines).ok())
                    .unwrap_or(DEFAULT_LOG_LINES);
                let session = arguments.get("session").and_then(Value::as_bool) == Some(true);
                let lines = match status.record.logs.first().filter(|_| session) {
                    Some(log) => run::tail(log, lines)?,
                    None => run::output_tail(&status.record, lines)?,
                };
                Ok(json!({ "id": status.record.id, "lines": lines }))
            }
            "sims_configs" => {
                let catalog = catalog()?;
                let saved: Vec<Value> = configs::list(&self.paths)?
                    .into_iter()
                    .map(|saved| {
                        let changes = catalog
                            .find_id(&saved.version)
                            .map(|version| configs::summary(&saved.run, version, &options::for_version(version)))
                            .unwrap_or_default();
                        json!({ "config": saved, "changes": changes })
                    })
                    .collect();
                Ok(json!({ "configs": saved }))
            }
            "sims_config_save" => {
                let catalog = catalog()?;
                let version = catalog.find_id(required("version")?)?;
                let config = parse_config(arguments.get("config"))?;
                let common = options::for_version(version);
                run::arguments(version, &config, &common, &[])?;
                let saved = configs::save(
                    &self.paths,
                    required("name")?,
                    text("description").unwrap_or_default(),
                    &version.id(),
                    &config,
                )?;
                Ok(json!({ "config": saved, "changes": configs::summary(&config, version, &common) }))
            }
            "sims_config_delete" => {
                configs::delete(&self.paths, required("name")?)?;
                Ok(json!({ "deleted": required("name")? }))
            }
            other => Err(SimsError::Unknown(format!("unknown tool `{other}`"))),
        }
    }

    /// A versão e a configuração de um pedido: a salva (`saved`), com o que `config` trouxer por cima, ou só `config`.
    fn resolve_config(&self, arguments: &Value) -> Result<(String, RunConfig, Option<String>), SimsError> {
        let saved = arguments
            .get("saved")
            .and_then(Value::as_str)
            .map(|name| configs::load(&self.paths, name))
            .transpose()?;
        let version = arguments
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| saved.as_ref().map(|saved| saved.version.clone()))
            .ok_or_else(|| SimsError::Invalid("`version` or `saved` is required".to_owned()))?;
        let mut config = saved.as_ref().map(|saved| saved.run.clone()).unwrap_or_default();
        if let Some(overrides) = arguments.get("config") {
            config = merge(config, overrides)?;
        }
        Ok((version, config, saved.map(|saved| saved.name)))
    }
}

/// `overrides` (parcial) aplicado sobre `config`: os campos dados trocam, as opções e variáveis se somam.
fn merge(config: RunConfig, overrides: &Value) -> Result<RunConfig, SimsError> {
    let mut base = serde_json::to_value(&config).map_err(|err| SimsError::Invalid(err.to_string()))?;
    let Some(fields) = overrides.as_object() else {
        return Err(SimsError::Invalid("`config` is an object".to_owned()));
    };
    for (key, value) in fields {
        match (key.as_str(), base.get_mut(key)) {
            ("options" | "env", Some(Value::Object(current))) => {
                let Some(added) = value.as_object() else {
                    return Err(SimsError::Invalid(format!("`config.{key}` is an object")));
                };
                for (name, item) in added {
                    current.insert(name.clone(), Value::String(scalar(item)));
                }
            }
            _ => {
                base[key] = value.clone();
            }
        }
    }
    serde_json::from_value(base).map_err(|err| SimsError::Invalid(format!("invalid config: {err}")))
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Uma configuração parcial em JSON, com o padrão no que faltar; números e booleanos em `options` e `env` viram texto.
fn parse_config(value: Option<&Value>) -> Result<RunConfig, SimsError> {
    let Some(value) = value else {
        return Ok(RunConfig::default());
    };
    merge(RunConfig::default(), value)
}

fn not_connected() -> SimsError {
    SimsError::Invalid("the desktop interface is not open (start camazotz-sims-gui)".to_owned())
}

fn error_reply(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// As ferramentas, com o esquema dos argumentos.
fn tools() -> Vec<Value> {
    let version = json!({ "type": "string", "description": "package@version, or a package for its newest version" });
    let config = json!({
        "type": "object",
        "description": "Run configuration; any field may be left out",
        "properties": {
            "instances": { "type": "integer", "minimum": 1, "maximum": 4294967295u64 },
            "listen": { "type": "string", "description": "address of the first instance, e.g. 127.0.0.1:20000" },
            "channel_ports": { "type": "string", "enum": ["shared", "separate"] },
            "options": { "type": "object", "description": "simulator options by long name without --; flags take true" },
            "env": { "type": "object", "description": "package options (environment variables) from sims_options" }
        }
    });
    let interface = json!({
        "type": "boolean",
        "description": "false to act here even when the desktop interface is open"
    });
    let tool = |name: &str, description: &str, properties: Value, required: &[&str]| {
        json!({
            "name": name,
            "description": description,
            "inputSchema": { "type": "object", "properties": properties, "required": required }
        })
    };
    vec![
        tool(
            "sims_ui_status",
            "Whether the desktop interface is open, and what it shows: screen, the version and form on the Run \
             screen, the build queue and runs waiting for a build.",
            json!({}),
            &[],
        ),
        tool(
            "sims_ui_show",
            "Switch the desktop interface to a screen: build, run, saved or running.",
            json!({ "screen": { "type": "string", "enum": ["build", "run", "saved", "running"] } }),
            &["screen"],
        ),
        tool(
            "sims_ui_form",
            "Fill the Run form of the desktop interface with a version and configuration, without starting it, so \
             the person can review it. Same arguments as sims_plan; `save_as` fills the name field.",
            json!({
                "version": version,
                "config": config,
                "saved": { "type": "string" },
                "save_as": { "type": "string" },
                "description": { "type": "string" }
            }),
            &[],
        ),
        tool(
            "sims_list",
            "List the simulator packages and versions of the folder, and which are built.",
            json!({}),
            &[],
        ),
        tool(
            "sims_options",
            "List every option a version accepts: the simulator's own (with help and default) and the package's.",
            json!({ "version": version }),
            &["version"],
        ),
        tool(
            "sims_build",
            "Build a version in release (cargo). Returns the executable and the last lines of the output. With the \
             desktop interface open it joins the interface's build queue instead and returns at once.",
            json!({ "version": version, "jobs": { "type": "integer", "minimum": 1 }, "interface": interface }),
            &["version"],
        ),
        tool(
            "sims_build_delete",
            "Delete the build of a version (its crate's target folder) to free disk space; a ready executable in bin/ \
             stays. Refused while a running fleet uses the built executable. Ask the person before calling it.",
            json!({ "version": version }),
            &["version"],
        ),
        tool(
            "sims_plan",
            "Show what a run would do without starting it: addresses per channel (continuing on the next IP when the \
             ports run out), conflicts with running fleets, `ports` (addresses other programs already hold, whether \
             the plan enters the system's ephemeral port range, and a `suggestion`: a first address where the whole \
             fleet is free), the command line and what differs from the defaults.",
            json!({ "version": version, "config": config, "saved": { "type": "string" } }),
            &[],
        ),
        tool(
            "sims_run",
            "Start a fleet of a version in the background. Takes a saved configuration (`saved`), a `config`, or both \
             (the config on top). `save_as` also saves it under that name. `build` builds the version first. With the \
             desktop interface open the run goes through it: the form shows the configuration and the fleet appears \
             under Running (after the build, when one is needed).",
            json!({
                "version": version,
                "config": config,
                "saved": { "type": "string" },
                "save_as": { "type": "string" },
                "description": { "type": "string" },
                "build": { "type": "boolean" },
                "interface": interface
            }),
            &[],
        ),
        tool(
            "sims_status",
            "List the runs with whether each process is alive, its CPU time, memory and threads, and its addresses.",
            json!({}),
            &[],
        ),
        tool(
            "sims_stop",
            "Stop a run (interrupt, then kill after 5 s) and remove it from the list; or all runs with `all`.",
            json!({ "id": { "type": "string" }, "all": { "type": "boolean" } }),
            &[],
        ),
        tool(
            "sims_logs",
            "Last lines of a run's output, or of its session log with `session`.",
            json!({
                "id": { "type": "string" },
                "lines": { "type": "integer", "minimum": 1 },
                "session": { "type": "boolean" }
            }),
            &["id"],
        ),
        tool(
            "sims_configs",
            "List the saved configurations, each with what it changes from the defaults.",
            json!({}),
            &[],
        ),
        tool(
            "sims_config_save",
            "Save a run configuration under a name (replacing one with the same name).",
            json!({
                "name": { "type": "string" },
                "description": { "type": "string" },
                "version": version,
                "config": config
            }),
            &["name", "version"],
        ),
        tool(
            "sims_config_delete",
            "Delete a saved configuration.",
            json!({ "name": { "type": "string" } }),
            &["name"],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::*;

    fn server(name: &str) -> (Server, PathBuf) {
        let dir = std::env::temp_dir().join(format!("camazotz-sims-mcp-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let binary = dir.join("sims/sensor/v1.0.0/bin/sensor");
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        fs::write(&binary, "").unwrap();
        fs::write(
            dir.join("sims/sensor/v1.0.0/sims.toml"),
            "[[env]]\nname = \"SENSOR_PROFILE\"\ndefault = \"a\"\n",
        )
        .unwrap();
        let paths = Paths::new(dir.join("sims"), &dir.join("config"), &dir.join("state"));
        (Server::new(paths), dir)
    }

    fn call(server: &Server, name: &str, arguments: Value) -> Value {
        let reply = server
            .handle(&json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": { "name": name, "arguments": arguments } }))
            .unwrap();
        reply["result"].clone()
    }

    #[cfg(unix)]
    #[test]
    fn given_an_open_interface_when_running_then_the_run_goes_through_it_and_without_it_the_ui_tools_say_so() {
        let (server, dir) = server("interface");
        let closed = call(&server, "sims_ui_status", json!({}));
        assert_eq!(closed["structuredContent"]["connected"], false);
        let refused = call(&server, "sims_ui_show", json!({ "screen": "run" }));
        assert_eq!(refused["isError"], true);

        let inbox = control::serve(&server.paths).unwrap();
        let interface = std::thread::spawn(move || {
            let mut seen = Vec::new();
            while seen.len() < 2 {
                if let Some(pending) = inbox.try_next() {
                    seen.push(pending.request.clone());
                    pending.answer(Ok(json!({ "screen": "running" })));
                }
                std::thread::yield_now();
            }
            seen
        });
        let open = call(&server, "sims_ui_status", json!({}));
        assert_eq!(open["structuredContent"]["connected"], true);
        let started = call(
            &server,
            "sims_run",
            json!({ "version": "sensor", "config": { "instances": 1000, "options": { "seed": 7 } }, "build": true }),
        );
        assert_eq!(started["structuredContent"]["through_interface"], true, "{started}");
        let seen = interface.join().unwrap();
        assert_eq!(seen[1]["action"], "run");
        assert_eq!(seen[1]["config"]["instances"], 1000);
        assert_eq!(seen[1]["build"], true);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn given_the_handshake_when_initializing_and_listing_tools_then_every_tool_has_a_schema() {
        let (server, dir) = server("handshake");
        let init = server
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }))
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert!(
            server
                .handle(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
                .is_none()
        );
        let listed = server
            .handle(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
            .unwrap();
        let tools = listed["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 15);
        assert!(tools.iter().all(|tool| tool["inputSchema"]["type"] == "object"));
        let unknown = server
            .handle(&json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list" }))
            .unwrap();
        assert_eq!(unknown["error"]["code"], -32601);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn given_a_folder_when_calling_list_options_and_plan_then_the_results_are_structured() {
        let (server, dir) = server("tools");
        let listed = call(&server, "sims_list", json!({}));
        assert_eq!(
            listed["structuredContent"]["packages"][0]["versions"][0]["id"],
            "sensor@v1.0.0"
        );
        let options = call(&server, "sims_options", json!({ "version": "sensor" }));
        assert_eq!(options["structuredContent"]["package"][0]["name"], "SENSOR_PROFILE");
        let planned = call(
            &server,
            "sims_plan",
            json!({ "version": "sensor", "config": { "instances": 3, "listen": "127.0.0.1:65534",
                "options": { "loose-match": true } } }),
        );
        let plan = &planned["structuredContent"]["plan"][0]["segments"];
        assert_eq!(plan[1]["first"], "127.0.0.2:65534");
        let changes = planned["structuredContent"]["changes"].as_array().unwrap();
        assert!(changes.iter().any(|change| change["key"] == "--loose-match"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn given_a_saved_config_when_planning_from_it_with_an_override_then_both_apply() {
        let (server, dir) = server("saved");
        let saved = call(
            &server,
            "sims_config_save",
            json!({ "name": "night", "version": "sensor", "config": { "instances": 50,
                "env": { "SENSOR_PROFILE": "b" } } }),
        );
        assert_eq!(saved["isError"], false, "{saved}");
        let planned = call(
            &server,
            "sims_plan",
            json!({ "saved": "night", "config": { "instances": 5 } }),
        );
        let invocation = &planned["structuredContent"]["invocation"];
        assert_eq!(invocation["env"]["SENSOR_PROFILE"], "b");
        let args: Vec<&str> = invocation["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(args.windows(2).any(|pair| pair == ["--instances", "5"]), "{args:?}");
        let configs = call(&server, "sims_configs", json!({}));
        assert_eq!(configs["structuredContent"]["configs"][0]["config"]["name"], "night");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn given_a_bad_call_when_calling_then_the_error_is_a_tool_error_not_a_protocol_error() {
        let (server, dir) = server("errors");
        let missing = call(&server, "sims_options", json!({}));
        assert_eq!(missing["isError"], true);
        let unknown = call(&server, "sims_fly", json!({}));
        assert!(unknown["content"][0]["text"].as_str().unwrap().contains("sims_fly"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn given_lines_on_stdin_when_serving_then_each_request_gets_one_line_back() {
        let (server, dir) = server("serve");
        let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\nnot json\n\
                     {\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
        let mut output = Vec::new();
        server.serve(input.as_bytes(), &mut output).unwrap();
        let replies: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["result"], json!({}));
        assert_eq!(replies[1]["error"]["code"], -32700);
        assert!(Path::new(&dir).exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
