//! A janela: barra lateral com os quatro fluxos (compilar, rodar, configurações salvas, em execução) e uma tela de
//! trabalho por vez.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use camazotz_sims::configs::{self, Change};
use camazotz_sims::control::{self, Inbox};
use camazotz_sims::options::{self, OptionKind, OptionSpec};
use camazotz_sims::run::{self, ChannelPlan, RunRecord, RunStatus};
use camazotz_sims::{Catalog, Paths, RunConfig, SavedConfig, Version, build as builds};
use gpui_kit::assets::IconName;
use gpui_kit::component::Icon;
use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::label::Label;
use gpui_kit::component::menu::{ContextMenuExt, PopupMenuItem};
use gpui_kit::component::sidebar::{Sidebar, SidebarGroup, SidebarMenu, SidebarMenuItem};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{ActiveTheme, Disableable, Selectable, Sizable, WindowExt, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use serde_json::{Value, json};

use crate::assets::LOGO;
use crate::background::Background;
use crate::badge::{Status, badge};
use crate::i18n::{self, Lang, tr, trf};
use crate::intro;
use crate::model::{self, BuildQueue, BuildState, RunForm, RunRow, RunsMonitor};
use crate::settings::Settings;
use crate::theme;
use camazotz_sims::ports::{self, Availability};

/// De quanto em quanto tempo a janela atende os pedidos do agente e anda a cena da introdução.
const TICK: Duration = Duration::from_millis(50);

/// A cada quantos `TICK` a janela relê as execuções e a fila (1 s).
const REFRESH_TICKS: u32 = 20;

/// Linhas da saída da execução escolhida.
const OUTPUT_LINES: usize = 300;

/// Duração das transições: troca de tela, aviso e mudança de estado.
const TRANSITION: Duration = Duration::from_millis(280);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Build,
    Run,
    Saved,
    Running,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Simple,
    Advanced,
}

/// Um campo de texto do formulário: o rótulo, o nome da opção na linha de comando, a ajuda do (?) e a dica curta sob o
/// campo.
struct Field<'a> {
    key: &'a str,
    label: &'a str,
    flag: Option<&'a str>,
    help: &'a str,
    hint: &'a str,
    placeholder: &'a str,
    choices: &'a [String],
}

/// Uma execução pedida que espera o build da versão terminar.
#[derive(Debug, Clone)]
struct WaitingRun {
    version: String,
    config: RunConfig,
    name: String,
    description: String,
}

#[derive(Debug, Clone)]
struct Notice {
    error: bool,
    text: String,
}

pub struct Manager {
    paths: Paths,
    settings: Settings,
    background: Entity<Background>,
    catalog: Catalog,
    catalog_error: Option<String>,
    screen: Screen,
    mode: Mode,
    marked: BTreeSet<String>,
    queue: BuildQueue,
    queue_was_busy: bool,
    version: Option<String>,
    /// O simulador escolhido na tela Executar, mesmo sem versão pronta.
    package: Option<String>,
    /// A verificação das portas do plano do formulário, feita fora da thread da janela.
    ports_check: Arc<PortsCheck>,
    options: HashMap<String, Vec<OptionSpec>>,
    inputs: BTreeMap<String, Entity<InputState>>,
    flags: BTreeMap<String, bool>,
    separate_ports: bool,
    loaded_from: Option<String>,
    configs: Vec<SavedConfig>,
    selected_config: Option<String>,
    runs: Vec<RunRow>,
    selected_run: Option<String>,
    output: Vec<String>,
    monitor: RunsMonitor,
    notice: Option<Notice>,
    subscriptions: Vec<Subscription>,
    control: Option<Inbox>,
    waiting: Vec<WaitingRun>,
    /// O passo da introdução aberta.
    intro: Option<usize>,
    /// A caixa "não mostrar novamente" marcada.
    intro_never: bool,
    /// O passo que a introdução mostrava no último quadro e desde quando: a cena anda a partir daí.
    intro_shown: Option<(usize, Instant)>,
}

impl Manager {
    pub fn new(
        paths: Paths,
        settings: Settings,
        background: Entity<Background>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (catalog, catalog_error) = scan(&paths);
        // Sem o socket (outra janela já o tem), a interface segue sem a ligação com o agente.
        let control = control::serve(&paths).ok();
        let mut manager = Self {
            paths,
            settings,
            background,
            catalog,
            catalog_error,
            screen: Screen::Run,
            mode: Mode::Simple,
            marked: BTreeSet::new(),
            queue: BuildQueue::default(),
            queue_was_busy: false,
            version: None,
            options: HashMap::new(),
            inputs: BTreeMap::new(),
            flags: BTreeMap::new(),
            separate_ports: false,
            loaded_from: None,
            configs: Vec::new(),
            selected_config: None,
            runs: Vec::new(),
            selected_run: None,
            output: Vec::new(),
            monitor: RunsMonitor::default(),
            notice: None,
            subscriptions: Vec::new(),
            control,
            waiting: Vec::new(),
            intro: None,
            intro_never: false,
            intro_shown: None,
            package: None,
            ports_check: Arc::default(),
        };
        manager.intro = manager.settings.intro.then_some(0);
        manager.version = manager.runnable().first().map(|version| version.id());
        manager.reload_configs();
        manager.refresh();
        cx.spawn_in(window, async move |this, cx| {
            let mut ticks = 0u32;
            loop {
                cx.background_executor().timer(TICK).await;
                ticks = ticks.wrapping_add(1);
                let alive = this.update_in(cx, |manager, window, cx| {
                    manager.answer_agent(window, cx);
                    if manager.intro.is_some() || manager.ports_check.ready.swap(false, Ordering::Relaxed) {
                        cx.notify();
                    }
                    if ticks.is_multiple_of(REFRESH_TICKS) {
                        manager.refresh();
                        manager.start_waiting(window, cx);
                        cx.notify();
                    }
                });
                if alive.is_err() {
                    break;
                }
            }
        })
        .detach();
        manager
    }

    // ---- dados -------------------------------------------------------------------------------------------------

    fn runnable(&self) -> Vec<&Version> {
        self.catalog
            .packages
            .iter()
            .flat_map(|package| package.versions.iter().rev())
            .filter(|version| version.binary().is_some())
            .collect()
    }

    fn current_version(&self) -> Option<&Version> {
        self.version.as_deref().and_then(|id| self.catalog.find_id(id).ok())
    }

    fn options_of(&mut self, id: &str) -> Vec<OptionSpec> {
        if let Some(found) = self.options.get(id) {
            return found.clone();
        }
        let found = self
            .catalog
            .find_id(id)
            .map(options::for_version)
            .unwrap_or_else(|_| options::common_options());
        self.options.insert(id.to_owned(), found.clone());
        found
    }

    fn refresh(&mut self) {
        match self.monitor.read(&self.paths) {
            Ok(runs) => self.runs = runs,
            Err(err) => self.notice = Some(error(err)),
        }
        if let Some(id) = &self.selected_run {
            self.output = self
                .runs
                .iter()
                .find(|row| row.status.record.id == *id)
                .and_then(|row| run::output_tail(&row.status.record, OUTPUT_LINES).ok())
                .unwrap_or_default();
        }
        let busy = self.queue.busy();
        if self.queue_was_busy && !busy {
            self.rescan();
        }
        self.queue_was_busy = busy;
    }

    fn rescan(&mut self) {
        let (catalog, catalog_error) = scan(&self.paths);
        self.catalog = catalog;
        self.catalog_error = catalog_error;
        self.options.clear();
    }

    fn reload_configs(&mut self) {
        match configs::list(&self.paths) {
            Ok(list) => self.configs = list,
            Err(err) => self.notice = Some(error(err.to_string())),
        }
        if self
            .selected_config
            .as_ref()
            .is_none_or(|name| !self.configs.iter().any(|saved| saved.name == *name))
        {
            self.selected_config = self.configs.first().map(|saved| saved.name.clone());
        }
    }

    // ---- formulário --------------------------------------------------------------------------------------------

    fn input(
        &mut self,
        key: &str,
        placeholder: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<InputState> {
        if let Some(found) = self.inputs.get(key) {
            return found.clone();
        }
        let placeholder = placeholder.to_owned();
        let state = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
        self.subscriptions
            .push(cx.subscribe_in(&state, window, |_, _, _: &InputEvent, _, cx| cx.notify()));
        self.inputs.insert(key.to_owned(), state.clone());
        state
    }

    fn text(&self, key: &str, cx: &App) -> String {
        self.inputs
            .get(key)
            .map(|state| state.read(cx).value().to_string())
            .unwrap_or_default()
    }

    fn set_text(&mut self, key: &str, value: &str, window: &mut Window, cx: &mut Context<Self>) {
        let state = self.input(key, "", window, cx);
        let value = value.to_owned();
        state.update(cx, |state, cx| state.set_value(value, window, cx));
    }

    fn form(&self, cx: &App) -> RunForm {
        let mut form = RunForm {
            instances: self.text("instances", cx),
            listen: self.text("listen", cx),
            separate_ports: self.separate_ports,
            flags: self.flags.clone(),
            ..RunForm::default()
        };
        for key in self.inputs.keys() {
            if let Some(name) = key.strip_prefix("opt:") {
                form.values.insert(name.to_owned(), self.text(key, cx));
            } else if let Some(name) = key.strip_prefix("env:") {
                form.env.insert(name.to_owned(), self.text(key, cx));
            }
        }
        form
    }

    fn reset_form(&mut self) {
        self.inputs.retain(|key, _| key.starts_with("save:"));
        self.flags.clear();
        self.separate_ports = false;
        self.loaded_from = None;
    }

    /// Escolhe o simulador e, nele, a versão mais nova que já tem executável.
    fn choose_package(&mut self, name: &str) {
        self.package = Some(name.to_owned());
        let newest = self
            .catalog
            .packages
            .iter()
            .find(|entry| entry.name == name)
            .and_then(|entry| entry.versions.iter().rev().find(|version| version.binary().is_some()))
            .map(Version::id);
        match newest {
            Some(id) => self.choose_version(id),
            None => self.version = None,
        }
    }

    fn choose_version(&mut self, id: String) {
        if self.version.as_ref() != Some(&id) {
            self.version = Some(id);
            self.reset_form();
        }
    }

    fn load_config(&mut self, saved: &SavedConfig, window: &mut Window, cx: &mut Context<Self>) {
        self.load_run(&saved.version, &saved.run, &saved.name, &saved.description, window, cx);
        self.loaded_from = Some(saved.name.clone());
    }

    /// Põe no formulário uma versão e uma configuração; `name` e `description` vão para os campos de salvar.
    fn load_run(
        &mut self,
        version: &str,
        run: &RunConfig,
        name: &str,
        description: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let id = self
            .catalog
            .find_id(version)
            .map(Version::id)
            .unwrap_or_else(|_| version.to_owned());
        self.version = Some(id.clone());
        self.reset_form();
        let options = self.options_of(&id);
        let form = RunForm::from_config(run, &options);
        self.set_text("instances", &form.instances, window, cx);
        self.set_text("listen", &form.listen, window, cx);
        for (name, value) in &form.values {
            self.set_text(&format!("opt:{name}"), value, window, cx);
        }
        for (name, value) in &form.env {
            self.set_text(&format!("env:{name}"), value, window, cx);
        }
        self.flags = form.flags;
        self.separate_ports = form.separate_ports;
        self.set_text("save:name", name, window, cx);
        self.set_text("save:note", description, window, cx);
        if run.options.keys().any(|name| {
            options
                .iter()
                .find(|option| option.name == *name)
                .is_none_or(|option| !option.simple)
        }) {
            self.mode = Mode::Advanced;
        }
    }

    /// A versão, as opções e a configuração do formulário.
    fn prepared(&mut self, cx: &App) -> Result<(Version, Vec<OptionSpec>, RunConfig), String> {
        let id = self.version.clone().ok_or_else(|| tr("run.no_version").to_owned())?;
        let version = self.catalog.find_id(&id).map_err(|err| err.to_string())?.clone();
        let options = self.options_of(&id);
        let config = self.form(cx).to_config(&options)?;
        Ok((version, options, config))
    }

    fn start(&mut self, cx: &mut Context<Self>) -> Result<RunRecord, String> {
        let outcome = self.prepared(cx).and_then(|(version, options, config)| {
            run::start(&self.paths, &version, &config, &options, self.loaded_from.as_deref())
                .map_err(|err| err.to_string())
        });
        match &outcome {
            Ok(record) => {
                self.notice = Some(Notice {
                    error: false,
                    text: trf(
                        "running.started",
                        &[
                            ("id", &record.id),
                            ("count", &model::count(record.config.instances.into())),
                        ],
                    ),
                });
                self.selected_run = Some(record.id.clone());
                self.screen = Screen::Running;
                self.refresh();
            }
            Err(err) => self.notice = Some(error(err.clone())),
        }
        cx.notify();
        outcome
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let name = self.text("save:name", cx);
        let note = self.text("save:note", cx);
        let outcome = self.prepared(cx).and_then(|(version, options, config)| {
            run::arguments(&version, &config, &options, &[]).map_err(|err| err.to_string())?;
            configs::save(&self.paths, &name, &note, &version.id(), &config).map_err(|err| err.to_string())
        });
        match outcome {
            Ok(saved) => {
                self.notice = Some(Notice {
                    error: false,
                    text: trf("saved.saved", &[("name", &saved.name)]),
                });
                self.loaded_from = Some(saved.name.clone());
                self.selected_config = Some(saved.name);
                self.reload_configs();
            }
            Err(err) => self.notice = Some(error(err)),
        }
        cx.notify();
    }

    fn copy_command(&mut self, cx: &mut Context<Self>) {
        let outcome = self.prepared(cx).and_then(|(version, options, config)| {
            run::invocation(&version, &config, &options, &[]).map_err(|err| err.to_string())
        });
        match outcome {
            Ok(invocation) => {
                cx.write_to_clipboard(ClipboardItem::new_string(model::shell_line(&invocation)));
                self.notice = Some(Notice {
                    error: false,
                    text: tr("common.copied").to_owned(),
                });
            }
            Err(err) => self.notice = Some(error(err)),
        }
        cx.notify();
    }

    fn stop(&mut self, ids: Vec<String>, cx: &mut Context<Self>) {
        let paths = self.paths.clone();
        // Parar espera até 5 s pelo processo: fora da thread da janela.
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    ids.iter()
                        .map(|id| run::stop(&paths, id).map_err(|err| err.to_string()))
                        .collect::<Result<Vec<_>, _>>()
                        .map(|stopped| stopped.len())
                })
                .await;
            this.update(cx, |manager, cx| {
                manager.notice = Some(match result {
                    Ok(count) => Notice {
                        error: false,
                        text: trf("running.stopped", &[("count", &count.to_string())]),
                    },
                    Err(err) => error(err),
                });
                manager.refresh();
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    // ---- agente ------------------------------------------------------------------------------------------------

    /// Atende os pedidos que chegaram pelo socket (do servidor MCP, a mando de um agente).
    fn answer_agent(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut pending = Vec::new();
        if let Some(inbox) = &self.control {
            while let Some(request) = inbox.try_next() {
                pending.push(request);
            }
        }
        if pending.is_empty() {
            return;
        }
        for request in pending {
            let result = self.agent_request(&request.request, window, cx);
            request.answer(result);
        }
        cx.notify();
    }

    fn agent_request(&mut self, request: &Value, window: &mut Window, cx: &mut Context<Self>) -> Result<Value, String> {
        let text = |key: &str| request.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
        // O agente agindo, a introdução sai da frente (sem contar como "não mostrar novamente").
        if !matches!(text("action").as_str(), "status" | "rescan") {
            self.intro = None;
        }
        // O agente pode ter parado ou iniciado algo por fora: a resposta parte do estado atual.
        self.refresh();
        match text("action").as_str() {
            "status" => {}
            "rescan" => self.rescan(),
            "show" => {
                self.screen = match text("screen").as_str() {
                    "build" => Screen::Build,
                    "run" => Screen::Run,
                    "saved" => Screen::Saved,
                    "running" => Screen::Running,
                    "settings" => Screen::Settings,
                    other => {
                        return Err(format!(
                            "unknown screen `{other}` (build, run, saved, running, settings)"
                        ));
                    }
                };
            }
            "build" => {
                let ids = request
                    .get("versions")
                    .and_then(Value::as_array)
                    .map(|list| {
                        list.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                for id in &ids {
                    self.catalog.find_id(id).map_err(|err| err.to_string())?;
                }
                self.queue.enqueue(&self.paths.root, ids);
                self.queue_was_busy = true;
                self.screen = Screen::Build;
            }
            "form" | "run" => {
                let config: RunConfig = serde_json::from_value(request.get("config").cloned().unwrap_or(json!({})))
                    .map_err(|err| format!("invalid config: {err}"))?;
                let version = self
                    .catalog
                    .find_id(&text("version"))
                    .map_err(|err| err.to_string())?
                    .clone();
                let (name, description) = (text("name"), text("description"));
                self.load_run(&version.id(), &config, &name, &description, window, cx);
                self.screen = Screen::Run;
                if text("action") == "run" {
                    if request.get("save").and_then(Value::as_bool) == Some(true) {
                        self.save(cx);
                    }
                    let build_first = request.get("build").and_then(Value::as_bool) == Some(true);
                    let missing = version.binary().is_none();
                    if (build_first || missing) && version.crate_dir.is_some() {
                        self.queue.enqueue(&self.paths.root, vec![version.id()]);
                        self.queue_was_busy = true;
                        self.waiting.push(WaitingRun {
                            version: version.id(),
                            config,
                            name,
                            description,
                        });
                        self.screen = Screen::Build;
                        self.notice = Some(Notice {
                            error: false,
                            text: trf("run.waiting", &[("version", &version.id())]),
                        });
                        return Ok(json!({ "waiting_for_build": version.id(), "interface": self.agent_state(cx) }));
                    }
                    let record = self.start(cx)?;
                    return Ok(json!({ "started": record, "interface": self.agent_state(cx) }));
                }
            }
            other => return Err(format!("unknown action `{other}`")),
        }
        cx.notify();
        Ok(self.agent_state(cx))
    }

    /// O que a janela mostra, para o agente: tela, formulário, fila e execuções à espera de build.
    fn agent_state(&mut self, cx: &App) -> Value {
        let screen = match self.screen {
            Screen::Build => "build",
            Screen::Run => "run",
            Screen::Saved => "saved",
            Screen::Running => "running",
            Screen::Settings => "settings",
        };
        let form = self
            .version
            .clone()
            .map(|id| {
                let options = self.options_of(&id);
                match self.form(cx).to_config(&options) {
                    Ok(config) => json!({ "version": id, "config": config }),
                    Err(err) => json!({ "version": id, "error": err }),
                }
            })
            .unwrap_or(Value::Null);
        let queue: Vec<Value> = self
            .queue
            .jobs()
            .iter()
            .map(|job| {
                let failure = match &job.state {
                    BuildState::Failed(reason) => Some(reason.clone()),
                    _ => None,
                };
                json!({ "version": job.version, "state": job.state.label(), "error": failure })
            })
            .collect();
        let waiting: Vec<&str> = self.waiting.iter().map(|run| run.version.as_str()).collect();
        let runs: Vec<Value> = self
            .runs
            .iter()
            .map(|row| json!({ "id": row.status.record.id, "alive": row.status.alive, "version": row.status.record.version }))
            .collect();
        json!({
            "screen": screen,
            "mode": if self.mode == Mode::Advanced { "advanced" } else { "simple" },
            "language": i18n::current().code(),
            "form": form,
            "build_queue": queue,
            "waiting_for_build": waiting,
            "runs": runs,
        })
    }

    /// Começa as execuções cujo build terminou; as de build que falhou saem com um aviso.
    fn start_waiting(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.waiting.is_empty() {
            return;
        }
        let jobs = self.queue.jobs();
        let waiting = std::mem::take(&mut self.waiting);
        for run in waiting {
            match jobs.iter().find(|job| job.version == run.version).map(|job| &job.state) {
                Some(BuildState::Done) => {
                    self.rescan();
                    self.load_run(&run.version, &run.config, &run.name, &run.description, window, cx);
                    let _ = self.start(cx);
                }
                Some(BuildState::Failed(reason)) => self.notice = Some(error(reason.clone())),
                _ => self.waiting.push(run),
            }
        }
    }

    // ---- builds ------------------------------------------------------------------------------------------------

    /// Pergunta antes de apagar o build de uma versão, dizendo o que sai e o que fica.
    fn confirm_delete_build(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let Ok(version) = self.catalog.find_id(&id) else {
            return;
        };
        let size = builds::footprint(version)
            .map(model::bytes)
            .unwrap_or_else(|| "0 B".to_owned());
        let path = version
            .crate_dir
            .as_ref()
            .map(|dir| dir.join("target").display().to_string())
            .unwrap_or_default();
        let title = trf("delete.title", &[("version", &id)]);
        let body = trf("delete.body", &[("path", &path), ("size", &size)]);
        let manager = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let manager = manager.clone();
            let id = id.clone();
            alert
                .title(title.clone())
                .description(body.clone())
                .show_cancel(true)
                .ok_text(tr("delete.confirm").to_owned())
                .ok_variant(ButtonVariant::Danger)
                .cancel_text(tr("delete.cancel").to_owned())
                .on_ok(move |_, _, cx| {
                    manager.update(cx, |manager, cx| manager.delete_build(&id, cx)).ok();
                    true
                })
        });
    }

    fn delete_build(&mut self, id: &str, cx: &mut Context<Self>) {
        let outcome = self
            .catalog
            .find_id(id)
            .map_err(|err| err.to_string())
            .and_then(|version| builds::remove(&self.paths, version).map_err(|err| err.to_string()));
        self.notice = Some(match outcome {
            Ok(freed) => Notice {
                error: false,
                text: trf("delete.done", &[("version", id), ("size", &model::bytes(freed))]),
            },
            Err(err) => error(err),
        });
        self.marked.remove(id);
        self.rescan();
        cx.notify();
    }

    /// Pergunta antes de uma ação que não se desfaz; `act` roda no OK.
    fn confirm(
        &mut self,
        title: String,
        body: String,
        ok: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
        act: impl Fn(&mut Self, &mut Context<Self>) + 'static,
    ) {
        let manager = cx.entity().downgrade();
        let ok = ok.to_owned();
        let act = std::rc::Rc::new(act);
        window.open_alert_dialog(cx, move |alert, _, _| {
            let manager = manager.clone();
            let act = act.clone();
            alert
                .title(title.clone())
                .description(body.clone())
                .show_cancel(true)
                .ok_text(ok.clone())
                .ok_variant(ButtonVariant::Danger)
                .cancel_text(tr("common.cancel").to_owned())
                .on_ok(move |_, _, cx| {
                    let act = act.clone();
                    manager.update(cx, move |manager, cx| act(manager, cx)).ok();
                    true
                })
        });
    }

    // ---- introdução --------------------------------------------------------------------------------------------

    /// Fecha a introdução; com a caixa marcada, ela não volta a abrir sozinha.
    fn close_intro(&mut self, finished: bool, cx: &mut Context<Self>) {
        self.intro = None;
        if self.intro_never && self.settings.intro {
            self.settings.intro = false;
            self.settings.save(&self.paths);
        }
        if finished {
            self.screen = Screen::Build;
        }
        cx.notify();
    }

    fn intro_overlay(&mut self, step: usize, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let since = match self.intro_shown {
            Some((shown, since)) if shown == step => since,
            _ => {
                let now = Instant::now();
                self.intro_shown = Some((step, now));
                now
            }
        };
        let elapsed = since.elapsed().as_secs_f32();
        let theme = cx.theme().clone();
        let total = intro::STEPS;
        let last = step + 1 == total;
        let (title_key, body_key) = intro::TEXT[step];
        let dots = h_flex().gap_1p5().children((0..total).map(|index| {
            div()
                .h(px(6.0))
                .w(px(if index == step { 22.0 } else { 6.0 }))
                .rounded_full()
                .bg(if index == step { theme.primary } else { theme.border })
        }));
        let buttons = h_flex()
            .gap_2()
            .child(
                Button::new("intro-back")
                    .outline()
                    .icon(IconName::ArrowLeft)
                    .label(tr("intro.back"))
                    .disabled(step == 0)
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.intro = Some(step.saturating_sub(1));
                        cx.notify();
                    })),
            )
            .child(
                Button::new("intro-next")
                    .primary()
                    .icon(if last { IconName::Hammer } else { IconName::ArrowRight })
                    .label(tr(if last { "intro.done" } else { "intro.next" }))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if last {
                            this.close_intro(true, cx);
                        } else {
                            this.intro = Some(step + 1);
                            cx.notify();
                        }
                    })),
            );
        let text = v_flex()
            .gap_5()
            .child(
                h_flex()
                    .gap_2()
                    .child(svg().path(LOGO).size(px(30.0)).text_color(theme.primary))
                    .child(div().font_weight(FontWeight::SEMIBOLD).child("Camazotz"))
                    .child(div().flex_1())
                    .child(
                        Button::new("intro-skip")
                            .ghost()
                            .small()
                            .icon(IconName::X)
                            .label(tr("intro.skip"))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.close_intro(false, cx))),
                    ),
            )
            .child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.primary)
                            .child(trf(
                                "intro.step",
                                &[("step", &(step + 1).to_string()), ("total", &total.to_string())],
                            )),
                    )
                    .child(
                        div()
                            .text_3xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .line_height(rems(2.4))
                            .child(tr(title_key)),
                    )
                    .child(
                        div()
                            .text_base()
                            .line_height(rems(1.6))
                            .text_color(theme.muted_foreground)
                            .child(tr(body_key)),
                    ),
            )
            .child(dots)
            .child(buttons)
            .child(
                Checkbox::new("intro-never")
                    .checked(self.intro_never)
                    .label(tr("intro.never"))
                    .on_click(cx.listener(|this, checked: &bool, _, cx| {
                        this.intro_never = *checked;
                        cx.notify();
                    })),
            )
            .relative()
            .with_animation(
                SharedString::from(format!("intro-text-{step}")),
                Animation::new(TRANSITION).with_easing(ease_out_quint()),
                |text, delta| text.opacity(delta).left(px(-12.0 * (1.0 - delta))),
            );
        let stage = div()
            .size_full()
            .relative()
            .child(intro::stage(step, elapsed, &theme))
            .with_animation(
                SharedString::from(format!("intro-stage-{step}")),
                Animation::new(TRANSITION).with_easing(ease_out_quint()),
                |stage, delta| stage.opacity(delta).top(px(12.0 * (1.0 - delta))),
            );
        let size = window.viewport_size();
        let wide = f32::from(size.width) >= 1000.0;
        let layout = if wide {
            h_flex()
                .size_full()
                .gap_10()
                .px_12()
                .py_10()
                .child(div().w(px(400.0)).flex_none().child(text))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h(px(f32::from(size.height).min(640.0) - 80.0))
                        .child(stage),
                )
                .into_any_element()
        } else {
            v_flex()
                .size_full()
                .gap_6()
                .p_6()
                .child(div().w_full().h(px(320.0)).flex_none().child(stage))
                .child(text)
                .into_any_element()
        };
        div()
            .id("intro-overlay")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(theme.background.opacity(0.94))
            .occlude()
            .child(layout)
            .into_any_element()
    }

    // ---- ajustes ------------------------------------------------------------------------------------------------

    fn toggle_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dark = !theme::is_dark(cx);
        theme::set(dark, cx);
        self.settings.dark = Some(dark);
        self.settings.save(&self.paths);
        window.refresh();
        cx.notify();
    }

    fn set_language(&mut self, lang: Lang, window: &mut Window, cx: &mut Context<Self>) {
        i18n::set(lang);
        self.settings.lang = Some(lang);
        self.settings.save(&self.paths);
        self.relabel_inputs(window, cx);
        window.refresh();
        cx.notify();
    }

    fn set_motion(&mut self, motion: bool, cx: &mut Context<Self>) {
        self.settings.motion = motion;
        self.settings.save(&self.paths);
        self.background
            .update(cx, |background, _| background.set_motion(motion));
        cx.notify();
    }

    fn settings_screen(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let lang = i18n::current();
        let dark = theme::is_dark(cx);
        let choice = |id: &'static str, label: &'static str, icon: IconName, selected: bool| {
            Button::new(id)
                .small()
                .outline()
                .icon(icon)
                .label(label)
                .selected(selected)
        };
        let row = |title: &str, note: &str, control: AnyElement| {
            h_flex()
                .gap_6()
                .py_3()
                .border_b_1()
                .border_color(theme.border)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_0p5()
                        .child(div().text_sm().font_weight(FontWeight::MEDIUM).child(title.to_owned()))
                        .child(
                            div()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child(note.to_owned()),
                        ),
                )
                .child(div().flex_none().child(control))
        };
        let language = h_flex()
            .gap_1()
            .child(
                choice("lang-en", "English", IconName::Languages, lang == Lang::En)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.set_language(Lang::En, window, cx))),
            )
            .child(
                choice("lang-pt", "Português", IconName::Languages, lang == Lang::Pt)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.set_language(Lang::Pt, window, cx))),
            )
            .into_any_element();
        let appearance = h_flex()
            .gap_1()
            .child(
                choice("theme-light", tr("toggle.light"), IconName::Sun, !dark).on_click(cx.listener(
                    move |this, _: &ClickEvent, window, cx| {
                        if dark {
                            this.toggle_theme(window, cx);
                        }
                    },
                )),
            )
            .child(
                choice("theme-dark", tr("toggle.dark"), IconName::Moon, dark).on_click(cx.listener(
                    move |this, _: &ClickEvent, window, cx| {
                        if !dark {
                            this.toggle_theme(window, cx);
                        }
                    },
                )),
            )
            .into_any_element();
        let motion = Switch::new("setting-motion")
            .checked(self.settings.motion)
            .label(tr(if self.settings.motion {
                "switch.on"
            } else {
                "switch.off"
            }))
            .on_click(cx.listener(|this, checked: &bool, _, cx| this.set_motion(*checked, cx)))
            .into_any_element();
        let intro = h_flex()
            .gap_3()
            .child(
                Switch::new("setting-intro")
                    .checked(self.settings.intro)
                    .label(tr(if self.settings.intro { "switch.on" } else { "switch.off" }))
                    .on_click(cx.listener(|this, checked: &bool, _, cx| {
                        this.settings.intro = *checked;
                        this.settings.save(&this.paths);
                        cx.notify();
                    })),
            )
            .child(
                Button::new("show-intro")
                    .small()
                    .outline()
                    .icon(IconName::CircleQuestionMark)
                    .label(tr("settings.intro.show"))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.intro = Some(0);
                        this.intro_never = !this.settings.intro;
                        cx.notify();
                    })),
            )
            .into_any_element();
        let socket = control::socket(&self.paths).display().to_string();
        let command = format!(
            "claude mcp add camazotz-sims -e CAMAZOTZ_SIMS_ROOT={} -- camazotz sims mcp",
            self.paths.root.display()
        );
        let connected = self.control.is_some();
        let agent = v_flex()
            .gap_2()
            .items_end()
            .child(badge(
                if connected {
                    Status::Connected
                } else {
                    Status::Disconnected
                },
                "agent",
            ))
            .child(
                Button::new("copy-mcp")
                    .small()
                    .outline()
                    .icon(IconName::ClipboardCopy)
                    .label(tr("settings.agent.copy"))
                    .tooltip(command.clone())
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(command.clone()));
                        this.notice = Some(Notice {
                            error: false,
                            text: tr("settings.agent.copied").to_owned(),
                        });
                        cx.notify();
                    })),
            )
            .into_any_element();
        let body = v_flex()
            .gap_4()
            .max_w(px(820.0))
            .child(title(tr("settings.title"), tr("settings.subtitle"), &theme))
            .child(
                v_flex()
                    .px_4()
                    .rounded_lg()
                    .bg(theme.group_box)
                    .border_1()
                    .border_color(theme.border)
                    .child(row(tr("settings.language"), tr("settings.language.note"), language))
                    .child(row(tr("settings.theme"), tr("settings.theme.note"), appearance))
                    .child(row(tr("settings.motion"), tr("settings.motion.note"), motion))
                    .child(row(tr("settings.intro"), tr("settings.intro.note"), intro))
                    .child(row(
                        tr("settings.agent"),
                        &trf("settings.agent.note", &[("socket", &socket)]),
                        agent,
                    )),
            );
        scroll("settings-screen", body)
    }

    // ---- telas -------------------------------------------------------------------------------------------------

    fn sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let item = |label: &str, icon: IconName, screen: Screen, suffix: Option<String>, cx: &mut Context<Self>| {
            let mut item = SidebarMenuItem::new(SharedString::from(label.to_owned()))
                .icon(icon)
                .active(self.screen == screen)
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.screen = screen;
                    this.notice = None;
                    cx.notify();
                }));
            if let Some(suffix) = suffix {
                item = item.suffix(move |_, _| Label::new(suffix.clone()).text_xs());
            }
            item
        };
        let live: Vec<&RunRow> = self.runs.iter().filter(|row| row.status.alive).collect();
        // Somar 0.0 tira o sinal de -0.0, que a soma vazia devolve.
        let cpu: f64 = live.iter().filter_map(|row| row.cpu_percent).sum::<f64>() + 0.0;
        let rss: u64 = live
            .iter()
            .filter_map(|row| row.usage.map(|usage| usage.rss_bytes))
            .sum();
        let instances: u64 = live
            .iter()
            .map(|row| u64::from(row.status.record.config.instances))
            .sum();
        let marked = (!self.marked.is_empty()).then(|| self.marked.len().to_string());
        let saved = (!self.configs.is_empty()).then(|| self.configs.len().to_string());
        let running = (!live.is_empty()).then(|| live.len().to_string());
        let dark = theme::is_dark(cx);
        let theme_toggle = Button::new("toggle-theme")
            .ghost()
            .xsmall()
            .icon(if dark { IconName::Sun } else { IconName::Moon })
            .label(tr(if dark { "toggle.light" } else { "toggle.dark" }))
            .tooltip(tr("toggle.theme.tip"))
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.toggle_theme(window, cx)));
        let theme = cx.theme();
        let footer = v_flex()
            .gap_1()
            .p_3()
            .rounded_md()
            .bg(theme.group_box)
            .text_xs()
            .child(
                h_flex()
                    .child(
                        div()
                            .flex_1()
                            .text_color(theme.muted_foreground)
                            .child(tr("machine.title")),
                    )
                    .child(theme_toggle),
            )
            .child(trf(
                "machine.instances",
                &[
                    ("instances", &model::count(instances)),
                    ("runs", &live.len().to_string()),
                ],
            ))
            .child(trf("machine.cpu", &[("cpu", &format!("{cpu:.1}"))]))
            .child(trf("machine.ram", &[("ram", &model::bytes(rss))]));
        let root = self.paths.root.display().to_string();
        let header = v_flex()
            .gap_0p5()
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        svg()
                            .path(LOGO)
                            .size(px(30.0))
                            .flex_shrink_0()
                            .text_color(theme.primary),
                    )
                    .child(
                        v_flex()
                            .child(div().font_weight(FontWeight::SEMIBOLD).child("Camazotz"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(tr("app.subtitle").to_owned()),
                            ),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .truncate()
                    .child(root),
            );
        Sidebar::new("navigation")
            .header(header)
            .footer(footer)
            .child(
                SidebarGroup::new(tr("nav.group")).child(
                    SidebarMenu::new()
                        .child(item(tr("nav.build"), IconName::Hammer, Screen::Build, marked, cx))
                        .child(item(tr("nav.run"), IconName::Rocket, Screen::Run, None, cx))
                        .child(item(tr("nav.saved"), IconName::Bookmark, Screen::Saved, saved, cx))
                        .child(item(
                            tr("nav.running"),
                            IconName::Activity,
                            Screen::Running,
                            running,
                            cx,
                        )),
                ),
            )
            .child(SidebarGroup::new("Camazotz").child(SidebarMenu::new().child(item(
                tr("nav.settings"),
                IconName::Settings2,
                Screen::Settings,
                None,
                cx,
            ))))
    }

    fn notice(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let notice = self.notice.clone()?;
        let theme = cx.theme();
        let color = if notice.error { theme.danger } else { theme.success };
        Some(
            h_flex()
                .gap_2()
                .relative()
                .px_3()
                .py_2()
                .rounded_md()
                .border_1()
                .border_color(color)
                .child(div().flex_1().text_sm().child(notice.text.clone()))
                .child(
                    Button::new("dismiss")
                        .ghost()
                        .small()
                        .icon(IconName::X)
                        .label(tr("notice.dismiss"))
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.notice = None;
                            cx.notify();
                        })),
                )
                .with_animation(
                    SharedString::from(format!("notice-{}", notice.text)),
                    Animation::new(TRANSITION).with_easing(ease_out_quint()),
                    |notice, delta| notice.opacity(delta).top(px(-6.0 * (1.0 - delta))),
                )
                .into_any_element(),
        )
    }

    fn build_screen(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let jobs = self.queue.jobs();
        let mut table = v_flex().gap_0().border_1().border_color(theme.border).rounded_md();
        table = table.child(
            h_flex()
                .px_3()
                .py_2()
                .text_xs()
                .text_color(theme.muted_foreground)
                .border_b_1()
                .border_color(theme.border)
                .child(div().w(px(220.0)).child(tr("build.package").to_owned()))
                .child(div().flex_1().child(tr("build.versions").to_owned()))
                .child(div().w(px(120.0)).child(tr("build.newest").to_owned())),
        );
        for package in &self.catalog.packages {
            let mut chips = h_flex().flex_wrap().gap_1();
            let newest = package.versions.last().map(Version::id);
            for version in &package.versions {
                let id = version.id();
                let latest = newest.as_ref() == Some(&id);
                let job = jobs.iter().find(|job| job.version == id).map(|job| job.state.clone());
                let mark = match (&job, version.built().is_some(), version.prebuilt.is_some()) {
                    (Some(BuildState::Building), ..) => " …",
                    (Some(BuildState::Queued), ..) => " ·",
                    (Some(BuildState::Failed(_)), ..) => " ✕",
                    (_, true, _) => " ✓",
                    (_, false, true) => " ◦",
                    _ => "",
                };
                let marked = self.marked.contains(&id);
                let buildable = version.crate_dir.is_some();
                let has_build = version
                    .crate_dir
                    .as_ref()
                    .is_some_and(|dir| dir.join("target").exists());
                let runnable = version.binary().is_some();
                let key = id.clone();
                let manager = cx.entity().downgrade();
                let menu_id = id.clone();
                let folder = version.dir.display().to_string();
                let chip = Button::new(SharedString::from(format!("mark-{id}")))
                    .small()
                    .icon(if marked {
                        IconName::SquareCheck
                    } else {
                        IconName::Square
                    })
                    .label(format!("{}{mark}", version.name))
                    .selected(marked)
                    .disabled(!buildable)
                    .tooltip(tr(if buildable { "build.legend" } else { "build.no_source" }))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        if !this.marked.remove(&key) {
                            this.marked.insert(key.clone());
                        }
                        cx.notify();
                    }));
                chips = chips.child(
                    h_flex()
                        .gap_1()
                        .id(SharedString::from(format!("chip-{id}")))
                        .child(chip)
                        .when(latest, |chip| chip.child(latest_mark(&id, &theme)))
                        .context_menu(move |menu, _, _| {
                            let act = |action: fn(&mut Manager, &str, &mut Window, &mut Context<Manager>)| {
                                let manager = manager.clone();
                                let id = menu_id.clone();
                                move |_: &ClickEvent, window: &mut Window, cx: &mut App| {
                                    manager.update(cx, |this, cx| action(this, &id, window, cx)).ok();
                                }
                            };
                            let path = folder.clone();
                            let copier = manager.clone();
                            menu.item(
                                PopupMenuItem::new(tr(if marked { "menu.unmark" } else { "menu.mark" }).to_owned())
                                    .icon(if marked {
                                        IconName::Square
                                    } else {
                                        IconName::SquareCheck
                                    })
                                    .disabled(!buildable)
                                    .on_click(act(|this, id, _, cx| {
                                        if !this.marked.remove(id) {
                                            this.marked.insert(id.to_owned());
                                        }
                                        cx.notify();
                                    })),
                            )
                            .item(
                                PopupMenuItem::new(tr("menu.build_now").to_owned())
                                    .icon(IconName::Hammer)
                                    .disabled(!buildable)
                                    .on_click(act(|this, id, _, cx| {
                                        this.queue.enqueue(&this.paths.root, vec![id.to_owned()]);
                                        this.queue_was_busy = true;
                                        cx.notify();
                                    })),
                            )
                            .item(
                                PopupMenuItem::new(tr("menu.run").to_owned())
                                    .icon(IconName::Rocket)
                                    .disabled(!runnable)
                                    .on_click(act(|this, id, _, cx| {
                                        this.choose_version(id.to_owned());
                                        this.screen = Screen::Run;
                                        cx.notify();
                                    })),
                            )
                            .item(
                                PopupMenuItem::new(tr("menu.copy_path").to_owned())
                                    .icon(IconName::ClipboardCopy)
                                    .on_click(move |_, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(path.clone()));
                                        copier
                                            .update(cx, |this, cx| {
                                                this.notice = Some(Notice {
                                                    error: false,
                                                    text: tr("copied.path").to_owned(),
                                                });
                                                cx.notify();
                                            })
                                            .ok();
                                    }),
                            )
                            .separator()
                            .item(
                                PopupMenuItem::new(tr("menu.delete_build").to_owned())
                                    .icon(IconName::Trash)
                                    .danger()
                                    .disabled(!has_build)
                                    .on_click(act(|this, id, window, cx| {
                                        this.confirm_delete_build(id.to_owned(), window, cx);
                                    })),
                            )
                        }),
                );
            }
            let newest = package
                .versions
                .iter()
                .rev()
                .find(|version| version.built().is_some())
                .map(|version| version.name.clone())
                .unwrap_or_else(|| "—".to_owned());
            table = table.child(
                h_flex()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .w(px(220.0))
                            .font_weight(FontWeight::MEDIUM)
                            .child(package.name.clone()),
                    )
                    .child(div().flex_1().child(chips))
                    .child(div().w(px(120.0)).text_sm().child(newest)),
            );
        }
        let count = self.marked.len();
        let toolbar = h_flex()
            .gap_2()
            .child(
                Button::new("rescan")
                    .ghost()
                    .icon(IconName::RefreshCw)
                    .label(tr("build.rescan"))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.rescan();
                        cx.notify();
                    })),
            )
            .child(
                Button::new("clear-marks")
                    .ghost()
                    .icon(IconName::Eraser)
                    .label(tr("build.clear"))
                    .disabled(count == 0)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.marked.clear();
                        cx.notify();
                    })),
            )
            .child(div().flex_1())
            .child(
                Button::new("build")
                    .primary()
                    .icon(IconName::Hammer)
                    .label(trf("build.start", &[("count", &count.to_string())]))
                    .disabled(count == 0)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        let marked: Vec<String> = std::mem::take(&mut this.marked).into_iter().collect();
                        this.queue.enqueue(&this.paths.root, marked);
                        this.queue_was_busy = true;
                        cx.notify();
                    })),
            );
        let mut queue = v_flex().gap_2();
        if !jobs.is_empty() {
            queue = queue.child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(tr("build.queue").to_owned()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(tr("build.queue.note").to_owned()),
                    )
                    .child(div().flex_1())
                    .child(
                        Button::new("clear-finished")
                            .ghost()
                            .small()
                            .icon(IconName::ListX)
                            .label(tr("build.clear_finished"))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.queue.clear_finished();
                                cx.notify();
                            })),
                    ),
            );
            for job in &jobs {
                let tag = badge(
                    match &job.state {
                        BuildState::Queued => Status::Queued,
                        BuildState::Building => Status::Building,
                        BuildState::Done => Status::Done,
                        BuildState::Failed(_) => Status::Failed,
                    },
                    &job.version,
                );
                let detail = match &job.state {
                    BuildState::Failed(reason) => reason.clone(),
                    _ => job.lines.last().cloned().unwrap_or_default(),
                };
                queue = queue.child(
                    h_flex()
                        .gap_3()
                        .text_sm()
                        .child(
                            div()
                                .w(px(260.0))
                                .font_family(theme.mono_font_family.clone())
                                .child(job.version.clone()),
                        )
                        .child(appear(format!("job-{}-{}", job.version, job.state.label()), tag))
                        .child(
                            div()
                                .flex_1()
                                .truncate()
                                .text_color(theme.muted_foreground)
                                .child(detail),
                        ),
                );
            }
            if let Some(job) = jobs
                .iter()
                .find(|job| matches!(job.state, BuildState::Building | BuildState::Failed(_)))
            {
                queue = queue.child(log_box("build-log", &job.lines, 220.0, &theme));
            }
        }
        let mut body = v_flex()
            .gap_4()
            .child(title(tr("build.title"), tr("build.subtitle"), &theme))
            .child(toolbar)
            .child(table)
            .child(queue);
        if let Some(err) = &self.catalog_error {
            body = body.child(div().text_color(theme.danger).child(err.clone()));
        }
        if self.catalog.packages.is_empty() {
            body = body.child(
                div()
                    .text_color(theme.muted_foreground)
                    .child(trf("build.empty", &[("root", &self.paths.root.display().to_string())])),
            );
        }
        scroll("build-screen", body)
    }

    fn field(&mut self, field: Field<'_>, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let Field {
            key,
            label,
            flag,
            help,
            hint,
            placeholder,
            choices,
        } = field;
        let state = self.input(key, placeholder, window, cx);
        let theme = cx.theme().clone();
        let mut column = v_flex()
            .gap_1()
            .child(label_row(key, label, flag, help, &theme))
            .child(Input::new(&state).small());
        if !choices.is_empty() {
            let mut row = h_flex().gap_1().flex_wrap();
            // Vazio vale o padrão, que é o texto de exemplo do campo.
            let typed = state.read(cx).value().to_string();
            let current = if typed.is_empty() {
                placeholder.to_owned()
            } else {
                typed
            };
            for choice in choices {
                let value = choice.clone();
                let target = state.clone();
                row = row.child(
                    Button::new(SharedString::from(format!("{key}={choice}")))
                        .xsmall()
                        .ghost()
                        .selected(current == *choice)
                        .icon(if current == *choice {
                            IconName::CircleCheck
                        } else {
                            IconName::Circle
                        })
                        .label(choice.clone())
                        .on_click(cx.listener(move |_, _: &ClickEvent, window, cx| {
                            let value = value.clone();
                            target.update(cx, |state, cx| state.set_value(value, window, cx));
                        })),
                );
            }
            column = column.child(row);
        }
        if !hint.is_empty() {
            column = column.child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(hint.to_owned()),
            );
        }
        column.into_any_element()
    }

    /// Uma opção do simulador: interruptor para as que só ligam, campo para as que recebem valor.
    fn option_field(&mut self, option: &OptionSpec, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        if option.kind == OptionKind::Flag {
            return self.flag(option, cx);
        }
        let placeholder = option
            .default
            .clone()
            .or_else(|| option.value_name.clone())
            .unwrap_or_default();
        let mut hint = match &option.default {
            Some(default) => trf("run.default", &[("value", default)]),
            None => tr("run.no_default").to_owned(),
        };
        if option.kind == OptionKind::Repeated {
            hint = format!("{hint} · {}", tr("run.several"));
        }
        let help = i18n::option_help(&option.name, &option.help);
        let label = i18n::option_label(&option.name);
        self.field(
            Field {
                key: &format!("opt:{}", option.name),
                label: &label,
                flag: Some(&option.name),
                help: &help,
                hint: &hint,
                placeholder: &placeholder,
                choices: &option.choices,
            },
            window,
            cx,
        )
    }

    fn flag(&mut self, option: &OptionSpec, cx: &mut Context<Self>) -> AnyElement {
        let name = option.name.clone();
        let on = self.flags.get(&name).copied().unwrap_or(false);
        let theme = cx.theme().clone();
        let help = i18n::option_help(&name, &option.help);
        v_flex()
            .gap_1()
            .child(label_row(
                &format!("opt:{name}"),
                &i18n::option_label(&name),
                Some(&name),
                &help,
                &theme,
            ))
            .child(
                Switch::new(SharedString::from(format!("flag-{name}")))
                    .checked(on)
                    .label(tr(if on { "switch.on" } else { "switch.off" }))
                    .on_click(cx.listener(move |this, checked: &bool, _, cx| {
                        this.flags.insert(name.clone(), *checked);
                        cx.notify();
                    })),
            )
            .into_any_element()
    }

    /// Troca o texto de exemplo dos campos de salvar para o idioma atual, mantendo o que já foi digitado.
    fn relabel_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for (key, placeholder) in [("save:name", tr("run.name")), ("save:note", tr("run.note"))] {
            let value = self.text(key, cx);
            self.inputs.remove(key);
            let state = self.input(key, placeholder, window, cx);
            state.update(cx, |state, cx| state.set_value(value, window, cx));
        }
    }

    fn run_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        // Primeiro o simulador, depois só as versões dele, da mais nova para a mais antiga.
        let package = self
            .current_version()
            .map(|version| version.package.clone())
            .or_else(|| self.package.clone());
        let mut packages = h_flex().flex_wrap().gap_1();
        for entry in &self.catalog.packages {
            let name = entry.name.clone();
            let ready = entry
                .versions
                .iter()
                .filter(|version| version.binary().is_some())
                .count();
            packages = packages.child(
                Button::new(SharedString::from(format!("package-{name}")))
                    .small()
                    .outline()
                    .icon(IconName::Boxes)
                    .label(name.clone())
                    .selected(package.as_deref() == Some(name.as_str()))
                    .tooltip(trf(
                        "run.package.tip",
                        &[
                            ("ready", &ready.to_string()),
                            ("total", &entry.versions.len().to_string()),
                        ],
                    ))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.choose_package(&name);
                        cx.notify();
                    })),
            );
        }
        let mut versions = h_flex().flex_wrap().gap_1();
        let chosen = self
            .catalog
            .packages
            .iter()
            .find(|entry| package.as_deref() == Some(entry.name.as_str()));
        if let Some(entry) = chosen {
            for (index, version) in entry.versions.iter().rev().enumerate() {
                let id = version.id();
                let key = id.clone();
                let runnable = version.binary().is_some();
                let tip = match (index == 0, runnable) {
                    (true, true) => tr("version.latest.tip"),
                    (true, false) => tr("version.latest.unbuilt"),
                    (false, true) => tr("version.ready"),
                    (false, false) => tr("version.unbuilt"),
                };
                versions = versions.child(
                    Button::new(SharedString::from(format!("pick-{id}")))
                        .small()
                        .icon(if index == 0 { IconName::Sparkles } else { IconName::Tag })
                        .label(version.name.clone())
                        .selected(self.version.as_ref() == Some(&id))
                        .disabled(!runnable)
                        .tooltip(tip)
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.choose_version(key.clone());
                            cx.notify();
                        })),
                );
            }
        }
        let label = |text: &str| {
            div()
                .w(px(84.0))
                .flex_none()
                .pt_1()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.muted_foreground)
                .child(text.to_owned())
        };
        let picker = v_flex()
            .gap_2()
            .child(
                h_flex()
                    .items_start()
                    .gap_3()
                    .child(label(tr("run.simulator")))
                    .child(packages),
            )
            .when(chosen.is_some(), |picker| {
                picker.child(
                    h_flex()
                        .items_start()
                        .gap_3()
                        .child(label(tr("run.version")))
                        .child(versions),
                )
            });
        let mode = h_flex()
            .gap_1()
            .child(
                Button::new("mode-simple")
                    .small()
                    .icon(IconName::Gauge)
                    .label(tr("run.simple"))
                    .tooltip(tr("run.simple.tip"))
                    .selected(self.mode == Mode::Simple)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.mode = Mode::Simple;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("mode-advanced")
                    .small()
                    .icon(IconName::SlidersHorizontal)
                    .label(tr("run.advanced"))
                    .tooltip(tr("run.advanced.tip"))
                    .selected(self.mode == Mode::Advanced)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.mode = Mode::Advanced;
                        cx.notify();
                    })),
            );
        let Some(version) = self.current_version().cloned() else {
            let body = v_flex()
                .gap_4()
                .child(title(tr("run.title"), tr("run.pick"), &theme))
                .child(picker);
            return scroll("run-screen", body);
        };
        let id = version.id();
        let options = self.options_of(&id);
        let advanced = self.mode == Mode::Advanced;
        let width = content_width(window);
        let side_preview = width >= 1040.0;
        let form_width = if side_preview {
            width - 48.0 - 360.0 - 24.0
        } else {
            width - 48.0
        };
        let columns = if form_width >= 600.0 { 2 } else { 1 };

        let mut fleet = grid(columns)
            .child(self.field(
                Field {
                    key: "instances",
                    label: tr("field.instances"),
                    flag: Some("instances"),
                    help: tr("field.instances.help"),
                    hint: tr("field.instances.hint"),
                    placeholder: "1",
                    choices: &[],
                },
                window,
                cx,
            ))
            .child(self.field(
                Field {
                    key: "listen",
                    label: tr("field.listen"),
                    flag: Some("listen"),
                    help: tr("field.listen.help"),
                    hint: tr("field.listen.hint"),
                    placeholder: "127.0.0.1:20000",
                    choices: &[],
                },
                window,
                cx,
            ));
        if !version.channels.is_empty() {
            let separate = self.separate_ports;
            let hint = trf("field.separate.hint", &[("channels", &version.channels.join(", "))]);
            fleet = fleet.child(
                v_flex()
                    .gap_1()
                    .child(label_row(
                        "separate",
                        tr("field.separate"),
                        None,
                        tr("field.separate.help"),
                        &theme,
                    ))
                    .child(
                        Switch::new("separate-ports")
                            .checked(separate)
                            .label(tr(if separate { "switch.on" } else { "switch.off" }))
                            .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                this.separate_ports = *checked;
                                cx.notify();
                            })),
                    )
                    .child(div().text_xs().text_color(theme.muted_foreground).child(hint)),
            );
        }
        let mut form = v_flex()
            .gap_4()
            .child(group_panel(tr("group.fleet"), tr("group.fleet.note"), fleet, &theme));

        // As opções do simulador, cada uma no grupo dela e na ordem que o grupo lista.
        let mut groups: Vec<(&str, Vec<OptionSpec>)> =
            i18n::GROUPS.iter().map(|(group, _)| (*group, Vec::new())).collect();
        groups.push(("other", Vec::new()));
        let mut hidden = 0;
        for option in &options {
            if !(advanced || option.simple) {
                hidden += 1;
                continue;
            }
            let group = i18n::group_of(&option.name);
            if let Some((_, members)) = groups.iter_mut().find(|(name, _)| *name == group) {
                members.push(option.clone());
            }
        }
        for (group, mut members) in groups {
            if members.is_empty() {
                continue;
            }
            let order = i18n::GROUPS
                .iter()
                .find(|(name, _)| *name == group)
                .map(|(_, names)| *names)
                .unwrap_or(&[]);
            members.sort_by_key(|option| order.iter().position(|name| *name == option.name).unwrap_or(usize::MAX));
            let mut cells = grid(columns);
            for option in &members {
                cells = cells.child(self.option_field(option, window, cx));
            }
            form = form.child(group_panel(
                tr(&format!("group.{group}")),
                tr(&format!("group.{group}.note")),
                cells,
                &theme,
            ));
        }

        let extras: Vec<_> = version
            .extra
            .iter()
            .filter(|option| {
                let shown = advanced || option.simple;
                if !shown {
                    hidden += 1;
                }
                shown
            })
            .cloned()
            .collect();
        if !extras.is_empty() {
            let mut cells = grid(columns);
            for option in &extras {
                let hint = match &option.default {
                    Some(default) => trf("run.default", &[("value", default)]),
                    None => tr("run.no_default").to_owned(),
                };
                cells = cells.child(self.field(
                    Field {
                        key: &format!("env:{}", option.name),
                        label: &option.name,
                        flag: None,
                        help: &option.help,
                        hint: &hint,
                        placeholder: option.default.as_deref().unwrap_or(""),
                        choices: &option.choices,
                    },
                    window,
                    cx,
                ));
            }
            form = form.child(group_panel(
                tr("group.package"),
                tr("group.package.note"),
                cells,
                &theme,
            ));
        } else if advanced {
            form = form.child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(tr("group.package.none")),
            );
        }
        if hidden > 0 && !advanced {
            form = form.child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(trf("run.more", &[("count", &hidden.to_string())])),
            );
        }

        let preview = self.preview(&version, &options, cx);
        let instances = self
            .form(cx)
            .to_config(&options)
            .map(|config| model::count(config.instances.into()))
            .unwrap_or_else(|_| "?".to_owned());
        let name = self.input("save:name", tr("run.name"), window, cx);
        let note = self.input("save:note", tr("run.note"), window, cx);
        let footer = h_flex()
            .flex_wrap()
            .gap_2()
            .pt_3()
            .border_t_1()
            .border_color(theme.border)
            .child(
                Button::new("copy")
                    .ghost()
                    .icon(IconName::Copy)
                    .label(tr("run.copy"))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.copy_command(cx))),
            )
            .child(div().flex_1())
            .child(div().w(px(200.0)).child(Input::new(&name).small()))
            .child(div().w(px(200.0)).child(Input::new(&note).small()))
            .child(
                Button::new("save")
                    .outline()
                    .icon(IconName::Save)
                    .label(tr("run.save"))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.save(cx))),
            )
            .child(
                Button::new("start")
                    .primary()
                    .icon(IconName::Play)
                    .label(trf("run.start", &[("count", &instances)]))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        let _ = this.start(cx);
                    })),
            );
        let subtitle = match &self.loaded_from {
            Some(name) => trf("run.from", &[("version", &id), ("name", name)]),
            None => id.clone(),
        };
        let head = h_flex()
            .gap_3()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(title(tr("run.title"), &subtitle, &theme)),
            )
            .child(mode);
        let work = if side_preview {
            h_flex()
                .items_start()
                .gap_6()
                .child(div().flex_1().min_w_0().child(form))
                .child(div().w(px(360.0)).flex_none().child(preview))
                .into_any_element()
        } else {
            v_flex().gap_5().child(preview).child(form).into_any_element()
        };
        let body = v_flex().gap_4().child(head).child(picker).child(work);
        v_flex()
            .size_full()
            .child(div().flex_1().min_h_0().child(scroll("run-screen", body)))
            .child(div().px_6().pb_4().child(footer))
            .into_any_element()
    }

    /// As portas do plano diante da máquina; `None` enquanto a verificação roda no fundo.
    fn ports_of(&self, version: &Version, config: &RunConfig) -> Option<Availability> {
        let running: Vec<RunStatus> = self.runs.iter().map(|row| row.status.clone()).collect();
        let alive: Vec<&str> = running
            .iter()
            .filter(|status| status.alive)
            .map(|status| status.record.id.as_str())
            .collect();
        let key = format!(
            "{}|{}|{}",
            version.id(),
            serde_json::to_string(config).unwrap_or_default(),
            alive.join(",")
        );
        let check = self.ports_check.clone();
        let mut state = check.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.0 == key {
            return state.1.clone();
        }
        *state = (key.clone(), None);
        drop(state);
        let (version, config) = (version.clone(), config.clone());
        std::thread::spawn(move || {
            let Ok(found) = ports::availability(&version, &config, &running) else {
                return;
            };
            let mut state = check.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.0 == key {
                state.1 = Some(found);
                check.ready.store(true, Ordering::Relaxed);
            }
        });
        None
    }

    /// O plano de endereços, os conflitos e o que muda do padrão, do jeito que o formulário está.
    fn preview(&self, version: &Version, options: &[OptionSpec], cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let config = match self.form(cx).to_config(options) {
            Ok(config) => config,
            Err(err) => {
                return panel(
                    tr("preview.addresses"),
                    div().text_sm().text_color(theme.danger).child(err),
                    &theme,
                );
            }
        };
        let mut column = v_flex().gap_4();
        match run::plan(version, &config) {
            Ok(plan) => {
                let running: Vec<_> = self.runs.iter().map(|row| row.status.clone()).collect();
                let conflicts = run::conflicts(&plan, &running);
                let mut addresses = v_flex().gap_2().child(plan_lines(&plan, &theme));
                for conflict in conflicts {
                    addresses = addresses.child(div().text_sm().text_color(theme.danger).child(conflict));
                }
                addresses = addresses.child(self.ports_notice(version, &config, cx));
                column = column.child(panel(tr("preview.addresses"), addresses, &theme));
            }
            Err(err) => {
                column = column.child(panel(
                    tr("preview.addresses"),
                    div().text_sm().text_color(theme.danger).child(err.to_string()),
                    &theme,
                ))
            }
        }
        if let Err(err) = run::arguments(version, &config, options, &[]) {
            column = column.child(div().text_sm().text_color(theme.danger).child(err.to_string()));
        }
        let changes = configs::summary(&config, version, options);
        column = column.child(panel(tr("preview.changes"), changes_table(&changes, &theme), &theme));
        column.into_any_element()
    }

    /// O que a verificação de portas achou e, havendo problema, o botão que aplica a faixa livre.
    fn ports_notice(&self, version: &Version, config: &RunConfig, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let Some(found) = self.ports_of(version, config) else {
            return h_flex()
                .gap_1()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(Icon::new(IconName::LoaderCircle).xsmall())
                .child(tr("ports.checking"))
                .into_any_element();
        };
        let line = |icon: IconName, color: Hsla, text: String| {
            h_flex()
                .gap_1p5()
                .items_start()
                .text_sm()
                .text_color(color)
                .child(div().pt_0p5().child(Icon::new(icon).xsmall()))
                .child(div().flex_1().min_w_0().child(text))
        };
        let mut column = v_flex().gap_2();
        if found.in_use_count > 0 {
            let first = found.in_use.first().map(ToString::to_string).unwrap_or_default();
            column = column.child(line(
                IconName::CircleX,
                theme.danger,
                trf(
                    "ports.in_use",
                    &[("count", &model::count(found.in_use_count.into())), ("first", &first)],
                ),
            ));
        }
        if let Some((low, high)) = found.ephemeral {
            column = column.child(line(
                IconName::TriangleAlert,
                theme.warning,
                trf(
                    "ports.ephemeral",
                    &[("low", &low.to_string()), ("high", &high.to_string())],
                ),
            ));
        }
        match found.suggestion {
            Some(listen) => {
                let address = listen.to_string();
                column = column.child(
                    h_flex().child(
                        Button::new("ports-fix")
                            .small()
                            .primary()
                            .icon(IconName::Wand)
                            .label(trf("ports.use", &[("listen", &address)]))
                            .tooltip(tr("ports.use.tip"))
                            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                this.set_text("listen", &address, window, cx);
                                this.notice = Some(Notice {
                                    error: false,
                                    text: trf("ports.applied", &[("listen", &address)]),
                                });
                                cx.notify();
                            })),
                    ),
                );
            }
            None if found.in_use_count > 0 => {
                column = column.child(line(
                    IconName::Info,
                    theme.muted_foreground,
                    tr("ports.no_fix").to_owned(),
                ));
            }
            None => {
                column = column.child(line(IconName::CircleCheck, theme.success, tr("ports.free").to_owned()));
            }
        }
        column.into_any_element()
    }

    fn saved_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let mut list = v_flex().border_1().border_color(theme.border).rounded_md();
        list = list.child(
            h_flex()
                .px_3()
                .py_2()
                .text_xs()
                .text_color(theme.muted_foreground)
                .border_b_1()
                .border_color(theme.border)
                .gap_2()
                .child(div().flex_1().min_w(px(100.0)).child(tr("saved.col.name")))
                .child(div().w(px(180.0)).child(tr("saved.col.simulator")))
                .child(div().w(px(80.0)).text_right().child(tr("running.col.instances")))
                .child(div().w(px(70.0)).text_right().child(tr("saved.col.changes"))),
        );
        let summaries: Vec<(SavedConfig, Vec<Change>)> = self
            .configs
            .clone()
            .into_iter()
            .map(|saved| {
                let changes = self
                    .catalog
                    .find_id(&saved.version)
                    .ok()
                    .cloned()
                    .map(|version| {
                        let options = self.options_of(&version.id());
                        configs::summary(&saved.run, &version, &options)
                    })
                    .unwrap_or_default();
                (saved, changes)
            })
            .collect();
        for (saved, changes) in &summaries {
            let name = saved.name.clone();
            let selected = self.selected_config.as_ref() == Some(&saved.name);
            list = list.child(
                h_flex()
                    .id(SharedString::from(format!("config-{}", saved.name)))
                    .px_3()
                    .py_2()
                    .text_sm()
                    .border_b_1()
                    .border_color(theme.border)
                    .when(selected, |row| row.bg(theme.list_active))
                    .hover(|row| row.bg(theme.list_hover))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.selected_config = Some(name.clone());
                        cx.notify();
                    }))
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(100.0))
                            .truncate()
                            .font_weight(FontWeight::MEDIUM)
                            .child(saved.name.clone()),
                    )
                    .child(
                        div()
                            .w(px(180.0))
                            .truncate()
                            .font_family(theme.mono_font_family.clone())
                            .child(saved.version.clone()),
                    )
                    .child(
                        div()
                            .w(px(80.0))
                            .text_right()
                            .child(model::count(saved.run.instances.into())),
                    )
                    .child(div().w(px(70.0)).text_right().child(changes.len().to_string())),
            );
        }
        if summaries.is_empty() {
            list = list.child(
                div()
                    .p_3()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(tr("saved.empty")),
            );
        }
        let detail = summaries
            .iter()
            .find(|(saved, _)| self.selected_config.as_ref() == Some(&saved.name))
            .map(|(saved, changes)| {
                let for_edit = saved.clone();
                let for_run = saved.clone();
                let name = saved.name.clone();
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(saved.name.clone()),
                    )
                    .child(div().text_sm().text_color(theme.muted_foreground).child(format!(
                        "{} · {}",
                        saved.version,
                        if saved.description.is_empty() {
                            tr("saved.no_note").to_owned()
                        } else {
                            saved.description.clone()
                        }
                    )))
                    .child(changes_table(changes, &theme))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("delete-config")
                                    .danger()
                                    .ghost()
                                    .icon(IconName::Trash)
                                    .label(tr("saved.delete"))
                                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                        let name = name.clone();
                                        this.confirm(
                                            trf("saved.delete.title", &[("name", &name)]),
                                            tr("saved.delete.body").to_owned(),
                                            tr("saved.delete.confirm"),
                                            window,
                                            cx,
                                            move |this, cx| {
                                                this.notice = Some(match configs::delete(&this.paths, &name) {
                                                    Ok(()) => Notice {
                                                        error: false,
                                                        text: trf("saved.deleted", &[("name", &name)]),
                                                    },
                                                    Err(err) => error(err.to_string()),
                                                });
                                                this.reload_configs();
                                                cx.notify();
                                            },
                                        );
                                    })),
                            )
                            .child(div().flex_1())
                            .child(
                                Button::new("edit-config")
                                    .outline()
                                    .icon(IconName::Pencil)
                                    .label(tr("saved.edit"))
                                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                        this.load_config(&for_edit, window, cx);
                                        this.screen = Screen::Run;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("run-config")
                                    .primary()
                                    .icon(IconName::Play)
                                    .label(tr("saved.run"))
                                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                        this.load_config(&for_run, window, cx);
                                        let _ = this.start(cx);
                                    })),
                            ),
                    )
                    .into_any_element()
            })
            .unwrap_or_else(|| div().into_any_element());
        let header = title(tr("saved.title"), tr("saved.subtitle"), &theme);
        if content_width(window) < 1060.0 {
            let detail = div()
                .p_4()
                .rounded_md()
                .bg(theme.group_box)
                .border_1()
                .border_color(theme.border)
                .child(detail);
            return scroll("saved-screen", v_flex().gap_4().child(header).child(list).child(detail));
        }
        h_flex()
            .size_full()
            .items_start()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(scroll("saved-list", v_flex().gap_4().child(header).child(list))),
            )
            .child(
                div()
                    .w(px(440.0))
                    .h_full()
                    .flex_none()
                    .border_l_1()
                    .border_color(theme.border)
                    .bg(theme.group_box)
                    .child(scroll("saved-detail", detail)),
            )
            .into_any_element()
    }

    fn running_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        // Sem largura, as colunas de endereço e de tempo no ar saem primeiro; o endereço aparece sob a saída.
        let wide = content_width(window) >= 1100.0;
        let mut table = v_flex().border_1().border_color(theme.border).rounded_md();
        table = table.child(
            h_flex()
                .px_3()
                .py_2()
                .gap_2()
                .text_xs()
                .text_color(theme.muted_foreground)
                .border_b_1()
                .border_color(theme.border)
                .child(div().flex_1().min_w(px(90.0)).child(tr("running.col.run")))
                .child(div().flex_none().w(px(170.0)).child(tr("saved.col.simulator")))
                .child(
                    div()
                        .flex_none()
                        .w(px(70.0))
                        .text_right()
                        .child(tr("running.col.instances")),
                )
                .when(wide, |row| {
                    row.child(div().flex_none().w(px(190.0)).child(tr("running.col.addresses")))
                })
                .child(div().flex_none().w(px(60.0)).text_right().child("CPU"))
                .child(div().flex_none().w(px(80.0)).text_right().child("RAM"))
                .when(wide, |row| {
                    row.child(div().flex_none().w(px(80.0)).child(tr("running.col.up")))
                })
                .child(div().flex_none().w(px(76.0)).child(tr("running.col.state")))
                .child(div().flex_none().w(px(84.0))),
        );
        for row in &self.runs {
            let record = &row.status.record;
            let id = record.id.clone();
            let stop_id = record.id.clone();
            let selected = self.selected_run.as_ref() == Some(&record.id);
            let name = record.saved_as.clone().unwrap_or_else(|| record.id.clone());
            let addresses = record
                .plan
                .first()
                .map(|channel| {
                    let ips = channel.segments.len();
                    if ips > 1 {
                        format!("{} … ({ips} IPs)", channel.base)
                    } else {
                        channel.base.to_string()
                    }
                })
                .unwrap_or_default();
            let state = badge(
                if row.status.alive {
                    Status::Running
                } else {
                    Status::Exited
                },
                &id,
            );
            let state = appear(format!("state-{id}-{}", row.status.alive), state);
            table = table.child(
                h_flex()
                    .id(SharedString::from(format!("run-{id}")))
                    .px_3()
                    .py_2()
                    .gap_2()
                    .text_sm()
                    .border_b_1()
                    .border_color(theme.border)
                    .when(selected, |row| row.bg(theme.list_active))
                    .hover(|row| row.bg(theme.list_hover))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.selected_run = Some(id.clone());
                        this.refresh();
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(90.0))
                            .truncate()
                            .font_weight(FontWeight::MEDIUM)
                            .child(name),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(170.0))
                            .truncate()
                            .font_family(theme.mono_font_family.clone())
                            .child(record.version.clone()),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(70.0))
                            .text_right()
                            .child(model::count(record.config.instances.into())),
                    )
                    .when(wide, |row| {
                        row.child(
                            div()
                                .flex_none()
                                .w(px(190.0))
                                .truncate()
                                .font_family(theme.mono_font_family.clone())
                                .child(addresses.clone()),
                        )
                    })
                    .child(
                        div().flex_none().w(px(60.0)).text_right().child(
                            row.cpu_percent
                                .map(|cpu| format!("{cpu:.1}%"))
                                .unwrap_or_else(|| "—".to_owned()),
                        ),
                    )
                    .child(
                        div().flex_none().w(px(80.0)).text_right().child(
                            row.usage
                                .map(|usage| model::bytes(usage.rss_bytes))
                                .unwrap_or_else(|| "—".to_owned()),
                        ),
                    )
                    .when(wide, |row| {
                        row.child(
                            div()
                                .flex_none()
                                .w(px(80.0))
                                .font_family(theme.mono_font_family.clone())
                                .child(model::uptime(record.started)),
                        )
                    })
                    .child(div().flex_none().w(px(76.0)).child(state))
                    .child(
                        div().flex_none().w(px(84.0)).child(
                            Button::new(SharedString::from(format!("stop-{stop_id}")))
                                .ghost()
                                .xsmall()
                                .icon(if row.status.alive {
                                    IconName::CircleStop
                                } else {
                                    IconName::Trash
                                })
                                .label(tr(if row.status.alive {
                                    "running.stop"
                                } else {
                                    "running.remove"
                                }))
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.stop(vec![stop_id.clone()], cx);
                                })),
                        ),
                    ),
            );
        }
        if self.runs.is_empty() {
            table = table.child(
                div()
                    .p_3()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(tr("running.empty")),
            );
        }
        let all: Vec<String> = self.runs.iter().map(|row| row.status.record.id.clone()).collect();
        let ended = self.runs.iter().any(|row| !row.status.alive);
        let head = h_flex()
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(title(tr("running.title"), tr("running.subtitle"), &theme)),
            )
            .child(
                Button::new("clean")
                    .ghost()
                    .icon(IconName::ListX)
                    .label(tr("running.remove_exited"))
                    .disabled(!ended)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.notice = Some(match run::clean(&this.paths) {
                            Ok(count) => Notice {
                                error: false,
                                text: trf("running.removed", &[("count", &count.to_string())]),
                            },
                            Err(err) => error(err.to_string()),
                        });
                        this.refresh();
                        cx.notify();
                    })),
            )
            .child(
                Button::new("stop-all")
                    .danger()
                    .outline()
                    .icon(IconName::CircleStop)
                    .label(tr("running.stop_all"))
                    .disabled(all.is_empty())
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        let all = all.clone();
                        this.confirm(
                            trf("running.stop_all.title", &[("count", &all.len().to_string())]),
                            tr("running.stop_all.body").to_owned(),
                            tr("running.stop_all.confirm"),
                            window,
                            cx,
                            move |this, cx| this.stop(all.clone(), cx),
                        );
                    })),
            );
        let selected = self
            .runs
            .iter()
            .find(|row| self.selected_run.as_ref() == Some(&row.status.record.id));
        let output = match selected {
            Some(row) => v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(tr("running.output")))
                        .child(
                            div()
                                .min_w_0()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .truncate()
                                .child(row.status.record.output.display().to_string()),
                        )
                        .child({
                            let path = row.status.record.output.display().to_string();
                            Button::new("copy-output-path")
                                .ghost()
                                .xsmall()
                                .icon(IconName::ClipboardCopy)
                                .tooltip(tr("running.copy_path"))
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(path.clone()));
                                    this.notice = Some(Notice {
                                        error: false,
                                        text: tr("running.path_copied").to_owned(),
                                    });
                                    cx.notify();
                                }))
                        }),
                )
                .child(plan_lines(&row.status.record.plan, &theme))
                .child(log_box("run-output", &self.output, 300.0, &theme))
                .into_any_element(),
            None => div()
                .text_sm()
                .text_color(theme.muted_foreground)
                .child(tr("running.select"))
                .into_any_element(),
        };
        scroll(
            "running-screen",
            v_flex().gap_4().child(head).child(table).child(output),
        )
    }
}

impl Render for Manager {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let screen = match self.screen {
            Screen::Build => self.build_screen(cx),
            Screen::Run => self.run_screen(window, cx),
            Screen::Saved => self.saved_screen(window, cx),
            Screen::Running => self.running_screen(window, cx),
            Screen::Settings => self.settings_screen(cx),
        };
        let notice = self.notice(cx);
        let key = SharedString::from(format!("screen-{:?}-{:?}", self.screen, self.mode));
        let intro = self.intro.map(|step| self.intro_overlay(step, window, cx));
        let theme = cx.theme();
        h_flex()
            .size_full()
            .relative()
            .text_color(theme.foreground)
            .child(self.sidebar(cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .children(notice.map(|notice| div().px_6().pt_4().child(notice)))
                    .child(div().flex_1().min_h_0().relative().child(screen).with_animation(
                        key,
                        Animation::new(TRANSITION).with_easing(ease_out_quint()),
                        |screen, delta| screen.opacity(delta).top(px(10.0 * (1.0 - delta))),
                    )),
            )
            .children(intro)
    }
}

// ---- peças ---------------------------------------------------------------------------------------------------------

/// Largura da barra lateral do gpui-kit.
const SIDEBAR_WIDTH: f32 = 255.0;

/// A largura da área de trabalho, à direita da barra lateral.
fn content_width(window: &Window) -> f32 {
    f32::from(window.viewport_size().width) - SIDEBAR_WIDTH
}

fn scan(paths: &Paths) -> (Catalog, Option<String>) {
    match Catalog::scan(&paths.root) {
        Ok(catalog) => (catalog, None),
        Err(err) => (
            Catalog {
                root: paths.root.clone(),
                packages: Vec::new(),
            },
            Some(err.to_string()),
        ),
    }
}

fn error(text: impl Into<String>) -> Notice {
    Notice {
        error: true,
        text: text.into(),
    }
}

/// Entra com um esmaecimento; um `id` novo (por exemplo, com o estado nele) toca a entrada de novo.
fn appear(id: String, body: impl IntoElement) -> AnyElement {
    div()
        .child(body)
        .with_animation(
            SharedString::from(id),
            Animation::new(TRANSITION).with_easing(ease_out_quint()),
            |element, delta| element.opacity(delta),
        )
        .into_any_element()
}

fn scroll(id: &str, body: impl IntoElement) -> AnyElement {
    div()
        .id(SharedString::from(id.to_owned()))
        .size_full()
        .overflow_y_scroll()
        .child(div().px_6().py_5().child(body))
        .into_any_element()
}

fn title(text: &str, subtitle: &str, theme: &gpui_kit::component::theme::Theme) -> AnyElement {
    v_flex()
        .gap_1()
        .child(div().text_xl().font_weight(FontWeight::SEMIBOLD).child(text.to_owned()))
        .child(
            div()
                .text_sm()
                .text_color(theme.muted_foreground)
                .child(subtitle.to_owned()),
        )
        .into_any_element()
}

/// O rótulo de um campo: o nome, o (?) com a ajuda inteira ao passar o mouse e, à direita, a opção da linha de comando.
fn label_row(
    key: &str,
    label: &str,
    flag: Option<&str>,
    help: &str,
    theme: &gpui_kit::component::theme::Theme,
) -> AnyElement {
    let help = help.to_owned();
    let mono = theme.mono_font_family.clone();
    h_flex()
        .gap_1p5()
        .items_center()
        .child(div().text_sm().font_weight(FontWeight::MEDIUM).child(label.to_owned()))
        .when(!help.is_empty(), |row| {
            row.child(
                div()
                    .id(SharedString::from(format!("help-{key}")))
                    .text_color(theme.muted_foreground)
                    .child(Icon::new(IconName::CircleQuestionMark).xsmall())
                    .tooltip(move |window, cx| {
                        let help = help.clone();
                        Tooltip::element(move |_, _| div().max_w(px(340.0)).text_sm().child(help.clone()))
                            .build(window, cx)
                    }),
            )
        })
        .when_some(flag, |row, flag| {
            row.child(div().flex_1()).child(
                div()
                    .text_xs()
                    .font_family(mono)
                    .text_color(theme.muted_foreground)
                    .child(format!("--{flag}")),
            )
        })
        .into_any_element()
}

/// Um grupo do formulário: título, uma linha dizendo para que serve e os campos.
fn group_panel(
    label: &str,
    note: &str,
    body: impl IntoElement,
    theme: &gpui_kit::component::theme::Theme,
) -> AnyElement {
    v_flex()
        .gap_3()
        .p_4()
        .rounded_lg()
        .bg(theme.group_box)
        .border_1()
        .border_color(theme.border)
        .child(
            v_flex()
                .gap_0p5()
                .child(
                    div()
                        .text_base()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(label.to_owned()),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(note.to_owned()),
                ),
        )
        .child(body)
        .into_any_element()
}

fn grid(columns: u16) -> Div {
    div().grid().grid_cols(columns).gap_x_5().gap_y_4()
}

/// A última verificação de portas: para qual plano ela vale e o resultado, quando já saiu.
#[derive(Default)]
struct PortsCheck {
    state: Mutex<(String, Option<Availability>)>,
    /// Um resultado novo chegou e a janela ainda não redesenhou.
    ready: AtomicBool,
}

/// A marca discreta da versão mais nova de um pacote: um ícone com a explicação no tooltip.
fn latest_mark(id: &str, theme: &gpui_kit::component::theme::Theme) -> AnyElement {
    div()
        .id(SharedString::from(format!("latest-{id}")))
        .flex()
        .text_color(theme.primary)
        .child(Icon::new(IconName::Sparkles).xsmall())
        .tooltip(|window, cx| Tooltip::new(tr("version.latest.tip")).build(window, cx))
        .into_any_element()
}

fn panel(label: &str, body: impl IntoElement, theme: &gpui_kit::component::theme::Theme) -> AnyElement {
    v_flex()
        .gap_2()
        .p_4()
        .rounded_md()
        .bg(theme.group_box)
        .border_1()
        .border_color(theme.border)
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .child(label.to_owned()),
        )
        .child(body)
        .into_any_element()
}

fn plan_lines(plan: &[ChannelPlan], theme: &gpui_kit::component::theme::Theme) -> AnyElement {
    let mut lines = v_flex().gap_1().text_sm().font_family(theme.mono_font_family.clone());
    for channel in plan {
        let name = channel.channel.clone().unwrap_or_else(|| "listen".to_owned());
        lines = lines.child(div().text_color(theme.muted_foreground).child(name));
        for segment in &channel.segments {
            let text = if segment.first.port() == 0 {
                format!("{} × {}", segment.first, model::count(segment.count.into()))
            } else {
                let last = u32::from(segment.first.port()) + segment.count.saturating_sub(1);
                format!("{}–{last}  ({})", segment.first, model::count(segment.count.into()))
            };
            lines = lines.child(div().pl_3().child(text));
        }
    }
    lines.into_any_element()
}

fn changes_table(changes: &[Change], theme: &gpui_kit::component::theme::Theme) -> AnyElement {
    if changes.is_empty() {
        return div()
            .text_sm()
            .text_color(theme.muted_foreground)
            .child(tr("preview.defaults"))
            .into_any_element();
    }
    let mut table = v_flex().gap_1().text_sm();
    table = table.child(
        h_flex()
            .text_xs()
            .text_color(theme.muted_foreground)
            .child(div().w(px(150.0)).child(tr("preview.option")))
            .child(div().w(px(110.0)).child(tr("preview.default")))
            .child(div().flex_1().child(tr("preview.value"))),
    );
    for change in changes {
        table = table.child(
            h_flex()
                .items_start()
                .child(
                    div()
                        .w(px(150.0))
                        .truncate()
                        .font_family(theme.mono_font_family.clone())
                        .child(change.key.clone()),
                )
                .child(
                    div()
                        .w(px(110.0))
                        .truncate()
                        .text_color(theme.muted_foreground)
                        .line_through()
                        .child(change.default.clone().unwrap_or_else(|| "—".to_owned())),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .font_family(theme.mono_font_family.clone())
                        .text_color(theme.primary)
                        .child(change.value.replace('\n', "; ")),
                ),
        );
    }
    table.into_any_element()
}

fn log_box(id: &str, lines: &[String], height: f32, theme: &gpui_kit::component::theme::Theme) -> AnyElement {
    let mut body = v_flex().text_xs().font_family(theme.mono_font_family.clone());
    for line in lines {
        body = body.child(div().whitespace_nowrap().child(line.clone()));
    }
    if lines.is_empty() {
        body = body.child(div().text_color(theme.muted_foreground).child("(no output yet)"));
    }
    div()
        .id(SharedString::from(id.to_owned()))
        .h(px(height))
        .p_3()
        .rounded_md()
        .border_1()
        .border_color(theme.border)
        .bg(theme.muted)
        .overflow_scroll()
        .child(body)
        .into_any_element()
}
