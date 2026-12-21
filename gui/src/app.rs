//! A janela: barra lateral com os quatro fluxos (compilar, rodar, configurações salvas, em execução) e uma tela de
//! trabalho por vez.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use camazotz_sims::configs::{self, Change};
use camazotz_sims::options::{self, OptionKind, OptionSpec};
use camazotz_sims::run::{self, ChannelPlan};
use camazotz_sims::{Catalog, Paths, RunConfig, SavedConfig, Version};
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::label::Label;
use gpui_kit::component::sidebar::{Sidebar, SidebarGroup, SidebarMenu, SidebarMenuItem};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{ActiveTheme, Disableable, Selectable, Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::model::{self, BuildQueue, BuildState, RunForm, RunRow, RunsMonitor};

/// De quanto em quanto tempo a janela relê as execuções e a fila.
const REFRESH: Duration = Duration::from_millis(1000);

/// Linhas da saída da execução escolhida.
const OUTPUT_LINES: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Build,
    Run,
    Saved,
    Running,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Simple,
    Advanced,
}

/// Um campo de texto do formulário.
struct Field<'a> {
    key: &'a str,
    label: &'a str,
    help: &'a str,
    placeholder: &'a str,
    choices: &'a [String],
}

#[derive(Debug, Clone)]
struct Notice {
    error: bool,
    text: String,
}

pub struct Manager {
    paths: Paths,
    catalog: Catalog,
    catalog_error: Option<String>,
    screen: Screen,
    mode: Mode,
    marked: BTreeSet<String>,
    queue: BuildQueue,
    queue_was_busy: bool,
    version: Option<String>,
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
}

impl Manager {
    pub fn new(paths: Paths, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (catalog, catalog_error) = scan(&paths);
        let mut manager = Self {
            paths,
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
        };
        manager.version = manager.runnable().first().map(|version| version.id());
        manager.reload_configs();
        manager.refresh();
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(REFRESH).await;
                if this
                    .update(cx, |manager, cx| {
                        manager.refresh();
                        cx.notify();
                    })
                    .is_err()
                {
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

    fn choose_version(&mut self, id: String) {
        if self.version.as_ref() != Some(&id) {
            self.version = Some(id);
            self.reset_form();
        }
    }

    fn load_config(&mut self, saved: &SavedConfig, window: &mut Window, cx: &mut Context<Self>) {
        let id = self
            .catalog
            .find_id(&saved.version)
            .map(Version::id)
            .unwrap_or_else(|_| saved.version.clone());
        self.version = Some(id.clone());
        self.reset_form();
        let options = self.options_of(&id);
        let form = RunForm::from_config(&saved.run, &options);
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
        self.loaded_from = Some(saved.name.clone());
        self.set_text("save:name", &saved.name, window, cx);
        self.set_text("save:note", &saved.description, window, cx);
        if saved.run.options.keys().any(|name| {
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
        let id = self.version.clone().ok_or("choose a simulator version first")?;
        let version = self.catalog.find_id(&id).map_err(|err| err.to_string())?.clone();
        let options = self.options_of(&id);
        let config = self.form(cx).to_config(&options)?;
        Ok((version, options, config))
    }

    fn start(&mut self, cx: &mut Context<Self>) {
        let outcome = self.prepared(cx).and_then(|(version, options, config)| {
            run::start(&self.paths, &version, &config, &options, self.loaded_from.as_deref())
                .map_err(|err| err.to_string())
        });
        match outcome {
            Ok(record) => {
                self.notice = Some(Notice {
                    error: false,
                    text: format!(
                        "Started {} ({} instances)",
                        record.id,
                        model::count(record.config.instances.into())
                    ),
                });
                self.selected_run = Some(record.id);
                self.screen = Screen::Running;
                self.refresh();
            }
            Err(err) => self.notice = Some(error(err)),
        }
        cx.notify();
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
                    text: format!("Saved “{}”", saved.name),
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
                    text: "Command copied".to_owned(),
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
                        text: format!("Stopped {count} run(s)"),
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

    // ---- telas -------------------------------------------------------------------------------------------------

    fn sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let item = |label: &str, screen: Screen, suffix: Option<String>, cx: &mut Context<Self>| {
            let mut item = SidebarMenuItem::new(SharedString::from(label.to_owned()))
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
        let cpu: f64 = live.iter().filter_map(|row| row.cpu_percent).sum();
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
        let theme = cx.theme();
        let footer = v_flex()
            .gap_1()
            .p_3()
            .rounded_md()
            .bg(theme.group_box)
            .text_xs()
            .child(div().text_color(theme.muted_foreground).child("This machine"))
            .child(format!(
                "{} instance(s) in {} run(s)",
                model::count(instances),
                live.len()
            ))
            .child(format!("CPU {cpu:.1}% of one core"))
            .child(format!("RAM {}", model::bytes(rss)));
        let root = self.paths.root.display().to_string();
        let header = v_flex()
            .gap_0p5()
            .child(div().font_weight(FontWeight::SEMIBOLD).child("Camazotz"))
            .child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child("simulator manager"),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .truncate()
                    .child(root),
            );
        Sidebar::new("navigation").header(header).footer(footer).child(
            SidebarGroup::new("Simulators").child(
                SidebarMenu::new()
                    .child(item("Build", Screen::Build, marked, cx))
                    .child(item("Run", Screen::Run, None, cx))
                    .child(item("Saved configurations", Screen::Saved, saved, cx))
                    .child(item("Running", Screen::Running, running, cx)),
            ),
        )
    }

    fn notice(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let notice = self.notice.clone()?;
        let theme = cx.theme();
        let color = if notice.error { theme.danger } else { theme.success };
        Some(
            h_flex()
                .gap_2()
                .px_3()
                .py_2()
                .rounded_md()
                .border_1()
                .border_color(color)
                .child(div().flex_1().text_sm().child(notice.text))
                .child(
                    Button::new("dismiss")
                        .ghost()
                        .small()
                        .label("Dismiss")
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.notice = None;
                            cx.notify();
                        })),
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
                .child(div().w(px(220.0)).child("Package"))
                .child(div().flex_1().child("Versions (click to mark)"))
                .child(div().w(px(120.0)).child("Newest built")),
        );
        for package in &self.catalog.packages {
            let mut chips = h_flex().flex_wrap().gap_1();
            for version in &package.versions {
                let id = version.id();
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
                let key = id.clone();
                chips = chips.child(
                    Button::new(SharedString::from(format!("mark-{id}")))
                        .small()
                        .label(format!("{}{mark}", version.name))
                        .selected(marked)
                        .disabled(!buildable)
                        .tooltip(if buildable {
                            "✓ built · ◦ ready executable only · ✕ last build failed"
                        } else {
                            "No src/Cargo.toml: only the ready executable"
                        })
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            if !this.marked.remove(&key) {
                                this.marked.insert(key.clone());
                            }
                            cx.notify();
                        })),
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
                    .label("Rescan folder")
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.rescan();
                        cx.notify();
                    })),
            )
            .child(
                Button::new("clear-marks")
                    .ghost()
                    .label("Clear selection")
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
                    .label(format!("Build {count} version(s)"))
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
                    .child(div().font_weight(FontWeight::SEMIBOLD).child("Build queue"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child("one at a time · cargo build --release"),
                    )
                    .child(div().flex_1())
                    .child(
                        Button::new("clear-finished")
                            .ghost()
                            .small()
                            .label("Clear finished")
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.queue.clear_finished();
                                cx.notify();
                            })),
                    ),
            );
            for job in &jobs {
                let tag = match &job.state {
                    BuildState::Queued => Tag::secondary().child("Queued"),
                    BuildState::Building => Tag::info().child("Building"),
                    BuildState::Done => Tag::success().child("Built"),
                    BuildState::Failed(_) => Tag::danger().child("Failed"),
                };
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
                        .child(tag)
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
            .child(title(
                "Build",
                "Mark versions and build them in release. Building a version that is already built replaces its executable.",
                &theme,
            ))
            .child(toolbar)
            .child(table)
            .child(queue);
        if let Some(err) = &self.catalog_error {
            body = body.child(div().text_color(theme.danger).child(err.clone()));
        }
        if self.catalog.packages.is_empty() {
            body = body.child(div().text_color(theme.muted_foreground).child(format!(
                "No simulator packages in {}. Start the interface with the folder as argument, or set CAMAZOTZ_SIMS_ROOT.",
                self.paths.root.display()
            )));
        }
        scroll("build-screen", body)
    }

    fn field(&mut self, field: Field<'_>, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let Field {
            key,
            label,
            help,
            placeholder,
            choices,
        } = field;
        let state = self.input(key, placeholder, window, cx);
        let theme = cx.theme().clone();
        let mut column = v_flex()
            .gap_1()
            .child(div().text_sm().font_weight(FontWeight::MEDIUM).child(label.to_owned()))
            .child(Input::new(&state).small());
        if !choices.is_empty() {
            let mut row = h_flex().gap_1().flex_wrap();
            let current = state.read(cx).value().to_string();
            for choice in choices {
                let value = choice.clone();
                let target = state.clone();
                row = row.child(
                    Button::new(SharedString::from(format!("{key}={choice}")))
                        .xsmall()
                        .ghost()
                        .selected(current == *choice)
                        .label(choice.clone())
                        .on_click(cx.listener(move |_, _: &ClickEvent, window, cx| {
                            let value = value.clone();
                            target.update(cx, |state, cx| state.set_value(value, window, cx));
                        })),
                );
            }
            column = column.child(row);
        }
        if !help.is_empty() {
            column = column.child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(first_sentence(help)),
            );
        }
        column.into_any_element()
    }

    fn flag(&mut self, option: &OptionSpec, cx: &mut Context<Self>) -> AnyElement {
        let name = option.name.clone();
        let on = self.flags.get(&name).copied().unwrap_or(false);
        let theme = cx.theme().clone();
        v_flex()
            .gap_1()
            .child(
                Switch::new(SharedString::from(format!("flag-{name}")))
                    .checked(on)
                    .label(format!("--{name}"))
                    .on_click(cx.listener(move |this, checked: &bool, _, cx| {
                        this.flags.insert(name.clone(), *checked);
                        cx.notify();
                    })),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(first_sentence(&option.help)),
            )
            .into_any_element()
    }

    fn run_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let versions: Vec<(String, String, bool)> = self
            .catalog
            .packages
            .iter()
            .flat_map(|package| package.versions.iter().rev())
            .map(|version| (version.id(), version.package.clone(), version.binary().is_some()))
            .collect();
        let mut picker = h_flex().flex_wrap().gap_1();
        for (id, _, runnable) in &versions {
            let key = id.clone();
            picker = picker.child(
                Button::new(SharedString::from(format!("pick-{id}")))
                    .small()
                    .label(id.clone())
                    .selected(self.version.as_ref() == Some(id))
                    .disabled(!runnable)
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.choose_version(key.clone());
                        cx.notify();
                    })),
            );
        }
        let mode = h_flex()
            .gap_1()
            .child(
                Button::new("mode-simple")
                    .small()
                    .label("Simple")
                    .selected(self.mode == Mode::Simple)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.mode = Mode::Simple;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("mode-advanced")
                    .small()
                    .label("Advanced")
                    .selected(self.mode == Mode::Advanced)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.mode = Mode::Advanced;
                        cx.notify();
                    })),
            );
        let Some(version) = self.current_version().cloned() else {
            let body = v_flex()
                .gap_4()
                .child(title(
                    "Run",
                    "Choose a version that has an executable (build it first).",
                    &theme,
                ))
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

        let mut fleet = grid(columns);
        fleet = fleet
            .child(self.field(
                Field {
                    key: "instances",
                    label: "Instances",
                    help: "Devices in the process, 1 to 4294967295.",
                    placeholder: "1",
                    choices: &[],
                },
                window,
                cx,
            ))
            .child(self.field(
                Field {
                    key: "listen",
                    label: "First address",
                    help: "The others follow by port, then by IP when the ports run out.",
                    placeholder: "127.0.0.1:20000",
                    choices: &[],
                },
                window,
                cx,
            ));
        if !version.channels.is_empty() {
            let separate = self.separate_ports;
            fleet = fleet.child(
                v_flex()
                    .gap_1()
                    .child(
                        Switch::new("separate-ports")
                            .checked(separate)
                            .label("Separate ports per channel")
                            .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                this.separate_ports = *checked;
                                cx.notify();
                            })),
                    )
                    .child(div().text_xs().text_color(theme.muted_foreground).child(format!(
                        "Channels: {}. Off: every channel answers on each instance's port.",
                        version.channels.join(", ")
                    ))),
            );
        }

        let mut simulator = grid(columns);
        let mut shown = 0;
        for option in options.iter().filter(|option| advanced || option.simple) {
            shown += 1;
            let element = match option.kind {
                OptionKind::Flag => self.flag(option, cx),
                OptionKind::Value | OptionKind::Repeated => {
                    let placeholder = option
                        .default
                        .clone()
                        .or_else(|| option.value_name.clone())
                        .unwrap_or_default();
                    let label = if option.kind == OptionKind::Repeated {
                        format!("--{} (several: separate with ;)", option.name)
                    } else {
                        format!("--{}", option.name)
                    };
                    self.field(
                        Field {
                            key: &format!("opt:{}", option.name),
                            label: &label,
                            help: &option.help,
                            placeholder: &placeholder,
                            choices: &option.choices,
                        },
                        window,
                        cx,
                    )
                }
            };
            simulator = simulator.child(element);
        }

        let mut package = grid(columns);
        let extras: Vec<_> = version
            .extra
            .iter()
            .filter(|option| advanced || option.simple)
            .cloned()
            .collect();
        for option in &extras {
            package = package.child(self.field(
                Field {
                    key: &format!("env:{}", option.name),
                    label: &option.name,
                    help: &option.help,
                    placeholder: option.default.as_deref().unwrap_or(""),
                    choices: &option.choices,
                },
                window,
                cx,
            ));
        }

        let mut form = v_flex().gap_5().child(section("Fleet", fleet, &theme)).child(section(
            if advanced {
                "Simulator options"
            } else {
                "Simulator options (Advanced shows every one)"
            },
            if shown == 0 {
                grid(1).child(div().text_sm().text_color(theme.muted_foreground).child("None"))
            } else {
                simulator
            },
            &theme,
        ));
        if !extras.is_empty() {
            form = form.child(section("Package options", package, &theme));
        } else if advanced {
            form = form.child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child("This package declares no options of its own (sims.toml)."),
            );
        }

        let preview = self.preview(&version, &options, cx);
        let instances = self
            .form(cx)
            .to_config(&options)
            .map(|config| model::count(config.instances.into()))
            .unwrap_or_else(|_| "?".to_owned());
        let name = self.input("save:name", "configuration name", window, cx);
        let note = self.input("save:note", "note (optional)", window, cx);
        let footer = h_flex()
            .flex_wrap()
            .gap_2()
            .pt_3()
            .border_t_1()
            .border_color(theme.border)
            .child(
                Button::new("copy")
                    .ghost()
                    .label("Copy as command")
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.copy_command(cx))),
            )
            .child(div().flex_1())
            .child(div().w(px(200.0)).child(Input::new(&name).small()))
            .child(div().w(px(200.0)).child(Input::new(&note).small()))
            .child(
                Button::new("save")
                    .outline()
                    .label("Save")
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.save(cx))),
            )
            .child(
                Button::new("start")
                    .primary()
                    .label(format!("Run {instances} instance(s)"))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.start(cx))),
            );
        let loaded = self
            .loaded_from
            .as_ref()
            .map(|name| format!(" · from “{name}”"))
            .unwrap_or_default();
        let head = h_flex()
            .gap_3()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(title("Run", &format!("{id}{loaded}"), &theme)),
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

    /// O plano de endereços, os conflitos e o que muda do padrão, do jeito que o formulário está.
    fn preview(&self, version: &Version, options: &[OptionSpec], cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let config = match self.form(cx).to_config(options) {
            Ok(config) => config,
            Err(err) => return panel("Addresses", div().text_sm().text_color(theme.danger).child(err), &theme),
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
                column = column.child(panel("Addresses", addresses, &theme));
            }
            Err(err) => {
                column = column.child(panel(
                    "Addresses",
                    div().text_sm().text_color(theme.danger).child(err.to_string()),
                    &theme,
                ))
            }
        }
        if let Err(err) = run::arguments(version, &config, options, &[]) {
            column = column.child(div().text_sm().text_color(theme.danger).child(err.to_string()));
        }
        let changes = configs::summary(&config, version, options);
        column = column.child(panel(
            "Changes from the defaults",
            changes_table(&changes, &theme),
            &theme,
        ));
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
                .child(div().flex_1().min_w(px(100.0)).child("Name"))
                .child(div().w(px(180.0)).child("Simulator"))
                .child(div().w(px(80.0)).text_right().child("Instances"))
                .child(div().w(px(70.0)).text_right().child("Changes")),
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
                    .child("Nothing saved yet. Save a configuration from the Run screen."),
            );
        }
        let detail =
            summaries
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
                                "no note".to_owned()
                            } else {
                                saved.description.clone()
                            }
                        )))
                        .child(changes_table(changes, &theme))
                        .child(
                            h_flex()
                                .gap_2()
                                .child(Button::new("delete-config").danger().ghost().label("Delete").on_click(
                                    cx.listener(move |this, _: &ClickEvent, _, cx| {
                                        this.notice = Some(match configs::delete(&this.paths, &name) {
                                            Ok(()) => Notice {
                                                error: false,
                                                text: format!("Deleted “{name}”"),
                                            },
                                            Err(err) => error(err.to_string()),
                                        });
                                        this.reload_configs();
                                        cx.notify();
                                    }),
                                ))
                                .child(div().flex_1())
                                .child(Button::new("edit-config").outline().label("Edit").on_click(cx.listener(
                                    move |this, _: &ClickEvent, window, cx| {
                                        this.load_config(&for_edit, window, cx);
                                        this.screen = Screen::Run;
                                        cx.notify();
                                    },
                                )))
                                .child(Button::new("run-config").primary().label("Run").on_click(cx.listener(
                                    move |this, _: &ClickEvent, window, cx| {
                                        this.load_config(&for_run, window, cx);
                                        this.start(cx);
                                    },
                                ))),
                        )
                        .into_any_element()
                })
                .unwrap_or_else(|| div().into_any_element());
        let header = title(
            "Saved configurations",
            "Each one keeps a version and its run settings. Edit loads it into the Run screen.",
            &theme,
        );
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
                .child(div().flex_1().min_w(px(90.0)).child("Run"))
                .child(div().w(px(170.0)).child("Simulator"))
                .child(div().w(px(70.0)).text_right().child("Instances"))
                .when(wide, |row| row.child(div().w(px(190.0)).child("Addresses")))
                .child(div().w(px(60.0)).text_right().child("CPU"))
                .child(div().w(px(80.0)).text_right().child("RAM"))
                .when(wide, |row| row.child(div().w(px(80.0)).child("Up")))
                .child(div().w(px(76.0)).child("State"))
                .child(div().w(px(64.0))),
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
            let state = if row.status.alive {
                Tag::success().child("Running")
            } else {
                Tag::secondary().child("Exited")
            };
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
                            .w(px(170.0))
                            .truncate()
                            .font_family(theme.mono_font_family.clone())
                            .child(record.version.clone()),
                    )
                    .child(
                        div()
                            .w(px(70.0))
                            .text_right()
                            .child(model::count(record.config.instances.into())),
                    )
                    .when(wide, |row| {
                        row.child(
                            div()
                                .w(px(190.0))
                                .truncate()
                                .font_family(theme.mono_font_family.clone())
                                .child(addresses.clone()),
                        )
                    })
                    .child(
                        div().w(px(60.0)).text_right().child(
                            row.cpu_percent
                                .map(|cpu| format!("{cpu:.1}%"))
                                .unwrap_or_else(|| "—".to_owned()),
                        ),
                    )
                    .child(
                        div().w(px(80.0)).text_right().child(
                            row.usage
                                .map(|usage| model::bytes(usage.rss_bytes))
                                .unwrap_or_else(|| "—".to_owned()),
                        ),
                    )
                    .when(wide, |row| {
                        row.child(
                            div()
                                .w(px(80.0))
                                .font_family(theme.mono_font_family.clone())
                                .child(model::uptime(record.started)),
                        )
                    })
                    .child(div().w(px(76.0)).child(state))
                    .child(
                        div().w(px(64.0)).child(
                            Button::new(SharedString::from(format!("stop-{stop_id}")))
                                .ghost()
                                .xsmall()
                                .label(if row.status.alive { "Stop" } else { "Remove" })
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
                    .child("Nothing running. Start a fleet from the Run screen."),
            );
        }
        let all: Vec<String> = self.runs.iter().map(|row| row.status.record.id.clone()).collect();
        let ended = self.runs.iter().any(|row| !row.status.alive);
        let head = h_flex()
            .gap_2()
            .child(div().flex_1().min_w_0().child(title(
                "Running",
                "CPU is the process's share of one core over the last second; RAM is resident memory.",
                &theme,
            )))
            .child(
                Button::new("clean")
                    .ghost()
                    .label("Remove exited")
                    .disabled(!ended)
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.notice = Some(match run::clean(&this.paths) {
                            Ok(count) => Notice {
                                error: false,
                                text: format!("Removed {count} exited run(s)"),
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
                    .label("Stop all")
                    .disabled(all.is_empty())
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.stop(all.clone(), cx);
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
                        .child(div().font_weight(FontWeight::SEMIBOLD).child("Output"))
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .truncate()
                                .child(row.status.record.output.display().to_string()),
                        ),
                )
                .child(plan_lines(&row.status.record.plan, &theme))
                .child(log_box("run-output", &self.output, 300.0, &theme))
                .into_any_element(),
            None => div()
                .text_sm()
                .text_color(theme.muted_foreground)
                .child("Select a run to see its output.")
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
        };
        let notice = self.notice(cx);
        let theme = cx.theme();
        h_flex()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(self.sidebar(cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .children(notice.map(|notice| div().px_6().pt_4().child(notice)))
                    .child(div().flex_1().min_h_0().child(screen)),
            )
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

/// Maior ajuda mostrada sob um campo; o resto está em `camazotz sims options`.
const HELP_CHARS: usize = 110;

fn first_sentence(help: &str) -> String {
    let line = help.lines().next().unwrap_or_default();
    let sentence = match line.find(". ") {
        Some(end) => &line[..=end],
        None => line,
    };
    if sentence.chars().count() <= HELP_CHARS {
        return sentence.to_owned();
    }
    let cut: String = sentence.chars().take(HELP_CHARS).collect();
    let cut = cut.rsplit_once(' ').map_or(cut.as_str(), |(head, _)| head);
    format!("{cut}…")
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

fn grid(columns: u16) -> Div {
    div().grid().grid_cols(columns).gap_x_5().gap_y_4()
}

fn section(label: &str, body: impl IntoElement, theme: &gpui_kit::component::theme::Theme) -> AnyElement {
    v_flex()
        .gap_3()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme.muted_foreground)
                .child(label.to_uppercase()),
        )
        .child(body)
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
            .child("Everything at the defaults.")
            .into_any_element();
    }
    let mut table = v_flex().gap_1().text_sm();
    table = table.child(
        h_flex()
            .text_xs()
            .text_color(theme.muted_foreground)
            .child(div().w(px(150.0)).child("Option"))
            .child(div().w(px(110.0)).child("Default"))
            .child(div().flex_1().child("Value")),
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
