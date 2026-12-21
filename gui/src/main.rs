//! Interface gráfica do gerenciador de simuladores do Camazotz (`camazotz-sims`): compilar versões, rodar frotas com
//! as opções delas, salvar configurações com nome e acompanhar o que está no ar.

mod app;
mod assets;
mod background;
mod badge;
mod i18n;
mod intro;
mod model;
mod settings;
mod sonar;
mod theme;

use std::path::PathBuf;

use camazotz_sims::Paths;
use gpui_kit::component::ActiveTheme;
use gpui_kit::*;

use crate::background::Background;
use crate::settings::Settings;

/// A janela: o fundo atrás e a interface por cima. A interface fica em cache, então um quadro novo do fundo não a
/// redesenha.
struct Shell {
    background: Entity<Background>,
    manager: Entity<app::Manager>,
}

impl Render for Shell {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let background = self.background.clone();
        div()
            .id("shell")
            .size_full()
            .relative()
            .bg(theme.background)
            .text_color(theme.foreground)
            .on_mouse_move(move |event: &MouseMoveEvent, window, cx| {
                background.update(cx, |background, _| background.point(event.position, window));
            })
            .child(self.background.clone())
            .child(
                div()
                    .absolute()
                    .inset_0()
                    .child(self.manager.clone().cached(StyleRefinement::default().size_full())),
            )
    }
}

fn main() {
    // A pasta dos simuladores: o primeiro argumento, senão `CAMAZOTZ_SIMS_ROOT`, senão a pasta atual.
    let root = std::env::args_os().nth(1).map(PathBuf::from);
    if root.as_deref().is_some_and(|arg| arg == "--help" || arg == "-h") {
        println!(
            "usage: camazotz-sims-gui [SIMULATORS_DIR]\n\nWithout a folder, CAMAZOTZ_SIMS_ROOT or the current directory."
        );
        return;
    }
    let paths = Paths::from_env(root);
    let settings = Settings::load(&paths);
    i18n::set(settings.lang.unwrap_or_else(i18n::Lang::from_env));
    application().with_assets(assets::Assets).run(move |cx| {
        init(cx);
        theme::apply(settings.dark, cx);
        let bounds = Bounds::centered(None, size(px(1280.0), px(820.0)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("Camazotz — simulator manager".into()),
                ..Default::default()
            }),
            app_id: Some("camazotz-sims".into()),
            ..Default::default()
        };
        open_window(options, cx, move |window, cx| {
            let background = cx.new(|cx| Background::new(settings.motion, window, cx));
            let manager = cx.new(|cx| app::Manager::new(paths, settings, background.clone(), window, cx));
            cx.new(|_| Shell { background, manager })
        })
        .detach_and_log_err(cx);
    });
}
