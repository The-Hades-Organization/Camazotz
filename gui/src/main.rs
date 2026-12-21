//! Interface gráfica do gerenciador de simuladores do Camazotz (`camazotz-sims`): compilar versões, rodar frotas com
//! as opções delas, salvar configurações com nome e acompanhar o que está no ar.

mod app;
mod model;
mod theme;

use std::path::PathBuf;

use camazotz_sims::Paths;
use gpui_kit::*;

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
    application().with_assets(assets::Assets).run(move |cx| {
        init(cx);
        theme::apply(cx);
        let bounds = Bounds::centered(None, size(px(1280.0), px(820.0)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("Camazotz — simulator manager".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        open_window(options, cx, move |window, cx| {
            cx.new(|cx| app::Manager::new(paths, window, cx))
        })
        .detach_and_log_err(cx);
    });
}
