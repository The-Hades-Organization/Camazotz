//! O tema da janela, nas cores do banner do README (claro e escuro), seguindo a aparência do sistema.

use std::rc::Rc;

use gpui_kit::App;
use gpui_kit::component::theme::{Theme, ThemeConfig, ThemeMode};

/// As cores do banner e os tons derivados delas.
const LIGHT: &str = r##"{
  "name": "Camazotz Light",
  "mode": "light",
  "colors": {
    "background": "#F4F1EA",
    "foreground": "#16201D",
    "muted.background": "#ECE7DC",
    "muted.foreground": "#55625C",
    "border": "#E2DCCF",
    "input.border": "#D3CCBE",
    "ring": "#0E7A62",
    "caret": "#0E7A62",
    "selection.background": "#0E7A6233",
    "primary.background": "#0E7A62",
    "primary.foreground": "#F4F1EA",
    "primary.hover.background": "#0B6A55",
    "primary.active.background": "#095A48",
    "secondary.background": "#E9E4D9",
    "secondary.foreground": "#16201D",
    "secondary.hover.background": "#E2DCCF",
    "secondary.active.background": "#D9D2C4",
    "accent.background": "#E2EDE7",
    "accent.foreground": "#16201D",
    "popover.background": "#FAF8F3",
    "popover.foreground": "#16201D",
    "list.background": "#F4F1EA",
    "list.hover.background": "#ECE7DC",
    "list.active.background": "#0E7A621F",
    "list.active.border": "#0E7A62",
    "group_box.background": "#EFEBE2D9",
    "group_box.foreground": "#16201D",
    "sidebar.background": "#EDE8DECC",
    "sidebar.foreground": "#16201D",
    "sidebar.border": "#E2DCCF",
    "sidebar.accent.background": "#0E7A621F",
    "sidebar.accent.foreground": "#0B5F4C",
    "sidebar.primary.background": "#0E7A62",
    "sidebar.primary.foreground": "#F4F1EA",
    "title_bar.background": "#EDE8DE",
    "title_bar.border": "#E2DCCF",
    "switch.background": "#D3CCBE",
    "success.background": "#0E7A62",
    "success.foreground": "#F4F1EA",
    "warning.background": "#A86A12",
    "warning.foreground": "#FFFFFF",
    "danger.background": "#B23A2B",
    "danger.foreground": "#FFFFFF",
    "info.background": "#2F6690",
    "info.foreground": "#FFFFFF",
    "scrollbar.thumb.background": "#55625C55",
    "link": "#0E7A62"
  }
}"##;

const DARK: &str = r##"{
  "name": "Camazotz Dark",
  "mode": "dark",
  "colors": {
    "background": "#0C1110",
    "foreground": "#EEF2EF",
    "muted.background": "#141C1A",
    "muted.foreground": "#9DB0A8",
    "border": "#1F2A27",
    "input.border": "#2A3834",
    "ring": "#4FD1AE",
    "caret": "#4FD1AE",
    "selection.background": "#4FD1AE33",
    "primary.background": "#4FD1AE",
    "primary.foreground": "#0C1110",
    "primary.hover.background": "#6ADBBC",
    "primary.active.background": "#3FBF9C",
    "secondary.background": "#17201E",
    "secondary.foreground": "#EEF2EF",
    "secondary.hover.background": "#1F2A27",
    "secondary.active.background": "#26332F",
    "accent.background": "#16302A",
    "accent.foreground": "#EEF2EF",
    "popover.background": "#111816",
    "popover.foreground": "#EEF2EF",
    "list.background": "#0C1110",
    "list.hover.background": "#141C1A",
    "list.active.background": "#4FD1AE1F",
    "list.active.border": "#4FD1AE",
    "group_box.background": "#111816D9",
    "group_box.foreground": "#EEF2EF",
    "sidebar.background": "#101614CC",
    "sidebar.foreground": "#EEF2EF",
    "sidebar.border": "#1F2A27",
    "sidebar.accent.background": "#4FD1AE1F",
    "sidebar.accent.foreground": "#4FD1AE",
    "sidebar.primary.background": "#4FD1AE",
    "sidebar.primary.foreground": "#0C1110",
    "title_bar.background": "#101614",
    "title_bar.border": "#1F2A27",
    "switch.background": "#2A3834",
    "success.background": "#4FD1AE",
    "success.foreground": "#0C1110",
    "warning.background": "#E0B054",
    "warning.foreground": "#0C1110",
    "danger.background": "#E0705C",
    "danger.foreground": "#0C1110",
    "info.background": "#6FA8DC",
    "info.foreground": "#0C1110",
    "scrollbar.thumb.background": "#9DB0A855",
    "link": "#4FD1AE"
  }
}"##;

fn config(json: &str) -> Rc<ThemeConfig> {
    Rc::new(serde_json::from_str(json).expect("o tema embutido é JSON válido"))
}

/// Registra os dois temas e escolhe o escuro ou o claro; sem escolha, o da aparência do sistema.
pub fn apply(dark: Option<bool>, cx: &mut App) {
    let (light, dark_config) = (config(LIGHT), config(DARK));
    Theme::update(cx, |theme| {
        theme.apply_config(&light);
        theme.apply_config(&dark_config);
    });
    let dark = dark.unwrap_or_else(|| {
        Theme::sync_system_appearance(None, cx);
        Theme::global_mut(cx).mode.is_dark()
    });
    set(dark, cx);
}

/// Troca para o tema escuro ou o claro.
pub fn set(dark: bool, cx: &mut App) {
    let mode = if dark { ThemeMode::Dark } else { ThemeMode::Light };
    Theme::change(mode, None, cx);
}

/// O tema atual é o escuro.
pub fn is_dark(cx: &App) -> bool {
    Theme::global(cx).mode.is_dark()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_the_embedded_themes_when_parsing_then_both_load_with_their_mode() {
        assert!(!config(LIGHT).mode.is_dark());
        assert!(config(DARK).mode.is_dark());
    }
}
