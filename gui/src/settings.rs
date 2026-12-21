//! O que a janela lembra entre uma abertura e outra: tema, animação do fundo, idioma e se a introdução aparece.

use std::fs;
use std::path::PathBuf;

use camazotz_sims::Paths;

use crate::i18n::Lang;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Tema escuro; `None` segue o sistema até a primeira troca.
    pub dark: Option<bool>,
    /// O fundo se move.
    pub motion: bool,
    /// O idioma; `None` segue o do ambiente.
    pub lang: Option<Lang>,
    /// A introdução aparece ao abrir.
    pub intro: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dark: None,
            motion: true,
            lang: None,
            intro: true,
        }
    }
}

fn file(paths: &Paths) -> Option<PathBuf> {
    paths.configs.parent().map(|dir| dir.join("gui.json"))
}

impl Settings {
    pub fn load(paths: &Paths) -> Self {
        let Some(text) = file(paths).and_then(|path| fs::read_to_string(path).ok()) else {
            return Self::default();
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            return Self::default();
        };
        Self {
            dark: value.get("dark").and_then(serde_json::Value::as_bool),
            motion: value.get("motion").and_then(serde_json::Value::as_bool).unwrap_or(true),
            lang: value
                .get("lang")
                .and_then(serde_json::Value::as_str)
                .and_then(Lang::from_code),
            intro: value.get("intro").and_then(serde_json::Value::as_bool).unwrap_or(true),
        }
    }

    /// Grava; uma falha só perde a preferência.
    pub fn save(&self, paths: &Paths) {
        let Some(path) = file(paths) else {
            return;
        };
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let value = serde_json::json!({
            "dark": self.dark,
            "motion": self.motion,
            "lang": self.lang.map(Lang::code),
            "intro": self.intro,
        });
        let _ = fs::write(path, value.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_saved_settings_when_loading_then_they_come_back_and_a_missing_file_gives_the_defaults() {
        let dir = std::env::temp_dir().join(format!("camazotz-gui-settings-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let paths = Paths::new("/sims", &dir.join("config"), &dir.join("state"));
        assert_eq!(Settings::load(&paths), Settings::default());
        let chosen = Settings {
            dark: Some(true),
            motion: false,
            lang: Some(Lang::Pt),
            intro: false,
        };
        chosen.save(&paths);
        assert_eq!(Settings::load(&paths), chosen);
        fs::remove_dir_all(dir).unwrap();
    }
}
