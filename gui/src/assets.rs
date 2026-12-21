//! Os arquivos que a janela desenha: os ícones Lucide do gpui-kit e o morcego do banner.

use std::borrow::Cow;

use gpui_kit::assets::AllAssets;
use gpui_kit::{AssetSource, Result, SharedString};

/// O morcego com os arcos de sonar do banner do README, em uma cor só (a janela pinta com a cor do tema).
pub const LOGO: &str = "camazotz/logo.svg";

const LOGO_SVG: &[u8] = include_bytes!("../assets/camazotz.svg");

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path == LOGO {
            return Ok(Some(Cow::Borrowed(LOGO_SVG)));
        }
        AllAssets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut found = AllAssets.list(path)?;
        if LOGO.starts_with(path) {
            found.push(LOGO.into());
        }
        Ok(found)
    }
}
