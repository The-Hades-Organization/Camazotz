//! As badges de estado: sempre ícone e rótulo, na mesma anatomia em todas as telas. Só o que está em atividade se
//! mexe: "Rodando" pulsa e "Compilando" gira.

use std::time::Duration;

use gpui_kit::assets::IconName;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{Icon, Sizable, h_flex};
use gpui_kit::*;

use crate::i18n::tr;

/// Um estado que vira badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Running,
    Exited,
    Queued,
    Building,
    Done,
    Failed,
    Connected,
    Disconnected,
}

/// A badge de `status`; `key` distingue a animação de cada linha.
pub fn badge(status: Status, key: &str) -> AnyElement {
    let (tag, icon, label) = match status {
        Status::Running => (Tag::success(), IconName::Activity, "running.alive"),
        Status::Exited => (Tag::secondary(), IconName::CircleStop, "running.exited"),
        Status::Queued => (Tag::secondary(), IconName::Clock, "build.state.queued"),
        Status::Building => (Tag::info(), IconName::LoaderCircle, "build.state.building"),
        Status::Done => (Tag::success(), IconName::CircleCheck, "build.state.done"),
        Status::Failed => (Tag::danger(), IconName::CircleX, "build.state.failed"),
        Status::Connected => (Tag::success(), IconName::Plug, "agent.connected"),
        Status::Disconnected => (Tag::warning(), IconName::Unplug, "agent.off"),
    };
    let icon = Icon::new(icon).xsmall();
    let id = SharedString::from(format!("badge-{key}-{status:?}"));
    let icon = match status {
        Status::Running => div()
            .flex()
            .child(icon)
            .with_animation(
                id,
                Animation::new(Duration::from_millis(1400))
                    .repeat()
                    .with_easing(pulsating_between(0.3, 1.0)),
                |icon, delta| icon.opacity(delta),
            )
            .into_any_element(),
        Status::Building => icon
            .with_animation(
                id,
                Animation::new(Duration::from_millis(1100)).repeat(),
                |icon, delta| icon.transform(Transformation::rotate(percentage(delta))),
            )
            .into_any_element(),
        _ => icon.into_any_element(),
    };
    tag.flex_none()
        .child(
            h_flex()
                .gap_1()
                .items_center()
                .whitespace_nowrap()
                .child(icon)
                .child(tr(label)),
        )
        .into_any_element()
}
