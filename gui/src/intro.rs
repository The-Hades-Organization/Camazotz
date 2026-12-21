//! As cenas da introdução: uma janela em miniatura, feita com os mesmos componentes da interface e com dados
//! fictícios, que mostra cada fluxo acontecendo. Cada cena é uma função do tempo `t` (segundos desde que o passo
//! abriu) e volta ao começo quando termina.

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::theme::Theme;
use gpui_kit::component::{Icon, Selectable, Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::assets::LOGO;
use crate::badge::{Status, badge};
use crate::i18n::{tr, trf};
use crate::model;

/// Quantos passos a introdução tem.
pub const STEPS: usize = 4;

/// O título e o texto de cada passo.
pub const TEXT: [(&str, &str); STEPS] = [
    ("intro.1.title", "intro.1.body"),
    ("intro.2.title", "intro.2.body"),
    ("intro.3.title", "intro.3.body"),
    ("intro.4.title", "intro.4.body"),
];

/// Duração de cada cena, em segundos, antes de recomeçar.
const LOOP: [f32; STEPS] = [7.0, 9.0, 9.0, 10.0];

/// A janela em miniatura do passo `step`, no instante `t`.
pub fn stage(step: usize, t: f32, theme: &Theme) -> AnyElement {
    let t = t % LOOP[step.min(STEPS - 1)];
    let (screen, content) = match step {
        0 => (3, welcome(t, theme)),
        1 => (0, build(t, theme)),
        2 => (1, run(t, theme)),
        _ => (3, agent(t, theme)),
    };
    let nav = [
        (IconName::Hammer, "nav.build"),
        (IconName::Rocket, "nav.run"),
        (IconName::Bookmark, "nav.saved"),
        (IconName::Activity, "nav.running"),
    ];
    let sidebar = v_flex()
        .w(px(168.0))
        .flex_none()
        .gap_1()
        .p_3()
        .border_r_1()
        .border_color(theme.border)
        .bg(theme.sidebar)
        .child(
            h_flex()
                .gap_2()
                .pb_3()
                .child(svg().path(LOGO).size(px(20.0)).text_color(theme.primary))
                .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child("Camazotz")),
        )
        .children(nav.iter().enumerate().map(|(index, (icon, key))| {
            h_flex()
                .gap_2()
                .px_2()
                .py_1()
                .rounded_md()
                .text_xs()
                .when(index == screen, |item| {
                    item.bg(theme.sidebar_accent).font_weight(FontWeight::MEDIUM)
                })
                .child(Icon::new(*icon).xsmall())
                .child(tr(key))
        }));
    v_flex()
        .size_full()
        .rounded_xl()
        .overflow_hidden()
        .border_1()
        .border_color(theme.border)
        .bg(theme.background)
        .shadow_2xl()
        .child(
            h_flex()
                .h(px(30.0))
                .flex_none()
                .px_3()
                .gap_1p5()
                .border_b_1()
                .border_color(theme.border)
                .bg(theme.title_bar)
                .children(
                    [theme.danger, theme.warning, theme.success]
                        .map(|color| div().size(px(9.0)).rounded_full().bg(color.opacity(0.8))),
                )
                .child(
                    div()
                        .flex_1()
                        .text_center()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child("Camazotz — simulator manager"),
                ),
        )
        .child(
            h_flex()
                .flex_1()
                .min_h_0()
                .items_start()
                .child(sidebar.h_full())
                .child(div().flex_1().min_w_0().h_full().p_4().overflow_hidden().child(content)),
        )
        .into_any_element()
}

/// O começo de `text` que já foi "digitado" no instante `t`, a `rate` caracteres por segundo a partir de `start`.
pub fn typed(text: &str, start: f32, t: f32, rate: f32) -> &str {
    let count = ((t - start) * rate).max(0.0) as usize;
    match text.char_indices().nth(count) {
        Some((index, _)) => &text[..index],
        None => text,
    }
}

/// Um valor que sobe e desce devagar, para a CPU e a memória parecerem vivas.
fn wobble(t: f32, base: f32, spread: f32, phase: f32) -> f32 {
    base + spread * (t * 1.3 + phase).sin() * (t * 0.7 + phase * 2.0).cos()
}

fn heading(text: &str, theme: &Theme) -> Div {
    v_flex()
        .gap_0p5()
        .child(
            div()
                .text_base()
                .font_weight(FontWeight::SEMIBOLD)
                .child(text.to_owned()),
        )
        .child(div().h(px(1.0)).bg(theme.border).mt_1())
}

fn card(theme: &Theme) -> Div {
    v_flex()
        .gap_2()
        .p_3()
        .rounded_lg()
        .bg(theme.group_box)
        .border_1()
        .border_color(theme.border)
}

/// Um campo de texto em miniatura, com o cursor piscando enquanto está sendo digitado.
fn field(label: &str, value: &str, typing: bool, t: f32, theme: &Theme) -> Div {
    let caret = typing && (t * 2.0).fract() < 0.5;
    v_flex()
        .gap_1()
        .child(div().text_xs().font_weight(FontWeight::MEDIUM).child(label.to_owned()))
        .child(
            h_flex()
                .h(px(26.0))
                .px_2()
                .rounded_md()
                .border_1()
                .border_color(if typing { theme.ring } else { theme.input })
                .bg(theme.background)
                .text_xs()
                .child(value.to_owned())
                .when(caret, |input| {
                    input.child(div().w(px(1.0)).h(px(13.0)).bg(theme.foreground))
                }),
        )
}

/// O ponteiro do mouse, desenhado sobre a cena.
fn pointer(x: f32, y: f32, pressed: bool, theme: &Theme) -> AnyElement {
    div()
        .absolute()
        .left(px(x))
        .top(px(y))
        .text_color(theme.foreground)
        .child(
            Icon::new(if pressed {
                IconName::MousePointerClick
            } else {
                IconName::MousePointer2
            })
            .with_size(px(18.0)),
        )
        .into_any_element()
}

/// Para onde o ponteiro vai entre dois pontos, com uma curva suave.
fn glide(from: (f32, f32), to: (f32, f32), start: f32, end: f32, t: f32) -> (f32, f32) {
    let k = ((t - start) / (end - start)).clamp(0.0, 1.0);
    let k = k * k * (3.0 - 2.0 * k);
    (from.0 + (to.0 - from.0) * k, from.1 + (to.1 - from.1) * k)
}

struct Fleet {
    name: &'static str,
    version: &'static str,
    instances: u64,
    cpu: f32,
    ram: f32,
}

fn fleets_table(fleets: &[Fleet], t: f32, theme: &Theme) -> Div {
    let header = h_flex()
        .px_2()
        .py_1()
        .gap_2()
        .text_xs()
        .text_color(theme.muted_foreground)
        .border_b_1()
        .border_color(theme.border)
        .child(div().flex_1().child(tr("running.col.run")))
        .child(div().w(px(110.0)).child(tr("saved.col.simulator")))
        .child(div().w(px(64.0)).text_right().child(tr("running.col.instances")))
        .child(div().w(px(48.0)).text_right().child("CPU"))
        .child(div().w(px(64.0)).text_right().child("RAM"))
        .child(div().flex_none().w(px(100.0)).child(tr("running.col.state")));
    let rows = fleets.iter().enumerate().map(|(index, fleet)| {
        let cpu = wobble(t, fleet.cpu, fleet.cpu * 0.35, index as f32);
        let ram = wobble(t, fleet.ram, 1.5, index as f32 + 1.0);
        h_flex()
            .px_2()
            .py_1p5()
            .gap_2()
            .text_xs()
            .border_b_1()
            .border_color(theme.border)
            .child(
                div()
                    .flex_1()
                    .truncate()
                    .font_weight(FontWeight::MEDIUM)
                    .child(fleet.name),
            )
            .child(
                div()
                    .w(px(110.0))
                    .truncate()
                    .font_family(theme.mono_font_family.clone())
                    .child(fleet.version),
            )
            .child(div().w(px(64.0)).text_right().child(model::count(fleet.instances)))
            .child(div().w(px(48.0)).text_right().child(format!("{cpu:.1}%")))
            .child(div().w(px(64.0)).text_right().child(format!("{ram:.1} MiB")))
            .child(div().flex_none().w(px(100.0)).child(badge(Status::Running, fleet.name)))
    });
    v_flex()
        .rounded_lg()
        .border_1()
        .border_color(theme.border)
        .bg(theme.background)
        .child(header)
        .children(rows)
}

// ---- cenas --------------------------------------------------------------------------------------------------------

/// Visão geral: três frotas no ar, com CPU e memória mudando.
fn welcome(t: f32, theme: &Theme) -> AnyElement {
    let fleets = [
        Fleet {
            name: "cameras-1k",
            version: "camera@v0.5.0",
            instances: 1000,
            cpu: 3.2,
            ram: 29.0,
        },
        Fleet {
            name: "sensors-lab",
            version: "sensor@v1.0.0",
            instances: 250,
            cpu: 1.1,
            ram: 12.4,
        },
        Fleet {
            name: "gateway-soak",
            version: "gateway@v0.3.0",
            instances: 10_000,
            cpu: 9.6,
            ram: 141.0,
        },
    ];
    let shown = ((t / 0.6) as usize + 1).min(fleets.len());
    let total: u64 = fleets.iter().take(shown).map(|fleet| fleet.instances).sum();
    v_flex()
        .gap_3()
        .child(heading(tr("running.title"), theme))
        .child(fleets_table(&fleets[..shown], t, theme))
        .child(h_flex().gap_3().text_xs().text_color(theme.muted_foreground).child(trf(
            "machine.instances",
            &[("instances", &model::count(total)), ("runs", &shown.to_string())],
        )))
        .into_any_element()
}

/// Compilar: marca duas versões, aperta Compilar e a fila anda até as duas ficarem prontas; depois o menu do botão
/// direito.
fn build(t: f32, theme: &Theme) -> AnyElement {
    let marked_camera = t > 1.0 && t < 2.6;
    let marked_sensor = t > 1.8 && t < 2.6;
    let camera_state = if t < 2.6 {
        None
    } else if t < 4.6 {
        Some("building")
    } else {
        Some("done")
    };
    let sensor_state = if t < 2.6 {
        None
    } else if t < 4.6 {
        Some("queued")
    } else if t < 6.2 {
        Some("building")
    } else {
        Some("done")
    };
    let chip = |label: &'static str, marked: bool, built: bool| {
        Button::new(SharedString::from(format!("demo-{label}")))
            .xsmall()
            .icon(if marked {
                IconName::SquareCheck
            } else {
                IconName::Square
            })
            .label(if built {
                format!("{label} ✓")
            } else {
                label.to_owned()
            })
            .selected(marked)
    };
    let row = |package: &'static str, chips: Vec<Button>| {
        h_flex()
            .px_2()
            .py_1p5()
            .gap_2()
            .border_b_1()
            .border_color(theme.border)
            .child(
                div()
                    .w(px(90.0))
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .child(package),
            )
            .child(h_flex().gap_1().flex_wrap().children(chips))
    };
    let table = v_flex()
        .rounded_lg()
        .border_1()
        .border_color(theme.border)
        .bg(theme.background)
        .child(row(
            "camera",
            vec![
                chip("v0.4.0", false, true),
                chip("v0.5.0", marked_camera, camera_state == Some("done")),
            ],
        ))
        .child(row(
            "sensor",
            vec![chip("v1.0.0", marked_sensor, sensor_state == Some("done"))],
        ))
        .child(row("gateway", vec![chip("v0.3.0", false, true)]));
    let count = usize::from(marked_camera) + usize::from(marked_sensor);
    let toolbar = h_flex().child(div().flex_1()).child(
        Button::new("demo-build")
            .primary()
            .xsmall()
            .icon(IconName::Hammer)
            .label(trf("build.start", &[("count", &count.to_string())])),
    );
    let tag = |state: Option<&str>, key: &str| match state {
        Some("queued") => badge(Status::Queued, key),
        Some("building") => badge(Status::Building, key),
        Some(_) => badge(Status::Done, key),
        None => div().into_any_element(),
    };
    let log_lines = [
        "Compiling serde v1.0",
        "Compiling tokio v1.4",
        "Compiling camazotz-sim v0.4",
        "Compiling camera v0.5.0",
    ];
    let visible = if (2.6..6.2).contains(&t) {
        (((t - 2.6) / 0.45) as usize % (log_lines.len() + 1)).min(log_lines.len())
    } else {
        0
    };
    let mut queue = card(theme).child(
        div()
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .child(tr("build.queue")),
    );
    if camera_state.is_some() {
        queue = queue
            .child(
                h_flex()
                    .gap_2()
                    .text_xs()
                    .child(
                        div()
                            .w(px(110.0))
                            .font_family(theme.mono_font_family.clone())
                            .child("camera@v0.5.0"),
                    )
                    .child(tag(camera_state, "demo-camera")),
            )
            .child(
                h_flex()
                    .gap_2()
                    .text_xs()
                    .child(
                        div()
                            .w(px(110.0))
                            .font_family(theme.mono_font_family.clone())
                            .child("sensor@v1.0.0"),
                    )
                    .child(tag(sensor_state, "demo-sensor")),
            )
            .child(
                v_flex()
                    .p_2()
                    .rounded_md()
                    .bg(theme.secondary)
                    .text_xs()
                    .font_family(theme.mono_font_family.clone())
                    .text_color(theme.muted_foreground)
                    .children(log_lines[..visible].iter().map(|line| div().child(*line))),
            );
    }
    // O ponteiro marca as duas versões, aperta Compilar e, no fim, abre o menu do botão direito.
    let (x, y) = if t < 1.0 {
        glide((260.0, 220.0), (190.0, 22.0), 0.2, 0.9, t)
    } else if t < 1.8 {
        glide((190.0, 22.0), (130.0, 58.0), 1.1, 1.7, t)
    } else if t < 2.6 {
        glide((130.0, 58.0), (330.0, 128.0), 1.9, 2.5, t)
    } else {
        glide((330.0, 128.0), (190.0, 22.0), 6.6, 7.2, t)
    };
    let pressed = (0.9..1.05).contains(&t) || (1.7..1.85).contains(&t) || (2.5..2.65).contains(&t);
    let menu = (t > 7.3).then(|| {
        v_flex()
            .absolute()
            .left(px(200.0))
            .top(px(34.0))
            .w(px(170.0))
            .p_1()
            .rounded_md()
            .border_1()
            .border_color(theme.border)
            .bg(theme.popover)
            .shadow_lg()
            .text_xs()
            .children(
                [
                    (IconName::Hammer, "menu.build_now", false),
                    (IconName::Rocket, "menu.run", false),
                    (IconName::ClipboardCopy, "menu.copy_path", false),
                    (IconName::Trash, "menu.delete_build", true),
                ]
                .map(|(icon, key, danger)| {
                    h_flex()
                        .gap_2()
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .when(danger, |item| item.text_color(theme.danger))
                        .child(Icon::new(icon).xsmall())
                        .child(tr(key))
                }),
            )
    });
    div()
        .relative()
        .size_full()
        .child(
            v_flex()
                .gap_3()
                .child(heading(tr("build.title"), theme))
                .child(table)
                .child(toolbar)
                .child(queue),
        )
        .children(menu)
        .child(pointer(x, y + 40.0, pressed || t > 7.3 && t < 7.45, theme))
        .into_any_element()
}

/// Executar: o formulário é preenchido e a prévia de endereços acompanha; no fim, Executar.
fn run(t: f32, theme: &Theme) -> AnyElement {
    let instances = typed("1000", 0.6, t, 6.0);
    let listen = typed("127.0.0.1:41000", 1.8, t, 12.0);
    let seed = typed("42", 3.6, t, 6.0);
    let count: u64 = instances.parse().unwrap_or(1).max(1);
    let address = if listen.len() < "127.0.0.1:41000".len() {
        "127.0.0.1:20000"
    } else {
        listen
    };
    let port: u64 = address
        .rsplit(':')
        .next()
        .and_then(|port| port.parse().ok())
        .unwrap_or(20000);
    let preview = card(theme)
        .w(px(210.0))
        .flex_none()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .child(tr("preview.addresses")),
        )
        .child(
            v_flex()
                .text_xs()
                .font_family(theme.mono_font_family.clone())
                .child(div().text_color(theme.muted_foreground).child("onvif"))
                .child(
                    div()
                        .pl_2()
                        .child(format!("{address}–{}  ({})", port + count - 1, model::count(count))),
                ),
        )
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .pt_2()
                .child(tr("preview.changes")),
        )
        .child(
            v_flex()
                .text_xs()
                .font_family(theme.mono_font_family.clone())
                .when(count > 1, |list| {
                    list.child(format!("instances  {}", model::count(count)))
                })
                .when(address != "127.0.0.1:20000", |list| {
                    list.child(format!("listen     {address}"))
                })
                .when(!seed.is_empty(), |list| list.child(format!("--seed     {seed}"))),
        );
    let form = v_flex()
        .flex_1()
        .gap_3()
        .child(
            card(theme)
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(tr("group.fleet")),
                )
                .child(
                    h_flex()
                        .gap_3()
                        .child(div().flex_1().child(field(
                            tr("field.instances"),
                            if instances.is_empty() { "1" } else { instances },
                            (0.6..1.4).contains(&t),
                            t,
                            theme,
                        )))
                        .child(div().flex_1().child(field(
                            tr("field.listen"),
                            if listen.is_empty() { "127.0.0.1:20000" } else { listen },
                            (1.8..3.2).contains(&t),
                            t,
                            theme,
                        ))),
                ),
        )
        .child(
            card(theme)
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(tr("group.timing")),
                )
                .child(field(tr("opt.seed"), seed, (3.6..4.2).contains(&t), t, theme)),
        );
    let started = t > 6.2;
    let footer = h_flex().gap_2().child(div().flex_1()).child(
        Button::new("demo-run")
            .primary()
            .xsmall()
            .icon(IconName::Play)
            .label(trf("run.start", &[("count", &model::count(count))])),
    );
    let (x, y) = if t < 5.0 {
        (160.0, 70.0)
    } else {
        glide((160.0, 70.0), (430.0, 222.0), 5.0, 5.9, t)
    };
    div()
        .relative()
        .size_full()
        .child(
            v_flex()
                .gap_3()
                .child(heading(tr("run.title"), theme))
                .child(h_flex().items_start().gap_3().child(form).child(preview))
                .child(footer)
                .when(started, |column| {
                    column.child(
                        div()
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .border_1()
                            .border_color(theme.success)
                            .text_xs()
                            .child(trf(
                                "running.started",
                                &[("id", "cameras-1k"), ("count", &model::count(count))],
                            )),
                    )
                }),
        )
        .child(pointer(x, y + 40.0, (5.9..6.1).contains(&t), theme))
        .into_any_element()
}

/// O agente: um terminal pede o build e a execução, e a frota aparece em Em execução.
fn agent(t: f32, theme: &Theme) -> AnyElement {
    let prompt = tr("intro.demo.prompt");
    let lines = [
        (2.6, "● sims_ui_status        connected".to_owned()),
        (3.4, "● sims_build camera@v0.5.0".to_owned()),
        (
            4.4,
            "● sims_run  instances 1000 · listen 127.0.0.1:41000 · seed 42".to_owned(),
        ),
        (5.6, format!("✓ {}", tr("intro.demo.done"))),
    ];
    let terminal = v_flex()
        .w(px(250.0))
        .flex_none()
        .h_full()
        .gap_1()
        .p_3()
        .rounded_lg()
        .bg(gpui_kit::hsla(160.0 / 360.0, 0.15, 0.08, 1.0))
        .text_color(gpui_kit::hsla(150.0 / 360.0, 0.2, 0.88, 1.0))
        .text_xs()
        .font_family(theme.mono_font_family.clone())
        .child(
            h_flex()
                .gap_1()
                .pb_2()
                .text_color(gpui_kit::hsla(150.0 / 360.0, 0.15, 0.6, 1.0))
                .child(Icon::new(IconName::SquareTerminal).xsmall())
                .child("claude"),
        )
        .child(div().child(format!("> {}", typed(prompt, 0.2, t, 40.0))))
        .children(
            lines
                .iter()
                .filter(|(at, _)| t > *at)
                .map(|(_, line)| div().pt_1().child(line.clone())),
        );
    let fleets = [Fleet {
        name: "cameras-1k",
        version: "camera@v0.5.0",
        instances: 1000,
        cpu: 3.2,
        ram: 29.0,
    }];
    let window = v_flex()
        .flex_1()
        .min_w_0()
        .gap_3()
        .child(heading(tr("running.title"), theme))
        .child(if t > 5.6 {
            fleets_table(&fleets, t, theme).into_any_element()
        } else if t > 3.4 {
            card(theme)
                .child(
                    h_flex()
                        .gap_2()
                        .text_xs()
                        .child(
                            div()
                                .w(px(110.0))
                                .font_family(theme.mono_font_family.clone())
                                .child("camera@v0.5.0"),
                        )
                        .child(badge(Status::Building, "demo-agent")),
                )
                .into_any_element()
        } else {
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(tr("running.empty"))
                .into_any_element()
        });
    h_flex()
        .size_full()
        .items_start()
        .gap_3()
        .child(terminal)
        .child(window)
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::{glide, typed};

    #[test]
    fn given_a_text_when_typing_then_it_grows_with_time_and_stops_at_the_end() {
        assert_eq!(typed("1000", 1.0, 0.5, 4.0), "");
        assert_eq!(typed("1000", 1.0, 1.5, 4.0), "10");
        assert_eq!(typed("1000", 1.0, 9.0, 4.0), "1000");
        assert_eq!(typed("ação", 0.0, 0.75, 4.0), "açã");
    }

    #[test]
    fn given_a_glide_when_halfway_then_the_pointer_is_between_the_points_and_stops_at_the_end() {
        let mid = glide((0.0, 0.0), (10.0, 20.0), 0.0, 1.0, 0.5);
        assert!((mid.0 - 5.0).abs() < 1e-4 && (mid.1 - 10.0).abs() < 1e-4);
        assert_eq!(glide((0.0, 0.0), (10.0, 20.0), 0.0, 1.0, 3.0), (10.0, 20.0));
    }
}
