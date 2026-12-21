//! A view do fundo animado: avança o efeito, desenha o quadro numa thread de fundo e mostra a imagem esticada sobre a
//! janela, com pouca opacidade. Separada da interface para que um quadro novo não redesenhe o resto.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use gpui_kit::component::ActiveTheme;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::sonar::{Frame, Renderer, Sonar};

/// Um quadro a cada 50 ms (20 por segundo).
const FRAME: Duration = Duration::from_millis(50);

/// Pixels da janela por pixel do quadro: o efeito é suave e a ampliação o deixa mais ainda.
const DOWNSCALE: f32 = 7.0;

/// Maior quadro, em pixels.
const MAX_SIDE: usize = 260;

/// Opacidade do fundo em cada tema.
const OPACITY_LIGHT: f32 = 0.42;
const OPACITY_DARK: f32 = 0.30;

pub struct Background {
    sonar: Sonar,
    renderer: Arc<Mutex<Renderer>>,
    image: Option<Arc<RenderImage>>,
    pointer: Option<[f32; 2]>,
    motion: bool,
    last: Instant,
}

impl Background {
    pub fn new(motion: bool, window: &mut Window, cx: &mut Context<Self>) -> Self {
        cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor().timer(FRAME).await;
                let job = this.update_in(cx, |background, window, _| background.prepare(window));
                let Ok(job) = job else {
                    break;
                };
                let Some((frame, width, height, renderer)) = job else {
                    continue;
                };
                let pixels = cx
                    .background_executor()
                    .spawn(async move {
                        renderer
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .render(&frame, width, height)
                    })
                    .await;
                if this
                    .update_in(cx, |background, window, cx| {
                        background.present(pixels, width, height, window, cx)
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
        Self {
            sonar: Sonar::default(),
            renderer: Arc::default(),
            image: None,
            pointer: None,
            motion,
            last: Instant::now(),
        }
    }

    pub fn set_motion(&mut self, motion: bool) {
        self.motion = motion;
    }

    /// O ponteiro, em pixels da janela.
    pub fn point(&mut self, position: Point<Pixels>, window: &Window) {
        let size = window.viewport_size();
        let (width, height) = (f32::from(size.width).max(1.0), f32::from(size.height).max(1.0));
        self.pointer = Some([f32::from(position.x) / width, f32::from(position.y) / height]);
    }

    /// O próximo quadro a desenhar, ou nada: parado sem animação, ou com a janela fora de foco (o tempo não anda).
    fn prepare(&mut self, window: &Window) -> Option<(Frame, usize, usize, Arc<Mutex<Renderer>>)> {
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f32();
        self.last = now;
        let size = window.viewport_size();
        let (w, h) = (f32::from(size.width), f32::from(size.height));
        let width = ((w / DOWNSCALE).ceil() as usize).clamp(8, MAX_SIDE);
        let height = ((h / DOWNSCALE).ceil() as usize).clamp(8, MAX_SIDE);
        let resized = self
            .image
            .as_ref()
            .is_none_or(|image| image.size(0).width.0 as usize != width || image.size(0).height.0 as usize != height);
        if self.image.is_some() && !resized && (!self.motion || !window.is_window_active()) {
            return None;
        }
        if !window.is_window_hovered() {
            self.pointer = None;
        }
        self.sonar.step(dt, self.pointer);
        Some((self.sonar.frame(), width, height, Arc::clone(&self.renderer)))
    }

    fn present(&mut self, bgra: Vec<u8>, width: usize, height: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(buffer) = image::RgbaImage::from_raw(width as u32, height as u32, bgra) else {
            return;
        };
        let frame = RenderImage::new(vec![image::Frame::new(buffer)]);
        if let Some(old) = self.image.replace(Arc::new(frame)) {
            // A imagem anterior sai do atlas da GPU; sem isso cada quadro ficaria lá.
            let _ = window.drop_image(old);
        }
        cx.notify();
    }
}

impl Render for Background {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let opacity = if cx.theme().mode.is_dark() {
            OPACITY_DARK
        } else {
            OPACITY_LIGHT
        };
        div()
            .absolute()
            .inset_0()
            .size_full()
            .opacity(opacity)
            .when_some(self.image.clone(), |layer, frame| {
                layer.child(img(frame).size_full().object_fit(ObjectFit::Fill))
            })
    }
}
