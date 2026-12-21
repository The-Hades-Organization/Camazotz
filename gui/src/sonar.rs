//! O fundo animado: arcos de sonar que sobem da base da janela, como os do banner, numa rampa de verdes. Roda na CPU em
//! baixa resolução e a janela amplia a imagem; o que só depende da posição do pixel fica em cache, e por quadro sobra a
//! fase dos arcos, a rampa de cores e o grão.

/// Segundos até os arcos cobrirem a janela na abertura.
const INTRO_SECONDS: f32 = 2.8;

/// As cores da rampa, da mais fraca para a mais forte: 3a9c95, 3c8c6a, 8eefe4, cbffe4, d6ffed.
const PALETTE: [u32; 5] = [0x3a9c95, 0x3c8c6a, 0x8eefe4, 0xcbffe4, 0xd6ffed];

/// Arcos por unidade de altura da janela.
const RINGS: f32 = 5.5;

/// Velocidade de subida dos arcos, em arcos por segundo.
const RISE: f32 = 0.18;

/// Largura de cada arco, em fração do espaço entre dois arcos.
const RING_WIDTH: f32 = 0.16;

/// Quanto o grão desloca a cor, em fração do canal.
const GRAIN: f32 = 0.05;

/// O estado que avança com o tempo e com o ponteiro.
#[derive(Debug, Clone)]
pub struct Sonar {
    time: f32,
    intro: f32,
    frame: u32,
    pointer: [f32; 2],
    glow: f32,
}

/// O que o desenho de um quadro precisa.
#[derive(Debug, Clone, Copy)]
pub struct Frame {
    time: f32,
    seed: u32,
    reach: f32,
    pointer: [f32; 2],
    glow: f32,
}

impl Default for Sonar {
    fn default() -> Self {
        Self {
            time: 0.0,
            intro: 0.0,
            frame: 0,
            pointer: [0.5, 0.5],
            glow: 0.0,
        }
    }
}

impl Sonar {
    /// Avança `dt` segundos. `pointer` é a posição do ponteiro na janela, de 0 a 1 com `y` para baixo, quando ele está
    /// sobre ela.
    pub fn step(&mut self, dt: f32, pointer: Option<[f32; 2]>) {
        let dt = dt.clamp(0.0, 0.25);
        self.time += dt;
        self.intro += dt;
        self.frame = (self.frame + 1) % 4096;
        let ease = |tau: f32| 1.0 - (-dt / tau).exp();
        match pointer {
            Some(target) => {
                if self.glow < 0.02 {
                    self.pointer = target;
                }
                let follow = ease(0.12);
                self.pointer[0] += (target[0] - self.pointer[0]) * follow;
                self.pointer[1] += (target[1] - self.pointer[1]) * follow;
                self.glow += (1.0 - self.glow) * ease(0.35);
            }
            None => self.glow -= self.glow * ease(0.6),
        }
    }

    pub fn frame(&self) -> Frame {
        let ramp = (self.intro / INTRO_SECONDS).clamp(0.0, 1.0);
        Frame {
            time: self.time,
            seed: self.frame,
            reach: if ramp >= 1.0 {
                f32::INFINITY
            } else {
                1.0 - (1.0 - ramp).powi(3)
            },
            pointer: self.pointer,
            glow: self.glow,
        }
    }
}

/// A parte de um pixel que só depende da posição.
#[derive(Debug, Clone, Copy, Default)]
struct Cell {
    /// Distância à fonte, em alturas da janela.
    distance: f32,
    /// Força do pixel fora dos arcos: o brilho da fonte e o cone que sobe dela.
    base: f32,
    /// Força dos arcos no pixel: o cone, que se fecha para os lados, e a queda com a distância.
    ring: f32,
    /// Posição na janela, em alturas (`x` corrigido pela proporção).
    at: [f32; 2],
}

/// Desenha quadros num tamanho fixo, guardando a geometria entre um quadro e outro.
#[derive(Debug, Default)]
pub struct Renderer {
    cells: Vec<Cell>,
    size: (usize, usize),
}

impl Renderer {
    /// O quadro em BGRA com alfa direto, linha a linha de cima para baixo.
    pub fn render(&mut self, frame: &Frame, width: usize, height: usize) -> Vec<u8> {
        let (width, height) = (width.max(1), height.max(1));
        if self.size != (width, height) {
            self.cells = cells(width, height);
            self.size = (width, height);
        }
        let aspect = width as f32 / height as f32;
        let pointer = [frame.pointer[0] * aspect, frame.pointer[1]];
        let palette = PALETTE.map(rgb);
        let mut out = vec![0u8; width * height * 4];
        for (index, (pixel, cell)) in out.as_chunks_mut::<4>().0.iter_mut().zip(&self.cells).enumerate() {
            let phase = cell.distance * RINGS - frame.time * RISE * RINGS;
            let offset = phase - phase.round();
            let ring = (-(offset / RING_WIDTH).powi(2)).exp() * cell.ring;
            let mut value = cell.base + ring;
            if frame.glow > 0.001 {
                let dx = cell.at[0] - pointer[0];
                let dy = cell.at[1] - pointer[1];
                let near = (-(dx * dx + dy * dy) / 0.02).exp();
                value += frame.glow * near * (0.12 + 0.5 * ring);
            }
            // Na abertura os arcos saem da fonte até a borda; além do alcance, nada.
            let edge = frame.reach * 1.6 - cell.distance;
            value *= (edge / 0.12).clamp(0.0, 1.0);
            let value = value.clamp(0.0, 1.0);
            if value <= 0.004 {
                continue;
            }
            let noise = (hash(index as u32, frame.seed) - 0.5) * GRAIN;
            let color = shade(&palette, value);
            let channel = |c: f32| ((c + noise).clamp(0.0, 1.0) * 255.0).round() as u8;
            let alpha = (value.powf(0.8) * 255.0).round() as u8;
            pixel.copy_from_slice(&[channel(color[2]), channel(color[1]), channel(color[0]), alpha]);
        }
        out
    }
}

fn cells(width: usize, height: usize) -> Vec<Cell> {
    let aspect = width as f32 / height as f32;
    // A fonte fica um pouco abaixo da borda de baixo, no centro.
    let source = [0.5 * aspect, 1.06];
    (0..width * height)
        .map(|index| {
            let at = [
                ((index % width) as f32 + 0.5) / height as f32,
                ((index / width) as f32 + 0.5) / height as f32,
            ];
            let dx = at[0] - source[0];
            let dy = source[1] - at[1];
            let distance = dx.hypot(dy);
            // 1 na vertical, caindo para os lados; abaixo da fonte não há nada.
            let upward = (dy / distance.max(1e-4)).max(0.0);
            let cone = upward.powf(1.6);
            let fade = (-distance * 1.1).exp();
            Cell {
                distance,
                base: 0.42 * (-distance * 3.2).exp() + 0.1 * cone * fade,
                ring: 0.75 * cone * fade,
                at,
            }
        })
        .collect()
}

fn rgb(hex: u32) -> [f32; 3] {
    [(hex >> 16) & 0xff, (hex >> 8) & 0xff, hex & 0xff].map(|c| c as f32 / 255.0)
}

/// A cor da rampa em `value`, de 0 a 1, interpolando entre as duas cores vizinhas.
fn shade(palette: &[[f32; 3]; 5], value: f32) -> [f32; 3] {
    let x = value * (palette.len() - 1) as f32;
    let index = (x.floor() as usize).min(palette.len() - 2);
    let t = x - index as f32;
    let (a, b) = (palette[index], palette[index + 1]);
    [0, 1, 2].map(|c| a[c] + (b[c] - a[c]) * t)
}

/// Ruído de 0 a 1 por pixel e por quadro.
fn hash(index: u32, seed: u32) -> f32 {
    let mut x = index.wrapping_mul(0x9e37_79b9) ^ seed.wrapping_mul(0x85eb_ca6b);
    x ^= x >> 16;
    x = x.wrapping_mul(0x7feb_352d);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846c_a68b);
    x ^= x >> 16;
    x as f32 / u32::MAX as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: usize = 64;
    const H: usize = 40;

    fn render_after(sonar: &mut Sonar, renderer: &mut Renderer, seconds: f32) -> Vec<u8> {
        for _ in 0..(seconds / 0.05) as usize {
            sonar.step(0.05, None);
        }
        renderer.render(&sonar.frame(), W, H)
    }

    fn row_alpha(frame: &[u8], row: usize) -> u32 {
        frame[row * W * 4..(row + 1) * W * 4]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| u32::from(p[3]))
            .sum()
    }

    #[test]
    fn given_the_opening_when_rendering_then_the_field_starts_empty_and_later_glows_from_the_bottom() {
        let mut sonar = Sonar::default();
        let mut renderer = Renderer::default();
        let start = render_after(&mut sonar, &mut renderer, 0.0);
        assert_eq!(start.as_chunks::<4>().0.iter().filter(|p| p[3] > 0).count(), 0);
        let later = render_after(&mut sonar, &mut renderer, 4.0);
        assert!(row_alpha(&later, H - 2) > row_alpha(&later, 1));
        assert!(later.as_chunks::<4>().0.iter().filter(|p| p[3] > 8).count() > W * H / 4);
    }

    #[test]
    fn given_time_passing_when_rendering_then_the_arcs_move() {
        let mut sonar = Sonar::default();
        let mut renderer = Renderer::default();
        let first = render_after(&mut sonar, &mut renderer, 4.0);
        let second = render_after(&mut sonar, &mut renderer, 1.0);
        assert_ne!(first, second);
    }

    #[test]
    fn given_a_pointer_when_stepping_then_the_glow_rises_and_fades_after_it_leaves() {
        let mut sonar = Sonar::default();
        for _ in 0..40 {
            sonar.step(0.05, Some([0.3, 0.4]));
        }
        assert!(sonar.frame().glow > 0.9);
        for _ in 0..200 {
            sonar.step(0.05, None);
        }
        assert!(sonar.frame().glow < 0.001);
    }

    #[test]
    fn given_the_ramp_when_reading_the_ends_then_they_are_the_first_and_last_colours() {
        let palette = PALETTE.map(rgb);
        assert_eq!(shade(&palette, 0.0), palette[0]);
        let top = shade(&palette, 1.0);
        assert!((0..3).all(|c| (top[c] - palette[4][c]).abs() < 1e-6));
    }
}
