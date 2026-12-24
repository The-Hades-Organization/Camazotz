//! Agenda de uma sessão: mensagens periódicas no ritmo medido (com jitter), script de eventos e atraso de resposta.
//! O sorteio vem de uma semente, para a sessão poder ser reproduzida.

use std::collections::VecDeque;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::time::Duration;

use tokio::time::Instant;

use crate::events::PreparedEvent;
use crate::plan::{Plan, Response, SessionState};
use crate::timing::{TimingMode, period, sample};

/// Gerador pseudoaleatório pequeno (SplitMix64): dá a mesma sequência para a mesma semente em qualquer versão.
#[derive(Debug, Clone)]
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniforme em `(0, 1)`, sem os extremos.
    fn unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }

    /// Normal padrão (Box-Muller).
    pub(crate) fn normal(&mut self) -> f64 {
        let (u, v) = (self.unit(), self.unit());
        (-2.0 * u.ln()).sqrt() * (std::f64::consts::TAU * v).cos()
    }
}

/// Semente nova quando o usuário não dá uma: o `RandomState` do sistema já vem de entropia do sistema operacional.
pub(crate) fn random_seed() -> u64 {
    RandomState::new().build_hasher().finish()
}

/// Semente da sessão `session` a partir da semente base: sessões diferentes sorteiam diferente, e a mesma sessão
/// repete com a mesma base.
pub(crate) fn session_seed(base: u64, session: u64) -> u64 {
    Rng::new(base ^ session.wrapping_mul(0xD6E8_FEB8_6659_FD93)).next_u64()
}

/// Mensagem que o simulador manda sem pedido, com o que o log registra.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Spontaneous {
    pub response: Response,
    pub detail: String,
}

#[derive(Debug)]
struct Slot {
    /// Índice em `TimingPlan::periodic`.
    periodic: usize,
    next_at: Instant,
}

/// O que a sessão agenda além do que o plano já sabe (ordem gravada): ritmo periódico, eventos e atraso de resposta.
#[derive(Debug)]
pub(crate) struct Runtime {
    rng: Rng,
    mode: TimingMode,
    slots: Vec<Slot>,
    events: VecDeque<(Instant, usize)>,
}

impl Runtime {
    /// `follow` liga o ritmo medido; os eventos do script saem em qualquer modo.
    pub(crate) fn new(plan: &Plan, mode: TimingMode, seed: u64, begin: Instant, events: &[PreparedEvent]) -> Self {
        let slots = if mode.follows_recording() {
            plan.timing()
                .periodic
                .iter()
                .enumerate()
                .map(|(periodic, item)| Slot {
                    periodic,
                    next_at: begin + mode.apply(item.first_delay),
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut queue: Vec<(Instant, usize)> = events
            .iter()
            .enumerate()
            .map(|(index, event)| (begin + event.at, index))
            .collect();
        queue.sort_by_key(|(at, _)| *at);
        Self {
            rng: Rng::new(seed),
            mode,
            slots,
            events: queue.into(),
        }
    }

    /// O ritmo periódico está ligado nesta sessão (o plano então não repete sozinho esses tipos)?
    pub(crate) fn drives_periodic(&self) -> bool {
        !self.slots.is_empty()
    }

    /// Quando a próxima mensagem periódica ou de evento fica devida.
    pub(crate) fn next_at(&self) -> Option<Instant> {
        let slot = self.slots.iter().map(|slot| slot.next_at).min();
        let event = self.events.front().map(|(at, _)| *at);
        slot.into_iter().chain(event).min()
    }

    /// As mensagens devidas em `now`: eventos do script e periódicas, na ordem do instante.
    pub(crate) fn due(
        &mut self,
        plan: &Plan,
        state: &mut SessionState,
        events: &[PreparedEvent],
        now: Instant,
    ) -> Vec<Spontaneous> {
        let mut due: Vec<(Instant, Spontaneous)> = Vec::new();
        while let Some(&(at, index)) = self.events.front()
            && at <= now
        {
            self.events.pop_front();
            let event = &events[index];
            let response = plan.spontaneous(state, event.kind, &event.bytes, event.shift);
            due.push((
                at,
                Spontaneous {
                    response,
                    detail: format!("scripted event: {}", event.label),
                },
            ));
        }
        for slot in &mut self.slots {
            let item = &plan.timing().periodic[slot.periodic];
            if slot.next_at > now {
                continue;
            }
            let at = slot.next_at;
            let step = period(&item.interval, self.mode, &mut self.rng);
            // Mensagens atrasadas (sessão parada) não saem em rajada: a seguinte conta a partir de agora.
            slot.next_at = (at + step).max(now + Duration::from_millis(1).min(step));
            due.push((
                at,
                Spontaneous {
                    response: plan.spontaneous(state, item.kind, &item.bytes, None),
                    detail: format!("device-initiated: {}; periodic", item.basis.as_str()),
                },
            ));
        }
        due.sort_by_key(|(at, _)| *at);
        due.into_iter().map(|(_, item)| item).collect()
    }

    /// Quanto esperar antes de mandar `response`: o tempo de resposta medido do tipo, sorteado e ajustado pelo modo.
    pub(crate) fn response_delay(&mut self, plan: &Plan, response: &Response) -> Duration {
        if !self.mode.follows_recording() {
            return Duration::ZERO;
        }
        let Some(stats) = plan
            .kind_of(&response.type_id)
            .and_then(|kind| plan.timing().response.get(&kind))
        else {
            return Duration::ZERO;
        };
        self.mode.apply(sample(stats, &mut self.rng))
    }

    /// Atraso até a próxima reconexão, sorteado do modelo; `None` sem modelo ou com o tempo desligado.
    pub(crate) fn reconnect_delay(&mut self, plan: &Plan) -> Option<Duration> {
        let stats = plan.timing().reconnect_delay?;
        self.mode
            .follows_recording()
            .then(|| self.mode.apply(sample(&stats, &mut self.rng)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_seed_gives_the_same_sequence() {
        let draw = |seed| {
            let mut rng = Rng::new(seed);
            (0..5).map(|_| rng.next_u64()).collect::<Vec<_>>()
        };
        assert_eq!(draw(42), draw(42));
        assert_ne!(draw(42), draw(43));
    }

    #[test]
    fn a_session_seed_depends_on_the_session() {
        assert_eq!(session_seed(9, 1), session_seed(9, 1));
        assert_ne!(session_seed(9, 1), session_seed(9, 2));
    }

    #[test]
    fn unseeded_runs_differ() {
        assert_ne!(random_seed(), random_seed());
    }

    #[test]
    fn the_normal_draw_is_centered() {
        let mut rng = Rng::new(1);
        let mean = (0..4000).map(|_| rng.normal()).sum::<f64>() / 4000.0;
        assert!(mean.abs() < 0.1, "{mean}");
    }
}
