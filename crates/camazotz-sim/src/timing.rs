//! Modo de tempo do simulador e a parte do modelo de tempo da especificação que o plano usa: ritmo das mensagens
//! espontâneas, tempo de resposta por tipo, silêncio antes do fechamento e atraso de reconexão.

use std::collections::HashMap;
use std::str::FromStr;
use std::time::Duration;

use camazotz_spec::{DurationStats, InitiativeBasis, Spec};

use crate::error::SimError;
use crate::plan::Initiated;
use crate::recording::Recording;
use crate::schedule::Rng;

/// Intervalos medidos que um tipo precisa ter para o simulador mandá-lo no ritmo (`camazotz-infer` só grava a
/// partir de dois).
const MIN_INTERVAL_SAMPLES: u32 = 2;
/// Piso do período de uma mensagem periódica: intervalo de zero viraria laço sem espera.
const MIN_PERIOD: Duration = Duration::from_millis(1);
/// Teto de um atraso sorteado: um modelo malformado não prende a sessão.
const MAX_DELAY: Duration = Duration::from_secs(3600);

/// Como o simulador trata o tempo do dispositivo.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum TimingMode {
    /// O tempo medido na captura: atraso de resposta, ritmo das mensagens espontâneas, silêncio e reconexão.
    #[default]
    Recorded,
    /// Sem atraso nem ritmo: responde na hora, e as mensagens espontâneas saem uma vez, sem espera.
    None,
    /// O tempo medido multiplicado por `f` (maior que zero): `0.1` é dez vezes mais rápido.
    Scaled(f64),
}

impl TimingMode {
    /// `recorded`, `none` ou `scaled:<f>`, com `f` finito e maior que zero.
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim() {
            "recorded" => Ok(Self::Recorded),
            "none" => Ok(Self::None),
            other => {
                let factor = other
                    .strip_prefix("scaled:")
                    .ok_or_else(|| format!("`{other}` is not `recorded`, `none` or `scaled:<factor>`"))?;
                let factor: f64 = factor
                    .parse()
                    .map_err(|_| format!("`{factor}` is not a number (use `scaled:<factor>`)"))?;
                if factor.is_finite() && factor > 0.0 {
                    Ok(Self::Scaled(factor))
                } else {
                    Err(format!("the scale factor must be greater than zero, got {factor}"))
                }
            }
        }
    }

    /// O tempo medido segue valendo (sozinho ou escalado)?
    pub fn follows_recording(self) -> bool {
        self != Self::None
    }

    /// Aplica o modo a uma duração medida.
    pub fn apply(self, measured: Duration) -> Duration {
        match self {
            Self::Recorded => measured,
            Self::None => Duration::ZERO,
            Self::Scaled(factor) => Duration::try_from_secs_f64(measured.as_secs_f64() * factor).unwrap_or(MAX_DELAY),
        }
        .min(MAX_DELAY)
    }

    /// A gravação com os atrasos que o modo deixa: nenhum em `none`, os medidos vezes o fator em `scaled`.
    pub fn shape(self, recording: Recording) -> Result<Recording, SimError> {
        match self {
            Self::Recorded => Ok(recording),
            Self::None => Recording::new(recording.messages().to_vec()),
            Self::Scaled(_) => {
                let delays = (0..recording.messages().len())
                    .map(|index| self.apply(recording.delay_before(index)))
                    .collect();
                recording.with_delays(delays)
            }
        }
    }
}

impl FromStr for TimingMode {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// Um tipo que o dispositivo manda por iniciativa própria e que a captura mostra periódico.
#[derive(Debug, Clone)]
pub(crate) struct Periodic {
    pub kind: usize,
    pub bytes: Vec<u8>,
    pub basis: InitiativeBasis,
    /// Espera até a primeira mensagem: a gravada, ou o intervalo médio quando a gravação não tem horários.
    pub first_delay: Duration,
    pub interval: DurationStats,
}

/// O modelo de tempo da especificação, reduzido ao que a sessão consulta.
#[derive(Debug, Clone, Default)]
pub(crate) struct TimingPlan {
    pub periodic: Vec<Periodic>,
    /// Tempo de resposta por índice do tipo de resposta.
    pub response: HashMap<usize, DurationStats>,
    pub idle_timeout: Option<DurationStats>,
    pub reconnect_delay: Option<DurationStats>,
}

impl TimingPlan {
    pub(crate) fn build(spec: &Spec, initiated: &[Initiated]) -> Self {
        let Some(model) = &spec.timing else {
            return Self::default();
        };
        let mut plan = Self {
            idle_timeout: model.idle_timeout,
            reconnect_delay: model.reconnect_delay,
            ..Self::default()
        };
        for (kind, message) in spec.messages.iter().enumerate() {
            let Some(timing) = model.of(&message.id) else { continue };
            if let Some(stats) = timing.response_time {
                plan.response.insert(kind, stats);
            }
            let (Some(interval), Some(first)) = (
                timing.interval.filter(|stats| stats.samples >= MIN_INTERVAL_SAMPLES),
                initiated.iter().find(|item| item.message_type == kind),
            ) else {
                continue;
            };
            let first_delay = if first.delay.is_zero() {
                from_ms(interval.mean_ms)
            } else {
                first.delay
            };
            plan.periodic.push(Periodic {
                kind,
                bytes: first.bytes.clone(),
                basis: first.basis,
                first_delay,
                interval,
            });
        }
        plan
    }

    /// Sem nenhuma medida: o sorteio de tempo não influi na sessão.
    pub(crate) fn is_empty(&self) -> bool {
        self.periodic.is_empty()
            && self.response.is_empty()
            && self.idle_timeout.is_none()
            && self.reconnect_delay.is_none()
    }

    pub(crate) fn is_periodic(&self, kind: usize) -> bool {
        self.periodic.iter().any(|item| item.kind == kind)
    }
}

fn from_ms(ms: f64) -> Duration {
    Duration::try_from_secs_f64(ms / 1000.0)
        .unwrap_or(MAX_DELAY)
        .min(MAX_DELAY)
}

/// Sorteia uma duração da distribuição medida: normal em torno da média, dentro de `[min, max]`. Sem desvio, a média.
pub(crate) fn sample(stats: &DurationStats, rng: &mut Rng) -> Duration {
    let drawn = if stats.stddev_ms > 0.0 {
        (stats.mean_ms + stats.stddev_ms * rng.normal()).clamp(stats.min_ms, stats.max_ms)
    } else {
        stats.mean_ms
    };
    from_ms(drawn)
}

/// Período de uma mensagem periódica depois de aplicado o modo, com o piso.
pub(crate) fn period(stats: &DurationStats, mode: TimingMode, rng: &mut Rng) -> Duration {
    mode.apply(sample(stats, rng)).max(MIN_PERIOD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_three_modes() {
        assert_eq!(TimingMode::parse("recorded"), Ok(TimingMode::Recorded));
        assert_eq!(TimingMode::parse("none"), Ok(TimingMode::None));
        assert_eq!(TimingMode::parse("scaled:0.5"), Ok(TimingMode::Scaled(0.5)));
    }

    #[test]
    fn rejects_a_bad_mode() {
        for bad in [
            "",
            "fast",
            "scaled:",
            "scaled:abc",
            "scaled:0",
            "scaled:-1",
            "scaled:inf",
            "scaled:NaN",
        ] {
            assert!(TimingMode::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn scales_durations() {
        let second = Duration::from_secs(1);
        assert_eq!(TimingMode::Recorded.apply(second), second);
        assert_eq!(TimingMode::None.apply(second), Duration::ZERO);
        assert_eq!(TimingMode::Scaled(0.25).apply(second), Duration::from_millis(250));
    }

    #[test]
    fn sampling_stays_within_the_observed_range() {
        let stats = DurationStats {
            samples: 10,
            mean_ms: 100.0,
            stddev_ms: 50.0,
            min_ms: 80.0,
            max_ms: 130.0,
        };
        let mut rng = Rng::new(7);
        for _ in 0..200 {
            let value = sample(&stats, &mut rng);
            assert!(
                value >= Duration::from_millis(80) && value <= Duration::from_millis(130),
                "{value:?}"
            );
        }
    }

    #[test]
    fn a_zero_deviation_gives_the_mean() {
        let stats = DurationStats {
            samples: 3,
            mean_ms: 250.0,
            stddev_ms: 0.0,
            min_ms: 250.0,
            max_ms: 250.0,
        };
        assert_eq!(sample(&stats, &mut Rng::new(1)), Duration::from_millis(250));
    }
}
