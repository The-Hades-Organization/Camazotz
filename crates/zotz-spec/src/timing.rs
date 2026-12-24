//! Modelo de tempo inferido das capturas: ritmo de cada tipo, tempo de resposta, silêncio antes do fechamento e atraso
//! de reconexão. É o que o simulador do N4 reproduz.

use serde::{Deserialize, Serialize};

use crate::error::SpecError;

/// Estatística de uma duração observada, em milissegundos.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DurationStats {
    /// Quantas medidas sustentam os números.
    pub samples: u32,
    pub mean_ms: f64,
    /// Desvio padrão populacional; zero com uma medida só.
    pub stddev_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
}

/// Arredonda para o microssegundo: o JSON volta idêntico (um decimal longo pode não reler no mesmo `f64`) e a
/// captura não mede com mais precisão que isso.
fn round_us(ms: f64) -> f64 {
    (ms * 1000.0).round() / 1000.0
}

impl DurationStats {
    /// Estatística de um conjunto de medidas em ms; `None` sem medidas ou com valor não finito ou negativo.
    pub fn from_samples(samples: &[f64]) -> Option<Self> {
        if samples.is_empty() || samples.iter().any(|value| !value.is_finite() || *value < 0.0) {
            return None;
        }
        let count = samples.len() as f64;
        let mean = samples.iter().sum::<f64>() / count;
        let variance = samples.iter().map(|value| (value - mean).powi(2)).sum::<f64>() / count;
        Some(Self {
            samples: u32::try_from(samples.len()).unwrap_or(u32::MAX),
            mean_ms: round_us(mean),
            stddev_ms: round_us(variance.sqrt()),
            min_ms: round_us(samples.iter().copied().fold(f64::INFINITY, f64::min)),
            max_ms: round_us(samples.iter().copied().fold(0.0, f64::max)),
        })
    }

    fn validate(&self, what: &str) -> Result<(), SpecError> {
        let finite = [self.mean_ms, self.stddev_ms, self.min_ms, self.max_ms]
            .iter()
            .all(|value| value.is_finite() && *value >= 0.0);
        // Folga de arredondamento: a média de valores iguais pode sair um ulp fora de [min, max].
        let slack = 1e-6 * self.max_ms.max(1.0);
        if self.samples == 0
            || !finite
            || self.min_ms > self.max_ms
            || self.mean_ms < self.min_ms - slack
            || self.mean_ms > self.max_ms + slack
        {
            return Err(SpecError::Invalid(format!("timing: invalid statistics for {what}")));
        }
        Ok(())
    }
}

/// Tempo observado de um tipo de mensagem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypeTiming {
    /// `id` do tipo de mensagem.
    pub message: String,
    /// Intervalo entre mensagens consecutivas do tipo na mesma sessão (keepalive, polling).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<DurationStats>,
    /// Tempo entre o pedido e esta resposta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_time: Option<DurationStats>,
}

/// A seção `timing` da especificação.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TimingModel {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<TypeTiming>,
    /// Silêncio entre a última mensagem de uma sessão e o fechamento dela.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout: Option<DurationStats>,
    /// Tempo entre o fim de uma sessão e o começo da seguinte (o dispositivo que disca de novo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnect_delay: Option<DurationStats>,
}

impl TimingModel {
    /// O tempo registrado do tipo `message`.
    pub fn of(&self, message: &str) -> Option<&TypeTiming> {
        self.types.iter().find(|timing| timing.message == message)
    }

    /// Sem nenhuma medida: a seção não precisa existir.
    pub fn is_empty(&self) -> bool {
        self.types.is_empty() && self.idle_timeout.is_none() && self.reconnect_delay.is_none()
    }

    pub(crate) fn validate(&self, known: impl Fn(&str) -> bool) -> Result<(), SpecError> {
        for timing in &self.types {
            if !known(&timing.message) {
                return Err(SpecError::Invalid(format!(
                    "timing names `{}`, which is not a message type of the specification",
                    timing.message
                )));
            }
            for (label, stats) in [("interval", &timing.interval), ("response time", &timing.response_time)] {
                if let Some(stats) = stats {
                    stats.validate(&format!("the {label} of `{}`", timing.message))?;
                }
            }
        }
        for (label, stats) in [
            ("idle timeout", &self.idle_timeout),
            ("reconnect delay", &self.reconnect_delay),
        ] {
            if let Some(stats) = stats {
                stats.validate(label)?;
            }
        }
        Ok(())
    }
}
