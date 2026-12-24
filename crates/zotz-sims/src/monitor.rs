//! O consumo de um processo, lido do `/proc` (Linux). Em outro sistema a leitura não existe e devolve `None`.

use std::fs;
use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;

use serde::Serialize;

/// Uma leitura do consumo de um processo.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Usage {
    /// Tempo de CPU acumulado, em segundos (usuário e sistema).
    pub cpu_seconds: f64,
    /// Memória residente, em bytes.
    pub rss_bytes: u64,
    /// Pico da memória residente, em bytes.
    pub peak_rss_bytes: u64,
    /// Threads do processo.
    pub threads: u32,
}

/// O consumo atual do processo `pid`.
pub fn usage(pid: u32) -> Option<Usage> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    // Os campos depois do nome, que vem entre parênteses e pode ter espaços: utime e stime são o 12º e o 13º.
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let ticks: u64 = fields.get(11)?.parse::<u64>().ok()? + fields.get(12)?.parse::<u64>().ok()?;
    let kib = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse::<u64>().ok())
    };
    Some(Usage {
        cpu_seconds: ticks as f64 / clock_ticks() as f64,
        rss_bytes: kib("VmRSS:").unwrap_or(0) * 1024,
        peak_rss_bytes: kib("VmHWM:").unwrap_or(0) * 1024,
        threads: kib("Threads:").and_then(|count| u32::try_from(count).ok()).unwrap_or(0),
    })
}

/// Tiques de CPU por segundo (`getconf CLK_TCK`, 100 quando não se lê).
fn clock_ticks() -> u64 {
    static TICKS: OnceLock<u64> = OnceLock::new();
    *TICKS.get_or_init(|| {
        Command::new("getconf")
            .arg("CLK_TCK")
            .output()
            .ok()
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .and_then(|text| text.trim().parse().ok())
            .filter(|ticks| *ticks > 0)
            .unwrap_or(100)
    })
}

/// Duas leituras seguidas viram uso de CPU em porcentagem de um núcleo.
#[derive(Debug, Clone, Copy)]
pub struct CpuMeter {
    last: Option<(Instant, f64)>,
}

impl Default for CpuMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuMeter {
    /// Um medidor ainda sem leitura.
    pub fn new() -> Self {
        Self { last: None }
    }

    /// Registra a leitura e devolve a porcentagem de um núcleo desde a anterior (`None` na primeira).
    pub fn sample(&mut self, at: Instant, cpu_seconds: f64) -> Option<f64> {
        let percent = self.last.and_then(|(before, seconds)| {
            let elapsed = at.saturating_duration_since(before).as_secs_f64();
            (elapsed > 0.0).then(|| ((cpu_seconds - seconds).max(0.0) / elapsed) * 100.0)
        });
        self.last = Some((at, cpu_seconds));
        percent
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn given_two_samples_when_metering_then_the_difference_is_a_percentage_of_one_core() {
        let mut meter = CpuMeter::new();
        let start = Instant::now();
        assert_eq!(meter.sample(start, 10.0), None);
        let percent = meter.sample(start + Duration::from_secs(2), 11.0).unwrap();
        assert!((percent - 50.0).abs() < 1e-9);
    }

    #[test]
    fn given_this_process_when_reading_usage_on_linux_then_memory_and_threads_are_positive() {
        if !std::path::Path::new("/proc/self/stat").exists() {
            return;
        }
        let read = usage(std::process::id()).unwrap();
        assert!(read.rss_bytes > 0);
        assert!(read.peak_rss_bytes >= read.rss_bytes);
        assert!(read.threads >= 1);
    }
}
