//! Saídas geradas a partir da especificação: relatório legível, diagrama de estados, dissector para o Wireshark e o
//! crate Rust de um simulador independente.
//!
//! Hoje só o relatório (`report`) está implementado: ver `docs/roadmap.md`.

mod report;

pub use report::{EntropyFlag, LOW_CONFIDENCE_THRESHOLD, MAX_EXAMPLES, ReportContext, render_report};
