//! Saídas geradas a partir da especificação: relatório legível, diagrama de estados, dissector para o Wireshark e o
//! crate Rust de um simulador independente.
//!
//! Hoje estão implementados o relatório (`report`) e o diagrama de estados (`diagram`): ver `docs/roadmap.md`.

mod diagram;
mod report;

pub use diagram::{DiagramError, DiagramFormat, render_diagram};
pub use report::{EntropyFlag, LOW_CONFIDENCE_THRESHOLD, MAX_EXAMPLES, ReportContext, render_report};
