//! Saídas geradas a partir da especificação: relatório legível, diagrama de estados, dissector para o Wireshark e o
//! crate Rust de um simulador independente.
//!
//! Hoje estão implementados o relatório (`report`), o diagrama de estados (`diagram`), o dissector Lua
//! (`dissector`) e o crate do simulador (`simulator`): ver `docs/roadmap.md`.

mod diagram;
mod dissector;
mod dissector_lua;
mod fuzz;
mod kaitai;
mod layout;
mod nom_crate;
mod report;
mod simulator;

pub use diagram::{DiagramError, DiagramFormat, render_diagram};
pub use dissector::{
    DissectorAnchor, DissectorError, DissectorFraming, DissectorLength, DissectorOptions, render_dissector,
};
pub use fuzz::{
    FUZZ_DEFAULT_MAX_DEPTH, FUZZ_MAX_DEPTH_RANGE, FUZZ_MAX_SESSION_STEPS, FuzzError, FuzzOptions, generate_fuzz,
};
pub use kaitai::{KaitaiError, KaitaiOptions, KsyDispatch, KsyError, KsyFile, KsyType, build_kaitai, generate_kaitai};
pub use layout::Emitted;
pub use nom_crate::{NOM_MAX_RECORDED, NomError, NomOptions, RecordedMessage, generate_nom};
pub use report::{
    EntropyFlag, LOW_AGREEMENT_THRESHOLD, LOW_CONFIDENCE_THRESHOLD, MAX_EXAMPLES, ReportContext, render_report,
};
pub use simulator::{
    CamazotzSource, ChannelsSimulatorOptions, GeneratedFile, SimulatorChannel, SimulatorError, SimulatorOptions,
    generate_channels_simulator, generate_simulator,
};
