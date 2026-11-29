//! Simulador genérico guiado pela especificação (`camazotz simulate`) e teste diferencial contra o alvo real
//! (`camazotz diff`). Cada resposta do simulador registra o nível de fidelidade que a produziu e, quando cai para
//! replay, o motivo.
//!
//! Validação: [`run_diff`] compara dois alvos campo a campo, [`measure_coverage`] mede quanto da captura a
//! especificação explica e [`run_acceptance`] confere se o script de um cliente completa a sessão. O simulador em si
//! ainda não tem implementação: ver `docs/roadmap.md`.

mod acceptance;
mod coverage;
mod diff;
mod diff_compare;
mod diff_link;
mod diff_rules;

pub use acceptance::{AcceptanceReport, Expectation, ScriptStep, StepFailure, evaluate_script, run_acceptance};
pub use coverage::{
    CapturedMessage, CoverageReport, FieldViolation, TypeCoverage, UnexplainedMessage, UnexplainedReason,
    measure_coverage,
};
pub use diff::{DiffConfig, DiffError, DiffReport, FieldDivergences, compare_replies, run_diff};
pub use diff_compare::{Divergence, DivergenceKind, Warning};
pub use diff_link::{Link, LinkError, LinkOptions, Reply, ResponseFraming, Target};
