//! Simulador genérico guiado pela especificação (`zotz simulate`) e teste diferencial contra o alvo real
//! (`zotz diff`). Cada resposta do simulador registra o nível de fidelidade que a produziu e, quando cai para
//! replay, o motivo.
//!
//! Validação: [`run_diff`] compara dois alvos campo a campo (e [`ListenConfig`] faz o mesmo com dois dispositivos que
//! discam para nós), [`measure_coverage`] mede quanto da captura a
//! especificação explica e [`run_acceptance`] confere se o script de um cliente completa a sessão.
//!
//! Esta versão traz o simulador por replay (N0–N1): lê a especificação e a gravação, casa cada mensagem recebida com
//! um tipo e um pedido gravado e responde com a resposta gravada, recalculando tamanhos e contadores. Estado e
//! tempo entram no v0.2.0.

mod acceptance;
pub mod addresses;
mod checksum;
#[cfg(feature = "cli")]
pub mod cli;
mod coverage;
mod data_plan;
mod diff;
mod diff_body;
mod diff_compare;
mod diff_link;
mod diff_listen;
mod diff_rules;
mod diff_state;
mod dynamic;
mod error;
mod events;
mod fidelity;
mod fidelity_keyed;
mod fidelity_measure;
mod fidelity_peers;
mod fidelity_rhythm;
mod framing;
mod hex;
mod hooks;
mod hooks_apply;
mod identity;
mod instances;
mod json_body;
mod log;
mod matcher;
mod plan;
mod proof;
mod recording;
mod schedule;
mod selector;
mod session;
mod session_id;
mod state;
mod store;
mod timestamp;
mod timing;
mod tlv_body;
mod wire;

pub use acceptance::{AcceptanceReport, Expectation, ScriptStep, StepFailure, evaluate_script, run_acceptance};
pub use coverage::{
    CapturedMessage, CoverageReport, FieldViolation, TypeCoverage, UnexplainedMessage, UnexplainedReason,
    measure_coverage,
};
pub use diff::{
    DiffConfig, DiffError, DiffReport, FieldDivergences, compare_peer_replies, compare_replies, compare_replies_to,
    run_diff,
};
pub use diff_compare::{Divergence, DivergenceKind, Warning};
pub use diff_link::{AsciiAnchor, Link, LinkError, LinkOptions, Reply, ResponseFraming, Target};
pub use diff_listen::{ListenConfig, ListenOutcome, ListenedPair, ListenedReplies};
pub use diff_state::{StateDivergence, Verdict};
pub use error::SimError;
pub use events::EventScript;
pub use fidelity::{
    Baseline, Comparison, FidelityReport, KeyedChange, KeyedType, Level, Levels, Mode, RequestKeyed, RhythmNote, Score,
    TypeFidelity,
};
pub use fidelity_measure::{DEFAULT_SHUFFLE_SEED, DEFAULT_TOLERANCE, MeasureOptions, measure_simulator};
pub use fidelity_peers::{run_fidelity_targets, score_peer_replies};
pub use hooks::{
    Call, ConnectionUpgrade, DeviceStream, HookReply, Hooks, NoHooks, Rejection, ReplyEdit, SessionClosed,
    SessionOpened, StreamCommand, StreamItem, StreamSource, UpgradeReply, UpgradedConnection, WriteDecision,
};
pub use identity::{Identity, IdentityError};
pub use instances::{Fleet, FleetConfig, InstanceInfo};
pub use log::{Clock, LogDetail, SessionLog, format_utc};
pub use plan::{Frame, Plan, PlanClock, Reply as PlanReply, Response, SessionState, StateStep, StateTrace, Unprompted};
pub use recording::{RecordedMessage, Recording};
pub use session::{Options, Simulator};
pub use session_id::SessionIdGenerator;
pub use state::{DeviationKind, StatePolicy};
pub use store::{
    DEFAULT_DEVICE, DeviceStore, StoreError, Values, devices_in, reset as reset_store, show as show_store,
};
pub use timing::TimingMode;
