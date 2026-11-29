//! Simulador genérico guiado pela especificação (`camazotz simulate`) e teste diferencial contra o alvo real
//! (`camazotz diff`). Cada resposta do simulador registra o nível de fidelidade que a produziu e, quando cai para
//! replay, o motivo.
//!
//! Esta versão traz o simulador por replay (N0–N1): lê a especificação e a gravação, casa cada mensagem recebida com
//! um tipo e um pedido gravado e responde com a resposta gravada, recalculando tamanhos e contadores. Estado e
//! tempo entram no v0.2.0.

mod dynamic;
mod error;
mod hex;
mod log;
mod matcher;
mod plan;
mod recording;
mod session;
mod wire;

pub use error::SimError;
pub use log::{Clock, SessionLog, format_utc};
pub use plan::{Frame, Plan, Reply, Response, SessionState};
pub use recording::{RecordedMessage, Recording};
pub use session::{Options, Simulator};
