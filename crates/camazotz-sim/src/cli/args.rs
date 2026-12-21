//! As opções do simulador na linha de comando. Os comentários em inglês são o texto do `--help`.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;

use super::profile::TargetArgs;
use super::source::{Source, Sources};
use crate::{LogDetail, StatePolicy, TimingMode};

/// Maior janela de retransmissão UDP aceita: uma hora.
const MAX_UDP_RETRANSMIT_MS: u64 = 3_600_000;

// O `about` vazio impede que o comentário de cada struct achatada vire o texto de ajuda do comando.

/// Todas as opções do `camazotz simulate`: as fontes obrigatórias e as opções de execução.
#[derive(Debug, Args)]
#[command(about = None, long_about = None)]
pub struct SimulateArgs {
    /// De onde vêm a especificação e a gravação.
    #[command(flatten)]
    pub sources: SourceArgs,
    /// Como simular.
    #[command(flatten)]
    pub options: SimulateOptions,
}

/// As fontes em arquivo, obrigatórias.
#[derive(Debug, Args)]
#[command(about = None, long_about = None)]
pub struct SourceArgs {
    /// Specification (JSON) produced by `infer`.
    #[arg(long, value_name = "FILE")]
    pub spec: PathBuf,
    /// Conversation to replay: a capture, a relay recording, or JSON lines of already separated messages.
    #[arg(long, value_name = "FILE")]
    pub recording: PathBuf,
}

impl SourceArgs {
    /// As fontes para o [`run`](super::run).
    pub fn sources(&self) -> Sources {
        Sources {
            spec: Source::File(self.spec.clone()),
            recording: Source::File(self.recording.clone()),
            manifest: None,
        }
    }
}

/// As opções de execução, sem as fontes: o que um executável com as fontes embutidas também aceita.
#[derive(Debug, Clone, Args)]
#[command(about = None, long_about = None)]
pub struct SimulateOptions {
    /// Act as the device and listen on this address.
    #[arg(long, value_name = "ADDR", group = "mode")]
    pub listen: Option<SocketAddr>,
    /// Act as the device and dial this address.
    #[arg(long, value_name = "ADDR", group = "mode")]
    pub connect: Option<SocketAddr>,
    /// Session log (JSON lines). Without it the log goes to stdout.
    #[arg(long, value_name = "FILE")]
    pub log: Option<PathBuf>,
    /// What to do with a request the specification's state machine does not expect in the current state: `lenient`
    /// answers by replay and logs the deviation; `strict` does not answer, logs it, and keeps the loop closed until
    /// the handshake and authentication are done.
    #[arg(long, value_name = "POLICY", default_value = "lenient")]
    pub state_policy: StatePolicy,
    /// How the simulator treats the timing measured in the capture: `recorded` (response delays, rhythm of
    /// device-initiated messages, silence, reconnection), `none` (as fast as possible) or `scaled:F` (F times the
    /// recorded durations).
    #[arg(long, value_name = "MODE", default_value = "recorded")]
    pub timing: TimingMode,
    /// Seed of the timing jitter; the same seed repeats the same run. Without it a new seed is drawn and printed.
    #[arg(long, value_name = "N")]
    pub seed: Option<u64>,
    /// Scripted device-initiated messages (TOML, or JSON when the file ends in `.json`).
    #[arg(long, value_name = "FILE")]
    pub events: Option<PathBuf>,
    /// Directory that keeps the device's data between runs, one editable JSON file per device. Without it the
    /// state lives in memory and is lost on exit.
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// File whose first line is the password of the recorded client. When a request proves the password with a digest
    /// over its own values, the simulator checks that digest and answers a wrong one with the recorded refusal.
    #[arg(long, value_name = "FILE")]
    pub password_file: Option<PathBuf>,
    /// Serial the simulated device reports instead of the recorded one (same width; text).
    #[arg(long, value_name = "SERIAL", conflicts_with = "identity_file")]
    pub serial: Option<String>,
    /// MAC address the simulated device reports instead of the recorded one (12 hex digits, any separator).
    #[arg(long, value_name = "MAC", conflicts_with = "identity_file")]
    pub mac: Option<String>,
    /// JSON file with an identity (`{"serial": ..., "mac": ...}`) or a list of them, one per instance.
    #[arg(long, value_name = "FILE")]
    pub identity_file: Option<PathBuf>,
    /// Seed of the fictitious identity used for whatever the identity does not give (same seed, same identity).
    #[arg(long, value_name = "N", default_value_t = 0)]
    pub identity_seed: u64,
    /// Serve an identifier seen in the capture. Without an identity, serve the recorded one as is.
    #[arg(long)]
    pub allow_captured_identity: bool,
    /// Simulate N devices in this process, each with its own identity and state (server role: one port per instance,
    /// from the listen port up; when the ports run out, the next IP address from the same port).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    pub instances: Option<u32>,
    /// UDP server role: an identical request within this many milliseconds of the previous one is a retransmission
    /// and gets the same response (1 to 3600000). Only request types whose responses echo the request id count.
    /// Without it the window is twice the recorded response time, and never under 1 s.
    #[arg(long, value_name = "MS", value_parser = clap::value_parser!(u64).range(1..=MAX_UDP_RETRANSMIT_MS))]
    pub udp_retransmit_ms: Option<u64>,
    /// A request of a known type that resembles no recorded request closely enough gets the response of the most
    /// similar recorded request of its type (logged as `loose`) instead of no response. Use it with a client other
    /// than the recorded one, which changes headers, prefixes and order. A wrong password is still refused.
    #[arg(long)]
    pub loose_match: bool,
    /// How much the session log records: `full` (every message with its bytes), `sessions` (no messages: seeds,
    /// session ends, deviations, hooks, notes, errors and stats) or `errors` (errors, notes and stats only).
    #[arg(long, value_name = "DETAIL", default_value = "full")]
    pub log_detail: LogDetail,
    /// Every SECONDS seconds, write a `stats` entry to the session log with the counts of that window: messages
    /// received and sent, unanswered requests, errors, sessions opened, closed and open, and messages sent by type
    /// (1 to 3600). Counts include what `--log-detail` leaves out.
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub stats: Option<u64>,
    /// Client role (`--connect`): do not dial again when the connection ends. By default the simulator redials after
    /// the recorded reconnect delay or, without a timing model, with a 1 s to 30 s exponential backoff, until Ctrl-C.
    #[arg(long)]
    pub no_reconnect: bool,
    #[command(flatten)]
    /// De que alvo é a captura: papel, porta, filtro e decifração.
    pub target: TargetArgs,
}
