//! Canal de controle local do relay: é por ele que `camazotz mark` marca o início de uma ação durante a gravação.
//!
//! O canal é um socket Unix no caminho dado em [`RelayConfig::control`](super::RelayConfig::control), com permissão
//! `0600` (só o dono fala com o relay). O protocolo é uma linha de texto por conexão:
//!
//! ```text
//! MARK <ação>\n   começa a ação (encerra a anterior)      ->  OK\n
//! END\n           encerra a ação aberta                    ->  OK\n
//! qualquer erro                                            ->  ERR <motivo>\n
//! ```
//!
//! A marca entra na gravação pela mesma fila dos blocos de tráfego, então a ordem do arquivo é a ordem em que o relay
//! viu as coisas, sem alinhar relógios. O relay é o dono do socket: cria ao subir e remove ao encerrar.

use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

use super::recording::{Entry, Mark, check_action, MAX_ACTION};
use super::Clock;

/// Prazo para o cliente do canal mandar a linha e receber a resposta.
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
/// Comando mais longo aceito: `MARK ` mais a maior ação mais o fim de linha.
const MAX_LINE: usize = "MARK ".len() + MAX_ACTION + 2;
/// Conexões de controle atendidas ao mesmo tempo; as excedentes são fechadas.
pub(super) const MAX_CONTROL_CONNECTIONS: usize = 8;

/// Comando do canal de controle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Começa a ação (a anterior termina).
    Mark(String),
    /// Encerra a ação aberta.
    End,
}

impl Command {
    fn to_line(&self) -> String {
        match self {
            Self::Mark(action) => format!("MARK {action}\n"),
            Self::End => "END\n".to_string(),
        }
    }

    fn parse(line: &str) -> Result<Self, String> {
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line == "END" {
            return Ok(Self::End);
        }
        match line.strip_prefix("MARK ") {
            Some(action) => check_action(action)
                .map(|()| Self::Mark(action.to_string()))
                .map_err(|e| e.to_string()),
            None => Err("unknown command (expected `MARK <action>` or `END`)".to_string()),
        }
    }
}

/// Falha de quem fala com o canal (`camazotz mark`).
#[derive(Debug)]
pub enum ControlError {
    /// Não foi possível conectar: o relay não está rodando ou o caminho está errado.
    Connect(PathBuf, io::Error),
    /// A conversa falhou ou estourou o prazo.
    Io(io::Error),
    /// O relay recusou o comando.
    Refused(String),
    /// Nome de ação inválido (checado antes de conectar).
    InvalidAction(String),
}

impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(path, e) => write!(f, "cannot reach a relay at {}: {e}", path.display()),
            Self::Io(e) => write!(f, "control channel error: {e}"),
            Self::Refused(reason) => write!(f, "the relay refused the command: {reason}"),
            Self::InvalidAction(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for ControlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(_, e) | Self::Io(e) => Some(e),
            Self::Refused(_) | Self::InvalidAction(_) => None,
        }
    }
}

pub(super) type Stream = UnixStream;

/// Socket do canal; remove o arquivo ao ser descartado.
pub(super) struct ControlListener {
    listener: UnixListener,
    path: PathBuf,
}

impl ControlListener {
    /// Cria o socket em `path`. Um socket que sobrou de um relay morto é removido; um que ainda responde é erro.
    pub(super) fn bind(path: &Path) -> io::Result<Self> {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                ));
            }
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("another relay is already listening on {}", path.display()),
                ));
            }
            std::fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
        })
    }

    pub(super) async fn accept(&self) -> io::Result<Stream> {
        self.listener.accept().await.map(|(stream, _)| stream)
    }
}

impl Drop for ControlListener {
    fn drop(&mut self) {
        // Melhor esforço: se o arquivo já sumiu não há o que limpar.
        std::fs::remove_file(&self.path).ok();
    }
}

/// Atende uma conexão: lê um comando, grava a marca e responde.
pub(super) async fn serve(stream: Stream, clock: Clock, records: mpsc::Sender<Entry>) {
    // Falha de E/S com o cliente do canal não afeta a gravação; ele vê o erro do lado dele.
    tokio::time::timeout(CONTROL_TIMEOUT, serve_inner(stream, clock, records))
        .await
        .ok();
}

async fn serve_inner(stream: UnixStream, clock: Clock, records: mpsc::Sender<Entry>) -> io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    BufReader::new(read.take(MAX_LINE as u64)).read_line(&mut line).await?;
    let reply = match Command::parse(&line) {
        Err(reason) => format!("ERR {reason}\n"),
        Ok(command) => {
            let action = match command {
                Command::Mark(action) => Some(action),
                Command::End => None,
            };
            let mark = Mark {
                timestamp_ns: clock(),
                action,
            };
            match records.send(Entry::Mark(mark)).await {
                Ok(()) => "OK\n".to_string(),
                Err(_) => "ERR recording stopped\n".to_string(),
            }
        }
    };
    write.write_all(reply.as_bytes()).await?;
    write.shutdown().await
}

/// Manda um comando ao relay que escuta em `path` e espera a resposta.
pub async fn send_command(path: &Path, command: &Command) -> Result<(), ControlError> {
    if let Command::Mark(action) = command {
        check_action(action).map_err(|e| ControlError::InvalidAction(e.to_string()))?;
    }
    let talk = async {
        let mut stream = UnixStream::connect(path)
            .await
            .map_err(|e| ControlError::Connect(path.to_path_buf(), e))?;
        stream
            .write_all(command.to_line().as_bytes())
            .await
            .map_err(ControlError::Io)?;
        let mut reply = String::new();
        BufReader::new(stream.take(MAX_LINE as u64))
            .read_line(&mut reply)
            .await
            .map_err(ControlError::Io)?;
        Ok::<_, ControlError>(reply)
    };
    let reply = tokio::time::timeout(CONTROL_TIMEOUT, talk)
        .await
        .map_err(|_| ControlError::Io(io::Error::new(io::ErrorKind::TimedOut, "no answer from the relay")))??;
    let reply = reply.trim_end();
    match reply.strip_prefix("ERR ") {
        _ if reply == "OK" => Ok(()),
        Some(reason) => Err(ControlError::Refused(reason.to_string())),
        None => Err(ControlError::Refused(format!("unexpected answer `{reply}`"))),
    }
}
