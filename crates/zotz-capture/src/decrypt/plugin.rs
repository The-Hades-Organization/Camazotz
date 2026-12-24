//! Cliente do protocolo de plugins de cifra: um programa externo que o Zotz sobe e com quem conversa por JSON
//! lines na entrada e na saída padrão. Processo separado: o workspace segue sem `unsafe`, o plugin pode ser escrito
//! em qualquer linguagem e uma falha dele não derruba o Zotz.
//!
//! O programa roda direto, nunca por um shell, e os argumentos vêm só de `PluginConfig::args`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{Counts, DecryptError, Method, Summary};
use crate::{Content, Direction};

/// Chave da versão do protocolo na primeira linha, e a do nome antigo do projeto.
const HELLO_KEY: &str = "zotz_decrypt";
const LEGACY_HELLO_KEY: &str = "camazotz_decrypt";
/// Versão do protocolo que este cliente fala.
const PROTOCOL_VERSION: u64 = 1;
/// Maior resposta aceita: 16 MiB.
pub const MAX_PLUGIN_ANSWER_BYTES: usize = 16 << 20;
pub const DEFAULT_PLUGIN_TIMEOUT_MS: u64 = 5_000;
pub const MIN_PLUGIN_TIMEOUT_MS: u64 = 100;
pub const MAX_PLUGIN_TIMEOUT_MS: u64 = 600_000;
/// Depois de fechar a entrada padrão o plugin tem este tempo para sair antes de ser morto.
const EXIT_GRACE: Duration = Duration::from_secs(2);
const EXIT_POLL: Duration = Duration::from_millis(10);

/// Como subir o plugin.
#[derive(Debug, Clone)]
pub struct PluginConfig {
    pub path: PathBuf,
    pub args: Vec<String>,
    /// Espera máxima por uma resposta.
    pub timeout: Duration,
    /// Tempo para sair depois de a entrada fechar.
    pub exit_grace: Duration,
}

impl PluginConfig {
    pub fn new(path: PathBuf, args: Vec<String>, timeout: Duration) -> Self {
        Self {
            path,
            args,
            timeout,
            exit_grace: EXIT_GRACE,
        }
    }
}

enum Line {
    Text(String),
    TooLong,
    Closed,
}

enum SessionState {
    Active,
    Passed,
    Dropped,
}

/// O que o plugin disse de um bloco.
enum Answer {
    Data(Vec<u8>),
    Pass,
    Error(String),
}

pub struct PluginDecryptor {
    config: PluginConfig,
    child: Child,
    // Escrita feita por uma thread própria: um plugin que para de ler não trava a leitura nem burla o prazo.
    stdin: Option<Sender<String>>,
    lines: Receiver<Line>,
    readers: Vec<JoinHandle<()>>,
    name: String,
    sessions: BTreeMap<u64, SessionState>,
    counts: Counts,
    warnings: Vec<String>,
}

fn direction_name(direction: Direction) -> &'static str {
    match direction {
        Direction::ToDevice => "client_to_device",
        Direction::FromDevice => "device_to_client",
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    super::keylog::decode_hex(text).or_else(|| text.is_empty().then(Vec::new))
}

/// Lê uma linha de até `MAX_PLUGIN_ANSWER_BYTES`; a leitura é limitada para o plugin não encher a memória.
fn read_line(reader: &mut impl BufRead) -> Line {
    let mut line = Vec::new();
    loop {
        let (consumed, done) = match reader.fill_buf() {
            Ok([]) | Err(_) => return Line::Closed,
            Ok(chunk) => match chunk.iter().position(|byte| *byte == b'\n') {
                Some(end) => {
                    line.extend_from_slice(&chunk[..end]);
                    (end + 1, true)
                }
                None => {
                    line.extend_from_slice(chunk);
                    (chunk.len(), false)
                }
            },
        };
        reader.consume(consumed);
        if line.len() > MAX_PLUGIN_ANSWER_BYTES {
            return Line::TooLong;
        }
        if done {
            return String::from_utf8(line).map_or(Line::Text(String::new()), Line::Text);
        }
    }
}

impl PluginDecryptor {
    pub fn start(config: PluginConfig) -> Result<Self, DecryptError> {
        let shown = config.path.display().to_string();
        // Todo programa de plugin é executado com os privilégios do usuário, venha da linha de comando ou do manifesto.
        eprintln!("decrypt plugin: running {shown}");
        let mut child = Command::new(&config.path)
            .args(&config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| DecryptError::Plugin(format!("plugin {shown}: {err}")))?;
        let stdin = child.stdin.take();
        let (input, pending) = channel::<String>();
        let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
        let (sender, lines) = channel();
        let mut readers = Vec::new();
        if let Some(stdout) = stdout {
            readers.push(std::thread::spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let line = read_line(&mut reader);
                    let stop = !matches!(line, Line::Text(_));
                    if sender.send(line).is_err() || stop {
                        return;
                    }
                }
            }));
        }
        if let Some(mut stdin) = stdin {
            readers.push(std::thread::spawn(move || {
                for text in pending {
                    if stdin.write_all(text.as_bytes()).and_then(|()| stdin.flush()).is_err() {
                        return;
                    }
                }
            }));
        }
        if let Some(stderr) = stderr {
            readers.push(std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    // Sem controle de terminal vindo do plugin, como na mensagem de erro.
                    let clean: String = line.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
                    eprintln!("plugin: {clean}");
                }
            }));
        }
        let mut plugin = Self {
            config,
            child,
            stdin: Some(input),
            lines,
            readers,
            name: String::new(),
            sessions: BTreeMap::new(),
            counts: Counts::default(),
            warnings: Vec::new(),
        };
        plugin.handshake()?;
        Ok(plugin)
    }

    fn fail(&self, session: Option<u64>, what: &str) -> DecryptError {
        let place = session.map_or_else(String::new, |id| format!("session {id}: "));
        DecryptError::Plugin(format!("plugin {}: {place}{what}", self.config.path.display()))
    }

    fn handshake(&mut self) -> Result<(), DecryptError> {
        // A primeira linha leva também a chave de quando o projeto se chamava Camazotz, e a resposta vale com qualquer
        // das duas: os plugins já escritos continuam funcionando.
        let hello = json!({ HELLO_KEY: PROTOCOL_VERSION, LEGACY_HELLO_KEY: PROTOCOL_VERSION });
        let answer = self.exchange(None, &hello)?;
        let version = answer
            .get(HELLO_KEY)
            .or_else(|| answer.get(LEGACY_HELLO_KEY))
            .and_then(Value::as_u64);
        match version {
            Some(PROTOCOL_VERSION) => {}
            Some(other) => return Err(self.fail(None, &format!("protocol version {other} not supported"))),
            None => return Err(self.fail(None, "the first answer does not carry a protocol version")),
        }
        let name = answer.get("name").and_then(Value::as_str).unwrap_or_default();
        if !is_plugin_name(name) {
            return Err(self.fail(
                None,
                "the first answer needs a `name` of 1 to 32 characters in [a-z0-9-]",
            ));
        }
        self.name = name.to_string();
        Ok(())
    }

    /// Manda uma linha e espera a resposta, dentro do prazo.
    fn exchange(&mut self, session: Option<u64>, request: &Value) -> Result<Value, DecryptError> {
        let mut text = request.to_string();
        text.push('\n');
        let sent = match self.stdin.as_ref() {
            Some(input) => input.send(text),
            None => return Err(self.fail(session, "standard input is closed")),
        };
        if sent.is_err() {
            let exit = self.exit_text();
            return Err(self.fail(session, &format!("exited before answering ({exit})")));
        }
        let timeout = self.config.timeout;
        match self.lines.recv_timeout(timeout) {
            Ok(Line::Text(line)) => {
                serde_json::from_str::<Value>(&line).map_err(|_| self.fail(session, "the answer is not valid JSON"))
            }
            Ok(Line::TooLong) => Err(self.fail(session, "the answer is longer than 16 MiB")),
            Ok(Line::Closed) | Err(RecvTimeoutError::Disconnected) => {
                let exit = self.exit_text();
                Err(self.fail(session, &format!("exited before answering ({exit})")))
            }
            Err(RecvTimeoutError::Timeout) => {
                Err(self.fail(session, &format!("no answer within {} ms", timeout.as_millis())))
            }
        }
    }

    /// Estado de saída do processo, esperado um instante para o sistema o registrar.
    fn exit_text(&mut self) -> String {
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return describe(status),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(EXIT_POLL),
                Ok(None) => return "still running".to_string(),
                Err(err) => return err.to_string(),
            }
        }
    }

    fn ask(&mut self, session: u64, request: &Value) -> Result<Answer, DecryptError> {
        let answer = self.exchange(Some(session), request)?;
        let shape_error = |this: &Self| this.fail(Some(session), "the answer is not of the expected shape");
        let Some(object) = answer.as_object() else {
            return Err(shape_error(self));
        };
        match (
            object.len(),
            object.get("data"),
            object.get("pass"),
            object.get("error"),
        ) {
            (1, Some(Value::String(data)), None, None) => {
                unhex(data).map(Answer::Data).ok_or_else(|| shape_error(self))
            }
            (1, None, Some(Value::Bool(true)), None) => Ok(Answer::Pass),
            (1, None, None, Some(Value::String(text))) => Ok(Answer::Error(text.clone())),
            _ => Err(shape_error(self)),
        }
    }

    pub fn feed(&mut self, session: u64, direction: Direction, content: Content) -> Result<Vec<Content>, DecryptError> {
        match self.sessions.entry(session).or_insert(SessionState::Active) {
            SessionState::Passed => return Ok(vec![content]),
            SessionState::Dropped => return Ok(Vec::new()),
            SessionState::Active => {}
        }
        let direction_text = direction_name(direction);
        let request = match &content {
            Content::Data(bytes) => json!({ "session": session, "direction": direction_text, "data": hex(bytes) }),
            Content::Gap { missing_bytes } => {
                json!({ "session": session, "direction": direction_text, "gap": missing_bytes })
            }
        };
        match self.ask(session, &request)? {
            Answer::Data(plain) if plain.is_empty() => Ok(Vec::new()),
            Answer::Data(plain) => Ok(vec![Content::Data(plain)]),
            Answer::Pass => {
                self.sessions.insert(session, SessionState::Passed);
                Ok(vec![content])
            }
            Answer::Error(text) => {
                self.sessions.insert(session, SessionState::Dropped);
                self.warnings.push(format!(
                    "plugin {}: session {session} dropped: {}",
                    self.name,
                    one_line(&text)
                ));
                Ok(Vec::new())
            }
        }
    }

    pub fn finish(mut self) -> Result<Summary, DecryptError> {
        let sessions: Vec<(u64, bool, bool)> = self
            .sessions
            .iter()
            .map(|(id, state)| {
                (
                    *id,
                    matches!(state, SessionState::Passed),
                    matches!(state, SessionState::Dropped),
                )
            })
            .collect();
        for (id, passed, dropped) in sessions {
            let answer = self.exchange(Some(id), &json!({ "session": id, "end": true }))?;
            if answer.as_object().is_none_or(|object| !object.is_empty()) {
                return Err(self.fail(Some(id), "the answer to the end of a session is not `{}`"));
            }
            if passed {
                self.counts.passed += 1;
            } else if dropped {
                self.counts.failed += 1;
            } else {
                self.counts.decrypted += 1;
            }
        }
        self.stdin = None;
        let status = self.wait_for_exit()?;
        if !status.success() {
            return Err(self.fail(None, &format!("exited with {}", describe(status))));
        }
        for reader in self.readers.drain(..) {
            reader.join().ok();
        }
        Ok(Summary {
            method: Method::Plugin,
            counts: self.counts,
            versions: Vec::new(),
            plugin_name: Some(std::mem::take(&mut self.name)),
            warnings: std::mem::take(&mut self.warnings),
            alerts: 0,
            early_data_skipped: 0,
        })
    }

    /// Espera o plugin sair; passado o prazo, mata.
    fn wait_for_exit(&mut self) -> Result<ExitStatus, DecryptError> {
        let deadline = Instant::now() + self.config.exit_grace;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(EXIT_POLL),
                Ok(None) => {
                    self.child.kill().ok();
                    self.child.wait().ok();
                    let seconds = self.config.exit_grace.as_secs_f64();
                    return Err(self.fail(
                        None,
                        &format!("did not exit {seconds} s after standard input closed; killed"),
                    ));
                }
                Err(err) => return Err(self.fail(None, &err.to_string())),
            }
        }
    }
}

impl Drop for PluginDecryptor {
    // Erro no meio da leitura: não deixa o processo do plugin para trás.
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            self.child.kill().ok();
            self.child.wait().ok();
        }
    }
}

fn describe(status: ExitStatus) -> String {
    match status.code() {
        Some(code) => format!("status {code}"),
        None => "a signal".to_string(),
    }
}

/// A mensagem do plugin cabe numa linha do stderr, sem controle de terminal.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect()
}

fn is_plugin_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
