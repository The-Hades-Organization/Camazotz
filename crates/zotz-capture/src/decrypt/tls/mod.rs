//! Decifração passiva de TLS 1.2 e 1.3 a partir de um key log.
//!
//! Cada sessão TCP é uma máquina de estados: detecta o `ClientHello`, lê o `ServerHello` em claro, deriva as chaves
//! de registro dos segredos do key log e abre os registros de aplicação na ordem em que chegam. O estado de um sentido
//! é só o buffer do registro em curso, a chave e o número de sequência.

mod crypto;
mod handshake;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use std::collections::{BTreeMap, BTreeSet};

use self::crypto::{BadRecord, RecordKey, Suite};
use self::handshake::{ClientHello, ServerHello, parse_client_hello, parse_server_hello, split_messages};
use super::keylog::{CLIENT_RANDOM_LEN, KeyLog, SessionSecrets};
use super::{Counts, Method, Summary};
use crate::{Content, Direction};

/// Maior fragmento de um registro: 2^14 mais o que a cifra acrescenta (RFC 8446 seção 5.2, RFC 5246 seção 6.2.3).
const MAX_RECORD_BODY: usize = (1 << 14) + 2048;
const RECORD_HEADER_LEN: usize = 5;
/// Bytes que um sessão guarda à espera de chaves antes de desistir.
const MAX_STALLED_BYTES: usize = 4 << 20;

const TYPE_CHANGE_CIPHER_SPEC: u8 = 20;
const TYPE_ALERT: u8 = 21;
const TYPE_HANDSHAKE: u8 = 22;
const TYPE_APPLICATION_DATA: u8 = 23;

const HS_HELLO_REQUEST: u8 = 0;
const HS_CLIENT_HELLO: u8 = 1;
const HS_FINISHED: u8 = 20;
const HS_KEY_UPDATE: u8 = 24;

const ALERT_CLOSE_NOTIFY: u8 = 0;

/// Por que uma sessão saiu da decifração.
#[derive(Debug)]
enum Fail {
    NoKey(String),
    Unsupported(String),
    Failed(String),
}

fn failed(reason: &str) -> Fail {
    Fail::Failed(reason.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase13 {
    Handshake,
    Application,
}

#[derive(Default)]
struct DirState {
    buf: Vec<u8>,
    /// Mensagens de handshake em claro, remontadas entre registros.
    handshake: Vec<u8>,
    /// TLS 1.2: depois do `ChangeCipherSpec` desse sentido todo registro é cifrado.
    encrypted: bool,
    seq: u64,
    key: Option<RecordKey>,
    /// TLS 1.3: chave do handshake, quando o key log a tem, e a de aplicação.
    handshake_key: Option<RecordKey>,
    traffic_secret: Option<Vec<u8>>,
    phase13: Option<Phase13>,
    ended: bool,
}

struct Negotiated {
    suite: Suite,
    tls13: bool,
}

struct Tls {
    id: u64,
    client_dir: usize,
    random: Option<[u8; CLIENT_RANDOM_LEN]>,
    early_data: bool,
    secrets: Option<SessionSecrets>,
    negotiated: Option<Negotiated>,
    dirs: [DirState; 2],
    app_records: u64,
    early_skipped: u64,
    alerts: u64,
}

enum Slot {
    /// Ainda não se sabe se é TLS: bytes iniciais guardados.
    Detecting {
        buf: Vec<u8>,
        direction: Direction,
    },
    Tls(Box<Tls>),
    PassThrough,
    /// Descartada (aviso já emitido).
    Dropped,
}

pub struct TlsDecryptor {
    keylog: KeyLog,
    sessions: BTreeMap<u64, Slot>,
    counts: Counts,
    versions: BTreeSet<&'static str>,
    warnings: Vec<String>,
    alerts: u64,
    early_skipped: u64,
}

/// Cabeçalho de registro TLS: tipo 20 a 23 e versão 3.x.
fn looks_like_tls_record(bytes: &[u8]) -> bool {
    matches!(bytes, [0x14..=0x17, 0x03, 0x00..=0x04, ..])
}

fn early_warning(tls: &Tls) -> String {
    format!("tls: {}: {} 0-RTT record(s) skipped", tls.label(), tls.early_skipped)
}

fn index(direction: Direction) -> usize {
    match direction {
        Direction::ToDevice => 0,
        Direction::FromDevice => 1,
    }
}

fn prefix(random: &[u8; CLIENT_RANDOM_LEN]) -> String {
    random[..4].iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Os primeiros bytes de um `ClientHello`: registro de handshake (`16 03 01..03`) e tipo de mensagem 1.
fn looks_like_client_hello(bytes: &[u8]) -> Option<bool> {
    const PREFIX: [u8; 2] = [TYPE_HANDSHAKE, 3];
    for (position, byte) in bytes.iter().take(6).enumerate() {
        let fits = match position {
            0 | 1 => *byte == PREFIX[position],
            2 => (1..=3).contains(byte),
            5 => *byte == HS_CLIENT_HELLO,
            _ => true,
        };
        if !fits {
            return Some(false);
        }
    }
    (bytes.len() >= 6).then_some(true)
}

impl TlsDecryptor {
    pub fn new(keylog: KeyLog) -> Self {
        Self {
            keylog,
            sessions: BTreeMap::new(),
            counts: Counts::default(),
            versions: BTreeSet::new(),
            warnings: Vec::new(),
            alerts: 0,
            early_skipped: 0,
        }
    }

    pub fn feed(&mut self, session: u64, direction: Direction, content: Content) -> Vec<Content> {
        let slot = self.sessions.remove(&session).unwrap_or(Slot::Detecting {
            buf: Vec::new(),
            direction,
        });
        let mut out = Vec::new();
        let slot = match slot {
            Slot::PassThrough => {
                out.push(content);
                Slot::PassThrough
            }
            Slot::Dropped => Slot::Dropped,
            Slot::Detecting { buf, direction: first } => self.detect(session, buf, first, direction, content, &mut out),
            Slot::Tls(mut tls) => {
                let result = match content {
                    Content::Gap { .. } => Err(failed("gap in record")),
                    Content::Data(bytes) => tls.on_data(&self.keylog, index(direction), bytes, &mut out),
                };
                match result {
                    Ok(()) => Slot::Tls(tls),
                    Err(fail) => {
                        self.drop_session(&tls, fail);
                        Slot::Dropped
                    }
                }
            }
        };
        self.sessions.insert(session, slot);
        out.into_iter()
            .filter(|content| !matches!(content, Content::Data(bytes) if bytes.is_empty()))
            .collect()
    }

    fn detect(
        &mut self,
        session: u64,
        mut buf: Vec<u8>,
        first: Direction,
        direction: Direction,
        content: Content,
        out: &mut Vec<Content>,
    ) -> Slot {
        let bytes = match content {
            Content::Data(bytes) if direction == first => bytes,
            // Sessão que começa por um buraco, ou com bytes de registro TLS vindos do lado que não abriu: o
            // início se perdeu, então ela não segue adiante cifrada nem vira texto.
            Content::Gap { .. } => {
                self.counts.unsupported += 1;
                self.warnings
                    .push(format!("tls: session {session}: the start of the session is missing"));
                return Slot::Dropped;
            }
            Content::Data(bytes) if looks_like_tls_record(&bytes) => {
                self.counts.unsupported += 1;
                self.warnings
                    .push(format!("tls: session {session}: the ClientHello is missing"));
                return Slot::Dropped;
            }
            // O outro lado fala antes do cliente com algo que não é TLS: texto comum.
            other => {
                if !buf.is_empty() {
                    out.push(Content::Data(std::mem::take(&mut buf)));
                }
                out.push(other);
                return Slot::PassThrough;
            }
        };
        // O servidor abriu a sessão com registros TLS: o ClientHello se perdeu e as chaves não se aplicam.
        if buf.is_empty() && first == Direction::FromDevice && looks_like_tls_record(&bytes) {
            self.counts.unsupported += 1;
            self.warnings
                .push(format!("tls: session {session}: the ClientHello is missing"));
            return Slot::Dropped;
        }
        buf.extend_from_slice(&bytes);
        match looks_like_client_hello(&buf) {
            None => Slot::Detecting { buf, direction: first },
            Some(false) => {
                out.push(Content::Data(buf));
                Slot::PassThrough
            }
            Some(true) => {
                let mut tls = Box::new(Tls::new(session, index(first)));
                match tls.on_data(&self.keylog, index(first), buf, out) {
                    Ok(()) => Slot::Tls(tls),
                    Err(fail) => {
                        self.drop_session(&tls, fail);
                        Slot::Dropped
                    }
                }
            }
        }
    }

    fn drop_session(&mut self, tls: &Tls, fail: Fail) {
        let (reason, counter) = match fail {
            Fail::NoKey(reason) => (reason, &mut self.counts.no_key),
            Fail::Unsupported(reason) => (reason, &mut self.counts.unsupported),
            Fail::Failed(reason) => (reason, &mut self.counts.failed),
        };
        *counter += 1;
        self.alerts += tls.alerts;
        self.early_skipped += tls.early_skipped;
        self.warnings.push(format!("tls: {}: {reason}", tls.label()));
        if tls.early_skipped > 0 {
            self.warnings.push(early_warning(tls));
        }
    }

    /// Fim da entrada: os bytes de sessões ainda em detecção não chegaram a formar um `ClientHello`, então saem como
    /// texto não cifrado, e a sessão passa adiante dali em diante.
    pub fn drain(&mut self) -> Vec<(u64, Direction, Vec<u8>)> {
        let mut out = Vec::new();
        for (session, slot) in &mut self.sessions {
            let Slot::Detecting { buf, direction } = slot else {
                continue;
            };
            if !buf.is_empty() {
                out.push((*session, *direction, std::mem::take(buf)));
                *slot = Slot::PassThrough;
            }
        }
        out
    }

    /// Fecha a leitura: sessões ainda abertas são contadas pelo que decifraram.
    pub fn finish(mut self) -> Summary {
        for slot in std::mem::take(&mut self.sessions).into_values() {
            let Slot::Tls(tls) = slot else { continue };
            self.alerts += tls.alerts;
            self.early_skipped += tls.early_skipped;
            if tls.early_skipped > 0 {
                self.warnings.push(early_warning(&tls));
            }
            if tls.app_records > 0 {
                self.counts.decrypted += 1;
                if let Some(negotiated) = &tls.negotiated {
                    self.versions.insert(if negotiated.tls13 { "1.3" } else { "1.2" });
                }
            } else {
                self.counts.failed += 1;
                self.warnings
                    .push(format!("tls: {}: no application data was decrypted", tls.label()));
            }
        }
        Summary {
            method: Method::Tls,
            counts: self.counts,
            versions: self.versions.iter().map(|version| (*version).to_string()).collect(),
            plugin_name: None,
            warnings: self.warnings,
            alerts: self.alerts,
            early_data_skipped: self.early_skipped,
        }
    }
}

impl Tls {
    fn new(id: u64, client_dir: usize) -> Self {
        Self {
            id,
            client_dir,
            random: None,
            early_data: false,
            secrets: None,
            negotiated: None,
            dirs: [DirState::default(), DirState::default()],
            app_records: 0,
            early_skipped: 0,
            alerts: 0,
        }
    }

    fn label(&self) -> String {
        match &self.random {
            Some(random) => format!("session {} ({})", self.id, prefix(random)),
            None => format!("session {}", self.id),
        }
    }

    fn on_data(&mut self, keylog: &KeyLog, dir: usize, bytes: Vec<u8>, out: &mut Vec<Content>) -> Result<(), Fail> {
        self.dirs[dir].buf.extend_from_slice(&bytes);
        loop {
            let before: usize = self.dirs.iter().map(|state| state.buf.len()).sum();
            for current in 0..2 {
                self.pump(keylog, current, out)?;
            }
            let after: usize = self.dirs.iter().map(|state| state.buf.len()).sum();
            if after == before {
                break;
            }
        }
        let stalled: usize = self.dirs.iter().map(|state| state.buf.len()).sum();
        if stalled > MAX_STALLED_BYTES {
            return Err(failed("too much data waiting for the handshake"));
        }
        Ok(())
    }

    /// Consome os registros inteiros do buffer de um sentido, parando num registro que ainda não tem chave.
    fn pump(&mut self, keylog: &KeyLog, dir: usize, out: &mut Vec<Content>) -> Result<(), Fail> {
        loop {
            if self.dirs[dir].ended {
                self.dirs[dir].buf.clear();
                return Ok(());
            }
            let buf = &self.dirs[dir].buf;
            let Some(header) = buf.first_chunk::<RECORD_HEADER_LEN>().copied() else {
                return Ok(());
            };
            let (content_type, major, len) = (
                header[0],
                header[1],
                usize::from(u16::from_be_bytes([header[3], header[4]])),
            );
            if !(TYPE_CHANGE_CIPHER_SPEC..=TYPE_APPLICATION_DATA).contains(&content_type)
                || major != 3
                || len > MAX_RECORD_BODY
            {
                return Err(failed("malformed record header"));
            }
            if buf.len() < RECORD_HEADER_LEN + len {
                return Ok(());
            }
            if self.must_wait_for_keys(dir, content_type) {
                return Ok(());
            }
            let body: Vec<u8> = self.dirs[dir]
                .buf
                .drain(..RECORD_HEADER_LEN + len)
                .skip(RECORD_HEADER_LEN)
                .collect();
            self.on_record(keylog, dir, &header, &body, out)?;
        }
    }

    fn must_wait_for_keys(&self, dir: usize, content_type: u8) -> bool {
        match &self.negotiated {
            None => content_type == TYPE_APPLICATION_DATA || self.dirs[dir].encrypted,
            Some(_) => false,
        }
    }

    fn on_record(
        &mut self,
        keylog: &KeyLog,
        dir: usize,
        header: &[u8; 5],
        body: &[u8],
        out: &mut Vec<Content>,
    ) -> Result<(), Fail> {
        let tls13 = self.negotiated.as_ref().is_some_and(|negotiated| negotiated.tls13);
        let encrypted = if tls13 {
            header[0] == TYPE_APPLICATION_DATA
        } else {
            self.dirs[dir].encrypted
        };
        if !encrypted {
            return self.on_plain_record(keylog, dir, header[0], body);
        }
        let (content_type, content) = if tls13 {
            match self.open_tls13(dir, header, body)? {
                Some(opened) => opened,
                None => return Ok(()),
            }
        } else {
            let key = self.dirs[dir].key.as_ref().ok_or_else(|| failed("no record key"))?;
            let content = key
                .open(self.dirs[dir].seq, header, body)
                .map_err(|BadRecord| failed("bad record mac"))?;
            self.dirs[dir].seq += 1;
            (header[0], content)
        };
        self.on_content(keylog, dir, content_type, content, out)
    }

    /// Abre um registro TLS 1.3. `None`: registro de handshake ignorado (sem a chave do handshake).
    fn open_tls13(&mut self, dir: usize, header: &[u8; 5], body: &[u8]) -> Result<Option<(u8, Vec<u8>)>, Fail> {
        let client_early = dir == self.client_dir && self.early_data;
        let state = &mut self.dirs[dir];
        let handshaking = state.phase13 == Some(Phase13::Handshake);
        let opened = if handshaking {
            match &state.handshake_key {
                Some(key) => key.open(state.seq, header, body),
                // Sem a chave do handshake: tenta a de aplicação; quem falha antes do primeiro sucesso é handshake.
                None => state
                    .key
                    .as_ref()
                    .ok_or(BadRecord)
                    .and_then(|key| key.open(state.seq, header, body)),
            }
        } else {
            state
                .key
                .as_ref()
                .ok_or(BadRecord)
                .and_then(|key| key.open(state.seq, header, body))
        };
        let plain = match opened {
            Ok(plain) => plain,
            Err(BadRecord) if handshaking => {
                if client_early {
                    self.early_skipped += 1;
                }
                if state.handshake_key.is_some() && !client_early {
                    return Err(failed("bad record mac"));
                }
                return Ok(None);
            }
            Err(BadRecord) => return Err(failed("bad record mac")),
        };
        if handshaking && state.handshake_key.is_none() {
            state.phase13 = Some(Phase13::Application);
        }
        state.seq += 1;
        // O tipo interno é o último byte diferente de zero (RFC 8446 seção 5.4).
        let end = plain
            .iter()
            .rposition(|byte| *byte != 0)
            .ok_or_else(|| failed("empty inner plaintext"))?;
        let content_type = plain[end];
        Ok(Some((content_type, plain[..end].to_vec())))
    }

    fn on_plain_record(&mut self, keylog: &KeyLog, dir: usize, content_type: u8, body: &[u8]) -> Result<(), Fail> {
        match content_type {
            TYPE_HANDSHAKE => self.on_handshake(keylog, dir, body, false),
            TYPE_CHANGE_CIPHER_SPEC => {
                // Só em TLS 1.2 e depois do `ServerHello` o `ChangeCipherSpec` liga a cifra (em 1.3 é só compatibilidade).
                if self.negotiated.as_ref().is_some_and(|negotiated| !negotiated.tls13) {
                    self.dirs[dir].encrypted = true;
                    self.dirs[dir].seq = 0;
                }
                Ok(())
            }
            TYPE_ALERT => {
                self.on_alert(dir, body);
                Ok(())
            }
            _ => Err(failed("application data before the handshake keys")),
        }
    }

    fn on_content(
        &mut self,
        keylog: &KeyLog,
        dir: usize,
        content_type: u8,
        content: Vec<u8>,
        out: &mut Vec<Content>,
    ) -> Result<(), Fail> {
        match content_type {
            TYPE_APPLICATION_DATA => {
                if !content.is_empty() {
                    self.app_records += 1;
                    out.push(Content::Data(content));
                }
                Ok(())
            }
            TYPE_HANDSHAKE => self.on_handshake(keylog, dir, &content, true),
            TYPE_ALERT => {
                self.on_alert(dir, &content);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn on_alert(&mut self, dir: usize, body: &[u8]) {
        match body {
            [_, ALERT_CLOSE_NOTIFY] => self.dirs[dir].ended = true,
            _ => self.alerts += 1,
        }
    }

    fn on_handshake(&mut self, keylog: &KeyLog, dir: usize, body: &[u8], encrypted: bool) -> Result<(), Fail> {
        self.dirs[dir].handshake.extend_from_slice(body);
        let pending = std::mem::take(&mut self.dirs[dir].handshake);
        let (messages, rest) = split_messages(&pending);
        self.dirs[dir].handshake = rest.to_vec();
        for (kind, message) in messages {
            self.on_handshake_message(keylog, dir, kind, message, encrypted)?;
        }
        Ok(())
    }

    fn on_handshake_message(
        &mut self,
        keylog: &KeyLog,
        dir: usize,
        kind: u8,
        message: &[u8],
        encrypted: bool,
    ) -> Result<(), Fail> {
        let tls13 = self.negotiated.as_ref().is_some_and(|negotiated| negotiated.tls13);
        match kind {
            HS_CLIENT_HELLO if !encrypted => {
                // O segundo `ClientHello` (depois de um `HelloRetryRequest`) repete o `random`: só o primeiro vale.
                if self.random.is_none() {
                    let hello = parse_client_hello(message).ok_or_else(|| failed("malformed ClientHello"))?;
                    self.on_client_hello(keylog, hello)?;
                }
                Ok(())
            }
            HS_CLIENT_HELLO | HS_HELLO_REQUEST if encrypted && !tls13 => {
                Err(Fail::Unsupported("renegotiation".to_string()))
            }
            handshake::SERVER_HELLO if !encrypted && dir != self.client_dir => {
                let hello = parse_server_hello(message).ok_or_else(|| failed("malformed ServerHello"))?;
                self.on_server_hello(hello)
            }
            HS_FINISHED if encrypted && tls13 => {
                let state = &mut self.dirs[dir];
                if state.phase13 == Some(Phase13::Handshake) && state.handshake_key.is_some() {
                    state.phase13 = Some(Phase13::Application);
                    state.seq = 0;
                }
                Ok(())
            }
            HS_KEY_UPDATE if encrypted && tls13 => self.key_update(dir),
            _ => Ok(()),
        }
    }

    fn on_client_hello(&mut self, keylog: &KeyLog, hello: ClientHello) -> Result<(), Fail> {
        self.random = Some(hello.random);
        self.early_data = hello.early_data;
        match keylog.get(&hello.random) {
            Some(secrets) => {
                self.secrets = Some(secrets.clone());
                Ok(())
            }
            None => Err(Fail::NoKey("no key in the key log".to_string())),
        }
    }

    fn on_server_hello(&mut self, hello: ServerHello) -> Result<(), Fail> {
        if hello.retry_request || self.negotiated.is_some() {
            return Ok(());
        }
        let tls13 = match hello.version {
            0x0304 => true,
            0x0303 => false,
            0x0300 => return Err(Fail::Unsupported("unsupported protocol version SSL 3.0".to_string())),
            0x0301 => return Err(Fail::Unsupported("unsupported protocol version TLS 1.0".to_string())),
            0x0302 => return Err(Fail::Unsupported("unsupported protocol version TLS 1.1".to_string())),
            other => return Err(Fail::Unsupported(format!("unsupported protocol version 0x{other:04x}"))),
        };
        let suite = match crypto::suite(hello.suite) {
            Some(suite) if suite.tls13 == tls13 => suite,
            _ => {
                return Err(Fail::Unsupported(format!(
                    "unsupported cipher suite {}",
                    crypto::suite_name(hello.suite)
                )));
            }
        };
        if hello.compression != 0 {
            return Err(Fail::Unsupported("unsupported compression method".to_string()));
        }
        let secrets = self
            .secrets
            .as_ref()
            .ok_or_else(|| failed("ServerHello before ClientHello"))?;
        let random = self.random.ok_or_else(|| failed("ServerHello before ClientHello"))?;
        let server_dir = 1 - self.client_dir;
        if tls13 {
            let missing = || Fail::NoKey("no TLS 1.3 traffic secret in the key log".to_string());
            let client_secret = secrets.client.traffic.clone().ok_or_else(missing)?;
            let server_secret = secrets.server.traffic.clone().ok_or_else(missing)?;
            let bad_secret = || failed("traffic secret does not match the cipher suite");
            let mut set = |dir: usize, secret: Vec<u8>, handshake: Option<Vec<u8>>| -> Result<(), Fail> {
                let state = &mut self.dirs[dir];
                state.key = Some(crypto::tls13_key(suite, &secret).ok_or_else(bad_secret)?);
                state.traffic_secret = Some(secret);
                state.handshake_key = match handshake {
                    Some(secret) => Some(crypto::tls13_key(suite, &secret).ok_or_else(bad_secret)?),
                    None => None,
                };
                state.phase13 = Some(Phase13::Handshake);
                state.seq = 0;
                Ok(())
            };
            let (client_hs, server_hs) = (secrets.client.handshake.clone(), secrets.server.handshake.clone());
            set(self.client_dir, client_secret, client_hs)?;
            set(server_dir, server_secret, server_hs)?;
        } else {
            let master = secrets
                .master
                .as_ref()
                .ok_or_else(|| Fail::NoKey("no TLS 1.2 master secret in the key log".to_string()))?;
            let (client_key, server_key) =
                crypto::tls12_keys(suite, master, &random, &hello.random, hello.encrypt_then_mac);
            self.dirs[self.client_dir].key = Some(client_key);
            self.dirs[server_dir].key = Some(server_key);
        }
        self.negotiated = Some(Negotiated { suite, tls13 });
        Ok(())
    }

    /// `KeyUpdate` (RFC 8446 seção 4.6.3): o sentido que o enviou passa ao próximo segredo de tráfego.
    fn key_update(&mut self, dir: usize) -> Result<(), Fail> {
        let suite = self
            .negotiated
            .as_ref()
            .ok_or_else(|| failed("KeyUpdate before the handshake"))?
            .suite;
        let state = &mut self.dirs[dir];
        let secret = state
            .traffic_secret
            .as_ref()
            .ok_or_else(|| failed("KeyUpdate without a traffic secret"))?;
        let next = crypto::next_traffic_secret(suite, secret).ok_or_else(|| failed("KeyUpdate failed"))?;
        state.key = Some(crypto::tls13_key(suite, &next).ok_or_else(|| failed("KeyUpdate failed"))?);
        state.traffic_secret = Some(next);
        state.seq = 0;
        Ok(())
    }
}
