//! Leitura do key log no formato `SSLKEYLOGFILE`: uma linha `<rótulo> <client_random hex> <segredo hex>` por segredo.
//! Os segredos ficam só na memória: nada aqui os imprime, e os erros nomeiam a linha, nunca o conteúdo dela.

use std::collections::HashMap;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Maior key log aceito: 64 MiB.
pub const MAX_KEYLOG_BYTES: u64 = 64 << 20;

/// Tamanho do `client_random` em bytes (RFC 8446 seção 4.1.2, RFC 5246 seção 7.4.1.2).
pub const CLIENT_RANDOM_LEN: usize = 32;
/// Tamanho do segredo mestre TLS 1.2 (RFC 5246 seção 8.1).
const MASTER_SECRET_LEN: usize = 48;

/// Os segredos TLS 1.3 de um sentido: o de handshake (opcional) e o de dados de aplicação.
#[derive(Clone, Default)]
pub struct DirectionSecrets {
    pub handshake: Option<Vec<u8>>,
    pub traffic: Option<Vec<u8>>,
}

/// Tudo que o key log diz de uma conexão, indexada pelo `client_random`.
#[derive(Clone, Default)]
pub struct SessionSecrets {
    /// TLS 1.2: segredo mestre (48 bytes).
    pub master: Option<Vec<u8>>,
    /// TLS 1.3: segredos do cliente.
    pub client: DirectionSecrets,
    /// TLS 1.3: segredos do servidor.
    pub server: DirectionSecrets,
}

/// O key log carregado.
#[derive(Default)]
pub struct KeyLog {
    sessions: HashMap<[u8; CLIENT_RANDOM_LEN], SessionSecrets>,
}

impl fmt::Debug for KeyLog {
    // Sem segredos na saída de depuração.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyLog")
            .field("connections", &self.sessions.len())
            .finish()
    }
}

/// Falha ao ler o key log.
#[derive(Debug)]
pub enum KeyLogError {
    Io { path: PathBuf, source: std::io::Error },
    TooLarge { path: PathBuf },
    Malformed { path: PathBuf, line: usize },
}

impl fmt::Display for KeyLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::TooLarge { path } => write!(
                f,
                "{}: key log larger than {} MiB",
                path.display(),
                MAX_KEYLOG_BYTES >> 20
            ),
            Self::Malformed { path, line } => write!(f, "{}:{line}: malformed key log line", path.display()),
        }
    }
}

impl std::error::Error for KeyLogError {}

impl KeyLog {
    /// Lê o arquivo uma vez, até [`MAX_KEYLOG_BYTES`].
    pub fn from_path(path: &Path) -> Result<Self, KeyLogError> {
        let io = |source| KeyLogError::Io {
            path: path.to_path_buf(),
            source,
        };
        let file = std::fs::File::open(path).map_err(io)?;
        let mut bytes = Vec::new();
        // Um byte além do teto basta para saber que estourou, sem ler o arquivo todo.
        file.take(MAX_KEYLOG_BYTES + 1).read_to_end(&mut bytes).map_err(io)?;
        if bytes.len() as u64 > MAX_KEYLOG_BYTES {
            return Err(KeyLogError::TooLarge {
                path: path.to_path_buf(),
            });
        }
        Self::parse(&bytes).map_err(|line| KeyLogError::Malformed {
            path: path.to_path_buf(),
            line,
        })
    }

    /// Lê o texto do key log; em erro devolve o número (1-based) da linha malformada.
    pub fn parse(bytes: &[u8]) -> Result<Self, usize> {
        let mut log = Self::default();
        for (index, raw) in bytes.split(|byte| *byte == b'\n').enumerate() {
            let number = index + 1;
            let line = std::str::from_utf8(raw).map_err(|_| number)?.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_whitespace();
            let (Some(label), Some(random), Some(secret), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(number);
            };
            let random: [u8; CLIENT_RANDOM_LEN] = decode_hex(random)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(number)?;
            let secret = decode_hex(secret).ok_or(number)?;
            log.insert(label, random, secret).ok_or(number)?;
        }
        Ok(log)
    }

    /// `None` quando o tamanho do segredo não serve ao rótulo.
    fn insert(&mut self, label: &str, random: [u8; CLIENT_RANDOM_LEN], secret: Vec<u8>) -> Option<()> {
        let traffic_len_ok = matches!(secret.len(), 32 | 48);
        let entry = self.sessions.entry(random);
        match label {
            "CLIENT_RANDOM" => {
                (secret.len() == MASTER_SECRET_LEN).then_some(())?;
                entry.or_default().master = Some(secret);
            }
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => {
                traffic_len_ok.then_some(())?;
                entry.or_default().client.handshake = Some(secret);
            }
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => {
                traffic_len_ok.then_some(())?;
                entry.or_default().server.handshake = Some(secret);
            }
            "CLIENT_TRAFFIC_SECRET_0" => {
                traffic_len_ok.then_some(())?;
                entry.or_default().client.traffic = Some(secret);
            }
            "SERVER_TRAFFIC_SECRET_0" => {
                traffic_len_ok.then_some(())?;
                entry.or_default().server.traffic = Some(secret);
            }
            // `EXPORTER_SECRET`, `EARLY_EXPORTER_SECRET`, `CLIENT_EARLY_TRAFFIC_SECRET` e rótulos futuros: lidos e ignorados.
            _ => {}
        }
        Some(())
    }

    pub fn get(&self, random: &[u8; CLIENT_RANDOM_LEN]) -> Option<&SessionSecrets> {
        self.sessions.get(random)
    }

    /// Quantas conexões o key log descreve.
    pub fn connections(&self) -> usize {
        self.sessions.len()
    }
}

// `is_multiple_of` exige Rust 1.90 e o MSRV do workspace é 1.88.
#[allow(clippy::manual_is_multiple_of)]
/// Hexadecimal com número par de dígitos; `None` para qualquer outra coisa.
pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)?;
            let low = (pair[1] as char).to_digit(16)?;
            Some((high * 16 + low) as u8)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RANDOM: &str = "0102030405060708091011121314151617181920212223242526272829303132";

    fn line(label: &str, secret_len: usize) -> String {
        format!("{label} {RANDOM} {}\n", "ab".repeat(secret_len))
    }

    #[test]
    fn given_comments_and_blank_lines_when_parsing_then_only_secrets_are_read() {
        let text = format!(
            "# comment\n\n{}  \n{}",
            line("CLIENT_RANDOM", 48),
            line("CLIENT_TRAFFIC_SECRET_0", 32)
        );
        let log = KeyLog::parse(text.as_bytes()).expect("valid key log");
        assert_eq!(log.connections(), 1);
        let random: [u8; CLIENT_RANDOM_LEN] = decode_hex(RANDOM)
            .and_then(|bytes| bytes.try_into().ok())
            .expect("a 32-byte random");
        let secrets = log.get(&random);
        assert!(secrets.is_some_and(|found| found.master.is_some() && found.client.traffic.is_some()));
    }

    #[test]
    fn given_unknown_labels_when_parsing_then_they_are_ignored() {
        for label in [
            "EXPORTER_SECRET",
            "EARLY_EXPORTER_SECRET",
            "CLIENT_EARLY_TRAFFIC_SECRET",
            "FUTURE_LABEL",
        ] {
            let log = KeyLog::parse(line(label, 32).as_bytes()).expect("ignored label");
            assert_eq!(log.connections(), 0, "{label}");
        }
    }

    #[test]
    fn given_each_malformed_shape_when_parsing_then_the_line_number_is_reported() {
        let cases = [
            "CLIENT_RANDOM only-two-fields".to_string(),
            format!("CLIENT_RANDOM {RANDOM} {} extra", "ab".repeat(48)),
            format!("CLIENT_RANDOM {RANDOM} {}0", "ab".repeat(48)),
            format!("CLIENT_RANDOM {RANDOM} {}", "zz".repeat(48)),
            format!("CLIENT_RANDOM {RANDOM} {}", "ab".repeat(47)),
            format!("CLIENT_TRAFFIC_SECRET_0 {RANDOM} {}", "ab".repeat(31)),
            format!("CLIENT_RANDOM {} {}", "ab".repeat(31), "ab".repeat(48)),
            format!("CLIENT_RANDOM {RANDOM}x {}", "ab".repeat(48)),
        ];
        for case in cases {
            let text = format!("# first\n{case}\n");
            assert_eq!(KeyLog::parse(text.as_bytes()).err(), Some(2), "{case}");
        }
    }

    #[test]
    fn given_a_malformed_line_when_displaying_the_error_then_the_content_is_not_printed() {
        let error = KeyLogError::Malformed {
            path: PathBuf::from("k.txt"),
            line: 7,
        };
        assert_eq!(error.to_string(), "k.txt:7: malformed key log line");
    }

    #[test]
    fn given_a_key_log_over_the_size_limit_when_reading_then_it_is_rejected() {
        let dir = std::env::temp_dir().join(format!("camazotz-keylog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("big.txt");
        let file = std::fs::File::create(&path).expect("create");
        file.set_len(MAX_KEYLOG_BYTES + 1).expect("sparse file");
        let result = KeyLog::from_path(&path);
        std::fs::remove_dir_all(&dir).expect("cleanup");
        assert!(matches!(result, Err(KeyLogError::TooLarge { .. })));
    }

    #[test]
    fn given_a_missing_file_when_reading_then_the_error_is_an_io_error() {
        let result = KeyLog::from_path(Path::new("/nonexistent/keylog.txt"));
        assert!(matches!(result, Err(KeyLogError::Io { .. })));
    }

    #[test]
    fn given_the_debug_output_when_printed_then_no_secret_appears() {
        let log = KeyLog::parse(line("CLIENT_RANDOM", 48).as_bytes()).expect("valid key log");
        assert!(!format!("{log:?}").contains("abab"));
    }
}
