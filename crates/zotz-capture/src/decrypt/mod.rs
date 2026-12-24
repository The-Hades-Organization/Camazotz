//! Decifração antes da inferência: um adaptador que recebe as mensagens da captura (sessão, sentido, conteúdo) e
//! devolve texto claro. TLS usa um key log; uma cifra própria entra por um plugin, um programa externo que conversa
//! por entrada e saída padrão. Tudo roda em memória: o texto claro nunca é gravado em disco por este passo.

mod keylog;
mod plugin;
#[cfg(feature = "tls")]
mod tls;

use std::fmt;

pub use keylog::{KeyLog, KeyLogError, MAX_KEYLOG_BYTES};
pub use plugin::{
    DEFAULT_PLUGIN_TIMEOUT_MS, MAX_PLUGIN_TIMEOUT_MS, MIN_PLUGIN_TIMEOUT_MS, PluginConfig, PluginDecryptor,
};

use crate::{Content, Direction};

/// Como o tráfego foi decifrado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Tls,
    Plugin,
}

/// O que aconteceu com as sessões.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Sessões de que saiu texto claro.
    pub decrypted: u64,
    /// Sessões TLS cujo `client_random` não está no key log.
    pub no_key: u64,
    /// Versão, suíte ou recurso que a decifração não cobre.
    pub unsupported: u64,
    /// Falhas: MAC ruim, buraco num registro, resposta de erro do plugin.
    pub failed: u64,
    /// Plugin: sessões que ele devolveu sem mexer (`pass`).
    pub passed: u64,
}

/// Resultado de uma decifração, para o resumo e para a especificação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub method: Method,
    pub counts: Counts,
    /// TLS: as versões vistas nas sessões decifradas (`1.2`, `1.3`).
    pub versions: Vec<String>,
    /// Plugin: o nome que ele deu na primeira resposta.
    pub plugin_name: Option<String>,
    /// Uma linha por sessão descartada, sem segredo nenhum.
    pub warnings: Vec<String>,
    pub alerts: u64,
    pub early_data_skipped: u64,
}

impl Summary {
    /// Linha do resumo que o stderr mostra no fim.
    pub fn line(&self) -> String {
        match self.method {
            Method::Tls => format!(
                "tls: {} session(s) decrypted, {} without a key, {} unsupported, {} failed",
                self.counts.decrypted, self.counts.no_key, self.counts.unsupported, self.counts.failed
            ),
            Method::Plugin => format!(
                "plugin {}: {} session(s) decrypted, {} passed through, {} dropped",
                self.plugin_name.as_deref().unwrap_or("?"),
                self.counts.decrypted,
                self.counts.passed,
                self.counts.failed
            ),
        }
    }
}

/// Falha que encerra a execução.
#[derive(Debug)]
pub enum DecryptError {
    KeyLog(KeyLogError),
    /// A decifração TLS não foi compilada (feature `tls`).
    NoTlsSupport,
    /// `--tls-keylog` dado e nenhuma sessão decifrada.
    NothingDecrypted {
        path: String,
    },
    Plugin(String),
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyLog(err) => write!(f, "{err}"),
            Self::NoTlsSupport => write!(f, "this build has no TLS support (feature tls)"),
            Self::NothingDecrypted { path } => write!(f, "tls: no session could be decrypted with {path}"),
            Self::Plugin(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for DecryptError {}

enum Backend {
    #[cfg(feature = "tls")]
    Tls(Box<tls::TlsDecryptor>),
    Plugin(Box<PluginDecryptor>),
}

/// O adaptador: texto cifrado entra, texto claro sai.
pub struct Decryptor(Backend);

impl Decryptor {
    /// Decifra TLS com os segredos do key log.
    #[cfg(feature = "tls")]
    pub fn tls(keylog: KeyLog) -> Self {
        Self(Backend::Tls(Box::new(tls::TlsDecryptor::new(keylog))))
    }

    /// Decifra com um plugin; sobe o programa e confere a versão do protocolo.
    pub fn plugin(config: PluginConfig) -> Result<Self, DecryptError> {
        Ok(Self(Backend::Plugin(Box::new(PluginDecryptor::start(config)?))))
    }

    /// Entrega um bloco da captura e recebe o que dele virou texto claro, na ordem. Uma sessão que não dá para
    /// decifrar sai da conta e do resultado, com aviso no [`Summary`]; ela nunca passa adiante como texto cifrado.
    pub fn feed(&mut self, session: u64, direction: Direction, content: Content) -> Result<Vec<Content>, DecryptError> {
        match &mut self.0 {
            #[cfg(feature = "tls")]
            Backend::Tls(decryptor) => Ok(decryptor.feed(session, direction, content)),
            Backend::Plugin(decryptor) => decryptor.feed(session, direction, content),
        }
    }

    /// Fim da entrada, antes do [`finish`](Self::finish): devolve (sessão, sentido, bytes) do que ficou retido sem
    /// decisão. O plugin responde a cada bloco e não retém nada.
    pub fn drain(&mut self) -> Vec<(u64, Direction, Vec<u8>)> {
        match &mut self.0 {
            #[cfg(feature = "tls")]
            Backend::Tls(decryptor) => decryptor.drain(),
            Backend::Plugin(_) => Vec::new(),
        }
    }

    /// Encerra a leitura e devolve as contagens.
    pub fn finish(self) -> Result<Summary, DecryptError> {
        match self.0 {
            #[cfg(feature = "tls")]
            Backend::Tls(decryptor) => Ok(decryptor.finish()),
            Backend::Plugin(decryptor) => decryptor.finish(),
        }
    }
}
