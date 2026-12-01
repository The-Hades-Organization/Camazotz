//! Liga a decifração (`camazotz-capture`) à linha de comando: monta o decifrador a partir do perfil, imprime o
//! resumo e os avisos no stderr e devolve o registro que vai para `protocol.decryption`.

use camazotz_capture::{DecryptMethod, DecryptSummary, Decryptor, PluginConfig};
use camazotz_spec::{Decryption, DecryptionMethod};

use super::error::CliError;
use super::profile::DecryptionSource;

/// Sobe o decifrador. Erro de key log ou de plugin sai aqui, antes de ler a captura.
pub fn start(source: &DecryptionSource) -> Result<Decryptor, CliError> {
    match source {
        DecryptionSource::TlsKeylog(path) => start_tls(path),
        DecryptionSource::Plugin { path, args, timeout } => {
            Decryptor::plugin(PluginConfig::new(path.clone(), args.clone(), *timeout))
                .map_err(|err| CliError::failure(err.to_string()))
        }
    }
}

#[cfg(feature = "tls")]
fn start_tls(path: &std::path::Path) -> Result<Decryptor, CliError> {
    let keylog = camazotz_capture::KeyLog::from_path(path).map_err(|err| CliError::failure(err.to_string()))?;
    Ok(Decryptor::tls(keylog))
}

#[cfg(not(feature = "tls"))]
fn start_tls(_path: &std::path::Path) -> Result<Decryptor, CliError> {
    Err(CliError::failure("this build has no TLS support (feature tls)"))
}

/// Encerra a leitura: imprime avisos e resumo e devolve o que a especificação registra.
/// Com `--tls-keylog` e nenhuma sessão decifrada o comando falha (nada a inferir).
pub fn conclude(source: &DecryptionSource, decryptor: Decryptor) -> Result<Option<Decryption>, CliError> {
    let summary = decryptor.finish().map_err(|err| CliError::failure(err.to_string()))?;
    for warning in &summary.warnings {
        eprintln!("warning: {warning}");
    }
    eprintln!("{}", summary.line());
    if let DecryptionSource::TlsKeylog(path) = source
        && summary.counts.decrypted == 0
    {
        return Err(CliError::failure(format!(
            "tls: no session could be decrypted with {}",
            path.display()
        )));
    }
    Ok(record_of(&summary))
}

/// O que a especificação guarda: método, versões ou nome do plugin; nunca chave, caminho nem argumento.
/// Um plugin que não decifrou nada (tudo `pass`) não deixa registro.
fn record_of(summary: &DecryptSummary) -> Option<Decryption> {
    if summary.counts.decrypted == 0 {
        return None;
    }
    Some(match summary.method {
        DecryptMethod::Tls => Decryption {
            method: DecryptionMethod::Tls,
            versions: summary.versions.clone(),
            name: None,
        },
        DecryptMethod::Plugin => Decryption {
            method: DecryptionMethod::Plugin,
            versions: Vec::new(),
            name: Some(summary.plugin_name.clone()?),
        },
    })
}
