//! O canal entre a interface gráfica aberta e quem quer agir por ela (o servidor MCP, a CLI): um socket Unix na pasta
//! de estado, com um pedido JSON por linha e uma resposta JSON por linha. Com a interface fechada não há socket, e
//! `request` devolve `None` para quem chamou fazer o trabalho por conta própria.
//!
//! Pedido: `{"action": "...", ...}`. Resposta: `{"ok": true, "result": ...}` ou `{"ok": false, "error": "..."}`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

use crate::error::SimsError;
use crate::paths::Paths;

/// Quanto quem pede espera pela resposta da interface.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// O socket da interface: `<state>/camazotz/sims/gui.sock`.
pub fn socket(paths: &Paths) -> PathBuf {
    paths.runs.parent().unwrap_or_else(|| Path::new(".")).join("gui.sock")
}

/// Uma resposta de sucesso.
pub fn ok(result: Value) -> Value {
    json!({ "ok": true, "result": result })
}

/// Uma resposta de erro.
pub fn failure(error: impl std::fmt::Display) -> Value {
    json!({ "ok": false, "error": error.to_string() })
}

/// Manda `request` à interface aberta e devolve o `result`; `None` quando nenhuma interface está ouvindo.
pub fn request(paths: &Paths, request: &Value) -> Result<Option<Value>, SimsError> {
    imp::request(&socket(paths), request)
}

/// Um pedido recebido, à espera da resposta da interface.
#[derive(Debug)]
pub struct Pending {
    /// O pedido como chegou.
    pub request: Value,
    reply: std::sync::mpsc::Sender<Value>,
}

impl Pending {
    /// Responde com o resultado ou com o erro.
    pub fn answer(self, result: Result<Value, String>) {
        let reply = match result {
            Ok(value) => ok(value),
            Err(error) => failure(error),
        };
        // Quem pediu pode ter desistido; a resposta então se perde.
        let _ = self.reply.send(reply);
    }
}

/// Os pedidos que chegam ao socket, para a interface atender no tempo dela. Ao sair de cena, apaga o socket.
#[derive(Debug)]
pub struct Inbox {
    pending: std::sync::mpsc::Receiver<Pending>,
    path: PathBuf,
}

impl Inbox {
    /// O próximo pedido, sem esperar.
    pub fn try_next(&self) -> Option<Pending> {
        self.pending.try_recv().ok()
    }

    /// O caminho do socket.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Passa a ouvir no socket. Falha se outra interface já ouve nele; um socket abandonado é trocado.
pub fn serve(paths: &Paths) -> Result<Inbox, SimsError> {
    imp::serve(socket(paths))
}

#[cfg(unix)]
mod imp {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;

    use serde_json::Value;

    use super::{Inbox, Pending, REPLY_TIMEOUT, failure};
    use crate::error::SimsError;

    pub fn request(path: &Path, request: &Value) -> Result<Option<Value>, SimsError> {
        let Ok(mut stream) = UnixStream::connect(path) else {
            return Ok(None);
        };
        stream
            .set_read_timeout(Some(REPLY_TIMEOUT))
            .map_err(|err| SimsError::io(path, err))?;
        writeln!(stream, "{request}").map_err(|err| SimsError::io(path, err))?;
        let mut line = String::new();
        BufReader::new(&stream)
            .read_line(&mut line)
            .map_err(|err| SimsError::io(path, err))?;
        let reply: Value =
            serde_json::from_str(&line).map_err(|err| SimsError::format(path, format!("reply: {err}")))?;
        if reply.get("ok").and_then(Value::as_bool) == Some(true) {
            return Ok(Some(reply.get("result").cloned().unwrap_or(Value::Null)));
        }
        let error = reply
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("the interface refused the request");
        Err(SimsError::Failed(format!("interface: {error}")))
    }

    pub fn serve(path: PathBuf) -> Result<Inbox, SimsError> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|err| SimsError::io(dir, err))?;
        }
        if path.exists() {
            if UnixStream::connect(&path).is_ok() {
                return Err(SimsError::Invalid(format!(
                    "another interface already listens on {}",
                    path.display()
                )));
            }
            std::fs::remove_file(&path).map_err(|err| SimsError::io(&path, err))?;
        }
        let listener = UnixListener::bind(&path).map_err(|err| SimsError::io(&path, err))?;
        let (sender, pending) = mpsc::channel();
        std::thread::Builder::new()
            .name("sims-control".to_owned())
            .spawn(move || {
                for stream in listener.incoming().flatten() {
                    let sender = sender.clone();
                    let _ = std::thread::Builder::new()
                        .name("sims-control-client".to_owned())
                        .spawn(move || client(stream, &sender));
                }
            })
            .map_err(|err| SimsError::io(&path, err))?;
        Ok(Inbox { pending, path })
    }

    /// Atende uma conexão: cada linha vira um pedido para a interface, e a resposta dela volta numa linha.
    fn client(stream: UnixStream, sender: &mpsc::Sender<Pending>) {
        let Ok(mut writer) = stream.try_clone() else {
            return;
        };
        for line in BufReader::new(stream).lines() {
            let Ok(line) = line else {
                return;
            };
            if line.trim().is_empty() {
                continue;
            }
            let reply = match serde_json::from_str::<Value>(&line) {
                Ok(request) => {
                    let (reply, answer) = mpsc::channel();
                    if sender.send(Pending { request, reply }).is_err() {
                        return;
                    }
                    answer
                        .recv_timeout(REPLY_TIMEOUT)
                        .unwrap_or_else(|_| failure("the interface did not answer in time"))
                }
                Err(err) => failure(format!("not JSON: {err}")),
            };
            if writeln!(writer, "{reply}").is_err() {
                return;
            }
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use std::path::{Path, PathBuf};

    use serde_json::Value;

    use super::Inbox;
    use crate::error::SimsError;

    pub fn request(_: &Path, _: &Value) -> Result<Option<Value>, SimsError> {
        Ok(None)
    }

    pub fn serve(path: PathBuf) -> Result<Inbox, SimsError> {
        Err(SimsError::Invalid(format!(
            "the interface control socket needs a Unix system ({})",
            path.display()
        )))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn given_no_interface_when_requesting_then_the_caller_is_told_to_do_it_alone() {
        let dir = std::env::temp_dir().join(format!("camazotz-control-none-{}", std::process::id()));
        let paths = Paths::new("/sims", &dir, &dir);
        assert!(request(&paths, &json!({ "action": "status" })).unwrap().is_none());
    }

    #[test]
    fn given_a_listening_interface_when_requesting_then_its_answer_comes_back_and_the_socket_goes_with_it() {
        let dir = std::env::temp_dir().join(format!("camazotz-control-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new("/sims", &dir, &dir);
        let inbox = serve(&paths).unwrap();
        assert!(serve(&paths).is_err(), "a second interface must not take the socket");
        let worker = std::thread::spawn(move || {
            loop {
                if let Some(pending) = inbox.try_next() {
                    let action = pending.request["action"].as_str().unwrap_or_default().to_owned();
                    if action == "fail" {
                        pending.answer(Err("no such screen".to_owned()));
                        return inbox;
                    }
                    pending.answer(Ok(json!({ "screen": "run", "action": action })));
                }
                std::thread::yield_now();
            }
        });
        let reply = request(&paths, &json!({ "action": "status" })).unwrap().unwrap();
        assert_eq!(reply["action"], "status");
        let refused = request(&paths, &json!({ "action": "fail" })).unwrap_err();
        assert!(refused.to_string().contains("no such screen"));
        let inbox = worker.join().unwrap();
        let socket = inbox.path().to_owned();
        drop(inbox);
        assert!(!socket.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
