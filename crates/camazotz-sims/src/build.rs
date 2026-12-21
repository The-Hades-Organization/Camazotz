//! Compilar uma versão: `cargo build --release` no crate gerado, com a saída linha a linha.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;

use crate::catalog::Version;
use crate::error::SimsError;

/// Compila `version` em release. Cada linha da saída do `cargo` vai para `on_line` assim que sai; `jobs` limita os
/// processos do compilador. Devolve o executável.
pub fn build(version: &Version, jobs: Option<u32>, mut on_line: impl FnMut(&str)) -> Result<PathBuf, SimsError> {
    let crate_dir = version
        .crate_dir
        .as_ref()
        .ok_or_else(|| SimsError::Invalid(format!("{} has no source to build (no src/Cargo.toml)", version.id())))?;
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .args(["build", "--release", "--color", "never", "--manifest-path"])
        .arg(crate_dir.join("Cargo.toml"))
        .current_dir(crate_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(jobs) = jobs {
        command.args(["--jobs", &jobs.to_string()]);
    }
    let mut child = command.spawn().map_err(|err| SimsError::io("cargo", err))?;
    // As duas saídas chegam juntas, na ordem em que o cargo as escreve.
    let (sender, lines) = mpsc::channel::<String>();
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let sender = sender.clone();
        readers.push(thread::spawn(move || forward(stdout, &sender)));
    }
    if let Some(stderr) = child.stderr.take() {
        let sender = sender.clone();
        readers.push(thread::spawn(move || forward(stderr, &sender)));
    }
    drop(sender);
    for line in lines {
        on_line(&line);
    }
    for reader in readers {
        let _ = reader.join();
    }
    let status = child.wait().map_err(|err| SimsError::io("cargo", err))?;
    if !status.success() {
        return Err(SimsError::Failed(format!(
            "building {} failed ({status})",
            version.id()
        )));
    }
    version
        .built()
        .ok_or_else(|| SimsError::Failed(format!("the build of {} left no executable", version.id())))
}

fn forward(stream: impl std::io::Read, sender: &mpsc::Sender<String>) {
    for line in BufReader::new(stream).lines().map_while(Result::ok) {
        if sender.send(line).is_err() {
            return;
        }
    }
}
