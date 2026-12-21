//! Compilar uma versão: `cargo build --release` no crate gerado, com a saída linha a linha; e apagar o que o build
//! deixou.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;

use crate::catalog::Version;
use crate::error::SimsError;
use crate::paths::Paths;
use crate::run;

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

/// Apaga a pasta `target` do crate da versão (o executável compilado e os intermediários do cargo) e devolve os bytes
/// liberados. O executável pronto em `bin/` fica. Recusa enquanto uma execução viva usa o executável compilado.
pub fn remove(paths: &Paths, version: &Version) -> Result<u64, SimsError> {
    let crate_dir = version
        .crate_dir
        .as_ref()
        .ok_or_else(|| SimsError::Invalid(format!("{} has no build of its own (no src/Cargo.toml)", version.id())))?;
    let target = crate_dir.join("target");
    if !target.exists() {
        return Err(SimsError::Invalid(format!("{} has no build to delete", version.id())));
    }
    if let Some(output) = version.build_output() {
        let busy: Vec<String> = run::list(paths)?
            .into_iter()
            .filter(|status| status.alive && status.record.invocation.program == output)
            .map(|status| status.record.id)
            .collect();
        if !busy.is_empty() {
            return Err(SimsError::Invalid(format!(
                "{} is in use by the running fleet(s) {}; stop them first",
                version.id(),
                busy.join(", ")
            )));
        }
    }
    let freed = size(&target);
    std::fs::remove_dir_all(&target).map_err(|err| SimsError::io(&target, err))?;
    Ok(freed)
}

/// O espaço que o build de uma versão ocupa (a pasta `target` do crate); `None` sem build.
pub fn footprint(version: &Version) -> Option<u64> {
    let target = version.crate_dir.as_ref()?.join("target");
    target.exists().then(|| size(&target))
}

/// O tamanho de uma pasta, somando os arquivos (sem seguir links).
fn size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    std::fs::read_dir(path)
        .map(|entries| entries.flatten().map(|entry| size(&entry.path())).sum())
        .unwrap_or(0)
}

fn forward(stream: impl std::io::Read, sender: &mpsc::Sender<String>) {
    for line in BufReader::new(stream).lines().map_while(Result::ok) {
        if sender.send(line).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;

    #[test]
    fn given_a_built_version_when_removing_then_the_target_goes_and_the_ready_executable_stays() {
        let dir = std::env::temp_dir().join(format!("camazotz-build-remove-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let version_dir = dir.join("sims/sensor/v1.0.0");
        std::fs::create_dir_all(version_dir.join("src/target/release")).unwrap();
        std::fs::create_dir_all(version_dir.join("bin")).unwrap();
        std::fs::write(
            version_dir.join("src/Cargo.toml"),
            "[package]\nname = \"sensor\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        std::fs::write(version_dir.join("src/target/release/sensor"), vec![0u8; 1000]).unwrap();
        std::fs::write(version_dir.join("bin/sensor"), "").unwrap();
        let paths = Paths::new(dir.join("sims"), &dir.join("config"), &dir.join("state"));
        let catalog = Catalog::scan(&paths.root).unwrap();
        let version = catalog.find_id("sensor@v1.0.0").unwrap();
        assert!(version.built().is_some(), "{version:?}");
        assert!(remove(&paths, version).unwrap() >= 1000);
        assert!(!version_dir.join("src/target").exists());
        assert!(version_dir.join("bin/sensor").exists());
        assert!(remove(&paths, version).unwrap_err().to_string().contains("no build"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
