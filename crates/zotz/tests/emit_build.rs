//! `emit simulator`: dependência por git, erros de uso e falhas do `--build`, sem compilar o crate do simulador.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("emit-build").join(name);
    std::fs::remove_dir_all(&dir).ok(); // sobra de execução anterior; ausente é o caso comum
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

/// A especificação inferida do corpus, escrita em `dir`.
fn infer(dir: &Path) -> (PathBuf, PathBuf) {
    let capture = repo_root().join("corpus/jsonline/capture.pcap");
    let spec = dir.join("spec.json");
    let output = Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args(["infer"])
        .arg(&capture)
        .arg("-o")
        .arg(&spec)
        .output()
        .expect("run zotz infer");
    assert!(output.status.success());
    (spec, capture)
}

/// Roda `emit simulator` sobre o corpus; `path_env` troca o PATH do processo.
fn emit(dir: &Path, extra: &[&str], path_env: Option<&Path>) -> (Output, PathBuf) {
    let (spec, capture) = infer(dir);
    let out = dir.join("crate");
    let mut command = Command::new(env!("CARGO_BIN_EXE_zotz"));
    command
        .args(["emit", "simulator", "--spec"])
        .arg(&spec)
        .arg("--recording")
        .arg(&capture)
        .arg("-o")
        .arg(&out)
        .args(["--name", "device-x"])
        .args(extra);
    if let Some(path) = path_env {
        command.env("PATH", path);
    }
    (command.output().expect("run zotz emit simulator"), out)
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

const GIT_URL: &str = "https://git.example.invalid/zotz.git";

#[test]
fn given_git_and_rev_when_emitting_then_both_dependencies_pin_the_revision() {
    let dir = workdir("git");
    let (output, out) = emit(&dir, &["--zotz-git", GIT_URL, "--zotz-rev", "v0.4.0"], None);
    assert!(output.status.success(), "{}", stderr(&output));
    let manifest = std::fs::read_to_string(out.join("Cargo.toml")).unwrap();
    for krate in ["zotz-sim", "zotz-spec"] {
        let line = format!("{krate} = {{ git = \"{GIT_URL}\", rev = \"v0.4.0\"");
        assert!(manifest.contains(&line), "{manifest}");
    }
    assert!(!out.join("bin").exists());
}

/// Scripts de quando o projeto se chamava Camazotz passam as flags antigas e guardam ganchos com os crates antigos.
#[test]
fn given_the_old_names_when_emitting_then_the_flags_work_and_the_kept_hooks_are_pointed_out() {
    let dir = workdir("old-names");
    let extra = ["--camazotz-git", GIT_URL, "--camazotz-rev", "v0.5.0"];
    let (output, out) = emit(&dir, &extra, None);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!stderr(&output).contains("old crate names"), "{}", stderr(&output));
    let manifest = std::fs::read_to_string(out.join("Cargo.toml")).unwrap();
    assert!(
        manifest.contains(&format!("zotz-sim = {{ git = \"{GIT_URL}\", rev = \"v0.5.0\"")),
        "{manifest}"
    );

    std::fs::write(out.join("src/hooks.rs"), "use camazotz_sim::Hooks;\n").unwrap();
    let (output, _) = emit(&dir, &["--camazotz-path", "/src/zotz"], None);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stderr(&output).contains("old crate names"), "{}", stderr(&output));
    assert_eq!(
        std::fs::read_to_string(out.join("src/hooks.rs")).unwrap(),
        "use camazotz_sim::Hooks;\n"
    );
}

#[test]
fn given_git_without_rev_when_emitting_then_it_is_a_usage_error() {
    let (output, _) = emit(&workdir("git-no-rev"), &["--zotz-git", GIT_URL], None);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--zotz-rev"), "{}", stderr(&output));
}

#[test]
fn given_rev_without_git_when_emitting_then_it_is_a_usage_error() {
    let (output, _) = emit(&workdir("rev-no-git"), &["--zotz-rev", "abc"], None);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--zotz-git"), "{}", stderr(&output));
}

#[test]
fn given_path_and_git_together_when_emitting_then_it_is_a_usage_error() {
    let extra = ["--zotz-path", "/src/zotz", "--zotz-git", GIT_URL, "--zotz-rev", "abc"];
    let (output, _) = emit(&workdir("path-and-git"), &extra, None);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("cannot be used with"), "{}", stderr(&output));
}

#[test]
fn given_a_revision_that_would_break_the_manifest_when_emitting_then_it_is_refused() {
    let extra = ["--zotz-git", GIT_URL, "--zotz-rev", "a\"b"];
    let (output, out) = emit(&workdir("bad-rev"), &extra, None);
    assert_eq!(output.status.code(), Some(2));
    assert!(!out.join("Cargo.toml").exists());
}

#[test]
fn given_release_without_build_when_emitting_then_it_is_a_usage_error() {
    let (output, _) = emit(
        &workdir("release-alone"),
        &["--release", "--zotz-path", "/src/zotz"],
        None,
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--build"), "{}", stderr(&output));
}

/// Um `cargo` falso num diretório próprio, para pôr sozinho no PATH.
#[cfg(unix)]
fn fake_cargo(dir: &Path, script: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("fake-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let cargo = bin.join("cargo");
    std::fs::write(&cargo, script).unwrap();
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

#[cfg(unix)]
#[test]
fn given_a_failing_cargo_when_building_then_its_output_is_passed_on_with_the_command_to_reproduce() {
    let dir = workdir("failing-cargo");
    let bin = fake_cargo(
        &dir,
        "#!/bin/sh\necho 'error: could not compile device-x' >&2\nexit 101\n",
    );
    let (output, out) = emit(&dir, &["--build", "--release", "--zotz-path", "/src/zotz"], Some(&bin));
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stderr(&output);
    assert!(text.contains("could not compile device-x"), "{text}");
    let reproduce = format!("cd {} && cargo build --release", out.display());
    assert!(text.contains(&reproduce), "{text}");
    // O crate gerado fica, e não há executável.
    assert!(out.join("Cargo.toml").is_file());
    assert!(!out.join("bin").exists());
}

#[cfg(unix)]
#[test]
fn given_no_cargo_in_path_when_building_then_the_crate_is_kept_and_the_error_says_so() {
    let dir = workdir("no-cargo");
    let empty = dir.join("empty-bin");
    std::fs::create_dir_all(&empty).unwrap();
    let (output, out) = emit(&dir, &["--build", "--zotz-path", "/src/zotz"], Some(&empty));
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("`cargo` not found"), "{}", stderr(&output));
    assert!(out.join("Cargo.toml").is_file());
}

/// Os crates não estão no crates.io: uma dependência por versão rodaria o código de quem registrasse os nomes.
#[test]
fn given_no_source_when_emitting_then_it_is_a_usage_error_and_nothing_is_written() {
    for (name, extra) in [("no-source", &[][..]), ("no-source-build", &["--build"][..])] {
        let (output, out) = emit(&workdir(name), extra, None);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        let text = stderr(&output);
        assert!(text.contains("not published on crates.io"), "{text}");
        assert!(text.contains("--zotz-path") && text.contains("--zotz-git"), "{text}");
        assert!(!out.exists(), "{name}: the crate must not be generated");
    }
}

#[cfg(unix)]
#[test]
fn given_a_relative_output_and_no_target_dir_when_building_then_the_executable_is_found_in_bin() {
    let dir = workdir("relative-out");
    let (spec, capture) = infer(&dir);
    // O cargo falso põe o executável onde o `CARGO_TARGET_DIR` recebido manda, a partir do diretório em que roda.
    let bin = fake_cargo(
        &dir,
        "#!/bin/sh\n/bin/mkdir -p \"$CARGO_TARGET_DIR/debug\" && echo built > \"$CARGO_TARGET_DIR/debug/device-x\"\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_zotz"))
        .current_dir(&dir)
        .env("PATH", &bin)
        .env_remove("CARGO_TARGET_DIR")
        .args(["emit", "simulator", "--spec"])
        .arg(&spec)
        .arg("--recording")
        .arg(&capture)
        .args(["-o", "rel-crate", "--name", "device-x", "--build"])
        .args(["--zotz-path", "/src/zotz"])
        .output()
        .expect("run zotz emit simulator");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(dir.join("rel-crate/bin/device-x").is_file());
}
