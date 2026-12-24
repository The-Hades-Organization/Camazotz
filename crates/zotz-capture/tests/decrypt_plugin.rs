//! Protocolo de plugins de cifra (critério 6 de `docs/v0.3.0/decrypt.md`): plugins pequenos, escritos pelo teste,
//! que quebram cada regra do protocolo e a mensagem que o Zotz dá para cada uma.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use zotz_capture::{Content, DecryptError, DecryptSummary, Decryptor, Direction, PluginConfig};

const HELLO: &str = r#"read hello; echo '{"zotz_decrypt": 1, "name": "probe"}'"#;
const SESSION: u64 = 3;

/// Grava o script e devolve a configuração que o roda por `sh` (sem depender de bit de execução).
fn plugin(name: &str, body: &str, timeout_ms: u64) -> PluginConfig {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("decrypt-plugin");
    std::fs::create_dir_all(&dir).expect("create the work directory");
    let script: PathBuf = dir.join(format!("{name}-{}.sh", std::process::id()));
    std::fs::write(&script, body).expect("write the plugin");
    PluginConfig::new(
        PathBuf::from("/bin/sh"),
        vec![script.to_string_lossy().into_owned()],
        Duration::from_millis(timeout_ms),
    )
}

fn message<T>(result: Result<T, DecryptError>) -> String {
    result.err().expect("expected an error").to_string()
}

fn feed(decryptor: &mut Decryptor) -> Result<Vec<Content>, DecryptError> {
    decryptor.feed(SESSION, Direction::ToDevice, Content::Data(vec![1, 2, 3]))
}

fn run_to_the_end(config: PluginConfig) -> Result<DecryptSummary, DecryptError> {
    let mut decryptor = Decryptor::plugin(config)?;
    feed(&mut decryptor)?;
    decryptor.finish()
}

/// Plugin que responde cada linha com `answer` e fecha a sessão com `{}`.
fn answering(answer: &str) -> String {
    format!(
        "{HELLO}\nwhile read line; do\n case \"$line\" in\n  *'\"end\"'*) echo '{{}}' ;;\n  *) echo '{answer}' ;;\n esac\ndone\n"
    )
}

/// Escrito para o Camazotz: só conhece a chave antiga, na linha que recebe e na que devolve.
#[test]
fn given_a_plugin_of_the_old_project_name_when_starting_then_the_handshake_is_accepted() {
    let body = "read hello\ncase \"$hello\" in *'\"camazotz_decrypt\":1'*) ;; *) exit 3 ;; esac\n\
                echo '{\"camazotz_decrypt\": 1, \"name\": \"probe\"}'\n\
                while read line; do case \"$line\" in *'\"end\"'*) echo '{}' ;; *) echo '{\"data\": \"\"}' ;; esac; done\n";
    run_to_the_end(plugin("old-name", body, 2_000)).expect("a plugin written for the old name keeps working");
}

#[test]
fn given_a_plugin_with_another_protocol_version_when_starting_then_the_version_is_refused() {
    let body = "read hello; echo '{\"zotz_decrypt\": 2, \"name\": \"probe\"}'\n";
    let config = plugin("version", body, 2_000);
    let text = message(Decryptor::plugin(config));
    assert!(text.contains("protocol version 2 not supported"), "{text}");
}

#[test]
fn given_a_plugin_with_an_invalid_name_when_starting_then_the_name_is_refused() {
    let body = "read hello; echo '{\"zotz_decrypt\": 1, \"name\": \"Not Valid\"}'\n";
    let text = message(Decryptor::plugin(plugin("name", body, 2_000)));
    assert!(text.contains("`name`"), "{text}");
}

#[test]
fn given_an_answer_that_is_not_json_when_feeding_then_the_run_fails_naming_the_session() {
    let config = plugin("garbage", &format!("{HELLO}\nread line; echo not-json\n"), 2_000);
    let mut decryptor = Decryptor::plugin(config).expect("start");
    let text = message(feed(&mut decryptor));
    assert!(text.contains("session 3: the answer is not valid JSON"), "{text}");
}

#[test]
fn given_an_answer_of_the_wrong_shape_when_feeding_then_the_run_fails() {
    for answer in [
        r#"{"data": 7}"#,
        r#"{"data": "zz"}"#,
        r#"{"data": "00", "pass": true}"#,
        r#"[]"#,
    ] {
        let config = plugin("shape", &format!("{HELLO}\nread line; echo '{answer}'\n"), 2_000);
        let mut decryptor = Decryptor::plugin(config).expect("start");
        let text = message(feed(&mut decryptor));
        assert!(text.contains("not of the expected shape"), "{answer}: {text}");
    }
}

#[test]
fn given_a_plugin_that_never_answers_when_feeding_then_the_wait_ends_at_the_timeout() {
    let config = plugin("silent", &format!("{HELLO}\nread line; exec sleep 30\n"), 200);
    let mut decryptor = Decryptor::plugin(config).expect("start");
    let started = Instant::now();
    let text = message(feed(&mut decryptor));
    assert!(text.contains("session 3: no answer within 200 ms"), "{text}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "waited {:?}",
        started.elapsed()
    );
}

#[test]
fn given_a_plugin_that_stops_reading_when_feeding_a_large_block_then_the_wait_still_ends_at_the_timeout() {
    // Um bloco maior que o buffer do pipe: a escrita não pode travar a leitura nem o prazo.
    let config = plugin("stalled", &format!("{HELLO}\nexec sleep 30\n"), 300);
    let mut decryptor = Decryptor::plugin(config).expect("start");
    let started = Instant::now();
    let result = decryptor.feed(SESSION, Direction::ToDevice, Content::Data(vec![7; 300_000]));
    let text = message(result);
    assert!(text.contains("no answer within 300 ms"), "{text}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "waited {:?}",
        started.elapsed()
    );
}

#[test]
fn given_a_plugin_that_crashes_when_feeding_then_the_exit_status_is_named() {
    let config = plugin("crash", &format!("{HELLO}\nread line; exit 3\n"), 2_000);
    let mut decryptor = Decryptor::plugin(config).expect("start");
    let text = message(feed(&mut decryptor));
    assert!(text.contains("exited before answering (status 3)"), "{text}");
}

#[test]
fn given_a_plugin_that_cannot_be_started_when_starting_then_the_path_is_in_the_message() {
    let config = PluginConfig::new(PathBuf::from("/nonexistent/plugin"), Vec::new(), Duration::from_secs(1));
    let text = message(Decryptor::plugin(config));
    assert!(text.starts_with("plugin /nonexistent/plugin: "), "{text}");
}

#[test]
fn given_a_pass_answer_when_feeding_then_the_bytes_go_through_and_the_session_counts_as_passed() {
    let mut decryptor = Decryptor::plugin(plugin("pass", &answering(r#"{"pass": true}"#), 2_000)).expect("start");
    let out = feed(&mut decryptor).expect("feed");
    assert_eq!(out, vec![Content::Data(vec![1, 2, 3])]);
    let again = feed(&mut decryptor).expect("feed again");
    assert_eq!(
        again,
        vec![Content::Data(vec![1, 2, 3])],
        "later chunks pass without asking"
    );
    let summary = decryptor.finish().expect("finish");
    assert_eq!((summary.counts.passed, summary.counts.decrypted), (1, 0));
    assert_eq!(summary.plugin_name.as_deref(), Some("probe"));
}

#[test]
fn given_an_error_answer_when_feeding_then_the_session_is_dropped_with_a_warning() {
    let mut decryptor =
        Decryptor::plugin(plugin("error", &answering(r#"{"error": "bad key"}"#), 2_000)).expect("start");
    assert!(feed(&mut decryptor).expect("feed").is_empty());
    assert!(feed(&mut decryptor).expect("feed again").is_empty());
    let summary = decryptor.finish().expect("finish");
    assert_eq!(summary.counts.failed, 1);
    assert_eq!(summary.warnings.len(), 1, "{:?}", summary.warnings);
    assert!(
        summary.warnings[0].contains("session 3 dropped: bad key"),
        "{:?}",
        summary.warnings
    );
}

#[test]
fn given_a_data_answer_when_feeding_then_the_plaintext_replaces_the_chunk() {
    let mut decryptor = Decryptor::plugin(plugin("data", &answering(r#"{"data": "6869"}"#), 2_000)).expect("start");
    assert_eq!(feed(&mut decryptor).expect("feed"), vec![Content::Data(b"hi".to_vec())]);
    let summary = decryptor.finish().expect("finish");
    assert_eq!(summary.counts.decrypted, 1);
}

#[test]
fn given_an_answer_over_the_limit_when_feeding_then_the_run_fails() {
    let body = format!("{HELLO}\nread line; head -c 17000000 /dev/zero | tr '\\0' 'a'; echo\n");
    let mut decryptor = Decryptor::plugin(plugin("huge", &body, 20_000)).expect("start");
    let text = message(feed(&mut decryptor));
    assert!(text.contains("session 3: the answer is longer than 16 MiB"), "{text}");
}

#[test]
fn given_a_plugin_that_exits_non_zero_when_finishing_then_the_status_is_reported() {
    let body = format!("{}exit 4\n", answering(r#"{"data": ""}"#));
    let text = message(run_to_the_end(plugin("status", &body, 2_000)));
    assert!(text.contains("exited with status 4"), "{text}");
}

#[test]
fn given_a_plugin_that_ignores_the_end_of_input_when_finishing_then_it_is_killed_after_two_seconds() {
    let body = format!("{}exec sleep 30\n", answering(r#"{"data": ""}"#));
    let started = Instant::now();
    let text = message(run_to_the_end(plugin("lingering", &body, 2_000)));
    let waited = started.elapsed();
    assert!(
        text.contains("did not exit 2 s after standard input closed; killed"),
        "{text}"
    );
    assert!(
        waited >= Duration::from_secs(2) && waited < Duration::from_secs(8),
        "waited {waited:?}"
    );
}

#[test]
fn given_a_plugin_that_writes_to_standard_error_when_running_then_the_run_still_succeeds() {
    let body = answering(r#"{"data": ""}"#).replace("read hello;", "read hello; echo diagnostics >&2;");
    let summary = run_to_the_end(plugin("stderr", &body, 2_000)).expect("run");
    assert_eq!(summary.counts.decrypted, 1);
}
