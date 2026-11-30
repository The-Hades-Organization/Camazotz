//! Testes do manifesto de alvo com manifestos sintéticos.

use camazotz_cli::manifest::{ChannelDecryption, Manifest, ManifestError, Role, Transport};

const VALID: &str = r#"
id = "target-01"
description = "synthetic target"

[[channel]]
name = "bus"
role = "client"
transport = "tcp"
port = 21000
expected_level = "N4"

[[channel]]
name = "control"
role = "server"
transport = "udp"
port = 21001
expected_level = "N2"
notes = "text framing"

[script]
actions = ["connect", "read-state"]
"#;

fn channel(name: &str, role: &str, transport: &str, port: i64, level: &str) -> String {
    format!(
        "[[channel]]\nname = \"{name}\"\nrole = \"{role}\"\ntransport = \"{transport}\"\nport = {port}\nexpected_level = \"{level}\"\n"
    )
}

fn manifest_with(id: &str, channels: &[String]) -> String {
    format!("id = \"{id}\"\n{}", channels.join("\n"))
}

fn error_of(text: &str) -> ManifestError {
    Manifest::parse(text).expect_err("manifest should be rejected")
}

#[test]
fn parses_a_full_manifest() {
    let manifest = Manifest::parse(VALID).unwrap();
    assert_eq!(manifest.id, "target-01");
    assert_eq!(manifest.description.as_deref(), Some("synthetic target"));
    assert_eq!(manifest.channels.len(), 2);
    assert_eq!(manifest.channels[0].role, Role::Client);
    assert_eq!(manifest.channels[0].transport, Transport::Tcp);
    assert_eq!(manifest.channels[0].port, 21000);
    assert_eq!(manifest.channels[0].expected_level.to_string(), "N4");
    assert_eq!(manifest.channels[1].role, Role::Server);
    assert_eq!(manifest.channels[1].notes.as_deref(), Some("text framing"));
    assert_eq!(manifest.script.actions, ["connect", "read-state"]);
}

#[test]
fn script_and_description_are_optional() {
    let text = manifest_with("target-02", &[channel("bus", "client", "tcp", 1, "N0")]);
    let manifest = Manifest::parse(&text).unwrap();
    assert!(manifest.script.actions.is_empty());
    assert!(manifest.description.is_none());
}

#[test]
fn accepts_every_level_from_n0_to_n5() {
    for n in 0..=5 {
        let text = manifest_with("t", &[channel("c", "client", "tcp", 10, &format!("N{n}"))]);
        let manifest = Manifest::parse(&text).unwrap();
        assert_eq!(manifest.channels[0].expected_level.number(), n);
    }
}

#[test]
fn accepts_port_limits() {
    let text = manifest_with(
        "t",
        &[
            channel("low", "client", "tcp", 1, "N0"),
            channel("high", "client", "tcp", 65535, "N0"),
        ],
    );
    assert!(Manifest::parse(&text).is_ok());
}

#[test]
fn same_port_on_tcp_and_udp_is_allowed() {
    let text = manifest_with(
        "t",
        &[
            channel("a", "client", "tcp", 502, "N0"),
            channel("b", "client", "udp", 502, "N0"),
        ],
    );
    assert!(Manifest::parse(&text).is_ok());
}

#[test]
fn rejects_empty_id() {
    let text = manifest_with("  ", &[channel("c", "client", "tcp", 1, "N0")]);
    assert!(matches!(error_of(&text), ManifestError::EmptyId));
}

#[test]
fn rejects_missing_channels() {
    assert!(matches!(error_of("id = \"t\"\n"), ManifestError::NoChannels));
}

#[test]
fn rejects_invalid_role_naming_the_channel() {
    let text = manifest_with("t", &[channel("bus", "master", "tcp", 1, "N0")]);
    let error = error_of(&text);
    assert!(matches!(&error, ManifestError::InvalidRole { channel, value } if channel == "bus" && value == "master"));
    assert!(error.to_string().contains("`client` or `server`"));
}

#[test]
fn rejects_invalid_transport() {
    let text = manifest_with("t", &[channel("bus", "client", "sctp", 1, "N0")]);
    assert!(matches!(error_of(&text), ManifestError::InvalidTransport { .. }));
}

#[test]
fn rejects_levels_outside_n0_to_n5() {
    for level in ["N6", "N-1", "N10", "n3", "4", "N", ""] {
        let text = manifest_with("t", &[channel("bus", "client", "tcp", 1, level)]);
        assert!(
            matches!(error_of(&text), ManifestError::InvalidLevel { .. }),
            "level {level:?}"
        );
    }
}

#[test]
fn rejects_ports_out_of_range() {
    for port in [0, -1, 65536] {
        let text = manifest_with("t", &[channel("bus", "client", "tcp", port, "N0")]);
        assert!(
            matches!(error_of(&text), ManifestError::InvalidPort { value, .. } if value == port),
            "port {port}"
        );
    }
}

#[test]
fn rejects_repeated_port_on_the_same_transport() {
    let text = manifest_with(
        "t",
        &[
            channel("a", "client", "tcp", 21000, "N0"),
            channel("b", "server", "tcp", 21000, "N1"),
        ],
    );
    let error = error_of(&text);
    assert!(
        matches!(&error, ManifestError::DuplicatePort { port: 21000, first, second, .. } if first == "a" && second == "b")
    );
    assert!(error.to_string().contains("21000/tcp"));
}

#[test]
fn rejects_repeated_channel_name() {
    let text = manifest_with(
        "t",
        &[
            channel("a", "client", "tcp", 1, "N0"),
            channel("a", "client", "tcp", 2, "N0"),
        ],
    );
    assert!(matches!(error_of(&text), ManifestError::DuplicateChannelName { .. }));
}

#[test]
fn rejects_empty_channel_name() {
    let text = manifest_with("t", &[channel("", "client", "tcp", 1, "N0")]);
    assert!(matches!(error_of(&text), ManifestError::EmptyChannelName { index: 1 }));
}

#[test]
fn rejects_empty_script_action() {
    let base = manifest_with("t", &[channel("c", "client", "tcp", 1, "N0")]);
    let text = format!("{base}\n[script]\nactions = [\"connect\", \" \"]\n");
    assert!(matches!(error_of(&text), ManifestError::EmptyAction { index: 2 }));
}

#[test]
fn rejects_malformed_toml_and_missing_fields() {
    assert!(matches!(error_of("id = "), ManifestError::Parse(_)));
    assert!(matches!(
        error_of("[[channel]]\nname = \"a\"\n"),
        ManifestError::Parse(_)
    ));
}

#[test]
fn rejects_unknown_fields() {
    let base = manifest_with("t", &[channel("c", "client", "tcp", 1, "N0")]);
    let text = format!("extra = 1\n{base}");
    assert!(matches!(error_of(&text), ManifestError::Parse(_)));
}

#[test]
fn reads_a_manifest_from_a_file() {
    let dir = std::env::temp_dir().join(format!("camazotz-manifest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("manifest.toml");
    std::fs::write(&path, VALID).unwrap();
    let manifest = Manifest::from_path(&path).unwrap();
    assert_eq!(manifest.id, "target-01");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn missing_file_is_an_io_error() {
    let path = std::env::temp_dir()
        .join("camazotz-does-not-exist")
        .join("manifest.toml");
    assert!(matches!(Manifest::from_path(&path), Err(ManifestError::Io { .. })));
}

fn channel_with(extra: &str) -> String {
    manifest_with(
        "target-01",
        &[format!("{}{extra}\n", channel("bus", "client", "tcp", 21000, "N4"))],
    )
}

#[test]
fn given_a_channel_with_a_key_log_when_parsing_then_the_path_is_kept() {
    let manifest = Manifest::parse(&channel_with("tls_keylog = \"keys/session.log\"")).unwrap();
    assert_eq!(
        manifest.channels[0].decryption,
        Some(ChannelDecryption::TlsKeylog("keys/session.log".into()))
    );
}

#[test]
fn given_a_channel_with_a_plugin_when_parsing_then_the_path_and_arguments_are_kept() {
    let manifest = Manifest::parse(&channel_with(
        "decrypt_plugin = { path = \"plugins/cipher.py\", args = [\"--key\", \"k\"] }",
    ))
    .unwrap();
    assert_eq!(
        manifest.channels[0].decryption,
        Some(ChannelDecryption::Plugin {
            path: "plugins/cipher.py".into(),
            args: vec!["--key".into(), "k".into()],
            timeout_ms: None,
        })
    );
}

#[test]
fn given_a_plugin_timeout_outside_the_range_when_parsing_then_it_is_refused() {
    for value in [99, 600_001] {
        let keys = format!("decrypt_plugin = {{ path = \"p.py\", timeout_ms = {value} }}");
        let error = error_of(&channel_with(&keys));
        assert!(
            matches!(error, ManifestError::InvalidPluginTimeout { value: found, .. } if found == value),
            "{error}"
        );
    }
}

#[test]
fn given_a_channel_without_decryption_keys_when_parsing_then_there_is_no_decryption() {
    let manifest = Manifest::parse(&channel_with("")).unwrap();
    assert_eq!(manifest.channels[0].decryption, None);
}

#[test]
fn given_a_channel_with_both_decryption_keys_when_parsing_then_it_is_rejected() {
    let error = error_of(&channel_with(
        "tls_keylog = \"k.log\"\ndecrypt_plugin = { path = \"p.py\" }",
    ));
    assert!(
        matches!(error, ManifestError::BothDecryptions { ref channel } if channel == "bus"),
        "{error}"
    );
}

#[test]
fn given_an_empty_decryption_path_when_parsing_then_the_key_is_named() {
    let keylog = error_of(&channel_with("tls_keylog = \" \""));
    assert!(
        matches!(keylog, ManifestError::EmptyDecryptionPath { key: "tls_keylog", .. }),
        "{keylog}"
    );
    let plugin = error_of(&channel_with("decrypt_plugin = { path = \"\" }"));
    assert!(
        matches!(
            plugin,
            ManifestError::EmptyDecryptionPath {
                key: "decrypt_plugin.path",
                ..
            }
        ),
        "{plugin}"
    );
}
