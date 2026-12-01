//! Fim da leitura com decifração TLS: o fluxo curto que nunca chegou a um `ClientHello` entra nos fluxos.

#![cfg(feature = "tls")]

use std::path::{Path, PathBuf};
use std::time::Duration;

use camazotz_capture::{Capture, Content, DeviceRole, Direction, Filter, Options, Record, RecordingWriter};
use camazotz_cli::dataset::Dataset;
use camazotz_cli::profile::{DecryptionSource, Profile};

/// Começo de um registro de handshake, curto demais para decidir se é um `ClientHello`.
const SHORT: [u8; 3] = [0x16, 0x03, 0x01];
const SHORT_SESSION: u64 = 1_000;

fn corpus(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/tlsrpc")
        .join(file)
}

/// Gravação de relay com as sessões TLS do corpus público e mais uma em que só o cliente fala.
fn recording_with_a_short_session() -> PathBuf {
    let mut writer = RecordingWriter::new(Vec::new(), DeviceRole::Server).expect("writer");
    let capture = Capture::open(corpus("capture.pcap")).expect("corpus capture");
    for message in capture.messages(Options::new(DeviceRole::Server)).expect("messages") {
        let message = message.expect("message");
        let Content::Data(payload) = message.content else {
            continue;
        };
        let record = Record {
            session: message.session.id.0,
            timestamp_ns: 1,
            direction: message.direction,
            payload,
        };
        writer.write_record(&record).expect("record");
    }
    let short = Record {
        session: SHORT_SESSION,
        timestamp_ns: 2,
        direction: Direction::ToDevice,
        payload: SHORT.to_vec(),
    };
    writer.write_record(&short).expect("record");
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("decrypt-drain-{}.cmzr", std::process::id()));
    std::fs::write(&path, writer.into_inner()).expect("write recording");
    path
}

#[test]
fn given_a_recording_with_a_short_flow_when_loaded_with_a_key_log_then_the_flow_is_kept() {
    let profile = Profile {
        name: None,
        role: DeviceRole::Server,
        transport: None,
        port: None,
        filter: Filter::new(),
        udp_idle: Duration::from_secs(30),
        decryption: Some(DecryptionSource::TlsKeylog(corpus("keylog.txt"))),
    };
    let dataset = Dataset::load(&recording_with_a_short_session(), &profile).expect("load");
    assert!(dataset.flows.iter().any(|flow| flow.data == SHORT));
}
