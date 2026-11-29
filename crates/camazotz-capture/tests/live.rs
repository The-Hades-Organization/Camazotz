//! Captura ao vivo: o escritor pcapng sempre; a captura em si só com a feature `live` (e privilégio).

use std::sync::atomic::AtomicBool;

use camazotz_capture::{Capture, LIVE_ENABLED, LinkType, LiveConfig, LiveError, PcapngWriter, capture_live};

/// Quadro mínimo sem significado de protocolo: o escritor não o interpreta.
const FRAME: [u8; 6] = [1, 2, 3, 4, 5, 6];

fn temp_file(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("cmz-live-{}-{name}.pcapng", std::process::id()))
}

#[test]
fn given_packets_written_by_the_pcapng_writer_when_opened_then_timestamps_and_data_round_trip() {
    let mut writer = PcapngWriter::new(Vec::new(), LinkType::Ethernet, 65_535).expect("writer");
    writer
        .write_packet(1_700_000_000_123_456_789, &FRAME, FRAME.len() as u32)
        .expect("first");
    writer
        .write_packet(1_700_000_001_000_000_000, &FRAME[..3], FRAME.len() as u32)
        .expect("second");
    let bytes = writer.finish().expect("finish");

    let path = temp_file("roundtrip");
    std::fs::write(&path, bytes).expect("write file");
    let capture = Capture::open(&path).expect("open");
    std::fs::remove_file(&path).ok(); // limpeza de um temporário; falhar em apagar não muda o resultado

    let packets: Vec<_> = capture
        .packets()
        .expect("packets")
        .collect::<Result<_, _>>()
        .expect("decode");
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].timestamp.seconds, 1_700_000_000);
    assert_eq!(packets[0].timestamp.nanos, 123_456_789);
    assert_eq!(packets[0].data, FRAME);
    assert_eq!(packets[1].data, &FRAME[..3]);
    assert_eq!(packets[1].original_len, FRAME.len() as u32);
}

#[test]
fn given_an_empty_interface_when_validated_then_it_is_invalid() {
    let error = LiveConfig::new("  ").validate().expect_err("must fail");
    assert!(matches!(error, LiveError::Invalid(_)));
}

#[test]
fn given_a_zero_snaplen_when_validated_then_it_is_invalid() {
    let mut config = LiveConfig::new("lo");
    config.snaplen = 0;
    assert!(matches!(config.validate(), Err(LiveError::Invalid(_))));
}

#[cfg(not(feature = "live"))]
#[test]
fn given_the_feature_is_off_when_capturing_then_the_error_says_it_is_disabled() {
    assert!(!LIVE_ENABLED);
    let stop = AtomicBool::new(true);
    let result = capture_live(&LiveConfig::new("lo"), Vec::new(), &stop);
    assert!(matches!(result, Err(LiveError::FeatureDisabled)));
}

#[cfg(feature = "live")]
#[test]
#[ignore = "needs libpcap and the privilege to open a network interface"]
fn given_the_loopback_interface_when_capturing_for_a_moment_then_a_valid_pcapng_comes_back() {
    assert!(LIVE_ENABLED);
    let mut config = LiveConfig::new("lo");
    config.max_duration = Some(std::time::Duration::from_millis(300));
    let stop = AtomicBool::new(false);
    let mut out = Vec::new();
    capture_live(&config, &mut out, &stop).expect("capture");

    let path = temp_file("loopback");
    std::fs::write(&path, out).expect("write file");
    let opened = Capture::open(&path);
    std::fs::remove_file(&path).ok(); // limpeza de um temporário; falhar em apagar não muda o resultado
    opened.expect("the output is a readable capture");
}
