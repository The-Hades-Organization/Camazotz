//! Formato de gravação do relay: ida e volta e entradas corrompidas.

use camazotz_capture::{DeviceRole, Direction, MAX_PAYLOAD, Record, RecordingError, RecordingReader, RecordingWriter};

fn record(session: u64, direction: Direction, payload: &[u8]) -> Record {
    Record {
        session,
        timestamp_ns: 1_700_000_000_000_000_000 + session,
        direction,
        payload: payload.to_vec(),
    }
}

fn encode(role: DeviceRole, records: &[Record]) -> Vec<u8> {
    let mut writer = RecordingWriter::new(Vec::new(), role).expect("header");
    for r in records {
        writer.write_record(r).expect("record");
    }
    writer.into_inner()
}

#[test]
fn given_records_when_written_then_read_back_identical_with_role() {
    let records = vec![
        record(1, Direction::ToDevice, b"abc"),
        record(1, Direction::FromDevice, &[0, 255, 7]),
        record(2, Direction::ToDevice, b""),
    ];
    let bytes = encode(DeviceRole::Client, &records);

    let mut reader = RecordingReader::new(bytes.as_slice()).expect("open");
    assert_eq!(reader.role(), DeviceRole::Client);
    let read: Vec<Record> = reader.by_ref().collect::<Result<_, _>>().expect("records");
    assert_eq!(read, records);
}

#[test]
fn given_header_only_when_read_then_no_records() {
    let bytes = encode(DeviceRole::Server, &[]);
    let mut reader = RecordingReader::new(bytes.as_slice()).expect("open");
    assert!(reader.next_record().expect("read").is_none());
}

#[test]
fn given_wrong_magic_when_opened_then_bad_magic() {
    let mut bytes = encode(DeviceRole::Server, &[]);
    bytes[0] = b'X';
    assert!(matches!(
        RecordingReader::new(bytes.as_slice()),
        Err(RecordingError::BadMagic)
    ));
}

#[test]
fn given_unknown_version_when_opened_then_unsupported_version() {
    let mut bytes = encode(DeviceRole::Server, &[]);
    bytes[8] = 9;
    assert!(matches!(
        RecordingReader::new(bytes.as_slice()),
        Err(RecordingError::UnsupportedVersion(9))
    ));
}

#[test]
fn given_unknown_role_when_opened_then_bad_role() {
    let mut bytes = encode(DeviceRole::Server, &[]);
    bytes[9] = 4;
    assert!(matches!(
        RecordingReader::new(bytes.as_slice()),
        Err(RecordingError::BadRole(4))
    ));
}

#[test]
fn given_short_header_when_opened_then_truncated() {
    let bytes = encode(DeviceRole::Server, &[]);
    assert!(matches!(
        RecordingReader::new(&bytes[..5]),
        Err(RecordingError::Truncated)
    ));
}

#[test]
fn given_cut_payload_when_read_then_truncated() {
    let bytes = encode(DeviceRole::Server, &[record(1, Direction::ToDevice, b"hello")]);
    let mut reader = RecordingReader::new(&bytes[..bytes.len() - 2]).expect("open");
    assert!(matches!(reader.next_record(), Err(RecordingError::Truncated)));
}

#[test]
fn given_cut_record_head_when_read_then_truncated() {
    let bytes = encode(DeviceRole::Server, &[record(1, Direction::ToDevice, b"hello")]);
    let mut reader = RecordingReader::new(&bytes[..12]).expect("open");
    assert!(matches!(reader.next_record(), Err(RecordingError::Truncated)));
}

#[test]
fn given_unknown_direction_when_read_then_bad_direction() {
    let mut bytes = encode(DeviceRole::Server, &[record(1, Direction::ToDevice, b"x")]);
    bytes[10 + 16] = 7;
    let mut reader = RecordingReader::new(bytes.as_slice()).expect("open");
    assert!(matches!(reader.next_record(), Err(RecordingError::BadDirection(7))));
}

#[test]
fn given_declared_length_above_limit_when_read_then_payload_too_large_without_allocating() {
    let mut bytes = encode(DeviceRole::Server, &[record(1, Direction::ToDevice, b"x")]);
    bytes[10 + 17..10 + 21].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut reader = RecordingReader::new(bytes.as_slice()).expect("open");
    assert!(matches!(reader.next_record(), Err(RecordingError::PayloadTooLarge(_))));
}

#[test]
fn given_payload_at_limit_then_accepted_and_above_limit_then_refused() {
    let mut writer = RecordingWriter::new(Vec::new(), DeviceRole::Server).expect("header");
    writer
        .write_record(&record(1, Direction::ToDevice, &vec![1; MAX_PAYLOAD]))
        .expect("at limit");
    let err = writer
        .write_record(&record(1, Direction::ToDevice, &vec![1; MAX_PAYLOAD + 1]))
        .unwrap_err();
    assert!(matches!(err, RecordingError::PayloadTooLarge(n) if n == MAX_PAYLOAD + 1));
}
