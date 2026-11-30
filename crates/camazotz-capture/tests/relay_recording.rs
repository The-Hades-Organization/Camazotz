//! Formato de gravação do relay: ida e volta e entradas corrompidas.

use camazotz_capture::{
    DeviceRole, Direction, MAX_PAYLOAD, Record, RecordingError, RecordingReader, RecordingTransport, RecordingWriter,
};

/// Magic (8), versão, papel e byte de transporte.
const V3_HEADER_LEN: usize = 11;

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
    bytes[V3_HEADER_LEN + 16] = 7;
    let mut reader = RecordingReader::new(bytes.as_slice()).expect("open");
    assert!(matches!(reader.next_record(), Err(RecordingError::BadDirection(7))));
}

#[test]
fn given_declared_length_above_limit_when_read_then_payload_too_large_without_allocating() {
    let mut bytes = encode(DeviceRole::Server, &[record(1, Direction::ToDevice, b"x")]);
    bytes[V3_HEADER_LEN + 17..V3_HEADER_LEN + 21].copy_from_slice(&u32::MAX.to_be_bytes());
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

fn encode_with(transport: RecordingTransport, records: &[Record]) -> Vec<u8> {
    let mut writer = RecordingWriter::with_transport(Vec::new(), DeviceRole::Server, transport).expect("header");
    for r in records {
        writer.write_record(r).expect("record");
    }
    writer.into_inner()
}

#[test]
fn given_either_transport_when_written_then_read_back_with_the_same_transport_and_records() {
    let records = vec![
        record(1, Direction::ToDevice, b"ping"),
        record(1, Direction::FromDevice, b"pong"),
    ];
    for transport in [RecordingTransport::Tcp, RecordingTransport::Udp] {
        let bytes = encode_with(transport, &records);
        let mut reader = RecordingReader::new(bytes.as_slice()).expect("open");
        assert_eq!(reader.version(), 3);
        assert_eq!(reader.transport(), transport);
        let read: Vec<Record> = reader.by_ref().collect::<Result<_, _>>().expect("records");
        assert_eq!(read, records);
    }
}

#[test]
fn given_a_plain_new_writer_when_read_then_transport_is_tcp() {
    let bytes = encode(DeviceRole::Client, &[]);
    let reader = RecordingReader::new(bytes.as_slice()).expect("open");
    assert_eq!(reader.transport(), RecordingTransport::Tcp);
}

/// Reescreve um arquivo da versão 3 como o formato antigo: sem o byte de transporte e com a versão dada.
fn as_legacy(version: u8, v3: &[u8]) -> Vec<u8> {
    let mut bytes = v3.to_vec();
    bytes.remove(10);
    bytes[8] = version;
    bytes
}

#[test]
fn given_version_1_or_2_files_when_read_then_they_are_tcp_with_the_same_records() {
    let records = vec![
        record(1, Direction::ToDevice, b"abc"),
        record(1, Direction::FromDevice, b"def"),
    ];
    let v3 = encode(DeviceRole::Server, &records);
    for version in [1, 2] {
        let bytes = as_legacy(version, &v3);
        let mut reader = RecordingReader::new(bytes.as_slice()).expect("open");
        assert_eq!(reader.version(), version);
        assert_eq!(reader.transport(), RecordingTransport::Tcp);
        assert_eq!(reader.role(), DeviceRole::Server);
        let read: Vec<Record> = reader.by_ref().collect::<Result<_, _>>().expect("records");
        assert_eq!(read, records);
    }
}

#[test]
fn given_unknown_transport_byte_when_opened_then_bad_transport() {
    let mut bytes = encode(DeviceRole::Server, &[]);
    bytes[10] = 5;
    assert!(matches!(
        RecordingReader::new(bytes.as_slice()),
        Err(RecordingError::BadTransport(5))
    ));
}

#[test]
fn given_a_version_3_header_without_the_transport_byte_when_opened_then_truncated() {
    let bytes = encode(DeviceRole::Server, &[]);
    assert!(matches!(
        RecordingReader::new(&bytes[..10]),
        Err(RecordingError::Truncated)
    ));
}
