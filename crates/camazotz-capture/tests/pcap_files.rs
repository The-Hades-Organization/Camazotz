//! Leitura dos formatos `pcap` e `pcapng`: ordem de bytes, resolução de tempo, blocos e erros.

mod common;

use camazotz_capture::{Capture, CaptureError, LinkType, Packets, Timestamp};
use common::*;

fn frame() -> Vec<u8> {
    udp_frame(CLIENT, DEVICE, b"hello")
}

fn read_all(bytes: &[u8]) -> Vec<(Timestamp, usize)> {
    Packets::new(bytes)
        .expect("cabeçalho válido")
        .map(|packet| {
            let packet = packet.expect("pacote válido");
            (packet.timestamp, packet.data.len())
        })
        .collect()
}

#[test]
fn given_little_endian_microsecond_pcap_when_reading_then_timestamps_convert_to_nanos() {
    let bytes = pcap_file(false, false, &[record(1_700_000_000, 250_000, frame())]);
    let packets = read_all(&bytes);
    assert_eq!(
        packets,
        vec![(
            Timestamp {
                seconds: 1_700_000_000,
                nanos: 250_000_000
            },
            frame().len()
        )]
    );
}

#[test]
fn given_big_endian_nanosecond_pcap_when_reading_then_fraction_is_kept_in_nanos() {
    let bytes = pcap_file(true, true, &[record(5, 123_456_789, frame())]);
    assert_eq!(
        read_all(&bytes)[0].0,
        Timestamp {
            seconds: 5,
            nanos: 123_456_789
        }
    );
}

#[test]
fn given_pcap_without_records_when_reading_then_there_are_no_packets() {
    assert!(read_all(&pcap_file(false, false, &[])).is_empty());
}

#[test]
fn given_pcap_when_reading_then_link_type_and_original_length_are_reported() {
    let cut = snipped(1, 0, frame(), 20);
    let bytes = pcap_file(false, false, &[cut]);
    let packet = Packets::new(&bytes).unwrap().next().unwrap().unwrap();
    assert_eq!(packet.link_type, LinkType::Ethernet);
    assert_eq!(packet.data.len(), 20);
    assert_eq!(packet.original_len as usize, frame().len());
}

#[test]
fn given_pcap_with_fraction_past_one_second_when_reading_then_the_record_is_invalid() {
    let bytes = pcap_file(false, false, &[record(1, 1_000_000, frame())]);
    let error = Packets::new(&bytes).unwrap().next().unwrap().unwrap_err();
    assert!(matches!(error, CaptureError::InvalidRecord { .. }), "{error}");
}

#[test]
fn given_pcap_cut_in_the_middle_of_a_record_when_reading_then_good_packets_come_first_and_then_the_error() {
    let mut bytes = pcap_file(false, false, &[record(1, 0, frame()), record(2, 0, frame())]);
    bytes.truncate(bytes.len() - 3);
    let mut packets = Packets::new(&bytes).unwrap();
    assert!(packets.next().unwrap().is_ok());
    let error = packets.next().unwrap().unwrap_err();
    assert!(matches!(error, CaptureError::TruncatedRecord { .. }), "{error}");
    assert!(packets.next().is_none(), "depois do erro o iterador termina");
}

#[test]
fn given_pcap_cut_inside_a_record_header_when_reading_then_it_is_a_truncated_record() {
    let mut bytes = pcap_file(false, false, &[record(1, 0, frame())]);
    bytes.extend_from_slice(&[1, 2, 3]);
    let results: Vec<_> = Packets::new(&bytes).unwrap().collect();
    assert!(matches!(results[1], Err(CaptureError::TruncatedRecord { .. })));
}

#[test]
fn given_garbage_or_empty_bytes_when_opening_then_the_error_names_the_problem() {
    assert!(matches!(Packets::new(&[]), Err(CaptureError::TooShort)));
    assert!(matches!(Packets::new(&[0; 24]), Err(CaptureError::UnknownFormat)));
    assert!(matches!(
        Packets::new(&[0xD4, 0xC3, 0xB2, 0xA1, 0, 0]),
        Err(CaptureError::TooShort)
    ));
}

#[test]
fn given_an_empty_file_when_opening_then_it_is_rejected_instead_of_mapped() {
    let file = TempCapture::new("empty", &[]);
    assert!(matches!(Capture::open(&file.path), Err(CaptureError::TooShort)));
}

#[test]
fn given_a_missing_file_when_opening_then_the_error_is_io() {
    let missing = std::env::temp_dir().join("camazotz-capture-test-does-not-exist");
    assert!(matches!(Capture::open(missing), Err(CaptureError::Io(_))));
}

#[test]
fn given_a_mapped_file_when_opening_then_packets_stream_from_disk() {
    let bytes = pcap_file(false, false, &[record(1, 0, frame()), record(2, 0, frame())]);
    let file = TempCapture::new("mapped", &bytes);
    let capture = file.open();
    assert_eq!(capture.len(), bytes.len());
    assert_eq!(capture.packets().unwrap().count(), 2);
}

fn ng_capture(big: bool, tsresol: Option<u8>, ticks: u64) -> Vec<u8> {
    [
        ng_section_header(big),
        ng_interface(big, 1, tsresol),
        ng_packet(big, 0, ticks, &frame(), None),
    ]
    .concat()
}

#[test]
fn given_pcapng_without_tsresol_when_reading_then_ticks_are_microseconds() {
    let bytes = ng_capture(false, None, 3_500_000);
    assert_eq!(
        read_all(&bytes)[0].0,
        Timestamp {
            seconds: 3,
            nanos: 500_000_000
        }
    );
}

#[test]
fn given_pcapng_with_nanosecond_tsresol_when_reading_then_ticks_are_nanoseconds() {
    let bytes = ng_capture(false, Some(9), 7_000_000_042);
    assert_eq!(read_all(&bytes)[0].0, Timestamp { seconds: 7, nanos: 42 });
}

#[test]
fn given_pcapng_with_base_two_tsresol_when_reading_then_ticks_are_binary_fractions() {
    // 2^-1 s por tick: 3 ticks são 1,5 s.
    let bytes = ng_capture(false, Some(0x81), 3);
    assert_eq!(
        read_all(&bytes)[0].0,
        Timestamp {
            seconds: 1,
            nanos: 500_000_000
        }
    );
}

#[test]
fn given_big_endian_pcapng_when_reading_then_blocks_decode_the_same() {
    let bytes = ng_capture(true, Some(6), 2_000_001);
    assert_eq!(
        read_all(&bytes),
        vec![(
            Timestamp {
                seconds: 2,
                nanos: 1_000
            },
            frame().len()
        )]
    );
}

#[test]
fn given_pcapng_with_extra_blocks_when_reading_then_only_packets_are_returned() {
    let bytes = [
        ng_section_header(false),
        ng_interface(false, 1, None),
        ng_statistics(false),
        ng_packet(false, 0, 1, &frame(), None),
        ng_statistics(false),
        ng_simple_packet(false, &frame()),
    ]
    .concat();
    let packets = read_all(&bytes);
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[1].0, Timestamp::default(), "o bloco simples não tem instante");
}

#[test]
fn given_pcapng_with_two_interfaces_when_reading_then_each_packet_keeps_its_own_link_type_and_resolution() {
    let ip_packet = frame()[14..].to_vec();
    let bytes = [
        ng_section_header(false),
        ng_interface(false, 1, Some(6)),
        ng_interface(false, 101, Some(9)),
        ng_packet(false, 1, 1_000_000_000, &ip_packet, None),
        ng_packet(false, 0, 1_000_000, &frame(), None),
    ]
    .concat();
    let packets: Vec<_> = Packets::new(&bytes).unwrap().map(Result::unwrap).collect();
    assert_eq!(packets[0].link_type, LinkType::RawIp);
    assert_eq!(packets[0].timestamp.seconds, 1);
    assert_eq!(packets[1].link_type, LinkType::Ethernet);
    assert_eq!(packets[1].timestamp.seconds, 1);
}

#[test]
fn given_pcapng_with_a_second_section_when_reading_then_interfaces_restart() {
    let bytes = [
        ng_section_header(false),
        ng_interface(false, 1, None),
        ng_packet(false, 0, 1, &frame(), None),
        ng_section_header(true),
        ng_interface(true, 1, None),
        ng_packet(true, 0, 2, &frame(), None),
    ]
    .concat();
    assert_eq!(read_all(&bytes).len(), 2);
}

#[test]
fn given_pcapng_packet_naming_an_unknown_interface_when_reading_then_the_record_is_invalid() {
    let bytes = [
        ng_section_header(false),
        ng_interface(false, 1, None),
        ng_packet(false, 3, 1, &frame(), None),
    ]
    .concat();
    let error = Packets::new(&bytes).unwrap().next().unwrap().unwrap_err();
    assert!(matches!(error, CaptureError::InvalidRecord { .. }), "{error}");
}

#[test]
fn given_pcapng_with_mismatched_block_lengths_when_reading_then_the_record_is_invalid() {
    let mut bytes = [
        ng_section_header(false),
        ng_interface(false, 1, None),
        ng_packet(false, 0, 1, &frame(), None),
    ]
    .concat();
    let last = bytes.len() - 4;
    bytes[last] ^= 0xFF;
    let results: Vec<_> = Packets::new(&bytes).unwrap().collect();
    assert!(matches!(results[0], Err(CaptureError::InvalidRecord { .. })));
}

#[test]
fn given_pcapng_cut_in_a_block_when_reading_then_it_is_a_truncated_record() {
    let mut bytes = ng_capture(false, None, 1);
    bytes.truncate(bytes.len() - 6);
    let results: Vec<_> = Packets::new(&bytes).unwrap().collect();
    assert!(matches!(results[0], Err(CaptureError::TruncatedRecord { .. })));
}

#[test]
fn given_pcapng_with_a_bad_byte_order_magic_when_reading_then_it_is_rejected() {
    let mut bytes = ng_section_header(false);
    bytes[8] = 0;
    assert!(matches!(Packets::new(&bytes), Err(CaptureError::InvalidRecord { .. })));
}
