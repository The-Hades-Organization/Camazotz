//! Remontagem de fluxos TCP: ordem, retransmissão, buracos, encerramento e direção.

mod common;

use camazotz_capture::{Content, DeviceRole, Direction, Options};
use common::*;

fn flow(extra: Vec<Record>) -> Vec<u8> {
    let mut records = handshake(1000, 9000, 1);
    records.extend(extra);
    pcap_file(false, false, &records)
}

#[test]
fn given_an_in_order_conversation_when_reading_then_messages_keep_order_and_direction() {
    let bytes = flow(vec![
        record(2, 0, tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"ping")),
        record(2, 1, tcp_frame(DEVICE, CLIENT, 9001, PSH_ACK, b"pong")),
        record(2, 2, tcp_frame(CLIENT, DEVICE, 1005, PSH_ACK, b"again")),
    ]);
    let messages = messages_of("tcp-in-order", &bytes, server_options());
    assert_eq!(
        summary(&messages),
        vec![to_device(b"ping"), from_device(b"pong"), to_device(b"again")]
    );
    assert_eq!(messages[0].timestamp.seconds, 2);
}

#[test]
fn given_the_device_role_is_client_when_reading_then_directions_flip_with_the_roles() {
    let bytes = flow(vec![record(2, 0, tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"hello"))]);
    // Quem manda o SYN é o dispositivo, que disca para o servidor.
    let messages = messages_of("tcp-role-client", &bytes, Options::new(DeviceRole::Client));
    assert_eq!(messages[0].direction, Direction::FromDevice);
    assert_eq!(messages[0].session.device.port(), CLIENT.1);
    assert_eq!(messages[0].session.peer.port(), DEVICE.1);
}

#[test]
fn given_the_device_role_is_server_when_reading_then_the_session_names_the_device_endpoint() {
    let bytes = flow(vec![record(2, 0, tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"hello"))]);
    let messages = messages_of("tcp-role-server", &bytes, server_options());
    assert_eq!(messages[0].session.device.port(), DEVICE.1);
    assert_eq!(messages[0].session.peer.port(), CLIENT.1);
}

#[test]
fn given_segments_out_of_order_when_reading_then_the_stream_is_delivered_in_sequence_order() {
    let bytes = flow(vec![
        record(2, 0, tcp_frame(CLIENT, DEVICE, 1007, PSH_ACK, b"CC")),
        record(2, 1, tcp_frame(CLIENT, DEVICE, 1004, PSH_ACK, b"BBB")),
        record(2, 2, tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"AAA")),
    ]);
    let messages = messages_of("tcp-out-of-order", &bytes, server_options());
    assert_eq!(
        summary(&messages),
        vec![to_device(b"AAA"), to_device(b"BBB"), to_device(b"CC")]
    );
    // Cada pedaço leva o instante em que foi capturado, não o do pedaço que destravou a fila.
    assert_eq!(messages[0].timestamp.nanos, 2_000);
    assert_eq!(messages[2].timestamp.nanos, 0);
}

#[test]
fn given_a_full_retransmission_when_reading_then_the_data_is_delivered_once() {
    let bytes = flow(vec![
        record(2, 0, tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"data")),
        record(3, 0, tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"data")),
    ]);
    let file = TempCapture::new("tcp-retransmit", &bytes);
    let capture = file.open();
    let mut messages = capture.messages(server_options()).unwrap();
    let collected: Vec<_> = messages.by_ref().map(Result::unwrap).collect();
    assert_eq!(summary(&collected), vec![to_device(b"data")]);
    assert_eq!(messages.stats().retransmitted_bytes, 4);
}

#[test]
fn given_a_partial_retransmission_when_reading_then_only_the_new_bytes_are_delivered() {
    let bytes = flow(vec![
        record(2, 0, tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"abcd")),
        record(3, 0, tcp_frame(CLIENT, DEVICE, 1003, PSH_ACK, b"cdef")),
    ]);
    let messages = messages_of("tcp-partial", &bytes, server_options());
    assert_eq!(summary(&messages), vec![to_device(b"abcd"), to_device(b"ef")]);
}

#[test]
fn given_a_lost_segment_that_never_arrives_when_the_capture_ends_then_the_hole_is_flagged() {
    let bytes = flow(vec![
        record(2, 0, tcp_frame(DEVICE, CLIENT, 9001, PSH_ACK, b"one")),
        // Faltam os bytes 9004..9008.
        record(2, 1, tcp_frame(DEVICE, CLIENT, 9008, PSH_ACK, b"three")),
    ]);
    let messages = messages_of("tcp-hole", &bytes, server_options());
    assert_eq!(
        summary(&messages),
        vec![from_device(b"one"), gap_from_device(4), from_device(b"three")]
    );
}

#[test]
fn given_a_hole_that_fills_late_when_reading_then_no_gap_is_reported() {
    let bytes = flow(vec![
        record(2, 0, tcp_frame(DEVICE, CLIENT, 9004, PSH_ACK, b"two")),
        record(2, 1, tcp_frame(DEVICE, CLIENT, 9001, PSH_ACK, b"one")),
    ]);
    let messages = messages_of("tcp-late-fill", &bytes, server_options());
    assert_eq!(summary(&messages), vec![from_device(b"one"), from_device(b"two")]);
}

#[test]
fn given_buffered_bytes_over_the_cap_when_reading_then_the_hole_is_given_up_and_the_stream_goes_on() {
    let bytes = flow(vec![
        record(2, 0, tcp_frame(CLIENT, DEVICE, 1011, PSH_ACK, b"later")),
        record(2, 1, tcp_frame(CLIENT, DEVICE, 1016, PSH_ACK, b"more")),
    ]);
    let options = server_options().max_buffered_bytes(8);
    let messages = messages_of("tcp-cap", &bytes, options);
    assert_eq!(
        summary(&messages),
        vec![
            (Direction::ToDevice, Content::Gap { missing_bytes: 10 }),
            to_device(b"later"),
            to_device(b"more"),
        ]
    );
}

#[test]
fn given_a_zero_cap_when_a_segment_arrives_early_then_it_is_released_right_away() {
    let bytes = flow(vec![record(2, 0, tcp_frame(CLIENT, DEVICE, 1003, PSH_ACK, b"x"))]);
    let messages = messages_of("tcp-zero-cap", &bytes, server_options().max_buffered_bytes(0));
    assert_eq!(
        summary(&messages),
        vec![
            (Direction::ToDevice, Content::Gap { missing_bytes: 2 }),
            to_device(b"x")
        ]
    );
}

#[test]
fn given_sequence_numbers_that_wrap_around_when_reading_then_order_is_preserved() {
    let isn = u32::MAX - 2;
    let mut records = handshake(isn, 9000, 1);
    records.extend([
        // Fora de ordem, atravessando o 2^32.
        record(2, 0, tcp_frame(CLIENT, DEVICE, isn.wrapping_add(4), PSH_ACK, b"after")),
        record(2, 1, tcp_frame(CLIENT, DEVICE, isn.wrapping_add(1), PSH_ACK, b"bef")),
    ]);
    let messages = messages_of("tcp-wrap", &pcap_file(false, false, &records), server_options());
    assert_eq!(summary(&messages), vec![to_device(b"bef"), to_device(b"after")]);
}

#[test]
fn given_a_capture_cut_by_snaplen_when_reading_then_the_missing_tail_is_a_gap() {
    let full = tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"0123456789");
    // Mantém Ethernet(14) + IP(20) + TCP(20) + 4 bytes de carga.
    let bytes = flow(vec![
        snipped(2, 0, full, 14 + 20 + 20 + 4),
        record(2, 1, tcp_frame(CLIENT, DEVICE, 1011, PSH_ACK, b"next")),
    ]);
    let messages = messages_of("tcp-snaplen", &bytes, server_options());
    assert_eq!(
        summary(&messages),
        vec![
            to_device(b"0123"),
            (Direction::ToDevice, Content::Gap { missing_bytes: 6 }),
            to_device(b"next")
        ]
    );
}

#[test]
fn given_ethernet_padding_after_a_short_segment_when_reading_then_the_padding_is_not_payload() {
    let mut frame = tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"hi");
    frame.extend_from_slice(&[0u8; 6]);
    let messages = messages_of("tcp-padding", &flow(vec![record(2, 0, frame)]), server_options());
    assert_eq!(summary(&messages), vec![to_device(b"hi")]);
}

#[test]
fn given_a_capture_that_starts_mid_connection_when_the_server_port_is_given_then_directions_follow_it() {
    let bytes = pcap_file(
        false,
        false,
        &[
            record(1, 0, tcp_frame(DEVICE, CLIENT, 9001, PSH_ACK, b"from-device")),
            record(1, 1, tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"to-device")),
        ],
    );
    let messages = messages_of("tcp-midstream", &bytes, server_options().server_port(DEVICE.1));
    assert_eq!(
        summary(&messages),
        vec![from_device(b"from-device"), to_device(b"to-device")]
    );
}

#[test]
fn given_a_capture_that_starts_mid_connection_without_hints_when_reading_then_the_lower_port_is_the_server() {
    let bytes = pcap_file(
        false,
        false,
        &[record(1, 0, tcp_frame(DEVICE, CLIENT, 9001, PSH_ACK, b"from-device"))],
    );
    let messages = messages_of("tcp-lower-port", &bytes, server_options());
    assert_eq!(messages[0].direction, Direction::FromDevice);
}

#[test]
fn given_a_syn_ack_first_when_reading_then_its_sender_is_the_server() {
    // Captura que perdeu o SYN: o SYN+ACK revela o servidor mesmo com portas "invertidas".
    let odd_server: V4 = ([10, 0, 0, 2], 60000);
    let odd_client: V4 = ([10, 0, 0, 1], 80);
    let bytes = pcap_file(
        false,
        false,
        &[
            record(1, 0, tcp_frame(odd_server, odd_client, 500, SYN | ACK, &[])),
            record(1, 1, tcp_frame(odd_server, odd_client, 501, PSH_ACK, b"hello")),
        ],
    );
    let messages = messages_of("tcp-synack", &bytes, server_options());
    assert_eq!(messages[0].direction, Direction::FromDevice);
}

#[test]
fn given_a_connection_closed_by_fin_and_reopened_when_reading_then_the_new_connection_is_a_new_session() {
    let mut records = handshake(1000, 9000, 1);
    records.extend([
        record(2, 0, tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"first")),
        record(2, 1, tcp_frame(CLIENT, DEVICE, 1006, FIN | ACK, &[])),
        record(2, 2, tcp_frame(DEVICE, CLIENT, 9001, FIN | ACK, &[])),
        record(2, 3, tcp_frame(CLIENT, DEVICE, 1007, ACK, &[])),
    ]);
    records.extend(handshake(5000, 7000, 3));
    records.push(record(4, 0, tcp_frame(CLIENT, DEVICE, 5001, PSH_ACK, b"second")));
    let messages = messages_of("tcp-reopen", &pcap_file(false, false, &records), server_options());
    assert_eq!(summary(&messages), vec![to_device(b"first"), to_device(b"second")]);
    assert_ne!(messages[0].session.id, messages[1].session.id);
}

#[test]
fn given_a_new_syn_with_another_sequence_on_an_open_flow_when_reading_then_the_old_flow_is_flushed_first() {
    let mut records = handshake(1000, 9000, 1);
    records.push(record(2, 0, tcp_frame(CLIENT, DEVICE, 1010, PSH_ACK, b"left-behind")));
    records.extend(handshake(5000, 7000, 3));
    records.push(record(4, 0, tcp_frame(CLIENT, DEVICE, 5001, PSH_ACK, b"fresh")));
    let messages = messages_of("tcp-syn-reuse", &pcap_file(false, false, &records), server_options());
    assert_eq!(
        summary(&messages),
        vec![
            (Direction::ToDevice, Content::Gap { missing_bytes: 9 }),
            to_device(b"left-behind"),
            to_device(b"fresh"),
        ]
    );
}

#[test]
fn given_a_retransmitted_syn_when_reading_then_the_flow_is_not_restarted() {
    let mut records = handshake(1000, 9000, 1);
    records.insert(1, record(1, 0, tcp_frame(CLIENT, DEVICE, 1000, SYN, &[])));
    records.push(record(2, 0, tcp_frame(CLIENT, DEVICE, 1001, PSH_ACK, b"once")));
    let messages = messages_of(
        "tcp-syn-retransmit",
        &pcap_file(false, false, &records),
        server_options(),
    );
    assert_eq!(summary(&messages), vec![to_device(b"once")]);
}

#[test]
fn given_a_reset_when_reading_then_pending_data_is_flushed_with_its_hole() {
    let mut records = handshake(1000, 9000, 1);
    records.extend([
        record(2, 0, tcp_frame(CLIENT, DEVICE, 1004, PSH_ACK, b"tail")),
        record(2, 1, tcp_frame(DEVICE, CLIENT, 9001, RST, &[])),
    ]);
    let messages = messages_of("tcp-rst", &pcap_file(false, false, &records), server_options());
    assert_eq!(
        summary(&messages),
        vec![
            (Direction::ToDevice, Content::Gap { missing_bytes: 3 }),
            to_device(b"tail")
        ]
    );
}

#[test]
fn given_a_stray_ack_after_the_connection_closed_when_reading_then_no_phantom_session_appears() {
    let mut records = handshake(1000, 9000, 1);
    records.extend([
        record(2, 0, tcp_frame(CLIENT, DEVICE, 1001, RST, &[])),
        record(2, 1, tcp_frame(DEVICE, CLIENT, 9001, ACK, &[])),
    ]);
    let messages = messages_of("tcp-stray-ack", &pcap_file(false, false, &records), server_options());
    assert!(messages.is_empty());
}

#[test]
fn given_two_interleaved_connections_when_reading_then_sessions_are_separate_and_ids_follow_first_appearance() {
    let other_client: V4 = ([10, 0, 0, 9], 41000);
    let bytes = pcap_file(
        false,
        false,
        &[
            record(1, 0, tcp_frame(CLIENT, DEVICE, 100, PSH_ACK, b"a1")),
            record(1, 1, tcp_frame(other_client, DEVICE, 700, PSH_ACK, b"b1")),
            record(1, 2, tcp_frame(CLIENT, DEVICE, 102, PSH_ACK, b"a2")),
            record(1, 3, tcp_frame(other_client, DEVICE, 702, PSH_ACK, b"b2")),
        ],
    );
    let messages = messages_of("tcp-interleaved", &bytes, server_options());
    assert_eq!(messages.len(), 4);
    assert_eq!(messages[0].session.id, messages[2].session.id);
    assert_eq!(messages[1].session.id, messages[3].session.id);
    assert_ne!(messages[0].session.id, messages[1].session.id);
    assert_eq!(messages[0].session.id.0, 0);
}

#[test]
fn given_ipv6_traffic_when_reading_then_streams_are_followed_like_ipv4() {
    let device = (ipv6(2), 5000);
    let client = (ipv6(1), 40000);
    let bytes = pcap_file(
        false,
        false,
        &[
            record(1, 0, tcp6_frame(client, device, 996, b"hello")),
            record(1, 1, tcp6_frame(device, client, 7, b"reply")),
            record(1, 2, tcp6_frame(client, device, 1001, b"world")),
        ],
    );
    let messages = messages_of("tcp-ipv6", &bytes, server_options());
    assert_eq!(
        summary(&messages),
        vec![to_device(b"hello"), from_device(b"reply"), to_device(b"world")]
    );
}

#[test]
fn given_a_large_capture_when_reading_lazily_then_messages_come_one_at_a_time() {
    let mut records = handshake(1000, 9000, 1);
    let mut seq = 1001u32;
    for index in 0..5000u32 {
        let payload = index.to_be_bytes();
        records.push(record(2, index, tcp_frame(CLIENT, DEVICE, seq, PSH_ACK, &payload)));
        seq += 4;
    }
    let file = TempCapture::new("tcp-many", &pcap_file(false, false, &records));
    let capture = file.open();
    let mut messages = capture.messages(server_options()).unwrap();
    let first = messages.next().unwrap().unwrap();
    assert_eq!(data(&first), 0u32.to_be_bytes());
    assert_eq!(
        messages.stats().packets,
        4,
        "só foi lido o necessário para o primeiro item"
    );
    assert_eq!(messages.count(), 4999);
}
