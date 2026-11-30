//! Sessões UDP, filtros por IP, porta e protocolo, e pacotes que o leitor pula.

mod common;

use camazotz_capture::{CaptureError, Filter, Transport};
use common::*;

const OTHER_CLIENT: V4 = ([10, 0, 0, 9], 41000);
const OTHER_DEVICE: V4 = ([10, 0, 0, 3], 6000);

#[test]
fn given_datagrams_both_ways_when_reading_then_they_form_one_session_with_directions() {
    let bytes = pcap_file(
        false,
        false,
        &[
            record(1, 0, udp_frame(CLIENT, DEVICE, b"req")),
            record(1, 1, udp_frame(DEVICE, CLIENT, b"resp")),
            record(1, 2, udp_frame(CLIENT, DEVICE, b"req2")),
        ],
    );
    let messages = messages_of("udp-one-session", &bytes, server_options());
    assert_eq!(
        summary(&messages),
        vec![to_device(b"req"), from_device(b"resp"), to_device(b"req2")]
    );
    assert!(
        messages
            .iter()
            .all(|message| message.session.id == messages[0].session.id)
    );
    assert_eq!(messages[0].session.device.port(), DEVICE.1);
}

#[test]
fn given_two_peers_when_reading_then_udp_sessions_are_grouped_per_endpoint_pair() {
    let bytes = pcap_file(
        false,
        false,
        &[
            record(1, 0, udp_frame(CLIENT, DEVICE, b"a")),
            record(1, 1, udp_frame(OTHER_CLIENT, DEVICE, b"b")),
            record(1, 2, udp_frame(DEVICE, OTHER_CLIENT, b"c")),
        ],
    );
    let messages = messages_of("udp-two-sessions", &bytes, server_options());
    assert_ne!(messages[0].session.id, messages[1].session.id);
    assert_eq!(messages[1].session.id, messages[2].session.id);
}

#[test]
fn given_an_empty_datagram_when_reading_then_it_is_a_message_with_no_bytes() {
    let bytes = pcap_file(false, false, &[record(1, 0, udp_frame(CLIENT, DEVICE, &[]))]);
    let messages = messages_of("udp-empty", &bytes, server_options());
    assert_eq!(summary(&messages), vec![to_device(&[])]);
}

#[test]
fn given_a_vlan_tagged_frame_when_reading_then_the_tag_is_skipped() {
    let bytes = pcap_file(false, false, &[record(1, 0, vlan_udp_frame(CLIENT, DEVICE, b"tagged"))]);
    assert_eq!(
        summary(&messages_of("udp-vlan", &bytes, server_options())),
        vec![to_device(b"tagged")]
    );
}

fn mixed_capture() -> Vec<u8> {
    pcap_file(
        false,
        false,
        &[
            record(1, 0, udp_frame(CLIENT, DEVICE, b"udp-main")),
            record(1, 1, tcp_frame(CLIENT, DEVICE, 1, PSH_ACK, b"tcp-main")),
            record(1, 2, udp_frame(OTHER_CLIENT, OTHER_DEVICE, b"udp-other")),
            record(1, 3, tcp_frame(OTHER_CLIENT, OTHER_DEVICE, 1, PSH_ACK, b"tcp-other")),
        ],
    )
}

fn payloads(name: &str, filter: Filter) -> Vec<Vec<u8>> {
    messages_of(name, &mixed_capture(), server_options().filter(filter))
        .iter()
        .map(|m| data(m).to_vec())
        .collect()
}

#[test]
fn given_no_filter_when_reading_then_every_transport_is_kept() {
    assert_eq!(payloads("filter-none", Filter::new()).len(), 4);
}

#[test]
fn given_an_ip_filter_when_reading_then_packets_to_or_from_that_ip_pass() {
    let filter = Filter::new().ip(OTHER_DEVICE.0.into());
    assert_eq!(
        payloads("filter-ip-dst", filter),
        vec![b"udp-other".to_vec(), b"tcp-other".to_vec()]
    );
    let filter = Filter::new().ip(CLIENT.0.into());
    assert_eq!(
        payloads("filter-ip-src", filter),
        vec![b"udp-main".to_vec(), b"tcp-main".to_vec()]
    );
}

#[test]
fn given_several_ips_when_filtering_then_any_of_them_matches() {
    let filter = Filter::new().ip(CLIENT.0.into()).ip(OTHER_CLIENT.0.into());
    assert_eq!(payloads("filter-ips", filter).len(), 4);
}

#[test]
fn given_a_port_filter_when_reading_then_either_side_port_matches() {
    assert_eq!(payloads("filter-port", Filter::new().port(6000)).len(), 2);
    assert_eq!(payloads("filter-port-src", Filter::new().port(41000)).len(), 2);
}

#[test]
fn given_a_transport_filter_when_reading_then_only_that_protocol_passes() {
    let udp = payloads("filter-udp", Filter::new().transport(Transport::Udp));
    assert_eq!(udp, vec![b"udp-main".to_vec(), b"udp-other".to_vec()]);
    let tcp = payloads("filter-tcp", Filter::new().transport(Transport::Tcp));
    assert_eq!(tcp, vec![b"tcp-main".to_vec(), b"tcp-other".to_vec()]);
}

#[test]
fn given_combined_criteria_when_reading_then_all_of_them_must_hold() {
    let filter = Filter::new()
        .ip(CLIENT.0.into())
        .port(DEVICE.1)
        .transport(Transport::Tcp);
    assert_eq!(payloads("filter-all", filter), vec![b"tcp-main".to_vec()]);
}

#[test]
fn given_a_filter_that_matches_nothing_when_reading_then_the_result_is_empty_and_counted() {
    let file = TempCapture::new("filter-nothing", &mixed_capture());
    let capture = file.open();
    let filter = Filter::new().port(1);
    let mut messages = capture.messages(server_options().filter(filter)).unwrap();
    assert!(messages.by_ref().next().is_none());
    assert_eq!(messages.stats().filtered_out, 4);
}

#[test]
fn given_unsupported_and_malformed_frames_when_reading_then_they_are_counted_not_lost_silently() {
    let mut broken_ip = udp_frame(CLIENT, DEVICE, b"x");
    broken_ip[14] = 0x42;
    let bytes = pcap_file(
        false,
        false,
        &[
            record(1, 0, arp_frame()),
            record(1, 1, broken_ip),
            record(1, 2, vec![0u8; 5]),
            record(1, 3, udp_frame(CLIENT, DEVICE, b"ok")),
        ],
    );
    let file = TempCapture::new("skips", &bytes);
    let capture = file.open();
    let mut messages = capture.messages(server_options()).unwrap();
    let collected: Vec<_> = messages.by_ref().map(Result::unwrap).collect();
    assert_eq!(collected.len(), 1);
    let stats = messages.stats();
    assert_eq!(
        (stats.packets, stats.skipped_unsupported, stats.skipped_malformed),
        (4, 1, 2)
    );
}

#[test]
fn given_an_ip_fragment_when_reading_then_it_is_counted_as_a_fragment() {
    let mut fragment = udp_frame(CLIENT, DEVICE, b"x");
    fragment[14 + 6] = 0x20; // flag More Fragments
    let bytes = pcap_file(false, false, &[record(1, 0, fragment)]);
    let file = TempCapture::new("fragment", &bytes);
    let capture = file.open();
    let mut messages = capture.messages(server_options()).unwrap();
    assert!(messages.by_ref().next().is_none());
    assert_eq!(messages.stats().skipped_fragments, 1);
}

#[test]
fn given_a_capture_cut_mid_record_when_reading_messages_then_reassembled_data_comes_before_the_error() {
    let mut bytes = pcap_file(
        false,
        false,
        &[
            record(1, 0, tcp_frame(DEVICE, CLIENT, 5, PSH_ACK, b"kept")),
            record(2, 0, udp_frame(CLIENT, DEVICE, b"lost")),
        ],
    );
    bytes.truncate(bytes.len() - 2);
    let file = TempCapture::new("cut-mid", &bytes);
    let capture = file.open();
    let results: Vec<_> = capture.messages(server_options()).unwrap().collect();
    assert_eq!(results.len(), 2);
    assert_eq!(data(results[0].as_ref().unwrap()), b"kept");
    assert!(matches!(results[1], Err(CaptureError::TruncatedRecord { .. })));
}

#[test]
fn given_pcapng_input_when_reading_messages_then_it_behaves_like_pcap() {
    let bytes = [
        ng_section_header(false),
        ng_interface(false, 1, Some(9)),
        ng_packet(false, 0, 1_000_000_001, &udp_frame(CLIENT, DEVICE, b"ng"), None),
    ]
    .concat();
    let messages = messages_of("ng-messages", &bytes, server_options());
    assert_eq!(summary(&messages), vec![to_device(b"ng")]);
    assert_eq!((messages[0].timestamp.seconds, messages[0].timestamp.nanos), (1, 1));
}

fn idle_options(millis: u64) -> camazotz_capture::Options {
    server_options().udp_idle(std::time::Duration::from_millis(millis))
}

/// Duas trocas do mesmo par separadas por `gap_ms`; devolve quantas sessões distintas saíram.
fn sessions_after_gap(name: &str, gap_ms: u32, idle_ms: u64) -> usize {
    let (seconds, fraction) = (1 + gap_ms / 1000, (gap_ms % 1000) * 1000);
    let bytes = pcap_file(
        false,
        false,
        &[
            record(1, 0, udp_frame(CLIENT, DEVICE, b"req")),
            record(1, 1, udp_frame(DEVICE, CLIENT, b"resp")),
            record(seconds, fraction, udp_frame(CLIENT, DEVICE, b"req2")),
            record(seconds, fraction + 1, udp_frame(DEVICE, CLIENT, b"resp2")),
        ],
    );
    let messages = messages_of(name, &bytes, idle_options(idle_ms));
    let mut ids: Vec<_> = messages.iter().map(|message| message.session.id).collect();
    ids.dedup();
    ids.len()
}

#[test]
fn given_a_gap_above_the_udp_idle_when_reading_then_the_pair_splits_in_two_sessions() {
    assert_eq!(sessions_after_gap("udp-idle-above", 1_500, 1_000), 2);
}

#[test]
fn given_a_gap_below_the_udp_idle_when_reading_then_the_pair_stays_one_session() {
    assert_eq!(sessions_after_gap("udp-idle-below", 500, 1_000), 1);
}

#[test]
fn given_a_gap_equal_to_the_udp_idle_when_reading_then_the_pair_stays_one_session() {
    assert_eq!(sessions_after_gap("udp-idle-equal", 1_000, 1_000), 1);
}

#[test]
fn given_no_udp_idle_when_reading_a_long_gap_then_the_pair_is_one_session() {
    let bytes = pcap_file(
        false,
        false,
        &[
            record(1, 0, udp_frame(CLIENT, DEVICE, b"a")),
            record(500, 0, udp_frame(CLIENT, DEVICE, b"b")),
        ],
    );
    let messages = messages_of("udp-no-idle", &bytes, server_options());
    assert_eq!(messages[0].session.id, messages[1].session.id);
}
