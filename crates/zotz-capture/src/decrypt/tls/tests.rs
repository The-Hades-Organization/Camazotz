use aes_gcm::Aes128Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};

use super::crypto::{self, Hash};
use super::vectors::*;
use super::{TYPE_ALERT, TYPE_APPLICATION_DATA, TYPE_HANDSHAKE, TlsDecryptor};
use crate::decrypt::keylog::{KeyLog, decode_hex};
use crate::decrypt::{Method, Summary};
use crate::{Content, Direction};

const CLIENT: Direction = Direction::ToDevice;
const SERVER: Direction = Direction::FromDevice;

fn hex(text: &str) -> Vec<u8> {
    decode_hex(text).expect("valid hex in the test")
}

fn keylog(text: &str) -> KeyLog {
    KeyLog::parse(text.as_bytes()).expect("valid key log")
}

/// Texto claro devolvido por um bloco, concatenado.
fn plain(out: Vec<Content>) -> Vec<u8> {
    out.into_iter()
        .flat_map(|content| match content {
            Content::Data(bytes) => bytes,
            Content::Gap { .. } => Vec::new(),
        })
        .collect()
}

fn record(content_type: u8, version: [u8; 2], body: &[u8]) -> Vec<u8> {
    let mut out = vec![content_type, version[0], version[1]];
    out.extend_from_slice(&u16::try_from(body.len()).expect("small record").to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len().to_be_bytes();
    let mut out = vec![kind, len[5], len[6], len[7]];
    out.extend_from_slice(body);
    out
}

fn client_hello(random: &[u8], early_data: bool) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(random);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0x13, 0x03]);
    body.extend_from_slice(&[1, 0]);
    let extensions: &[u8] = if early_data { &[0x00, 0x2a, 0, 0] } else { &[] };
    body.extend_from_slice(&u16::try_from(extensions.len()).expect("small").to_be_bytes());
    body.extend_from_slice(extensions);
    record(TYPE_HANDSHAKE, [3, 1], &handshake_message(1, &body))
}

struct Hello<'a> {
    random: &'a [u8],
    version: u16,
    suite: u16,
    compression: u8,
    encrypt_then_mac: bool,
}

fn server_hello(hello: &Hello) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(hello.random);
    body.push(0);
    body.extend_from_slice(&hello.suite.to_be_bytes());
    body.push(hello.compression);
    let mut extensions = Vec::new();
    if hello.version == 0x0304 {
        extensions.extend_from_slice(&[0x00, 0x2b, 0, 2, 3, 4]);
    }
    if hello.encrypt_then_mac {
        extensions.extend_from_slice(&[0x00, 0x16, 0, 0]);
    }
    body.extend_from_slice(&u16::try_from(extensions.len()).expect("small").to_be_bytes());
    body.extend_from_slice(&extensions);
    let legacy = if hello.version == 0x0304 { 0x0303 } else { hello.version };
    body[..2].copy_from_slice(&legacy.to_be_bytes());
    record(TYPE_HANDSHAKE, [3, 3], &handshake_message(2, &body))
}

/// Registro TLS 1.3 selado com ChaCha20-Poly1305 a partir de um segredo de tráfego (RFC 8446 seções 5.2 e 7.3).
fn seal13_chacha(secret: &[u8], seq: u64, inner_type: u8, content: &[u8]) -> Vec<u8> {
    let key = crypto::expand_label(Hash::Sha256, secret, "key", 32).expect("key");
    let mut nonce = crypto::expand_label(Hash::Sha256, secret, "iv", 12).expect("iv");
    for (byte, seq_byte) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *byte ^= seq_byte;
    }
    let mut inner = content.to_vec();
    inner.push(inner_type);
    let header = [TYPE_APPLICATION_DATA, 3, 3, 0, 0];
    let len = u16::try_from(inner.len() + crypto::TAG_LEN).expect("small");
    let header = [
        header[0],
        header[1],
        header[2],
        len.to_be_bytes()[0],
        len.to_be_bytes()[1],
    ];
    let sealed = ChaCha20Poly1305::new_from_slice(&key)
        .expect("key length")
        .encrypt(
            nonce.as_slice().try_into().expect("nonce length"),
            Payload {
                msg: &inner,
                aad: &header,
            },
        )
        .expect("seal");
    record(TYPE_APPLICATION_DATA, [3, 3], &sealed)
}

fn traffic_secret(seed: u8) -> Vec<u8> {
    (0..32).map(|index| seed.wrapping_mul(31).wrapping_add(index)).collect()
}

fn hexstr(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

const RANDOM_13: [u8; 32] = [0x42; 32];

fn keylog_13(client: &[u8], server: &[u8]) -> KeyLog {
    keylog(&format!(
        "CLIENT_TRAFFIC_SECRET_0 {r} {}\nSERVER_TRAFFIC_SECRET_0 {r} {}\n",
        hexstr(client),
        hexstr(server),
        r = hexstr(&RANDOM_13)
    ))
}

fn hello_13(random: &[u8]) -> Hello<'_> {
    Hello {
        random,
        version: 0x0304,
        suite: 0x1303,
        compression: 0,
        encrypt_then_mac: false,
    }
}

fn summary(decryptor: TlsDecryptor) -> Summary {
    decryptor.finish()
}

fn has_warning(summary: &Summary, text: &str) -> bool {
    summary.warnings.iter().any(|warning| warning.contains(text))
}

fn rfc8448_keylog(with_handshake_secrets: bool) -> KeyLog {
    let random = &RFC8448_CLIENT_HELLO[22..22 + 64];
    let mut text = format!("CLIENT_TRAFFIC_SECRET_0 {random} {RFC8448_CLIENT_TRAFFIC_SECRET}\n");
    text += &format!("SERVER_TRAFFIC_SECRET_0 {random} {RFC8448_SERVER_TRAFFIC_SECRET}\n");
    if with_handshake_secrets {
        text += &format!("CLIENT_HANDSHAKE_TRAFFIC_SECRET {random} {RFC8448_CLIENT_HANDSHAKE_SECRET}\n");
        text += &format!("SERVER_HANDSHAKE_TRAFFIC_SECRET {random} {RFC8448_SERVER_HANDSHAKE_SECRET}\n");
    }
    keylog(&text)
}

fn run_rfc8448(with_handshake_secrets: bool) -> (Vec<u8>, Vec<u8>, Summary) {
    let mut decryptor = TlsDecryptor::new(rfc8448_keylog(with_handshake_secrets));
    let (mut from_client, mut from_server) = (Vec::new(), Vec::new());
    let mut feed = |direction, record: &str, sink: &mut Vec<u8>| {
        sink.extend(plain(decryptor.feed(1, direction, Content::Data(hex(record)))));
    };
    feed(CLIENT, RFC8448_CLIENT_HELLO, &mut from_client);
    feed(SERVER, RFC8448_SERVER_HELLO, &mut from_server);
    feed(SERVER, RFC8448_SERVER_HANDSHAKE, &mut from_server);
    feed(CLIENT, RFC8448_CLIENT_FINISHED, &mut from_client);
    feed(SERVER, RFC8448_SERVER_TICKET, &mut from_server);
    feed(CLIENT, RFC8448_CLIENT_APP, &mut from_client);
    feed(SERVER, RFC8448_SERVER_APP, &mut from_server);
    feed(CLIENT, RFC8448_CLIENT_ALERT, &mut from_client);
    feed(SERVER, RFC8448_SERVER_ALERT, &mut from_server);
    (from_client, from_server, summary(decryptor))
}

fn published_payload() -> Vec<u8> {
    (0..50).collect()
}

#[test]
fn given_the_rfc8448_trace_with_handshake_secrets_when_decrypting_then_the_published_payloads_come_out() {
    let (from_client, from_server, summary) = run_rfc8448(true);
    assert_eq!(from_client, published_payload());
    assert_eq!(from_server, published_payload());
    assert_eq!(summary.counts.decrypted, 1);
    assert_eq!(summary.counts.failed, 0);
    assert_eq!(summary.versions, ["1.3"]);
    assert_eq!(summary.method, Method::Tls);
}

#[test]
fn given_the_rfc8448_trace_without_handshake_secrets_when_decrypting_then_handshake_records_are_skipped() {
    let (from_client, from_server, summary) = run_rfc8448(false);
    assert_eq!(from_client, published_payload());
    assert_eq!(from_server, published_payload());
    assert_eq!(summary.counts.decrypted, 1);
    assert_eq!(summary.counts.failed, 0);
}

#[test]
fn given_a_tls12_record_per_suite_when_decrypting_then_the_plaintext_matches() {
    for (suite, etm, first, second) in TLS12_RECORDS {
        let log = keylog(&format!("CLIENT_RANDOM {TLS12_CLIENT_RANDOM} {TLS12_MASTER}\n"));
        let mut decryptor = TlsDecryptor::new(log);
        let client_random = hex(TLS12_CLIENT_RANDOM);
        let hello = Hello {
            random: &hex(TLS12_SERVER_RANDOM),
            version: 0x0303,
            suite: *suite,
            compression: 0,
            encrypt_then_mac: *etm,
        };
        decryptor.feed(1, CLIENT, Content::Data(client_hello(&client_random, false)));
        decryptor.feed(1, SERVER, Content::Data(server_hello(&hello)));
        decryptor.feed(1, CLIENT, Content::Data(vec![20, 3, 3, 0, 1, 1]));
        let label = format!("suite 0x{suite:04x} etm {etm}");
        let one = plain(decryptor.feed(1, CLIENT, Content::Data(hex(first))));
        let two = plain(decryptor.feed(1, CLIENT, Content::Data(hex(second))));
        assert_eq!(one, b"GET alpha\n", "{label}");
        assert_eq!(two, b"LIST\n", "{label}");
        let summary = summary(decryptor);
        assert_eq!(summary.counts.decrypted, 1, "{label}");
        assert_eq!(summary.versions, ["1.2"], "{label}");
    }
}

#[test]
fn given_a_flipped_bit_in_a_tls12_record_when_decrypting_then_the_session_fails_with_bad_record_mac() {
    for (suite, etm, first, _) in TLS12_RECORDS {
        let mut decryptor = TlsDecryptor::new(keylog(&format!("CLIENT_RANDOM {TLS12_CLIENT_RANDOM} {TLS12_MASTER}\n")));
        let hello = Hello {
            random: &hex(TLS12_SERVER_RANDOM),
            version: 0x0303,
            suite: *suite,
            compression: 0,
            encrypt_then_mac: *etm,
        };
        decryptor.feed(1, CLIENT, Content::Data(client_hello(&hex(TLS12_CLIENT_RANDOM), false)));
        decryptor.feed(1, SERVER, Content::Data(server_hello(&hello)));
        decryptor.feed(1, CLIENT, Content::Data(vec![20, 3, 3, 0, 1, 1]));
        let mut bad = hex(first);
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        let out = plain(decryptor.feed(1, CLIENT, Content::Data(bad)));
        let summary = summary(decryptor);
        assert!(out.is_empty(), "suite 0x{suite:04x}");
        assert_eq!(summary.counts.failed, 1, "suite 0x{suite:04x}");
        assert!(has_warning(&summary, "bad record mac"), "suite 0x{suite:04x}");
    }
}

fn tls13_session(secrets: &(Vec<u8>, Vec<u8>)) -> TlsDecryptor {
    let mut decryptor = TlsDecryptor::new(keylog_13(&secrets.0, &secrets.1));
    decryptor.feed(1, CLIENT, Content::Data(client_hello(&RANDOM_13, false)));
    decryptor.feed(1, SERVER, Content::Data(server_hello(&hello_13(&[7; 32]))));
    decryptor
}

fn secrets() -> (Vec<u8>, Vec<u8>) {
    (traffic_secret(1), traffic_secret(2))
}

#[test]
fn given_a_tls13_chacha_session_when_decrypting_then_both_directions_come_out_in_order() {
    let secrets = secrets();
    let mut decryptor = tls13_session(&secrets);
    let request = seal13_chacha(&secrets.0, 0, TYPE_APPLICATION_DATA, b"GET a\n");
    let more = seal13_chacha(&secrets.0, 1, TYPE_APPLICATION_DATA, b"LIST\n");
    let response = seal13_chacha(&secrets.1, 0, TYPE_APPLICATION_DATA, b"OK 1\n");
    assert_eq!(plain(decryptor.feed(1, CLIENT, Content::Data(request))), b"GET a\n");
    assert_eq!(plain(decryptor.feed(1, SERVER, Content::Data(response))), b"OK 1\n");
    assert_eq!(plain(decryptor.feed(1, CLIENT, Content::Data(more))), b"LIST\n");
    let summary = summary(decryptor);
    assert_eq!((summary.counts.decrypted, summary.counts.failed), (1, 0));
}

#[test]
fn given_a_record_split_across_segments_when_decrypting_then_it_completes_with_the_last_segment() {
    let secrets = secrets();
    let mut decryptor = tls13_session(&secrets);
    let request = seal13_chacha(&secrets.0, 0, TYPE_APPLICATION_DATA, b"SET key value\n");
    let (head, tail) = request.split_at(9);
    assert!(plain(decryptor.feed(1, CLIENT, Content::Data(head.to_vec()))).is_empty());
    assert_eq!(
        plain(decryptor.feed(1, CLIENT, Content::Data(tail.to_vec()))),
        b"SET key value\n"
    );
}

#[test]
fn given_a_gap_inside_a_record_when_decrypting_then_the_rest_of_the_session_is_dropped() {
    let secrets = secrets();
    let mut decryptor = tls13_session(&secrets);
    let request = seal13_chacha(&secrets.0, 0, TYPE_APPLICATION_DATA, b"SET key value\n");
    decryptor.feed(1, CLIENT, Content::Data(request[..8].to_vec()));
    let after_gap = decryptor.feed(1, CLIENT, Content::Gap { missing_bytes: 20 });
    let next = seal13_chacha(&secrets.0, 1, TYPE_APPLICATION_DATA, b"LIST\n");
    let later = decryptor.feed(1, CLIENT, Content::Data(next));
    assert!(after_gap.is_empty() && later.is_empty());
    let summary = summary(decryptor);
    assert_eq!(summary.counts.failed, 1);
    assert!(has_warning(&summary, "gap in record"));
}

#[test]
fn given_a_flipped_bit_after_the_first_application_record_when_decrypting_then_the_session_is_dropped() {
    let secrets = secrets();
    let mut decryptor = tls13_session(&secrets);
    let good = seal13_chacha(&secrets.0, 0, TYPE_APPLICATION_DATA, b"GET a\n");
    let mut bad = seal13_chacha(&secrets.0, 1, TYPE_APPLICATION_DATA, b"GET b\n");
    let last = bad.len() - 1;
    bad[last] ^= 0x80;
    assert_eq!(plain(decryptor.feed(1, CLIENT, Content::Data(good))), b"GET a\n");
    assert!(plain(decryptor.feed(1, CLIENT, Content::Data(bad))).is_empty());
    let summary = summary(decryptor);
    assert_eq!(summary.counts.failed, 1);
    assert!(has_warning(&summary, "bad record mac"));
}

#[test]
fn given_a_key_update_from_the_client_when_decrypting_then_later_records_use_the_next_secret() {
    let secrets = secrets();
    let mut decryptor = tls13_session(&secrets);
    let before = seal13_chacha(&secrets.0, 0, TYPE_APPLICATION_DATA, b"GET a\n");
    let update = seal13_chacha(&secrets.0, 1, TYPE_HANDSHAKE, &handshake_message(24, &[0]));
    let next = crypto::expand_label(Hash::Sha256, &secrets.0, "traffic upd", 32).expect("next secret");
    let after = seal13_chacha(&next, 0, TYPE_APPLICATION_DATA, b"GET b\n");
    let mut out = plain(decryptor.feed(1, CLIENT, Content::Data(before)));
    out.extend(plain(decryptor.feed(1, CLIENT, Content::Data(update))));
    out.extend(plain(decryptor.feed(1, CLIENT, Content::Data(after))));
    assert_eq!(out, b"GET a\nGET b\n");
    assert_eq!(summary(decryptor).counts.failed, 0);
}

#[test]
fn given_a_hello_retry_request_when_decrypting_then_the_second_hello_does_not_replace_the_key_lookup() {
    let secrets = secrets();
    let mut decryptor = TlsDecryptor::new(keylog_13(&secrets.0, &secrets.1));
    let retry_random = crypto::sha256(b"HelloRetryRequest");
    decryptor.feed(1, CLIENT, Content::Data(client_hello(&RANDOM_13, false)));
    decryptor.feed(1, SERVER, Content::Data(server_hello(&hello_13(&retry_random))));
    decryptor.feed(1, CLIENT, Content::Data(client_hello(&RANDOM_13, false)));
    decryptor.feed(1, SERVER, Content::Data(server_hello(&hello_13(&[9; 32]))));
    let request = seal13_chacha(&secrets.0, 0, TYPE_APPLICATION_DATA, b"LIST\n");
    assert_eq!(plain(decryptor.feed(1, CLIENT, Content::Data(request))), b"LIST\n");
    assert_eq!(summary(decryptor).counts.decrypted, 1);
}

#[test]
fn given_a_client_random_missing_from_the_key_log_when_decrypting_then_the_session_is_dropped_with_a_warning() {
    let mut decryptor = TlsDecryptor::new(keylog(""));
    let out = decryptor.feed(5, CLIENT, Content::Data(client_hello(&RANDOM_13, false)));
    let later = decryptor.feed(5, CLIENT, Content::Data(vec![23, 3, 3, 0, 1, 0]));
    assert!(out.is_empty() && later.is_empty());
    let summary = summary(decryptor);
    assert_eq!((summary.counts.no_key, summary.counts.decrypted), (1, 0));
    assert!(has_warning(&summary, "session 5 (42424242): no key in the key log"));
    assert_eq!(
        summary.line(),
        "tls: 0 session(s) decrypted, 1 without a key, 0 unsupported, 0 failed"
    );
}

#[test]
fn given_a_session_that_is_not_tls_when_decrypting_then_the_bytes_pass_through_unchanged() {
    let mut decryptor = TlsDecryptor::new(keylog(""));
    let first = decryptor.feed(1, CLIENT, Content::Data(b"GET alpha\n".to_vec()));
    let second = decryptor.feed(1, SERVER, Content::Data(b"OK 1\n".to_vec()));
    assert_eq!(plain(first), b"GET alpha\n");
    assert_eq!(plain(second), b"OK 1\n");
    let summary = summary(decryptor);
    assert_eq!(summary.counts, crate::decrypt::Counts::default());
}

#[test]
fn given_unsupported_versions_and_suites_when_decrypting_then_each_session_is_counted_and_named() {
    let cases = [
        (0x0301u16, 0x002fu16, "TLS 1.0"),
        (0x0303, 0x0005, "RC4_128_SHA"),
        (0x0300, 0x002f, "SSL 3.0"),
    ];
    for (version, suite, expected) in cases {
        let log = keylog(&format!("CLIENT_RANDOM {} {}\n", hexstr(&RANDOM_13), "ab".repeat(48)));
        let mut decryptor = TlsDecryptor::new(log);
        decryptor.feed(1, CLIENT, Content::Data(client_hello(&RANDOM_13, false)));
        let hello = Hello {
            random: &[1; 32],
            version,
            suite,
            compression: 0,
            encrypt_then_mac: false,
        };
        let out = decryptor.feed(1, SERVER, Content::Data(server_hello(&hello)));
        assert!(out.is_empty());
        let summary = summary(decryptor);
        assert_eq!(summary.counts.unsupported, 1, "{expected}");
        assert!(has_warning(&summary, expected), "{expected}");
    }
}

#[test]
fn given_a_close_notify_when_decrypting_then_the_direction_ends_without_failing() {
    let secrets = secrets();
    let mut decryptor = tls13_session(&secrets);
    let data = seal13_chacha(&secrets.0, 0, TYPE_APPLICATION_DATA, b"LIST\n");
    let close = seal13_chacha(&secrets.0, 1, TYPE_ALERT, &[1, 0]);
    decryptor.feed(1, CLIENT, Content::Data(data));
    decryptor.feed(1, CLIENT, Content::Data(close));
    let summary = summary(decryptor);
    assert_eq!((summary.counts.decrypted, summary.counts.failed), (1, 0));
    assert_eq!(summary.alerts, 0);
}

#[test]
fn given_aes_gcm_in_tls13_when_decrypting_then_the_record_opens() {
    // O mesmo caminho do ChaCha20 com AES-128-GCM (0x1301), selado com a crate no teste.
    let secrets = secrets();
    let random = [0x55u8; 32];
    let log = keylog(&format!(
        "CLIENT_TRAFFIC_SECRET_0 {r} {}\nSERVER_TRAFFIC_SECRET_0 {r} {}\n",
        hexstr(&secrets.0),
        hexstr(&secrets.1),
        r = hexstr(&random)
    ));
    let mut decryptor = TlsDecryptor::new(log);
    decryptor.feed(1, CLIENT, Content::Data(client_hello(&random, false)));
    let hello = Hello {
        random: &[3; 32],
        version: 0x0304,
        suite: 0x1301,
        compression: 0,
        encrypt_then_mac: false,
    };
    decryptor.feed(1, SERVER, Content::Data(server_hello(&hello)));
    let key = crypto::expand_label(Hash::Sha256, &secrets.0, "key", 16).expect("key");
    let nonce = crypto::expand_label(Hash::Sha256, &secrets.0, "iv", 12).expect("iv");
    let inner = [b"GET a\n".as_slice(), &[TYPE_APPLICATION_DATA]].concat();
    let len = u16::try_from(inner.len() + crypto::TAG_LEN)
        .expect("small")
        .to_be_bytes();
    let header = [TYPE_APPLICATION_DATA, 3, 3, len[0], len[1]];
    let sealed = Aes128Gcm::new_from_slice(&key)
        .expect("key length")
        .encrypt(
            nonce.as_slice().try_into().expect("nonce length"),
            Payload {
                msg: &inner,
                aad: &header,
            },
        )
        .expect("seal");
    let out = decryptor.feed(1, CLIENT, Content::Data(record(TYPE_APPLICATION_DATA, [3, 3], &sealed)));
    assert_eq!(plain(out), b"GET a\n");
}

#[test]
fn given_a_session_that_starts_with_a_gap_or_tls_records_from_the_server_when_decrypting_then_it_is_dropped() {
    let starts = [
        Content::Gap { missing_bytes: 10 },
        Content::Data(vec![23, 3, 3, 0, 2, 9, 9]),
    ];
    for (n, first) in starts.into_iter().enumerate() {
        let mut decryptor = TlsDecryptor::new(keylog(&format!("CLIENT_RANDOM {TLS12_CLIENT_RANDOM} {TLS12_MASTER}\n")));
        let direction = if n == 0 { CLIENT } else { SERVER };
        let out = decryptor.feed(1, direction, first);
        let later = decryptor.feed(1, direction, Content::Data(vec![1, 2, 3]));
        assert!(plain(out).is_empty() && plain(later).is_empty(), "start {n}");
        assert_eq!(summary(decryptor).counts.unsupported, 1, "start {n}");
    }
}

#[test]
fn given_a_session_where_the_server_speaks_first_in_plain_text_when_decrypting_then_it_passes_through() {
    let mut decryptor = TlsDecryptor::new(keylog(&format!("CLIENT_RANDOM {TLS12_CLIENT_RANDOM} {TLS12_MASTER}\n")));
    let out = plain(decryptor.feed(2, SERVER, Content::Data(b"HELLO\r\n".to_vec())));
    assert_eq!(out, b"HELLO\r\n");
}

#[test]
fn given_one_side_speaking_less_than_a_hello_when_drained_then_its_bytes_come_out() {
    let mut decryptor = TlsDecryptor::new(keylog_13(&[1; 32], &[2; 32]));
    let short = vec![0x16, 0x03, 0x01];
    assert!(decryptor.feed(7, CLIENT, Content::Data(short.clone())).is_empty());
    assert_eq!(decryptor.drain(), vec![(7, CLIENT, short)]);
    assert!(decryptor.drain().is_empty());
}
