//! Texto base64 ou hexadecimal não é cifra: a entropia dele passa do limiar relativo, mas o alfabeto é imprimível e
//! restrito. A cifra de fluxo sobre texto (XOR autokey) continua marcada.

use camazotz_infer::find_high_entropy;

const BASE64_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const INITIAL_KEY: &[u8] = b"demo-key";

/// Gerador xorshift: valores reproduzíveis, sem dependência.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state >> 24
}

/// Campo base64 de `length` caracteres sorteados do alfabeto, como o de um binário codificado.
fn base64_text(state: &mut u64, length: usize) -> Vec<u8> {
    (0..length)
        .map(|_| BASE64_ALPHABET[(next(state) % 64) as usize])
        .collect()
}

fn hex_text(state: &mut u64, length: usize) -> Vec<u8> {
    (0..length)
        .map(|_| b"0123456789abcdef"[(next(state) % 16) as usize])
        .collect()
}

fn stream_of(messages: &[Vec<u8>]) -> (Vec<u8>, Vec<std::ops::Range<usize>>) {
    let mut data = Vec::new();
    let mut units = Vec::new();
    for message in messages {
        let start = data.len();
        data.extend_from_slice(message);
        units.push(start..data.len());
    }
    (data, units)
}

fn json_with(field: &[u8]) -> Vec<u8> {
    [b"{\"cmd\":\"upload\",\"blob\":\"".as_slice(), field, b"\"}"].concat()
}

#[test]
fn given_long_messages_with_a_base64_field_when_scanning_then_nothing_is_flagged() {
    let mut state = 5u64;
    let messages: Vec<Vec<u8>> = (0..6).map(|_| json_with(&base64_text(&mut state, 600))).collect();
    let (data, units) = stream_of(&messages);
    assert!(find_high_entropy(&data, &units).is_empty());
}

#[test]
fn given_short_messages_with_a_base64_field_when_scanning_then_nothing_is_flagged() {
    let mut state = 9u64;
    let messages: Vec<Vec<u8>> = (0..40).map(|_| json_with(&base64_text(&mut state, 96))).collect();
    let (data, units) = stream_of(&messages);
    assert!(units.iter().all(|unit| unit.len() < 256));
    assert!(find_high_entropy(&data, &units).is_empty());
}

#[test]
fn given_long_messages_with_a_hex_field_when_scanning_then_nothing_is_flagged() {
    let mut state = 13u64;
    let messages: Vec<Vec<u8>> = (0..6).map(|_| json_with(&hex_text(&mut state, 600))).collect();
    let (data, units) = stream_of(&messages);
    assert!(find_high_entropy(&data, &units).is_empty());
}

#[test]
fn given_text_encrypted_with_a_stream_cipher_when_scanning_then_it_is_still_flagged() {
    let mut state = 11u64;
    let plain: Vec<Vec<u8>> = (0..40)
        .map(|index| {
            format!(
                "{{\"cmd\":\"read_item\",\"seq\":{index},\"nonce\":\"{:012x}\",\"digest\":\"{:016x}\"}}",
                next(&mut state) & 0xffff_ffff_ffff,
                next(&mut state)
            )
            .into_bytes()
        })
        .collect();
    let cipher: Vec<Vec<u8>> = plain
        .iter()
        .map(|text| {
            let stream: Vec<u8> = INITIAL_KEY.iter().chain(text).copied().collect();
            text.iter().zip(&stream).map(|(byte, key)| byte ^ key).collect()
        })
        .collect();
    let (data, units) = stream_of(&cipher);
    assert_eq!(find_high_entropy(&data, &units).len(), units.len());
}
