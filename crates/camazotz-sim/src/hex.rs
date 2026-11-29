//! Hexadecimal em minúsculas para o log de sessão e para a gravação em JSON lines.

const DIGITS: &[u8; 16] = b"0123456789abcdef";

pub fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

pub fn decode(text: &str) -> Result<Vec<u8>, &'static str> {
    // Bit de paridade em vez de `is_multiple_of`, que só existe depois do MSRV (1.88).
    if !text.is_ascii() || text.len() & 1 == 1 {
        return Err("hex string must have an even number of ASCII digits");
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| Ok((digit(pair[0])? << 4) | digit(pair[1])?))
        .collect()
}

fn digit(ascii: u8) -> Result<u8, &'static str> {
    match ascii {
        b'0'..=b'9' => Ok(ascii - b'0'),
        b'a'..=b'f' => Ok(ascii - b'a' + 10),
        b'A'..=b'F' => Ok(ascii - b'A' + 10),
        _ => Err("invalid hex digit"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_bytes() {
        assert_eq!(decode(&encode(&[0x00, 0xab, 0xff])), Ok(vec![0x00, 0xab, 0xff]));
    }

    #[test]
    fn rejects_odd_length_and_bad_digits() {
        assert!(decode("abc").is_err());
        assert!(decode("zz").is_err());
    }

    #[test]
    fn accepts_empty_text() {
        assert_eq!(decode(""), Ok(Vec::new()));
    }
}
