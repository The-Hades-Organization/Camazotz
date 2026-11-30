//! Hexadecimal de entrada e saída dos arquivos de script.

/// Bytes em hexadecimal minúsculo.
pub fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// `is_multiple_of` exige Rust 1.90 e o MSRV do workspace é 1.88.
#[allow(clippy::manual_is_multiple_of)]
/// Lê hexadecimal; espaços são ignorados.
pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() % 2 != 0 {
        return Err("odd number of hex digits".to_string());
    }
    digits
        .chunks(2)
        .map(|pair| {
            let high = pair[0]
                .to_digit(16)
                .ok_or_else(|| format!("`{}` is not a hex digit", pair[0]))?;
            let low = pair[1]
                .to_digit(16)
                .ok_or_else(|| format!("`{}` is not a hex digit", pair[1]))?;
            u8::try_from(high * 16 + low).map_err(|err| err.to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_bytes() {
        assert_eq!(decode(&encode(&[0, 15, 255])), Ok(vec![0, 15, 255]));
    }

    #[test]
    fn ignores_spaces() {
        assert_eq!(decode("0a 0B"), Ok(vec![10, 11]));
    }

    #[test]
    fn rejects_odd_length_and_non_hex() {
        assert!(decode("abc").is_err());
        assert!(decode("zz").is_err());
    }

    #[test]
    fn accepts_empty_text() {
        assert_eq!(decode(""), Ok(Vec::new()));
    }
}
