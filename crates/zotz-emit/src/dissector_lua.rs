//! Escrita de literais Lua para o gerador do dissector.

use std::fmt::Write as _;

/// Texto entre aspas duplas, escapando o que quebraria o literal.
pub(crate) fn lua_str(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // Escape decimal: o Lua do Wireshark (5.2) não conhece `\u{...}`.
            control if control.is_control() => {
                let mut buffer = [0u8; 4];
                for byte in control.encode_utf8(&mut buffer).bytes() {
                    let _ = write!(out, "\\{byte:03}");
                }
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Bytes como literal Lua de escapes decimais de três dígitos (`"\013\010"`), válido para qualquer valor.
pub(crate) fn lua_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4 + 2);
    out.push('"');
    for byte in bytes {
        let _ = write!(out, "\\{byte:03}");
    }
    out.push('"');
    out
}

/// Identificador para nome de filtro: minúsculas, dígitos e `_`, sem `_` repetido nem nas pontas.
pub(crate) fn ident(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            out.push(character.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_owned()
}
