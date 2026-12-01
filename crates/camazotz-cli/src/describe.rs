//! Texto legível do enquadramento decidido pela inferência.

use camazotz_infer::{Endianness, Framing, LengthAnchor, LengthCounts, LengthEncoding};

use crate::hex;

pub fn framing(framing: &Framing) -> String {
    match framing {
        Framing::Datagram => "datagram (one message per UDP datagram)".to_string(),
        Framing::Delimiter { delimiter } => format!("delimiter 0x{}", hex::encode(delimiter)),
        Framing::AsciiLength(length) => {
            let anchor = match length.anchor {
                LengthAnchor::Fixed { offset } => format!("at offset {offset}"),
                LengthAnchor::AfterSeparator { byte, count } => {
                    format!("after separator 0x{byte:02x} number {count}")
                }
                LengthAnchor::DigitToken { byte } => format!("as the first digit token after separator 0x{byte:02x}"),
            };
            format!(
                "{}-digit ASCII decimal length {anchor}, {} trailing byte(s) not counted",
                length.digits, length.trailer
            )
        }
        Framing::HeaderBlock(block) => {
            let text = |name: &[u8]| String::from_utf8_lossy(name).into_owned();
            let body = match (&block.length_header, &block.transfer_header) {
                (Some(length), Some(transfer)) => format!(
                    "body sized by the `{}` header or chunked when `{}` says so",
                    text(length),
                    text(transfer)
                ),
                (Some(length), None) => format!("body sized by the `{}` header", text(length)),
                (None, Some(transfer)) => format!("body chunked when the `{}` header says so", text(transfer)),
                (None, None) => "no body".to_string(),
            };
            let frames = block
                .interleaved
                .map(|marker| format!(", binary frames interleaved (marker 0x{marker:02x})"))
                .unwrap_or_default();
            format!("header block ending at an empty line, {body}{frames}")
        }
        Framing::StatusByte(status) => match status.block {
            Some(block) => format!(
                "status byte and 7-bit data, blocks from 0x{:02x} to 0x{:02x}",
                block.start, block.end
            ),
            None => "status byte and 7-bit data".to_string(),
        },
        Framing::FixedSize { size } => format!("fixed size, {size} bytes"),
        Framing::None => "none detected".to_string(),
        Framing::LengthPrefix(prefix) => {
            let counts = match prefix.counts {
                LengthCounts::BytesAfterField => "counts the bytes after the field",
                LengthCounts::WholeMessage => "counts the whole message",
            };
            let encoding = match prefix.encoding {
                LengthEncoding::Varint => "variable-length integer".to_string(),
                LengthEncoding::Fixed { width, endianness } => {
                    let order = match endianness {
                        Endianness::Big => "big-endian",
                        Endianness::Little => "little-endian",
                    };
                    format!("{width} byte(s), {order}")
                }
            };
            format!("length prefix at offset {}, {encoding}, {counts}", prefix.offset)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use camazotz_infer::LengthPrefix;

    #[test]
    fn describes_a_fixed_width_length_prefix() {
        let prefix = LengthPrefix {
            offset: 4,
            encoding: LengthEncoding::Fixed {
                width: 2,
                endianness: Endianness::Big,
            },
            counts: LengthCounts::BytesAfterField,
        };
        assert_eq!(
            framing(&Framing::LengthPrefix(prefix)),
            "length prefix at offset 4, 2 byte(s), big-endian, counts the bytes after the field"
        );
    }

    #[test]
    fn describes_a_delimiter_in_hex() {
        assert_eq!(
            framing(&Framing::Delimiter {
                delimiter: vec![13, 10]
            }),
            "delimiter 0x0d0a"
        );
    }
}
