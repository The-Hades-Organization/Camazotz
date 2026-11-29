# Wireshark dissector

`camazotz emit dissector --format lua` writes a Lua dissector for Wireshark from a specification, so a capture of the
protocol can be read with named fields instead of raw bytes.

```sh
camazotz emit dissector --spec spec.json --capture capture.pcap -o proto.lua
wireshark -X lua_script:proto.lua capture.pcap      # or copy proto.lua to the Wireshark plugin directory
```

## Options

| Option | Effect |
|---|---|
| `--spec FILE` | The specification produced by `infer` (required). |
| `--capture FILE` | The capture the specification came from, with the same `--role`/`--filter`/`--manifest` options as `infer`. The specification does not hold the framing, so the dissector learns it from here. Without it the dissector does not reassemble TCP: each segment is one message (UDP is always one message per datagram). |
| `--name NAME` | Protocol name in Wireshark. Default: the name in the specification. Wireshark refuses a protocol whose name it already has, so pick another one when the name clashes with a built-in protocol. |
| `--port PORT` | Port to register on, repeatable. Default: the port in the specification. A specification without a port needs `--port` or `--heuristic`. |
| `--heuristic` | Also registers a heuristic dissector: it accepts a segment only when its first message is complete and has a known type, so it works on any port. |

## What it shows

- **Framing.** TCP messages are reassembled (`pinfo.desegment_len`) for the framings `infer` detects: binary length
  prefix (fixed width or varint), fixed size, delimiter, and a decimal ASCII length anchored at a fixed offset, after a
  separator or at the first digit token. One tree per message, several per segment when the segment holds more than one.
  The rules are the ones the simulator uses to cut responses, one per direction when the two differ.
- **Type.** Each message gets a generated `Message type` item with the type id, found by the opcode (with its mask) or by
  the textual type key, and a `Direction` item. A message that matches no type is shown as `unknown` with its bytes.
- **Fields.** Every field of the type, at the offset and width of the specification; fields whose width varies by
  message (a delimiter after them) are laid out per message. The class is in the field label, for example
  `length [size]`. Integers of 1, 2, 3, 4 or 8 bytes are shown as numbers in the field's byte order (checksums, session
  ids and unexplained binary fields in hex); text classes (string, timestamp, volatile, variants, printable constants)
  as strings; anything else as bytes. In a type with a textual key, unexplained fixed fields are shown as text.
- **JSON body.** The body field is shown as text and, when Wireshark has its JSON dissector, handed to it as well.

## Limits

- The dissector does not recompute or verify checksums, counters or sizes: it shows the bytes.
- Types that share an opcode or key are matched in the order of the specification; the first one wins.
- Opcode masks and values above 2^53 lose precision in the Lua of older Wireshark releases.
- Decoding stops at what the specification knows: a field the inference did not split stays one field.

## Tests

The generated file for the Modbus/TCP, DNS (UDP) and `textrpc-real` corpora is compared with a snapshot
(`crates/camazotz-cli/tests/snapshots/dissector/`; `UPDATE_SNAPSHOTS=1` regenerates them) and parsed with `luac -p`.
Synthetic specifications are run in the `lua` interpreter against a minimal Wireshark API
(`crates/camazotz-emit/tests/support/mock_wireshark.lua`) to check reassembly, type matching and the tree. These tests
skip themselves when `lua`/`luac` are missing. With `tshark` installed, `cargo test -p camazotz-cli --test dissector --
--ignored` loads the Modbus dissector over the corpus capture and checks that it recognises messages.
