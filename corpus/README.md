# Corpus

Captures of **public** protocols used by the automated tests. They are the ground truth for measuring inference accuracy: the true format comes from the protocol's public specification, recorded field by field while each capture is generated.

| Protocol | Why | Messages | Files |
|---|---|---|---|
| DNS | Binary, length-prefixed names, request/response, echoed id | 300 | [`dns/`](dns/NOTES.md) |
| MQTT | Binary, variable-length length field, session state | 262 | [`mqtt/`](mqtt/NOTES.md) |
| Modbus/TCP | Binary, fixed header, function codes (opcodes), echoed transaction id | 300 | [`modbus/`](modbus/NOTES.md) |
| textrpc (synthetic) | Text/hybrid, `0x00`-separated header, decimal ASCII length, path as type, ephemeral client port, device dials the server | 316 | [`textrpc/`](textrpc/NOTES.md) |
| textrpc-real (synthetic) | `textrpc` with real-traffic irregularities: extra response token, variable-width header fields, bodies up to ~10 KB split across relay read blocks, a handshake with a layout of its own, a transaction id glued to the next token, a single-session file | 360 | [`textrpc-real/`](textrpc-real/NOTES.md) |
| crcframe (synthetic) | Binary, `0xA5` start byte, length byte, a 4-byte session id the device assigns in its first response, CRC-16 (MODBUS parameters, low byte first) over everything before it | 260 | [`crcframe/`](crcframe/NOTES.md) |
| textrpc-keyed (synthetic) | `textrpc` where the server asks in bursts and the device answers some of them out of order: transaction id glued to the endpoint, a resource path and optional parameter tokens (epoch, flag) in the header, so only the echoed id ties a response to its request | 208 | [`textrpc-keyed/`](textrpc-keyed/NOTES.md) |
| headertext (synthetic) | Text with a start line, `Name: value` headers ended by CRLF, an empty line and a body whose size is declared in a header (absent when the body is empty); requests with and without body, a missing resource with an error, 2 sessions in a different order | 144 | [`headertext/`](headertext/NOTES.md) |

Each folder holds `capture.pcap` (`textrpc-real` holds two relay recordings, `*.cmzrelay`, instead), `truth.json` (the true fields of each message, with byte offsets; `textrpc`, `textrpc-real` and `textrpc-keyed` also record the semantic class of each field) and `NOTES.md` (what the capture contains and how to regenerate it).

Regenerate everything, or check the files on disk against the truth:

```sh
python3 corpus/scripts/generate.py
python3 corpus/scripts/generate.py --check
```

`textrpc-keyed` has its own generator, like `crcframe`: `python3 corpus/scripts/generate_keyed.py` (and `--check`). `headertext` too: `python3 corpus/scripts/generate_headertext.py` (and `--check`).

Rules:

- Only public protocols or traffic generated synthetically for the test (`textrpc`, `textrpc-real`, `textrpc-keyed`, `headertext` and `crcframe` are fictitious formats invented for the corpus). Never a capture of a private target ([docs/targets.md](../docs/targets.md)).
- Small files: a few hundred messages per protocol are enough.
- Each capture has a short note saying how it was generated, so it can be regenerated.
- The generator runs locally, without network access and without third-party packages. It is deterministic: the same seed gives the same bytes.
