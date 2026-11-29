# Corpus

Captures of **public** protocols used by the automated tests. They are the ground truth for measuring inference accuracy: the true format comes from the protocol's public specification, recorded field by field while each capture is generated.

| Protocol | Why | Messages | Files |
|---|---|---|---|
| DNS | Binary, length-prefixed names, request/response, echoed id | 300 | [`dns/`](dns/NOTES.md) |
| MQTT | Binary, variable-length length field, session state | 262 | [`mqtt/`](mqtt/NOTES.md) |
| Modbus/TCP | Binary, fixed header, function codes (opcodes), echoed transaction id | 300 | [`modbus/`](modbus/NOTES.md) |
| textrpc (synthetic) | Text/hybrid, `0x00`-separated header, decimal ASCII length, path as type, ephemeral client port, device dials the server | 316 | [`textrpc/`](textrpc/NOTES.md) |

Each folder holds `capture.pcap`, `truth.json` (the true fields of each message, with byte offsets; `textrpc` also records the semantic class of each field) and `NOTES.md` (what the capture contains and how to regenerate it).

Regenerate everything, or check the files on disk against the truth:

```sh
python3 corpus/scripts/generate.py
python3 corpus/scripts/generate.py --check
```

Rules:

- Only public protocols or traffic generated synthetically for the test (`textrpc` is a fictitious format invented for the corpus). Never a capture of a private target ([docs/targets.md](../docs/targets.md)).
- Small files: a few hundred messages per protocol are enough.
- Each capture has a short note saying how it was generated, so it can be regenerated.
- The generator runs locally, without network access and without third-party packages. It is deterministic: the same seed gives the same bytes.
