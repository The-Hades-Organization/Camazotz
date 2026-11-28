# Corpus

Captures of **public** protocols used by the automated tests. They are the ground truth for measuring inference accuracy: the true format comes from the protocol's public specification and from Wireshark's dissector.

| Protocol | Why | Status |
|---|---|---|
| DNS | Binary, length-prefixed names, request/response, echoed id | to add |
| MQTT | Binary, variable-length length field, session state | to add |
| Modbus/TCP | Binary, fixed header, function codes (opcodes), echoed transaction id | to add |

Rules:

- Only public protocols or traffic generated synthetically for the test. Never a capture of a private target ([docs/targets.md](../docs/targets.md)).
- Small files: a few hundred messages per protocol are enough.
- Each capture has a short note saying how it was generated, so it can be regenerated.
