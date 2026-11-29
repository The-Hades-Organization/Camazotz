# xorlen

Synthetic protocol over TCP (port 7600): a 4-byte big-endian length prefix followed by a JSON body encrypted with an XOR autokey cipher. The format and the initial key are invented for the corpus.

## Frame

`[length:4][body]`

- `length` counts the bytes after it.
- `body` is a JSON text encrypted byte by byte: `cipher[i] = plain[i] xor key[i]`, where the key stream is the initial key (`demo-key`, public and fictitious) followed by the plain text itself.
- The plain text of a request carries a command name and a few parameters; the response echoes the command with a status and a payload of varying size (frames of 49 to 293 bytes).

## Capture

2 sessions of 24 request/response pairs each (96 messages), one TCP flow per session. 9 commands: `get_status`, `get_config`, `list_items`, `read_item`, `set_mode`, `set_interval`, `reset`, `get_log` and `ping`. Every body is short (under 300 bytes), which is what the corpus exercises: the entropy of one short message is far below 8 bits per byte, and the cipher never sets the high bit of a byte that was ASCII, so a fixed threshold in bits per byte does not flag it.

## What it checks

- `camazotz infer` reports the bodies as likely encrypted (the entropy is compared with the maximum a sample of that size can reach, and short messages are judged together).
- A constant field whose recorded value is longer than its width is compared by its width in the simulator (the matcher no longer rejects every request of the type).
- Known gap: some commands share their first bytes after encryption and the type inference merges or misses them, so the simulator still leaves part of the requests unanswered (N1 about 79%). The floor in `crates/camazotz-cli/tests/xorlen.rs` records the measured value.

## Regenerate

```
python3 corpus/scripts/generate_xorlen.py          # writes capture.pcap and truth.json
python3 corpus/scripts/generate_xorlen.py --check  # checks the files on disk
```

`truth.json` records the true fields (the length prefix and the encrypted body, class `encrypted`).
