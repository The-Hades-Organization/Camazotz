# crcframe

Synthetic binary protocol over TCP (port 7500) with a checksum and a session id, both invented for the corpus.

## Frame

`[start:1 = 0xA5][length:1][session_id:4][opcode:1][seq:1][body][crc:2]`

- `length` counts the bytes after it, the CRC included.
- `crc` is CRC-16 with polynomial `0x8005` (reflected), initial value `0xFFFF` and no final xor, over every byte before it, low byte first.
- `session_id` is zero in the hello request; the device assigns a new value in the hello response and the client repeats it in every later request, which the device repeats in its responses.
- Response opcodes are the request opcode with bit `0x80`.

## Capture

10 sessions of one hello pair and 12 request/response pairs each (260 messages), one TCP flow per session. Types: hello, read, write and ping. The hello request is identical in every session, so its CRC never varies and the detector cannot tell it from a constant.

## Regenerate

```
python3 corpus/scripts/generate_crcframe.py          # writes capture.pcap and truth.json
python3 corpus/scripts/generate_crcframe.py --check  # checks the files on disk
```

`truth.json` records the true fields with offsets and the semantic class of `session_id` and `crc` (`session_id`, `checksum`).
