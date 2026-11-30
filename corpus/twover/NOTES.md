# twover

Two versions of one synthetic binary protocol over TCP (port 7600), invented for the corpus to test `camazotz compare`.
`v1/capture.pcap` and `v2/capture.pcap` have about 420 messages each, in 8 sessions: two groups of 4 (3 long sessions and 1 short) with the same structure, so two disjoint halves of one version see the same operations after the hello and before the close.

## Frame

`[length:2 big-endian][opcode:1][body]`

- `length` counts the bytes after it.
- A response carries the request opcode with bit `0x80` set, then a status byte.

## Versions

| Opcode | v1 | v2 |
|---|---|---|
| `0x01` hello | `[version:1]` | same, the version byte is `2` |
| `0x02` ping | present | removed |
| `0x03` set | `[item:1][value:4]`, response `[status]` | `[item:2][value:4]`: the item widens and the value moves by 1 |
| `0x04` get | `[channel:1]`, response `[status][reading:2]` | same |
| `0x05` mode | does not exist | `[mode:1]`, sent only right after `0x01` |
| `0x06` close | present | same |

The status byte of the `set` and `get` responses takes 4 values (`0..3`) in v1 and 6 (`0..5`) in v2, each one in
several messages. The status of every other response is always `0`.

## Ground truth

`truth.json` lists the changes `compare` must report from v1 to v2, in the JSON form of the command (without
`uncertain`). Regenerate everything with `python3 corpus/scripts/generate_twover.py` (and check with `--check`).
