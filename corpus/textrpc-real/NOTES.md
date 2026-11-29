# textrpc-real corpus

- Specification: none. This is the realistic variant of the fictitious `textrpc` format ([../textrpc/NOTES.md](../textrpc/NOTES.md)), with no counterpart in any real product. It adds what real text/hybrid request-response traffic has and the plain `textrpc` does not, so inference and simulation are measured against irregular input.
- Transport: TCP, server port 7401. The device is the TCP client (it dials the server) and the server sends the requests. Addresses are from the documentation ranges (RFC 5737); the device serial is fictitious.
- Recording: relay format (`CMZRELAY`, version 1, device role client), not a pcap. Each record is one read block of at most 1400 bytes; the blocks of one direction of one session, concatenated, give the byte stream.

## What it reproduces

| Trait | In this corpus |
|---|---|
| Extra header token in the device response | `device_serial` (alphanumeric) right after the transaction id; requests do not have it |
| Variable-width header fields | the endpoint is `::ffff:a.b.c.d:port` for some resources and `a.b.c.d:port` for others; every resource but the handshake carries a constant `scope` token, and some also carry a 1-digit token (`0`) before the length, some an empty token, some none. The 5-digit decimal length therefore sits at 11 different offsets in each direction |
| Bodies of very different sizes | JSON from 47 bytes to about 9.6 KB; large bodies span several read blocks |
| Read blocks that do not follow messages | blocks end inside a message, and a block sometimes holds the end of one message and the start of the next (requests sent in a burst of 2 or 3) |
| Id glued to the next token | there is no separator after the transaction id: in requests it runs straight into the server's own endpoint, constant (`<id><server endpoint>`; the client endpoint is a separate token), in responses into the serial, alphanumeric and ending in a digit (`<id><serial>`); the id is six alphanumeric characters, a prefix constant in the session and a two-character base-62 counter (0-9, a-z, A-Z) |
| Handshake | the first request of every session is `/Session/Hello`, a path that appears nowhere else, with a layout of its own: it has neither the `scope` token nor the `extra` one that the other resources carry, and it is seen once per session |
| One session only | `single-session.cmzrelay`: 1 session, 90 request/response pairs, 20 resources plus the handshake |

`multi-session.cmzrelay` has 6 sessions of 15 pairs each (180 messages), each opening with the handshake and a different ephemeral port.

## Message layout

```
request:  0x01 | id endpoint | 0x00 | REQ | 0x00 | path | 0x00 | [scope | 0x00] | [extra | 0x00] | body length | 0x00 | body | 0x00 | date | 0x00 | time | 0x04
response: 0x01 | id serial | 0x00 | endpoint | 0x00 | RSP | 0x00 | path | 0x00 | [scope | 0x00] | [extra | 0x00] | body length | 0x00 | body | 0x00 | date | 0x00 | time | 0x04
```

Classes are those of `textrpc`: `start`, `role`, `path`, `scope`, `extra` and the separators are constant; `transaction_id` is a counter in requests and an echo in responses; `client_endpoint` is a string in requests and an echo in responses; `device_serial` is a string; `body_length` is a size; `body` is a string; `date` and `time` are timestamps. About 5% of the responses (never the handshake) are error bodies.

## Files

- `single-session.cmzrelay`, `multi-session.cmzrelay`: the recordings.
- `truth.json`: the true fields of each message of both files, one object per message. `file` names the recording; `session` is the relay session id; `direction` is the packet direction (requests go `server_to_client`); `type` is the resource path; `stream_offset` is where the message starts in the byte stream of its session and direction; each field has `name`, `offset` and `length` inside the message, `kind`, `value` and `class`. An empty `extra` token has length 0.

## Regenerate

```sh
python3 corpus/scripts/generate.py          # rewrites all corpora; output is deterministic
python3 corpus/scripts/generate.py --check  # re-reads the files, compares every field, and checks that blocks split and join messages
```

No network access and no third-party packages are needed.
