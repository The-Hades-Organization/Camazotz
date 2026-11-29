# textrpc corpus

- Specification: none. `textrpc` is a fictitious text/hybrid request-response protocol invented for the corpus, with no counterpart in any real product. It exists to exercise protocols that mix ASCII text, a decimal length and `0x00` separators.
- Transport: TCP, server port 7400. The device is the TCP client (it dials the server) and the server sends the requests. Addresses are from the documentation ranges (RFC 5737); MACs are locally administered.
- Content: 8 sessions, 158 request/response pairs (316 messages), 12 resource paths, requests repeated with different transaction ids and varied JSON bodies, about 5% error responses. The client's ephemeral port changes in each session.

The `/Time/Sync` response body carries `epoch` (seconds) and `at` (ISO 8601, UTC), deterministic and fictitious, so JSON body inference has a timestamp in seconds and one in text.

## Message layout

```
0x01 | id | 0x00 | client endpoint | 0x00 | REQ or RSP | 0x00 | path | 0x00 | body length | 0x00 | body | 0x00 | date | 0x00 | time | 0x04
```

| Field | Content | Class |
|---|---|---|
| `start` | `0x01` | constant |
| `transaction_id` | 6 ASCII digits, grows by 1 per request; the response repeats it | counter (request), echo (response) |
| `client_endpoint` | `ip:port` of the device, the port is ephemeral and changes per session | string (request), echo (response) |
| `role` | `REQ` or `RSP` | constant |
| `path` | resource path such as `/Sensor/Read`; it is the message type | constant |
| `body_length` | 5 ASCII digits, the body size in bytes | size |
| `body` | JSON text | string |
| `date`, `time` | `dd/mm/yyyy` and `hh:mm:ss` | timestamp |
| `end` | `0x04` | constant |

The `0x00` separators are `sep[1]` to `sep[7]`, in order. A `0x00` byte appears inside the message, so the end byte `0x04` is the only reliable delimiter.

## Files

- `capture.pcap`: classic pcap, Ethernet link type, one frame per packet. The capture includes the TCP handshake and close, which carry no message.
- `truth.json`: the true fields of each message. `frame` is the 1-based frame number in `capture.pcap`; `type` is the resource path; `direction` is the packet direction (requests go `server_to_client`). Each field has `name`, `offset` and `length` in bytes inside the application payload, `kind` (`ascii` or `hex`), `value` and `class` (`constant`, `counter`, `echo`, `size`, `string`, `timestamp`). Only this protocol records `class`.

## How the truth was produced

The generator writes each field into the packet and into `truth.json` in the same call. `--check` also verifies the start and end bytes, that no `0x04` appears inside a message, and that `body_length` equals the body size.

## Regenerate

```sh
python3 corpus/scripts/generate.py          # rewrites all protocols; output is deterministic
python3 corpus/scripts/generate.py --check  # re-reads the files on disk and compares every field
```

No network access and no third-party packages are needed.
