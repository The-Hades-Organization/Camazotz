# tlvreplies

Synthetic management protocol over UDP, invented for the corpus. One datagram is one message. Same traffic shape as
`tlvshared` (same request types, ids, bursts and sessions), but each request type has its own response block:

| Request block | Response block | Operation |
|---|---|---|
| `0xa0` | `0xb0` | get |
| `0xa1` | `0xb1` | get-next |
| `0xa3` | `0xb3` | set |
| `0xa5` | `0xb5` | bulk |

Every message, request or response, opens with the same outer tag `0x30`, so no leading byte separates one response
from another: only the operation block and the pending request tell them apart. The request id is echoed, and part of
the bursts are answered out of order.

## Truth

`truth.json` lists the second-level tag of each message type (`operations`) and, per message, its type, request id and
bytes.

## Regenerate

`python3 corpus/scripts/generate_tlvreplies.py` (and `--check` to compare the disk with the generator). The seed is
fixed, so the bytes do not change.
