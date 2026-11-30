# tlvshared

Synthetic management protocol over UDP, invented for the corpus. One datagram is one message. Same envelope as
`nesttlv` (outer block `0x30` holding the operation block). The four request types share the outer tag and differ only
by the tag of the operation block:

- `0xa0` get: bindings with empty values; the response returns values.
- `0xa1` get-next: bindings with empty values; the response returns the following identifier and a value.
- `0xa3` set: bindings with values; the response repeats them.
- `0xa5` bulk: bindings with empty values; the response returns three values per identifier.

Every response uses the block `0xa2`. The first block inside the operation is the request id, a 4-byte integer, echoed
by the response; it is the only thing that says which request a response answers. Requests leave in bursts of 1 to 4
and part of the bursts are answered out of order. Eight sessions, one client port each.

## Truth

`truth.json` lists the operation tags (`operations`), the response tag and, per message, its type, request id and bytes.

## Regenerate

`python3 corpus/scripts/generate_tlvshared.py` (and `--check` to compare the disk with the generator). The seed is
fixed, so the bytes do not change.
