# tlvkeyed

Synthetic management protocol over UDP, invented for the corpus. One datagram is one message. Same envelope as
`nesttlv` (outer block `0x30`, version, token, request block), but the three request types share the outer tag and
differ only by the tag of the request block:

- `0xa0` get: bindings with empty values; the response returns values.
- `0xa1` get-next: bindings with empty values; the response returns the following identifier and a value.
- `0xa3` set: bindings with values; the response repeats them.

Every response uses the block `0xa2`, so one response type answers the three requests. The request id is a
minimal integer of 1 to 4 bytes and is echoed in the response.

## Truth

`truth.json` lists the operation tags (`operations`), the response tag and, per message, its type and bytes.

## Regenerate

`python3 corpus/scripts/generate_tlvkeyed.py` (and `--check` to compare the disk with the generator). The seed is
fixed, so the bytes do not change.
