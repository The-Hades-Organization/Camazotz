# tlvsibling

Synthetic management protocol over UDP, invented for the corpus. One datagram is one message. The operation block
starts with three sibling integers of the same tag: the correlation id and two codes. The id is random, 1 to 4 bytes,
and the response echoes it. The codes are zero in reads, the repetition parameters in `0xa5` bulk reads and the error
status and index in the answer to an identifier that does not exist. Request types: `0xa0` get, `0xa1` get-next and
`0xa5` bulk. Every response uses the block `0xa2`. Eight sessions of 40 exchanges, one client port each.

Some response types are long enough that every one of their lengths takes the long form (`0x81 xx`). Read alone, such a
type also closes with base-128 tags that swallow the length bytes, and the id disappears into the tag. The corpus checks
that all types use the encoding of the rest of the capture.

## Truth

`truth.json` lists the operation tags (`operations`), the response tag, where the echoed id sits (`echoed_id`) and, per
message, its type, request id and bytes.

## Regenerate

`python3 corpus/scripts/generate_tlvsibling.py` (and `--check` to compare the disk with the generator). The seed is
fixed, so the bytes do not change.
