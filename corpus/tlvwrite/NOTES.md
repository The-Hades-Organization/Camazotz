# tlvwrite

Synthetic management protocol over UDP, invented for the corpus. One datagram is one message. The operation block
starts with three sibling integers of the same tag (the correlation id and two codes) and then holds a list of
bindings (identifier and value). The id is random, 1 to 4 bytes, and the response echoes it. Request types: `0xa0` get,
`0xa3` set and `0xa5` bulk read. Every response uses the block `0xa2`. Eight sessions of 50 exchanges, one client port
each.

Gets are 84% of the exchanges; sets and bulk reads are 8% each, so each is a small part of the shared response. A set
sends a new value every time (an integer or a text of 3 to 140 bytes) and its response repeats the whole list of
bindings. A get and a bulk read send nulls.

There are two recordings from different seeds, each with its ground truth: `capture.pcap` with `truth.json`, and
`capture-b.pcap` with `truth-b.json`.

## Truth

`truth.json` lists the operation tags (`operations`), the response tag, where the echoed id sits (`echoed_id`) and, per
message, its type, request id and bytes.

## Regenerate

`python3 corpus/scripts/generate_tlvwrite.py` (and `--check` to compare the disk with the generator). The seeds are
fixed, so the bytes do not change.
