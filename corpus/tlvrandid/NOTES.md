# tlvrandid

Synthetic management protocol over UDP, invented for the corpus: the format of [`tlvwrite`](../tlvwrite/NOTES.md), with
the correlation id drawn as a common client draws it. One datagram is one message. Request types: `0xa0` get, `0xa3` set
and `0xa5` bulk read. Every response uses the block `0xa2`, and the response echoes the id. Six sessions of 50
exchanges, one client port each, server port 16161.

The id has 4 bytes in about 92% of the requests and 1 to 3 in the rest. In each lot of 25 requests, 22 are gets, 2 are
bulk reads and 1 is a set. The bulk read response is long, so its outer length takes the long form and everything after
it moves.

There are five recordings from different seeds, each with its ground truth: `capture.pcap` with `truth.json`, and
`capture-b.pcap` to `capture-e.pcap` with `truth-b.json` to `truth-e.json`. They hold the same operations: what is
inferred from them must not depend on which random values came out.

## Truth

`truth.json` lists the operation tags (`operations`), the response tag, where the echoed id sits (`echoed_id`) and, per
message, its type, request id and bytes.

## Regenerate

`python3 corpus/scripts/generate_tlvrandid.py` (and `--check` to compare the disk with the generator). The seeds are
fixed, so the bytes do not change.
