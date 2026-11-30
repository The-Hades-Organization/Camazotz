# tlvshortid

Synthetic management protocol over UDP, invented for the corpus. One datagram is one message. Same envelope as
`tlvshared`, with two read request types: `0xa0` get and `0xa1` get-next, both with empty binding values. Every response
uses the block `0xa2`. The first block inside the operation is the request id, a 1-byte integer, echoed by the response.
Eight sessions of 25 exchanges, one client port each.

Every 40th request asks for 12 identifiers, so its lengths take the long form (`0x81 xx`). With all the other lengths
below 128, the other requests also close when the length is read as one fixed byte. Only the short or long form closes
every request: the corpus checks that the encoding that closes more messages wins.

## Truth

`truth.json` lists the operation tags (`operations`), the response tag and, per message, its type, request id and bytes.

## Regenerate

`python3 corpus/scripts/generate_tlvshortid.py` (and `--check` to compare the disk with the generator). The seed is
fixed, so the bytes do not change.
