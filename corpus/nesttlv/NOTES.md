# nesttlv

Synthetic management protocol over UDP (port 16100), invented for the corpus. One datagram is one message, so framing
stays out of the way. 8 sessions, 15 exchanges each; about one in five is a table request.

## Messages

- Get request and response: an outer block `0x30` (length in the short form, or `0x81 xx` / `0x82 xx xx` when the
  message passes 127 bytes) holding a version (`0x02`), a token (`0x04`, one of three fictitious values) and a request
  block (`0xa0`) or response block (`0xa2`): request id (`0x02`, minimal integer of 1 to 4 bytes, so its width
  varies), status and index, and a list of bindings. A binding is a block `0x30` with an identifier (`0x06`, base 128,
  4 to 12 groups under a fictitious private branch) and a value (integer, string or empty). The response repeats the
  token, the request id and the binding identifiers.
- Table request and response: `0x21`, a 2-byte id, a table number; the response is `0xa1`, the id, a 1-byte count
  and `count` records of 6 bytes (a 2-byte row number that counts, 4 bytes of data).

At least a fifth of the responses use the long length form.

## Truth

`truth.json` lists, for each structure, the path and class of every leaf (`/30/04` in a response is an echo of the
request token; `/30/a2/30/30[]/04` is a string) and the record layout, besides the fields of every message.

## Regenerate

`python3 corpus/scripts/generate_nesttlv.py` (and `--check` to compare the disk with the generator). The seed is
fixed, so the bytes do not change.
