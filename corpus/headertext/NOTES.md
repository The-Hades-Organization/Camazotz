# headertext

Synthetic text protocol over TCP (port 7410), invented for the corpus. The client asks and the device answers, in 2
sessions, in the generic shape of a header block: a start line, headers `Name: value` ended by CRLF, an empty line and
a body whose size is declared in a header.

## Message

`<method> <path> HTX/1.0` CRLF (`Name: value` CRLF)* CRLF [`<body>`]

- Requests: `GET` of a resource (no body, no size header), `PUT` of an item or of the config (JSON body, size in
  `Body-Length`) and `PING` (no body in either direction).
- Responses: `HTX/1.0 <code> <reason>`, a `Seq` header that echoes the one of the request, and a JSON body whose size
  is in `Body-Length`; an empty body carries no `Body-Length` at all. An unknown resource (`/missing/thing`) answers
  `404` with an error body.
- `Seq` counts per session and starts at a different value in each session; the 2 sessions also use a different
  order of requests.
- Bodies are JSON of different shapes per resource; `/status` and `/stats` change at every read.

## Capture

2 sessions, 72 exchanges, one TCP flow per session. The header block is not split by a delimiter in the stream: a
line delimiter (`0x0a`) makes every header line a message, and the requests with a body are never framed. Inference
detects the header block in both directions (`framing.to_device` and `framing.from_device` of kind `header_block`,
size header inferred from the data) and types the exchanges by the method and resource of the start line.

## Regenerate

`python3 corpus/scripts/generate_headertext.py` (and `--check` to compare the disk with the generator). The seed is
fixed, so the bytes do not change.

## Limits

Binary frames interleaved in the same stream (a marker byte, a channel and a 2-byte size) are not framed by this
detector. The dissector does not split header blocks, and `camazotz validate` does not frame a `header_block` stream.
