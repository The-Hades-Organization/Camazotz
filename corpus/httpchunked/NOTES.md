# httpchunked

Synthetic, generic HTTP/1.1 service over TCP (port 8080), invented for the corpus: a handful of routes, a fictitious
host name and serial, no real product behind it. The client asks and the service answers, in 2 sessions.

## Message

`<method> <path> HTTP/1.1` CRLF (`Name: value` CRLF)* CRLF [body]. A response body takes one of three shapes:

| Shape | Routes | How the end is found |
|---|---|---|
| Sized | `/items`, `/items/<n>`, `/info`, `/missing` (404), `POST /items/<n>` | `Content-Length` |
| Chunked | `/status` (1 chunk), `/report` (4 chunks, body with empty lines), `/events` (3 chunks, chunk extension), `/export` (2 chunks, trailer header) | `Transfer-Encoding: chunked`, up to the empty line after the last chunk |
| Empty | `DELETE /cache` (204) | the empty line of the headers |

Requests have no body, except the `POST` writes (JSON, `Content-Length`).

## Capture

Every response is a function of the request alone (writes change no later read), so a replay can be compared byte by
byte. 2 sessions, 80 exchanges, one TCP flow per session, one message per segment. Responses: 40 sized, 34 chunked, 6 empty.
Inference declares a header block in both directions (`framing.from_device` with `length_header` and
`transfer_header`, both names read from the data), and the replay sends each recorded response whole.

## Regenerate

`python3 corpus/scripts/generate_httpchunked.py` (and `--check` to compare the disk with the generator). The seed is
fixed, so the bytes do not change.

## Limits

A response to a `HEAD` request, which may announce a chunked body and carry none, is not covered. `camazotz validate`
and the dissector do not split header blocks.
