# textrpc-keyed

Synthetic text/hybrid protocol over TCP (port 7402), invented for the corpus. The device dials the server (role
`client`); the server sends requests, often several in a burst, and the device answers some bursts **out of order**,
so only the echoed transaction id ties a response to its request.

## Message

`0x01` `<txid:6><endpoint>` `NUL` `<client address>` `NUL` `<code>` `NUL` `<path>` `NUL` [`<epoch>` `NUL` `<flag>` `NUL`] `<size:5>` `NUL` `<JSON body>` `NUL` `<dd/mm/yyyy hh:mm:ss>` `0x04`

- Requests carry the server endpoint glued to the transaction id; responses carry the device serial in that place.
- `code` is `000` for a read and `002` for a write or a command.
- `path` is the resource path (32 generic paths: `/items`, `/items/1`, `/status`, `/realtime/1`, `/config/clock`,
  `/commands/sync`...). The response repeats the transaction id, the client address, the code and the path.
- Commands (`/commands/*`) carry two parameter tokens after the path that change on every call: an epoch and a
  `true`/`false` flag. The response repeats them.
- The client address has two widths (with and without the `::ffff:` prefix).
- Read requests carry a `cursor` that never repeats, so the body cannot be the type key. The date and time are one
  token.
- Bodies are JSON of different shapes per path. Reads of `/realtime/*` and `/status` come back several times with
  changing values; writes (`002`) carry the new value in the body.

## Capture

2 sessions, 104 request/response pairs (208 messages), one TCP flow per session. Bursts of 2 to 5 requests in most
batches; in most bursts the responses come back in a shuffled order (`--check` counts them). Inference picks the code
(`key_000`, `key_002`) as the type key, not the path, because there are more distinct paths than a quarter of the
messages: all the paths of one code fall in one request type. A simulator that picks the body by the conversation
order instead of by the requested path answers the wrong body as soon as the order differs from the recording.

All names, serials and addresses are fictitious (documentation address ranges).

## Regenerate

```
python3 corpus/scripts/generate_keyed.py          # writes capture.pcap and truth.json
python3 corpus/scripts/generate_keyed.py --check  # checks the files on disk, the echoes and the out-of-order responses
```
