# jsonline

Synthetic JSON-per-line protocol over TCP (port 7501), invented for the corpus. The device listens (role `server`);
the client sends one JSON object per line and the device answers on the same connection.

## Message

Each message is a JSON object followed by `0x0A`.

- Request: `{"id":N,"method":"<name>","params":[...]}`. The id grows by one in each session.
- Response: `{"id":N,"result":[...]}`, or `{"id":N,"error":{"code":C,"message":"..."}}` for an unknown method (`-32601`)
  and for parameters that do not fit the method (`-32602`). The response carries no method: only the echoed id says what
  it answers.
- Notification: `{"method":"<name>","params":[...]}`, sent by the device on its own after some writes, with no id.

## Capture

2 sessions, 148 messages, one TCP flow per session. 15 methods (`get_status`, `get_info`, `get_version`, `list_items`,
`get_item`, `set_item`, `get_config`, `set_config`, `get_reading`, `get_stats`, `reset_counters`, `sync_clock`,
`list_peers`, plus two methods the device does not know), each seen a few times with different parameters, so the body
is never the type key. The two sessions walk the operations in a different order. The device is `sim-jsonline` with a
fictitious serial.

What it exercises: the message type has to come from the value of `method` (a JSON token) and not from a fixed byte at
some offset; the echoed id has to be recognised with only a handful of exchanges per method; the simulator has to answer
each request with the result of the method asked.

All names, serials and addresses are fictitious (documentation address ranges).

## Regenerate

```
python3 corpus/scripts/generate_jsonline.py          # writes capture.pcap and truth.json
python3 corpus/scripts/generate_jsonline.py --check  # checks the files on disk against the ground truth
```
