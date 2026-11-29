# Simulator timing and event script

`camazotz simulate` follows the `timing` section of the specification (see [spec-format.md](spec-format.md#timing)).

| Flag | Effect |
|---|---|
| `--timing recorded` | Default. Response delay per type, device-initiated messages at the measured interval with jitter, silence before closing, reconnection delay when dialing. |
| `--timing none` | No delay and no rhythm: responses at once, device-initiated messages once, without waiting. |
| `--timing scaled:F` | The recorded durations multiplied by `F` (`F` finite and above zero). |
| `--seed N` | Seed of the jitter. Without it a new seed is drawn; the run prints `seed: N` on stderr and logs a `seed` entry per session, so the same seed repeats the same run. |
| `--events FILE` | Script of device messages (below). The file is checked against the specification before the session starts. |

## Event script

TOML (`[[events]]`) or JSON (`{"events": [...]}`, chosen by the `.json` extension).

```toml
[[events]]
at = "250ms"            # since the session start; or `after = "5s"` since the previous event
message = "heartbeat"   # id of a device-to-client message type with a recorded sample
fields = { value = 9 }  # fixed fields by name: integer (width and order of the field) or text of the same width

[events.json]           # JSON body paths replaced by value
"$.status" = "ok"
```

Times are whole numbers with `ms`, `s` or `m`. The message starts from the first recorded message of the type; dynamic fields (counters, timestamps, sizes, checksums) are recomputed as in any response, so a replaced field that has a rule is overwritten by it. Each event is logged with the detail `scripted event`.

## Limits

- A capture has no session close, so `idle_timeout` is measured only when the source reports closes; the reconnection delay is last message to first message of the next session.
- The UDP server answers peers in series, so a response delay holds the other peers back.
