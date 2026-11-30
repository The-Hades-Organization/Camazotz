# statusbyte

Synthetic binary protocol over TCP (port 7720), invented for the corpus. The client asks and the device answers.

## Message

`[status:1 >= 0x80][data...]`, every data byte below `0x80`. No message has a length field.

| Request | Response | Data bytes | Notes |
|---|---|---|---|
| `0x9c` set | `0xAc` | 2 | `c` is the channel (0 to 2); the response echoes channel and data |
| `0xCc` select | `0xDc` | 1 | same rule |
| `0xF6` ping | `0xFE` pong | 0 | |
| `0xF0` block ... `0xF7` | `0xF0` block ... `0xF7` | any | identifier `0x7D`, opcode (read `0x01`, write `0x02`; the response adds `0x40`), address, payload |

The client sometimes sends two or three requests in the same TCP segment.

## Capture

3 sessions of 24 exchanges each (144 messages), one TCP flow per session.

## Regenerate

```
python3 corpus/scripts/generate_statusbyte.py          # writes capture.pcap and truth.json
python3 corpus/scripts/generate_statusbyte.py --check  # checks the files on disk
```

## Limits

Types are told apart by the high 4 bits of the status, so `ping` and the two block opcodes share one type, and the
channel in the low 4 bits of a request is not echoed in the simulated response. Recorded requests that share a segment
are paired with the responses as a group, which lowers N0 and N1 of the fidelity report.
