# headermix

Synthetic text protocol over TCP (port 7430), invented for the corpus. The client asks and the device answers; the
device also sends binary frames in the same stream.

## Message

- Requests: `<method> <path> MXT/1.0` CRLF, headers `Seq` and `Client`, empty line. No request has a body. Methods:
  `HELLO`, `QUERY`, `OPEN`, `START`, `PING`, `STOP`.
- Responses: `MXT/1.0 200 OK` CRLF, headers `Seq` (echoes the request) and `Server`, empty line. Only the `QUERY`
  responses have a JSON body, sized by `Body-Length`.
- Binary frames, device to client only: `$`, channel (1 byte), payload size (16 bits, network order), payload (random
  bytes). They follow `START` and `PING` responses, sometimes two in one segment.

## Capture

3 sessions, one TCP flow per session, 57 exchanges and 92 binary frames (206 messages).

## Regenerate

```
python3 corpus/scripts/generate_headermix.py          # writes capture.pcap and truth.json
python3 corpus/scripts/generate_headermix.py --check  # checks the files on disk
```

## Limits

The frames are framed and typed, and the simulator does not reproduce them at the recorded rhythm (N4 of the fidelity
report). Every response is one type, so no request-response link is recorded and the `Seq` of a simulated response is
the recorded one, not the one of the request. The dissector does not split header blocks, and `camazotz validate` does not frame these streams.
