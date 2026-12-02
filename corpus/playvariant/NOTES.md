# playvariant

Synthetic media control protocol over TCP (port 7440), in the style of RTSP, invented for the corpus. The device answers
the same `PLAY` request, with the same status, sometimes with a `Stream-Info` header (sequence number and timestamp of
the stream) and sometimes without it.

## Message

- Requests: `<method> <url> RTSP/1.0` CRLF, headers `CSeq` and `User-Agent`, then the method's own, empty line. No
  request has a body. Methods: `OPTIONS`, `SETUP`, `PLAY`, `PAUSE`, `TEARDOWN`.
- Every session starts `CSeq` at 101.
- Responses: `RTSP/1.0 200 OK` CRLF, header `CSeq` (echoes the request), then `Public`, `Transport` or `Session`, empty
  line. A `PLAY` response may add `Stream-Info: url=...;seq=...;rtptime=...` with random numbers.
- `SETUP` assigns the 8 hex digit session id that later requests repeat.

## Capture

Three recordings from different seeds (`capture.pcap`, `capture-b.pcap`, `capture-c.pcap`), each with 4 sessions on one
TCP flow per session. The first `PLAY` response of a recording never has `Stream-Info`, the second always does, and the
rest vary with the seed.

## Regenerate

```
python3 corpus/scripts/generate_playvariant.py          # writes the captures and truth files
python3 corpus/scripts/generate_playvariant.py --check  # checks the files on disk
```

## Limits

No media follows the control messages. `infer` splits the responses into three types, by the list of header names, so the
session id that `SETUP` assigns has a field of its own and the `CSeq` of a response echoes the request. `fidelity` reads
100% in N1 and in the request-keyed measure on the three captures. The `Stream-Info` numbers of a `PLAY` response are
random and are not the ones of the request. A reply with and without `Stream-Info` stays in one type, so the simulator
can prefer the fuller reply.
