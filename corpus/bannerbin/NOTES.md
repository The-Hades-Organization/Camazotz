# bannerbin

Synthetic binary protocol over TCP (port 7700) in which the device speaks first. The format is fictitious, invented for the corpus.

## Frame

`[start:1 = 0xF0][opcode:1][data:0..2][end:1 = 0xF7]`

- No length prefix. A message is whatever lies between the start byte and the end byte; data bytes use 7 bits, so neither marker appears inside a message.
- The device sends a greeting (`G`, banner `BNR1`) as soon as the client connects, before any request.
- Requests are `S` (status), `L` (level, one data byte) and `R` (read, two data bytes). The response opcode is the lowercase letter.
- The client sometimes sends several requests back to back in the same TCP segment.
- The device sends an unsolicited report (`T`) every 1 s exactly, whether or not a request is pending.

## Capture

8 sessions of 10 request cycles each (374 messages), one TCP flow per session. Types: greeting, status, level, read, report.

## Regenerate

```
python3 corpus/scripts/generate_bannerbin.py          # writes capture.pcap and truth.json
python3 corpus/scripts/generate_bannerbin.py --check  # checks the files on disk
```
