# mgmtudp

Synthetic binary management protocol over UDP (port 9161). The format is fictitious, invented for the corpus.

## Datagrams

Request: `[version:1 = 1][request_id:4][opcode:1][table:1][row:2]`, followed by `[value_length:2][value]` on `SET` only.

Response: `[request_id:4][opcode:1][status:1][value_length:2][value]`. The opcode echoes the request, like the PDU type of management agents; without it a response has no header byte that tells its kind, and the first byte of the value is taken for one.

- Opcodes: `GET` = 1, `SET` = 2, `GETNEXT` = 3. Two tables (1 and 2) of 8 rows each, seeded at the start.
- The response echoes the request id. Status `0` is success, `2` is end of table (`GETNEXT` past the last row, empty value).
- `SET` stores the value and echoes it. A later `GET` of the same row returns that value, which is the link N3 measures.
- `GETNEXT` returns the next row index (2 bytes) followed by that row's value.

Values are the byte `v` followed by random bytes (4 to 11 of them). Printable-only values make the high nibble of a value byte look like a type to the opcode detector.

## Capture

Two clients with source ports 41001 and 41002 talk to the device; 202 datagrams, one UDP flow per client.
Types: `GET`, `SET`, `GETNEXT`, each with a request and a response.

Irregularities, on purpose:

- One `GET` is retransmitted with the same id after 400 ms of silence; the device answers both and the two responses are identical.
- Two `GET` requests from one client are answered out of order, twice.
- One client is silent for 90 s while the other keeps going every 22 s, then it is active again: two sessions at the default idle.

## Regenerate

```
python3 corpus/scripts/generate_mgmtudp.py          # writes capture.pcap and truth.json
python3 corpus/scripts/generate_mgmtudp.py --check  # checks the files on disk
```
