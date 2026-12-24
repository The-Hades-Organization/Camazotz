# Protocol report: `target-01`

## Overview

| | |
|---|---|
| Transport | TCP |
| Port | 9000 |
| Framing | length prefix, 1 byte, big-endian |
| Device role | server (the client connects to the device) |
| Message types | 3 (1 requests, 2 responses) |

## Expected fidelity

The simulator is expected to answer at **N0 replay** or above for every response; the weakest response sets the floor ([levels](fidelity.md)).

| Response | Level | Fallback reason |
|---|---|---|
| `read-response` | N0 replay | unlinked write |
| `write-ack` | N1 dynamic fields | - |

## Message type `read-request`

- Direction: client to device
- Role: request
- Opcode: offset 2, width 1, big-endian, mask 0xf0, value 0x10
- Answered by: `read-response`, `write-ack`

| Field | Offset | Width | Endianness | Class | Confidence |
|---|---|---|---|---|---|
| `magic` | 0 | 2 | big-endian | constant `cafe` | 0.98 |
| `length` | 3 | 1 | big-endian | size | 0.90 |
| `mystery` | 4 | 2 | big-endian | unknown | 0.40 |

Examples from the evidence:

```text
#0: ca fe 10 02 00 01
#2: ca fe 10 02 00 02
```

## Message type `read-response`

- Direction: device to client
- Role: response
- Opcode: none
- Responds to: `read-request`
- Fidelity: N0 replay

| Field | Offset | Width | Endianness | Class | Confidence |
|---|---|---|---|---|---|
| `status` | 0 | 1 | big-endian | enumeration {0, 1, 7} | 0.85 |
| `name` | 1 | 6 | big-endian | string (ascii) | 0.75 |
| `seq` | 7 | 2 | big-endian | counter | 0.92 |

Examples from the evidence:

```text
#1: 00 61 62 63 64 65 66 00 05
#3: 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f 20 21 22 23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f ... (60 bytes)
```

## Message type `write-ack`

- Direction: device to client
- Role: response
- Opcode: none
- Responds to: `read-request`
- Fidelity: N1 dynamic fields

No fields were inferred for this type.

No example available: the evidence does not point to a recorded message.

## Warnings

- High entropy: message #1 bytes 0..4 (7.50 bits per byte), likely encrypted or compressed.
- High entropy: message #3 bytes 8..40 (7.91 bits per byte), likely encrypted or compressed.
- Low confidence: `read-request.mystery` has confidence 0.40 (below 0.70).
- Unexplained fields: `read-request` has 1 field(s) of class `unknown`.
- Unexplained messages: 2 not covered by any type (#4, #9).
