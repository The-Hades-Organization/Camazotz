# Corpus

Captures of **public** protocols used by the automated tests. They are the ground truth for measuring inference accuracy: the true format comes from the protocol's public specification, recorded field by field while each capture is generated.

| Protocol | Why | Messages | Files |
|---|---|---|---|
| DNS | Binary, length-prefixed names, request/response, echoed id | 300 | [`dns/`](dns/NOTES.md) |
| MQTT | Binary, variable-length length field, session state | 262 | [`mqtt/`](mqtt/NOTES.md) |
| Modbus/TCP | Binary, fixed header, function codes (opcodes), echoed transaction id | 300 | [`modbus/`](modbus/NOTES.md) |
| textrpc (synthetic) | Text/hybrid, `0x00`-separated header, decimal ASCII length, path as type, ephemeral client port, device dials the server | 316 | [`textrpc/`](textrpc/NOTES.md) |
| textrpc-real (synthetic) | `textrpc` with real-traffic irregularities: extra response token, variable-width header fields, bodies up to ~10 KB split across relay read blocks, a handshake with a layout of its own, a transaction id glued to the next token, a single-session file | 360 | [`textrpc-real/`](textrpc-real/NOTES.md) |
| crcframe (synthetic) | Binary, `0xA5` start byte, length byte, a 4-byte session id the device assigns in its first response, CRC-16 (MODBUS parameters, low byte first) over everything before it | 260 | [`crcframe/`](crcframe/NOTES.md) |
| twover (synthetic) | Two versions of one binary protocol (2-byte length prefix, opcodes `0x01`-`0x06`) with known differences: an opcode removed and one added, a field widened, an enumeration grown, a new transition. Input of `camazotz compare` | 836 | [`twover/`](twover/NOTES.md) |
| bannerbin (synthetic) | Binary, the device speaks first (greeting on connect), `0xF0` ... `0xF7` start and end bytes, 1-3 byte commands with no length prefix, sometimes several in one segment, unsolicited report every 1 s | 374 | [`bannerbin/`](bannerbin/NOTES.md) |
| textrpc-keyed (synthetic) | `textrpc` where the server asks in bursts and the device answers some of them out of order: transaction id glued to the endpoint, a resource path and optional parameter tokens (epoch, flag) in the header, so only the echoed id ties a response to its request | 208 | [`textrpc-keyed/`](textrpc-keyed/NOTES.md) |
| xorlen (synthetic) | Binary, 4-byte length prefix, JSON body encrypted by an XOR autokey cipher with a public fictitious initial key, short messages and responses of varying size | 96 | [`xorlen/`](xorlen/NOTES.md) |
| tlsrpc (synthetic) | Text lines (`GET`/`SET`/`LIST`) inside TLS, encrypted with ChaCha20-Poly1305: two TLS 1.3 sessions (one with a client `KeyUpdate` and no handshake secrets in the key log), one TLS 1.2 session, one TLS 1.3 session with no key; a key log accompanies the capture | 120 | [`tlsrpc/`](tlsrpc/NOTES.md) |
| jsonline (synthetic) | JSON per line, device listens, `method` as the type, response with no method (only the echoed id), unsolicited notifications, 15 methods seen a few times each | 148 | [`jsonline/`](jsonline/NOTES.md) |
| headertext (synthetic) | Text with a start line, `Name: value` headers ended by CRLF, an empty line and a body whose size is declared in a header (absent when the body is empty); requests with and without body, a missing resource with an error, 2 sessions in a different order | 144 | [`headertext/`](headertext/NOTES.md) |
| mgmtudp (synthetic) | Binary over UDP, device listens, two clients on different source ports, `GET`/`SET`/`GETNEXT` by opcode, echoed 4-byte request id, a retransmitted request, two out-of-order answers, a client silent for 90 s (two sessions at the default idle) | 202 | [`mgmtudp/`](mgmtudp/NOTES.md) |
| mixseg (synthetic) | Binary, 2-byte length prefix, a NUL-terminated name followed by fixed fields, two neighbouring numbers that grow alike, one response type over 256 bytes (block of readings) | 300 | [`mixseg/`](mixseg/NOTES.md) |
| nesttlv (synthetic) | UDP, one datagram per message, nested tag-length-value blocks (short and long length forms, base 128 identifiers, a request id of 1 to 4 bytes echoed in the response) and a count-prefixed table of fixed-width records | 240 | [`nesttlv/`](nesttlv/NOTES.md) |
| tlvkeyed (synthetic) | UDP, one datagram per message, three request types (get, get-next, set) under one outer tag that differ only by a depth-2 tag, one shared response tag | 240 | [`tlvkeyed/`](tlvkeyed/NOTES.md) |
| tlvrandid (synthetic) | UDP, one datagram per message, get, set and bulk read under one outer tag with one shared response block, a random echoed id that has 4 bytes most of the time and 1 to 3 otherwise; five recordings from different seeds | 600 each | [`tlvrandid/`](tlvrandid/NOTES.md) |
| tlvreplies (synthetic) | UDP, one datagram per message, four request types and four response types under one outer tag, told apart only by a depth-2 tag, echoed 4-byte id, responses partly out of order | 348 | [`tlvreplies/`](tlvreplies/NOTES.md) |
| tlvshared (synthetic) | UDP, one datagram per message, four request types under one outer tag that differ only by a depth-2 tag, every response with one depth-2 tag and the echoed 4-byte id, responses partly out of order | 366 | [`tlvshared/`](tlvshared/NOTES.md) |
| tlvshortid (synthetic) | UDP, one datagram per message, two read request types under one outer tag, 1-byte echoed id, 2.5% of the requests long enough to need the long length form | 400 | [`tlvshortid/`](tlvshortid/NOTES.md) |
| tlvsibling (synthetic) | UDP, one datagram per message, three request types under one outer tag, a random echoed id of 1 to 4 bytes as the first of three sibling integers of the same tag, long responses with every length in the long form | 640 | [`tlvsibling/`](tlvsibling/NOTES.md) |
| tlvwrite (synthetic) | UDP, one datagram per message, get, set and bulk read under one outer tag with one shared response block, a random echoed id of 1 to 4 bytes, sets and bulk reads rare, a set response that repeats the bindings sent; two recordings from different seeds | 800 each | [`tlvwrite/`](tlvwrite/NOTES.md) |
| statusbyte (synthetic) | Binary, every message opens with a status byte (`0x80` or above) and carries 7-bit data, the data count depends on the status range, some messages are `0xF0` ... `0xF7` blocks with no length field, sometimes several commands in one segment | 144 | [`statusbyte/`](statusbyte/NOTES.md) |
| headermix (synthetic) | Text with a start line and headers, requests that never have a body, binary frames (`$`, channel, 16-bit size) interleaved between the responses | 206 | [`headermix/`](headermix/NOTES.md) |
| httpauth (synthetic) | Generic HTTP/1.1 service on one path: each request proves the password with a SHA-256 digest of nonce, date and password; a wrong one gets 401, 4 sessions | 128 | [`httpauth/`](httpauth/NOTES.md) |
| httpchunked (synthetic) | Generic HTTP/1.1 service with several routes: responses sized by `Content-Length`, chunked (one and several chunks, a chunk extension, a trailer) and without a body, 2 sessions | 160 | [`httpchunked/`](httpchunked/NOTES.md) |
| soapweb (synthetic) | HTTP, several operations per path told apart by the first element of the XML body, client headers that change in order and size; three captures from different seeds | 216 each | [`soapweb/`](soapweb/NOTES.md) |
| streamctl (synthetic) | Text control protocol with an absolute target in the request line, method as the type, client headers that change in order and size, digest after a `401`; three captures from different seeds | 176-184 each | [`streamctl/`](streamctl/NOTES.md) |
| interleaved (synthetic) | Text control protocol with three request types answered by `200` and one by `400`, over two simultaneous connections with interleaved messages; nothing in a response repeats its request | 96 | [`interleaved/`](interleaved/NOTES.md) |
| playvariant (synthetic) | Text media control in the style of RTSP: the same `PLAY` request answered with the same status with and without a stream information header, 4 sessions; three captures from different seeds | 56-64 each | [`playvariant/`](playvariant/NOTES.md) |

Each folder holds `capture.pcap` (`textrpc-real` holds two relay recordings, `*.cmzrelay`, instead; `tlvwrite` adds `capture-b.pcap` and `truth-b.json`; `tlvrandid` adds `capture-b.pcap` to `capture-e.pcap` and their truth files), `truth.json` (the true fields of each message, with byte offsets; `textrpc`, `textrpc-real` and `textrpc-keyed` also record the semantic class of each field) and `NOTES.md` (what the capture contains and how to regenerate it). `soapweb`, `streamctl` and `playvariant` add the `-b` and `-c` pairs.

Regenerate everything, or check the files on disk against the truth:

```sh
python3 corpus/scripts/generate.py
python3 corpus/scripts/generate.py --check
```

`textrpc-keyed` has its own generator, like `crcframe`: `python3 corpus/scripts/generate_keyed.py` (and `--check`).
`xorlen` has its own generator too: `python3 corpus/scripts/generate_xorlen.py` (and `--check`).
`tlsrpc` has its own generator too: `python3 corpus/scripts/generate_tlsrpc.py` (and `--check`).
`bannerbin` has its own generator too: `python3 corpus/scripts/generate_bannerbin.py` (and `--check`).
`jsonline` has its own generator too: `python3 corpus/scripts/generate_jsonline.py` (and `--check`).
`headertext` has its own generator too: `python3 corpus/scripts/generate_headertext.py` (and `--check`).
`mgmtudp` has its own generator too: `python3 corpus/scripts/generate_mgmtudp.py` (and `--check`).
`mixseg` has its own generator too: `python3 corpus/scripts/generate_mixseg.py` (and `--check`).
`nesttlv` has its own generator too: `python3 corpus/scripts/generate_nesttlv.py` (and `--check`).
`tlvkeyed` has its own generator too: `python3 corpus/scripts/generate_tlvkeyed.py` (and `--check`).
`tlvshared` has its own generator too: `python3 corpus/scripts/generate_tlvshared.py` (and `--check`).
`tlvshortid` has its own generator too: `python3 corpus/scripts/generate_tlvshortid.py` (and `--check`).
`tlvsibling` has its own generator too: `python3 corpus/scripts/generate_tlvsibling.py` (and `--check`).
`tlvwrite` has its own generator too: `python3 corpus/scripts/generate_tlvwrite.py` (and `--check`).
`playvariant` has its own generator too: `python3 corpus/scripts/generate_playvariant.py` (and `--check`).
`tlvreplies` has its own generator too: `python3 corpus/scripts/generate_tlvreplies.py` (and `--check`).
`tlvrandid` has its own generator too: `python3 corpus/scripts/generate_tlvrandid.py` (and `--check`).
`statusbyte` has its own generator too: `python3 corpus/scripts/generate_statusbyte.py` (and `--check`).
`headermix` has its own generator too: `python3 corpus/scripts/generate_headermix.py` (and `--check`).
`httpchunked` has its own generator too: `python3 corpus/scripts/generate_httpchunked.py` (and `--check`).
`httpauth` has its own generator too: `python3 corpus/scripts/generate_httpauth.py` (and `--check`).
`soapweb` and `streamctl` share a generator: `python3 corpus/scripts/generate_texthdr.py` (and `--check`).
`interleaved` has its own generator too: `python3 corpus/scripts/generate_interleaved.py` (and `--check`).

Rules:

- Only public protocols or traffic generated synthetically for the test (`textrpc`, `textrpc-real`, `textrpc-keyed`, `interleaved`, `crcframe`, `bannerbin`, `jsonline`, `headertext`, `mgmtudp`, `mixseg`, `nesttlv`, `tlvkeyed`, `tlvshared`, `tlvreplies`, `tlvshortid`, `tlvsibling`, `tlvwrite`, `tlvrandid`, `statusbyte`, `headermix`, `httpchunked`, `httpauth`, `soapweb`, `streamctl`, `playvariant`, `xorlen` and `tlsrpc` are fictitious formats invented for the corpus). Never a capture of a private target ([docs/targets.md](../docs/targets.md)).
- Small files: a few hundred messages per protocol are enough.
- Each capture has a short note saying how it was generated, so it can be regenerated.
- The generator runs locally, without network access and without third-party packages. It is deterministic: the same seed gives the same bytes.
