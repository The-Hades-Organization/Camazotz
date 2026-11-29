# DNS corpus

- Specification: RFC 1035 (messages, name compression) and RFC 3596 (AAAA).
- Transport: UDP, server port 53. Addresses are from the documentation ranges (RFC 5737); MACs are locally administered.
- Content: 150 query/response pairs (300 messages, one UDP datagram each) for A, AAAA, MX and TXT, about 10% NXDOMAIN. Responses use compression pointers for the answer owner name and for the MX exchange.

## Files

- `capture.pcap`: classic pcap, Ethernet link type, one frame per packet. TCP captures include the handshake and the close, which carry no message.
- `truth.json`: the true fields of each message. `frame` is the 1-based frame number in `capture.pcap`; each field has `name`, `offset` and `length` in bytes inside the application payload, `kind` (`uint` big-endian, `ascii`, `hex`, `dns_name`, `mqtt_varint`) and `value`.

## How the truth was produced

Neither Wireshark's `tshark` nor a local broker was available, so the truth does not come from a dissector. The generator writes each field into the packet and into `truth.json` in the same call, so the two cannot disagree. The format follows the public specification above.

## Regenerate

```sh
python3 corpus/scripts/generate.py          # rewrites the three protocols; output is deterministic
python3 corpus/scripts/generate.py --check  # re-reads the files on disk and compares every field
```

No network access and no third-party packages are needed. To cross-check the truth with a dissector, run
`tshark -r corpus/dns/capture.pcap -T json` and compare it with `truth.json` where `tshark` is installed.
