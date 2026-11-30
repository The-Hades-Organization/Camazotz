# tlsrpc

Synthetic text protocol over TLS (TCP port 7700, the device listens), with a key log. The inner protocol is invented for the corpus.

## Inner protocol

One request per line, answered by one line, each message in its own TLS record:

- `GET <key>` answered by `OK <value>` or `ERR not_found`
- `SET <key> <value>` answered by `OK` or `ERR read_only`
- `LIST` answered by `OK <key> <key> ...`

## Capture

4 TCP sessions, in this order:

| Session | TLS | Suite | Key log | Notes |
|---|---|---|---|---|
| 0 | 1.3 | `0x1303` (`TLS_CHACHA20_POLY1305_SHA256`) | handshake and traffic secrets | `ChangeCipherSpec` records present |
| 1 | 1.3 | `0x1303` | traffic secrets only | the handshake is encrypted with random secrets that are not logged; the client sends a `KeyUpdate` in the middle (the next client secret is `HKDF-Expand-Label(secret, "traffic upd", "", 32)`, sequence back to 0) |
| 2 | 1.2 | `0xcca8` (`ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`) | `CLIENT_RANDOM` master secret | the certificate and key exchange are fictitious |
| 3 | 1.3 | `0x1303` | none | the client random is not in the key log; every record is encrypted with secrets that were thrown away |

Sessions 0 to 2 carry 20 request/response pairs each (120 plaintext messages). Session 3 carries 8 pairs that nobody can recover. About one record in eight is split across two TCP segments. Sessions 0 to 2 end with a `close_notify` alert in each direction; all of them end with a FIN exchange.

## Expected result

```
camazotz infer corpus/tlsrpc/capture.pcap --tls-keylog corpus/tlsrpc/keylog.txt -o spec.json
tls: 3 session(s) decrypted, 1 without a key, 0 unsupported, 0 failed
```

The specification gets `"decryption": {"method": "tls", "versions": ["1.2", "1.3"]}`.

## Warning

Every secret in `keylog.txt`, and every random value, is fictitious, drawn from a fixed seed by the generator. They are public test data and protect nothing. Certificates are random bytes and are never checked.

## Regenerate

```
python3 corpus/scripts/generate_tlsrpc.py          # writes capture.pcap, keylog.txt and truth.json
python3 corpus/scripts/generate_tlsrpc.py --check  # regenerates in memory and compares with the files on disk
```

The output is byte for byte deterministic. The generator implements ChaCha20-Poly1305, HKDF-Expand-Label and the TLS 1.2 PRF with the Python standard library only, and checks its cipher against the RFC 8439 section 2.8.2 vector before writing.

`truth.json` lists, per session, the TLS version, suite, whether the key log has a key and the ordered plaintext messages (`direction` is `client_to_device` or `device_to_client`; `text` leaves out the line terminator `\n`). Session 3 has no messages, only a count of `discarded_messages`.
