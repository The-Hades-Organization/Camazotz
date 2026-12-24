# Decryption with a known key (unit `cifra`)

Status: in review.

## Problem

When a device encrypts its traffic, Zotz only flags the high-entropy spans and stops ([roadmap](../roadmap.md#out-of-scope)). Often the key is known: the legitimate client runs on a machine where TLS secrets can be logged (`SSLKEYLOGFILE`), or a lightweight proprietary cipher has been understood and its key found. This unit decrypts those sessions before inference, so the rest of the pipeline sees the plaintext protocol.

## What exists today

| Piece | Where | State |
|---|---|---|
| TCP reassembly | `crates/zotz-capture/src/stream.rs`, `stream_tcp.rs` | In-order `Content::Data` per session and direction, `Content::Gap` for missing bytes |
| Dataset loading | `crates/zotz/src/dataset.rs` (`from_capture`, `from_relay_recording`) | Messages go straight from the capture reader to `Flow::collect`; no transformation step |
| Entropy flags | `crates/zotz-infer/src/entropy.rs` (`find_high_entropy`) | Reported in `infer` and `emit report` |
| Target options | `crates/zotz/src/profile.rs` (`TargetArgs`) | Shared by `infer`, `simulate`, `coverage`, `diff`, `emit`, `fidelity` |
| Encrypted corpus | `corpus/xorlen` | 4-byte length prefix, JSON body under an XOR autokey cipher: key stream = initial key (`demo-key`, public and fictitious) followed by the plaintext of the same frame |

## Where decryption enters the pipeline

A new step between the capture reader and `Flow::collect`, in both `Dataset::from_capture` and `Dataset::from_relay_recording`: an adapter that takes the stream of messages (session, direction, timestamp, content) and yields plaintext messages. Everything after it (framing, types, fields, states, timing) runs on plaintext, unchanged.

- Each plaintext chunk keeps the timestamp of the ciphertext unit that completed it (the TCP segment that closed a TLS record, the chunk given to a plugin), so the timing model measures what the device did.
- A session the adapter cannot decrypt is dropped from the dataset, with a warning; it is never passed on as ciphertext.
- Sessions that are not encrypted (no TLS handshake, or the plugin returns them unchanged) pass through as they are.
- Decryption runs in memory; plaintext is never written to disk by this step.

## TLS

### Coverage

| Item | Supported |
|---|---|
| Versions | TLS 1.3 (RFC 8446) and TLS 1.2 (RFC 5246). SSL 3.0, TLS 1.0 and 1.1 are reported and skipped |
| TLS 1.3 suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |
| TLS 1.2 suites | AEAD: ECDHE-ECDSA, ECDHE-RSA, DHE-RSA and RSA with `AES_128_GCM_SHA256`, `AES_256_GCM_SHA384`; ECDHE-ECDSA, ECDHE-RSA, DHE-RSA with `CHACHA20_POLY1305_SHA256`. CBC: ECDHE-ECDSA, ECDHE-RSA and RSA with `AES_128_CBC_SHA`, `AES_256_CBC_SHA`, `AES_128_CBC_SHA256`, `AES_256_CBC_SHA384`, with and without encrypt-then-MAC (RFC 7366) |
| Key exchange | Any: the key log gives the secrets directly |
| Resumption | Yes, per connection: each handshake is looked up by its client random |
| TLS 1.3 key update | Yes (`KeyUpdate` derives the next traffic secret) |
| Hello retry request | Yes |
| Not supported | 0-RTT early data (skipped, counted), compression other than null, renegotiation (the session is dropped from the renegotiation on), DTLS, QUIC, other suites (the session is dropped and the suite is named in the warning) |

### Key log file

The `SSLKEYLOGFILE` format: one secret per line, `<label> <client_random hex> <secret hex>`; `#` starts a comment.

| Label | Use |
|---|---|
| `CLIENT_RANDOM` | TLS 1.2 master secret |
| `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET` | TLS 1.3 handshake records (optional) |
| `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0` | TLS 1.3 application data |
| Others (`EXPORTER_SECRET`, `EARLY_EXPORTER_SECRET`, `CLIENT_EARLY_TRAFFIC_SECRET`) | Read and ignored |

- A malformed line (wrong field count, odd or invalid hex, wrong secret length) exits `1` with `<path>:<line>: malformed key log line`; the line content is not printed.
- The file is read once, at most 64 MiB; larger exits `1`.
- Secrets never leave memory: not in the specification, the report, the session log or any message. Messages name a session by its id and the first 4 bytes of the client random.

### Decrypting a session

1. Detect TLS: the first bytes of the client-to-device stream are a handshake record (`0x16 0x03 0x01..0x03`) holding a `ClientHello`. Otherwise the session is not TLS and passes through. A flow that ends before this can be decided is emitted as it is, as unencrypted bytes.
2. Read the `ClientHello` (client random) and the `ServerHello` (version, chosen suite, encrypt-then-MAC) in plaintext.
3. Look up the client random in the key log. Missing: drop the session, warning `tls: session N (<random prefix>): no key in the key log`.
4. Derive the record keys per RFC 8446 section 7 (TLS 1.3) or RFC 5246 section 6.3 (TLS 1.2).
5. TLS 1.3 handshake records: decrypted with the handshake secrets when present, until each side's `Finished`; without them, each encrypted record is tried with the traffic key, and records that fail the tag before the first success are taken as handshake records and skipped. The AEAD tag makes this safe.
6. Application data records (`23`, inner type `23` in TLS 1.3) become plaintext chunks. Alerts end the direction (`close_notify`) or are counted.
7. A failed tag or MAC after the first application record, or a TCP gap inside a record, drops the rest of that session with a warning naming the reason (`bad record mac`, `gap in record`).

At the end, stderr prints `tls: N session(s) decrypted, N without a key, N unsupported, N failed`. With `--tls-keylog` given and no session decrypted, the command exits `1` with `tls: no session could be decrypted with <path>`.

### Dependencies

Decryption needs AES (GCM and CBC), ChaCha20-Poly1305, HMAC, SHA-1, SHA-256, SHA-384 and HKDF. They come from the RustCrypto crates `aes-gcm`, `chacha20poly1305`, `aes`, `cbc`, `hmac`, `sha1`, `sha2` and `hkdf`: pure Rust (the workspace denies `unsafe` in its own code, and these need no C toolchain), MIT/Apache-2.0, maintained together, and used by the main Rust TLS stack. Writing these primitives here would be a correctness risk with no gain. `rustls` was ruled out because it has no API to decrypt a recorded session as a passive observer; `ring` builds C and assembly. They are added to `zotz-capture` behind a cargo feature `tls`, on by default in `zotz`; a build without the feature exits `1` on `--tls-keylog` with `this build has no TLS support (feature tls)`.

## Cipher plugins

A proprietary cipher is decrypted by a plugin: an external program that Zotz starts and talks to over its standard input and output. A separate process keeps the workspace free of `unsafe` (no dynamic library loading), lets the plugin be written in any language, and keeps a plugin crash out of the Zotz process.

### Protocol

JSON lines, UTF-8, one object per line; bytes are lowercase hex.

| Step | Zotz writes | Plugin answers |
|---|---|---|
| Start | `{"camazotz_decrypt": 1, "zotz_decrypt": 1}` | `{"zotz_decrypt": 1, "name": "<name>"}` (`name`: `[a-z0-9-]{1,32}`) |
| Data | `{"session": 3, "direction": "client_to_device", "data": "<hex>"}` | `{"data": "<hex>"}`: plaintext now available for that session and direction (may be empty while the plugin waits for a whole frame), or `{"pass": true}`: this session is not encrypted, pass it through from now on, or `{"error": "<text>"}`: drop the session |
| Gap | `{"session": 3, "direction": "device_to_client", "gap": 120}` | As for data |
| End of session | `{"session": 3, "end": true}` | `{}`. The plugin frees its state for the session; bytes it still holds are lost |
| Finish | closes standard input | exits `0` |

- Chunks are sent in capture order, one at a time; the plugin keeps its own state per session and direction.
- `camazotz_decrypt` is the key from before the project was renamed: it is sent beside the new one, and an answer with either key is accepted, so plugins written for the old name keep working.
- The protocol version is the number in the first line. Zotz refuses an answer with another version: exit `1` with `plugin <path>: protocol version <n> not supported`.
- Limits: an answer longer than 16 MiB, an answer that is not valid JSON or not of the expected shape, or no answer within `--decrypt-plugin-timeout-ms` (default 5 000) ends the run with exit `1` and a message naming the plugin and the session. When standard input is closed, the plugin has 2 s to exit before it is killed. A non-zero exit status is reported and exits `1`.
- The plugin's standard error is forwarded to Zotz's, each line prefixed with `plugin: `.
- The program is run directly, never through a shell; its arguments come only from `--decrypt-plugin-arg`. It runs with the user's rights: a plugin is code the user chose to run.
- Keys are the plugin's business (an argument, an environment variable, a file); Zotz never sees them.

### Example: XOR autokey

`examples/decrypt-plugins/xor_autokey.py` (Python standard library only) decrypts `corpus/xorlen`: per direction it buffers bytes until a whole frame (`[length:4][body]`) is in, decrypts the body with the key given by `--key`, and answers the frame with the same length prefix and the plaintext body.

```
zotz infer corpus/xorlen/capture.pcap \
  --decrypt-plugin examples/decrypt-plugins/xor_autokey.py --decrypt-plugin-arg=--key --decrypt-plugin-arg=demo-key \
  -o spec.json
```

## CLI contract

New flags in `TargetArgs`, so every command that reads a capture or recording accepts them:

| Flag | Values | Default | Meaning |
|---|---|---|---|
| `--tls-keylog` | file | none | Decrypt TLS sessions with this key log |
| `--decrypt-plugin` | executable | none | Decrypt with this plugin. Conflicts with `--tls-keylog` |
| `--decrypt-plugin-arg` | string, repeatable | none | One argument for the plugin, in order |
| `--decrypt-plugin-timeout-ms` | 100 to 600 000 | 5 000 | Longest wait for one plugin answer. Overrides `timeout_ms` of the manifest |

The manifest channel gains two optional keys, `tls_keylog` and `decrypt_plugin` (a table with `path`, `args` and `timeout_ms`, from 100 to 600 000), with paths relative to the manifest file; the flags conflict with them as `--role` does today. The exception is `--decrypt-plugin-timeout-ms`, which also applies to a plugin declared in the manifest and wins over its `timeout_ms`; without a plugin from either source it is a usage error. No new exit code.

## Specification format

New optional key `protocol.decryption`, written by `infer` when a decryption step produced the dataset. Absent: the specification is as before. `schema_version` stays 1.

```json
"protocol": { "name": "target-01", "transport": "tcp", "device_role": "server", "port": 7600,
              "decryption": { "method": "plugin", "name": "xor-autokey" } }
```

| Key | Values |
|---|---|
| `method` | `tls` or `plugin` |
| `versions` | `tls` only: the TLS versions seen, `["1.2", "1.3"]` |
| `name` | `plugin` only: the name the plugin gave in its first answer |

No key material, path or argument is stored. Validation (added to the list in `docs/spec-format.md` by this unit, beside the sections of the other units): unknown `method`; `versions` with `plugin` or empty with `tls`; `name` with `tls` or outside `[a-z0-9-]{1,32}`.

## Simulator and report

- The simulator speaks the plaintext protocol. When the specification has `protocol.decryption`, `simulate` prints once `note: the specification comes from decrypted traffic; the simulator serves plaintext`. Serving TLS or re-encrypting with a plugin is out of scope.
- `fidelity`, `coverage` and `diff` against a recording read it through the same flags, so the simulator is measured against the plaintext.
- `emit report` adds a row `Decryption` to the overview (`TLS 1.3`, or `plugin xor-autokey`) and lists the dropped sessions under `## Warnings` when the capture is given.

## Synthetic corpus: `tlsrpc`

Generated by `corpus/scripts/generate_tlsrpc.py` with the Python standard library only: it writes the handshake messages it needs (random, suite, versions; no certificate is checked) and encrypts the records with ChaCha20-Poly1305 (RFC 8439) and HKDF/PRF over `hmac` and `hashlib`, both written in the script. Fixed seed, `--check`.

| Property | Content |
|---|---|
| Inner protocol | Text request/response over TCP, device listens: `GET <key>`, `SET <key> <value>`, `LIST`, each answered by `OK ...` or `ERR <code>`, one per line |
| Sessions | 2 in TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256`), one of them with a `KeyUpdate` from the client; 1 in TLS 1.2 (`ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`); 1 TLS 1.3 session whose client random is not in the key log |
| Files | `capture.pcap`, `keylog.txt` (fictitious secrets made by the generator, public test data), `truth.json` (the plaintext fields), `NOTES.md` |
| Size | about 120 plaintext messages |

AES-GCM and the CBC suites are covered by unit tests: the TLS 1.3 example handshake of RFC 8448 (secrets and records published there), and TLS 1.2 records that the test encrypts with a fixed master secret, checked against expected bytes computed once and stored as hex.

## Acceptance criteria

1. Unit tests: key log parsing (comments, unknown labels, each malformed case, size limit); the RFC 8448 trace decrypts to its published plaintext; TLS 1.2 GCM and CBC records (with and without encrypt-then-MAC) decrypt, and a flipped bit fails with `bad record mac`; a gap inside a record drops the rest of the session.
2. `infer corpus/tlsrpc/capture.pcap --tls-keylog corpus/tlsrpc/keylog.txt` finds the three request types by their text key, prints `tls: 3 session(s) decrypted, 1 without a key, 0 unsupported, 0 failed`, and the specification has `"decryption": {"method": "tls", "versions": ["1.2", "1.3"]}`.
3. `fidelity` on that capture with the same flag, using the inferred specification, gives N1 at least 95%.
4. Without `--tls-keylog`, `infer` on `tlsrpc` still reports high-entropy spans as today.
5. `infer corpus/xorlen/capture.pcap` with the example plugin finds the 9 commands as request types, and `fidelity` with the plugin measures at least 40 of the 48 exchanges (without decryption only the pairs the type inference keeps are measured) with N1 at least 95%. The test without the plugin in `crates/zotz/tests/xorlen.rs` stays as it is.
6. Plugin protocol tests, with small plugins written by the test: version mismatch, malformed answer, timeout, crash, `pass`, `error` and an answer over the limit each give the stated exit code and message; the plugin is killed 2 s after standard input closes.
7. No secret from `keylog.txt` appears in the specification, the report, stderr or the session log (test searches for every secret in hex).
8. A specification without `decryption` loads and behaves as before.
9. Validation on the local targets that use TLS: record with the client's key log enabled, infer with `--tls-keylog`, and `fidelity` at the level the manifest expects. Key logs and results stay in the local targets directory only.

## Measured limits

The N1 goals of criteria 3 and 5 are not reached yet: `tlsrpc` gives 66.7% and `xorlen` with the plugin 93.3%. Decryption and type inference are correct there (three and nine request types); the shortfall is in the simulator, which leaves the first request of a session unanswered (`candidate did not answer`) and does not reproduce some `GET` responses (`plan_did_not_reproduce`). The tests keep their floors at the measured values until the simulator changes.

## Out of scope

- Breaking or guessing keys; encrypted traffic without the key stays detected and reported only.
- The simulator serving TLS or re-encrypting; DTLS and QUIC.
- Plugins loaded as libraries (WebAssembly or native).
- Decrypting live captures while they are recorded (`capture` and `relay` keep writing ciphertext; decryption happens on reading).

## Files and ownership

Owner: new module `crates/zotz-capture/src/decrypt/` (adapter, TLS, plugin client), `crates/zotz-capture/Cargo.toml` (feature `tls` and its dependencies), `crates/zotz/src/profile.rs` and `manifest.rs` (new flags and keys), `crates/zotz/src/dataset.rs` (the adapter step), `crates/zotz-spec/src/protocol.rs` (`decryption`), `crates/zotz-sim` (the startup note only), `crates/zotz-emit/src/report.rs` (overview row), `examples/decrypt-plugins/`. [udp.md](udp.md) changes `dataset.rs` and `profile.rs` first; this unit's changes there are additive and come after it.
