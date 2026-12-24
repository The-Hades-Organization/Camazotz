# Roadmap

Features by version. v0.1.0 delivers fidelity N0–N1, v0.2.0 delivers N2–N4, v0.2.1 fixes the choice of the recorded response, v0.3.0 widens coverage offline (from captures and recordings), v0.3.1 closes limits of v0.3.0 and frames two more kinds of stream, v0.3.2 fixes pairing, chunked bodies, password proofs and gaps of `compare`, v0.3.3 fixes the typing of text protocols, pairing across connections and the choice among recorded replies, v0.4.0 turns the simulator into a crate and a ready executable with every option of `simulate`, v0.5.0 adds the simulator manager and makes large fleets lighter, v0.6.0 adds the active modes and other buses. See [fidelity.md](fidelity.md) for the levels.

## v0.1.0: validated replay (N0–N1)

| Area | Feature |
|---|---|
| Capture | Read `pcap` and `pcapng` (memory-mapped, read on demand) |
| Capture | Reassemble TCP streams and group UDP sessions |
| Capture | Filter by IP, port and transport protocol |
| Capture | **`relay`**: TCP proxy between the legitimate client and the device, recording every message with its direction |
| Capture | Device role: **server** (the client connects to it) or **client** (it dials out) |
| Messages | Detect framing (delimiter, length prefix, fixed size) and tell text from binary |
| Messages | Detect encrypted or compressed spans by entropy and report them |
| Types | Group messages into types and find the opcode |
| Types | Pair requests and responses |
| Types | Keep directions apart (device → client, client → device) when grouping, also in captures recorded without `relay` |
| Fields | Align messages of one type and split them into fields, detecting endianness and width |
| Fields | Detectors: constant, length, counter, enumeration, string |
| Output | Specification file, the source of every other output |
| Output | Readable report with confidence scores and real examples |
| Simulator | **`simulate`**: generic server or client that reads the specification and answers by replay, recomputing lengths and counters |
| Simulator | **Session log**: every message received and sent, with the state and the level that answered, and the reason for each fallback |
| Validation | **`diff`**: same sequence to the real target and to the simulator, percentage of equivalent responses, compared field by field (dynamic fields checked by their rule) |
| Validation | **Acceptance test**: the legitimate client connects to the simulator and completes its session |
| Validation | **Coverage**: apply a specification to a fresh capture and measure how many messages it explains |
| Validation | **Target manifest**: one file per test target with role, ports, action script and expected level ([targets.md](targets.md)) |

## v0.1.1: text and hybrid protocols

Brought forward from v0.2.0 so that protocols made of text and a decimal length can be inferred and replayed.

| Area | Feature |
|---|---|
| Messages | Framing by start/end delimiter pair and by a fixed-width ASCII decimal length (after a fixed offset or a separator) |
| Types | Textual type key: a header token (such as a resource path) separates the types when there is no binary opcode |
| Fields | Detectors for echo (response field copied from the paired request), textual timestamp and volatile fields (session-dependent values) |
| Simulator | Request matching ignores dynamic fields; echo and timestamp are written into the response |
| Corpus | Synthetic `textrpc` capture (text/hybrid, the device dials the server) |

Known limits: the field stage splits variable-length text imprecisely, so echo of a whole transaction id and the date/time fields are not always recognised on `textrpc`, and `diff` needs listen mode (`--listen-a`/`--listen-b`, see [architecture.md](architecture.md#diff-listen-mode)) for a device that dials the server.

## v0.2.0: stateful simulator (N2–N4), delivered 2026-11-29

| Area | Feature |
|---|---|
| Fields | Detectors: checksum/CRC, timestamp, session id, echo (response field copied from the request) |
| States | Infer the conversation state machine (k-tails or RPNI) |
| States | Timing model: keepalive intervals, timeouts and reconnection delay, measured from captures |
| Data | Tell reads from writes and link each write to the read that reflects it |
| Data | Simulator storage in editable files (initial state and what was written) |
| Events | Spontaneous messages: what the device sends unprompted, at the observed rate |
| Events | Event scripts: inject sequences (fault, alarm, state change) from a file |
| Capture | Labels: `zotz mark` tags the traffic of a `relay` recording with the action that produced it; `infer --label` filters (see [labels.md](labels.md)) |
| Capture | Mask sensitive fields (credentials, serials) in captures, specifications and reports |
| Capture | Export a sanitised capture: `pcap` with sensitive fields masked, ready to share |
| Capture | Live capture from a network interface (without eBPF): `zotz capture`, behind the `live` feature (libpcap) |
| Simulator | **Own identity**: configurable fictitious serial and MAC; refuses to start with an identifier seen in a capture unless an explicit flag allows it |
| Simulator | **Many instances**: one process serving N devices, each with its own identity and state |
| Output | **`emit simulator`**: a Rust crate of the simulator with traits for behaviour (N5); see [hooks.md](hooks.md) |
| Output | State machine diagram (Graphviz/Mermaid) |
| Output | Lua dissector for Wireshark: `zotz emit dissector` (see [dissector.md](dissector.md)) |
| Review | Hex view coloured by inferred field; terminal UI to rename, merge, split and fix fields, saved in the specification and honoured on re-analysis |
| Validation | Fidelity per level (N0–N4) on every version, with a comparison report |
| Validation | `diff` between two real targets (for example a reference simulator and the physical device it imitates), to measure the reference itself |

Left out of v0.2.0: N5 is not inferred and not measured by `fidelity` (hooks are written by a human, see [hooks.md](hooks.md)); the crate from `emit simulator` does not carry `--identity-file` or the target profile options; timestamp offsets are linked only in JSON bodies.

## v0.2.1: response chosen by the request field, delivered 2026-11-29

Fix release. The simulator answered by conversation order when requests of one type asked for different resources; it now answers with the resource the request names.

| Area | Change |
|---|---|
| Inference | Selector fields per request type (header token, binary field, JSON path) in the optional `selectors` section; request/response pairing by a unique echoed id |
| Simulator | Candidates restricted to exchanges with the same selector values, nearest exchange for unseen parameters, rotation among equivalent recordings |
| Fidelity | `request_keyed`: recorded requests replayed in a shuffled order (`--shuffle=SEED`); new corpus protocol `textrpc-keyed`, with an end-to-end floor of 95% |

## v0.3.0: coverage and hard targets, offline, delivered 2026-11-30

Everything works on captures and relay recordings that already exist. Implementation specifications: [v0.3.0/](v0.3.0/README.md).

| Area | Feature |
|---|---|
| Capture | **UDP**: `relay` over UDP, sessions split by idle time, `diff`/`fidelity` listen mode over UDP, retransmitted requests answered once by the simulator ([udp.md](v0.3.0/udp.md)) |
| Fields | Nested structures: record lists and TLV blocks (short and long lengths, base-128 identifiers), every nested length rebuilt by the simulator ([nested.md](v0.3.0/nested.md)) |
| Fields | Alignment-free segmentation (NEMESYS) and consensus between segmenters ([segment.md](v0.3.0/segment.md)) |
| Encryption | Decryption with a known key: TLS via `SSLKEYLOGFILE`, proprietary ciphers via plugin ([decrypt.md](v0.3.0/decrypt.md)) |
| Output | Kaitai `.ksy`, Rust parser (`nom`), fuzzing grammar ([emit.md](v0.3.0/emit.md)) |
| Review | Compare two versions of a protocol, from two captures or two specifications ([compare.md](v0.3.0/compare.md)) |
| Simulator | Fixes to the choice of the recorded response |

Left out of v0.3.0 and moved to v0.4.0: active learning (L*), mutated resend, non-IP buses and eBPF capture. Known limits are listed in the [changelog](../CHANGELOG.md).

## v0.3.1: closing v0.3.0 limits, delivered 2026-11-30

Fix release, still offline. It closes limits listed for v0.3.0 and frames two kinds of stream that came out with no request/response pair.

| Area | Change |
|---|---|
| Framing | Status byte streams and header blocks with interleaved binary frames, with the new corpora `statusbyte` and `headermix` |
| Fields | Field width taken from an earlier size field (`width_from`), so the `mqtt` publish acknowledgement echoes its id |
| Fields | TLV: choice of the encoding, echo of a correlation id among sibling integers, sensitive marks on leaves |
| Simulator | Responses that share the outer tag, request flag bits, TLV write and bulk read requests with a new id |
| Capture | Decryption plugin timeout in the manifest, short flows at the end of a TLS capture, first datagram in `diff` over UDP |

## v0.3.2: pairing, chunked bodies and password proofs, delivered 2026-12-01

Fix release, still offline.

| Area | Change |
|---|---|
| Fields | TLV pairing and echo of a random correlation id that no longer depend on the capture, with the new corpus `tlvrandid` |
| Framing | Header blocks with chunked bodies, with the new corpus `httpchunked` |
| Simulator | Recorded refusal for a wrong password proof (`simulate --password-file`), with the new corpus `httpauth` |
| Review | `compare` reports changes of width source, sensitive path and framing |

## v0.3.3: text protocol types, connections and recorded replies, delivered 2026-12-01

Fix release, still offline.

| Area | Change |
|---|---|
| Types | Text header-block protocols typed by the start line, and by the first element of the XML body when requests share a path, with the new corpora `soapweb` and `streamctl` |
| Simulator | Responses paired within their own connection, with the new corpus `interleaved` |
| Simulator | Fuller reply preferred when recorded replies of one request type tie, with the new corpus `playvariant` |
| Simulator | Password proofs: refusal taken only from a wrong password of the same credential, values glued to `:` or `=` read without the sign |
| Review | `compare` reports added and removed sensitive marks, changes of mark kind and of delimiter |

## v0.4.0: generated simulator, delivered 2026-12-02

Still offline.

| Area | Change |
|---|---|
| Simulator | `emit simulator` writes a crate whose executable takes every option of `zotz simulate`, through the `cli` module of `zotz-sim` |
| Simulator | One executable serves every channel of a manifest, with `--listen <channel>=<addr>` and `--channel` |
| Simulator | `emit simulator --build [--release]` compiles the crate; `--zotz-git` and `--zotz-rev` as the alternative to `--zotz-path`. See [emit-simulator.md](emit-simulator.md) |
| Hooks | `Call::request_type()`, and one `<type>_respond` call per request when a reply answers several |
| Types | Status line responses split by header names, so a value only some replies carry gets a field (`playvariant` back to 100% N1) |
| Review | `compare` identifies a type by the body element of `body_keys` |

Backlog: `infer` writes the body element of every request whose body has one, including a path with a single operation, so `compare` can report the replacement of that operation as `type_removed`.

## v0.5.0: simulator manager and large fleets, delivered 2026-12-24

Still offline. The project is renamed from Camazotz to Zotz.

| Area | Change |
|---|---|
| Manager | `zotz sims`: catalogue, builds, fleets in the background and saved configurations for a folder of generated simulators ([sims-manager.md](sims-manager.md)) |
| Manager | The same operations over MCP ([sims-mcp.md](sims-mcp.md)) and in a desktop interface (`gui/`) |
| Simulator | `--instances` up to 4 294 967 295 devices, over several IP addresses; shared plans and cached request keys, so an instance costs less CPU and memory ([simulator-performance.md](simulator-performance.md)) |
| Simulator | `--loose-match`, `--log-detail` and `--stats` for load tests |
| Hooks | `answer_unknown`, delayed replies, device streams and connection upgrades ([hooks.md](hooks.md)) |
| Output | `emit simulator` requires the source of the Zotz crates, which are not on crates.io |

## v0.6.0: active modes and other buses

| Area | Feature |
|---|---|
| Coverage | **Active learning** (L*): probe the target to find states and responses absent from captures. Only with a declared target and an explicit flag |
| Coverage | Mutated resend to confirm what each field does, behind the same flag |
| Capture | Non-IP buses: serial, CAN, USB |
| Capture | Live capture with eBPF, filtered by process |

## Out of scope

- Encrypted traffic without the key: detected and reported only.
- Text protocols that already have a parser (HTTP, SMTP).
- Attacks: active modes exist to validate, behind an explicit flag and a declared target.
