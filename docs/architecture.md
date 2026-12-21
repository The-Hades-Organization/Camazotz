# Architecture

## Pipeline

```
capture ─► messages ─► message types ─► fields ─► field meaning ─► conversation state ─► specification ─► outputs
```

| Stage | Input | Output | Crate |
|---|---|---|---|
| Capture | `pcap`/`pcapng`, live `relay` | Directed byte streams per session, with timestamps and labels | `camazotz-capture` |
| Messages | Streams | Messages (framing detected), text/binary, entropy flags | `camazotz-infer` |
| Types | Messages | Message types, opcode, request/response pairs | `camazotz-infer` |
| Fields | Messages of one type | Field boundaries, width, endianness | `camazotz-infer` |
| Meaning | Fields | Semantic class per field with a confidence score | `camazotz-infer` |
| State | Typed sessions | State machine, timing model, read/write links | `camazotz-infer` |
| Specification | All of the above | One file, the source of every output | `camazotz-spec` |
| Simulation | Specification | Fake device or client; session log; `diff` | `camazotz-sim` |
| Outputs | Specification | Report, diagram, dissector, generated simulator crate | `camazotz-emit` |

`camazotz-cli` wires the stages into commands (`infer`, `relay`, `simulate`, `diff`, `emit`, `sims`) and hosts the terminal UI. `camazotz-sims` manages folders of generated simulators (catalogue, builds, runs, saved configurations, MCP server); see [sims-manager.md](sims-manager.md). Its desktop interface lives in `gui/`, a workspace of its own (Rust 1.100).

## Principles

1. **The specification is the single source.** Every output (report, dissector, simulator) is generated from it. A human correction is saved in the specification and survives re-analysis.
2. **Every inference has a confidence score and evidence.** A field classified as a counter points at the messages that show it counting.
3. **Detectors are independent.** Each detector (length, counter, CRC, ...) is its own unit, testable alone against the public corpus. New detectors do not change existing ones.
4. **The simulator says where each response came from.** Level and fallback reason are logged per message ([fidelity.md](fidelity.md)).
5. **Large captures do not load into memory.** Captures are memory-mapped and read with lazy iterators.
6. **Generic by design.** Nothing in the code, the documentation or the examples names a company, a product or a proprietary protocol of a test target.

## Simulator framing and redial

The simulator cuts the byte stream into requests per message type. A type framed by a size field uses it; a type whose messages all open and close with the same control bytes and have a text body (for example `0x01` ... `0x04`) is framed by those markers, because a decimal size moves with the header width and a fixed length truncates a request larger than the recorded ones. Short binary messages are never framed by markers. A new start marker before the end marker shows the end was lost: the truncated message is closed there. Bytes that open no known request are skipped up to the next start marker, so one bad frame does not swallow the ones after it. A request may arrive in any number of reads.

In the client role (`--connect`) the simulator dials again whenever the connection ends (closed by the peer, I/O error, end of session), after the `reconnect_delay` of the timing model or, without one, after 1 s, 2 s, 4 s ... up to 30 s, until it is stopped. Each redial is logged as `reconnect`. `--no-reconnect` makes it serve one connection and exit.

## Diff listen mode

`diff` normally dials its two targets (devices that accept connections). A device that dials the server (client role, TCP) is compared in listen mode: `--listen-a` and `--listen-b` open two ports, one device dials each, and `diff` plays the server.

- It is an active mode: it sends requests to a device. It refuses to start, and opens no port, without `--allow-active`. The device under test is the one that connects to the port the caller declared; the report on stderr names both peers.
- Both devices get the same recorded requests in order. Counter fields of the request types (the transaction id) are renewed: the sequence continues after the highest recorded value, at the rule's step, wrapping at the field width. A field whose recorded values do not strictly grow is not a counter in practice and is left as recorded.
- Responses are compared as in the normal mode (echo against the request sent, timestamp by format and tolerance, volatile ignored with a warning). Since both sides are devices under test, an echo that does not repeat the request is also reported for the reference (`reference does not repeat the request field`).
- `--accept-timeout-ms` bounds the wait for each device; `--response-timeout-ms` bounds each response.

## Identity and instances

`simulate` never serves the recorded serial or MAC. The identity comes from `--serial`/`--mac`, from `--identity-file` (one object, or a list with one entry per instance), or, for what is not given, from `--identity-seed` (default 0): the same seed gives the same fictitious identity, with a locally administered MAC and a serial in the shape of the recorded one (digit for digit, letter for letter, punctuation kept).

- **What is replaced.** The fields marked `sensitive` with class `serial` or `mac`, and every literal occurrence of the same values elsewhere in the message (a JSON body, for example; a MAC is also found in the usual text notations). The swap runs on the recorded message before the assembly order (JSON body, echo and widths, size, counter and session id, checksum), so sizes and checksums follow the new values. A value of another width is accepted only in a delimited field with no other occurrence of the recorded value; elsewhere the simulator refuses to start.
- **Refusal.** A configured serial or MAC that is an identifier seen in the capture stops the simulator at start, unless `--allow-captured-identity` is given. With that flag and no identity, the recorded one is served as is. A request that carries the device identity (an addressed request) is matched as recorded: a client has to use the recorded identifier in it.
- **Instances.** `--instances N`, or a list in the identity file, makes one process serve N devices. Each has its own copy of the plan (own identity and session numbering) and every log line carries `instance`. Server role: one port per instance, from the listen port up (`--listen 127.0.0.1:5020 --instances 3` opens 5020, 5021 and 5022); when the ports run out, the fleet continues on the next IP address from the same port (`--listen 127.0.0.1:65000 --instances 1000` opens 127.0.0.1:65000–65535 and 127.0.0.2:65000–65463), so the count (`u32`) is not limited to one address. A fleet that needs more than one address must listen on a specific one, not `0.0.0.0`. The plan is `camazotz_sim::addresses`. Client role: one connection per instance to the same server. `Fleet::with_setup` is the per-instance extension point (for storage). One port with the identity chosen per connection is not implemented.

## Planned dependencies

Added when the feature that needs them is built, never ahead of time.

| Area | Crates |
|---|---|
| Capture and parsing | `pcap-parser`, `etherparse` |
| Large files | `memmap2` |
| Parallelism | `rayon` |
| Graphs and states | `petgraph` |
| CLI and UI | `clap`, `ratatui` |
| Serialization | `serde` |
| v0.3.0 | `nom` |
| v0.4.0 | `aya` (eBPF) |

`relay`, `simulate` and `diff` run on `tokio`; the specification is JSON. See [decisions.md](decisions.md).
