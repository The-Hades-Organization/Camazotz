# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may break the API).

## [Unreleased]

### Changed

- Roadmap phases renamed to versions: MVP is v0.1.0, v1 is v0.2.0, v2 is v0.3.0.

### Added

- `camazotz-emit` report (`render_report`): deterministic Markdown from the specification with a protocol overview, one section per message type (opcode, direction, request/response pair, field table with offset, width, endianness, class and confidence, real hex examples taken from the evidence), warnings (high entropy, low-confidence fields, unexplained fields and messages) and the expected fidelity level. Snapshot-tested on synthetic specifications.
- `camazotz-spec` fields carry an optional `rule` (size span, scale and delta; counter step, wrap and cross-type sequence) so the simulator can recompute `size` and `counter` fields; no existing key or class changes.
- `camazotz-infer` semantic detectors (constant, size, counter, enumeration, string) with confidence and evidence per field, a documented conflict order, and `infer_spec`/`build_spec`, which assemble the full specification from framing, types, fields and detectors.
- `camazotz-infer` field stage (`infer_fields`): for each message type, aligns the messages (Needleman-Wunsch against the longest message, match +2, mismatch -1, gap -2; same-size types skip the alignment), splits them into fields by per-position variability and alignment boundaries, and infers width (1, 2, 4, 8 bytes) and endianness of each field. Variable-length regions are flagged and, when they run to the end of the message, tied to the framing length field. Every field carries offset, width, endianness, confidence and evidence and maps to `camazotz-spec` fields with the `unknown` class (semantic classes belong to the detectors).
- `camazotz-sim` validation: `run_diff` sends the same requests to two targets (real device, simulator or two real ones) and compares the responses field by field (constants, enumerations and unknown fields by equality with a warning; sizes and counters by their rule), reporting the percentage of equivalent responses and the divergences per field; `measure_coverage` applies a specification to a new capture and lists the messages it does not explain; `run_acceptance` checks that a client script completes its session against a target. Reports serialize to JSON. Only devices that accept connections (server role) over TCP or UDP are supported.
- `camazotz-infer` type stage (`infer_types`): clusters the separated messages into types per direction (opcode field with offset, width, endianness and optional mask, or byte similarity when there is none), pairs requests with responses by an echoed field or by order, records the direction and role of each type and maps the result to the `camazotz-spec` message types. Every decision carries a confidence score and message indices as evidence. `camazotz-spec` gains an optional `mask` on `Opcode` (additive), documented in `docs/spec-format.md`.
- `camazotz-infer` message stage: groups captured messages into directional flows, detects framing (length prefix with width, endianness and varint, delimiter, fixed size, UDP datagram), splits messages, classifies each flow as text or binary and flags high-entropy spans as likely encrypted or compressed. Every decision carries a confidence score and evidence; flows with no framing evidence are reported as such.
- Target manifest parser in `camazotz-cli` (`manifest` module): reads `manifest.toml` and validates id, channels (role, transport, port, expected level) and script, with clear errors. Format in `docs/targets.md`.
- `relay` in `camazotz-capture`: TCP proxy between the legitimate client and the device for both device roles, recording every block of bytes with session, UTC timestamp and direction in a documented binary format and forwarding it unaltered.
- `camazotz-capture` reads `pcap` and `pcapng` (memory-mapped, lazy iterators), filters by IP, port and transport protocol, reassembles TCP streams (order, retransmission, flagged holes) and groups UDP sessions, labelling each message with timestamp, session and direction.
- Specification model in `camazotz-spec`: message types, fields with semantic class, confidence and evidence, per-response fidelity record, JSON with a schema version. Format in `docs/spec-format.md`.
- Public corpus under `corpus/`: synthetic DNS, MQTT and Modbus/TCP captures with per-message ground truth and a generator that runs offline.
- Workspace with six crates (`camazotz-capture`, `camazotz-infer`, `camazotz-spec`, `camazotz-sim`, `camazotz-emit`, `camazotz-cli`), no features implemented yet. `camazotz` prints the planned commands.
- Design documentation: fidelity levels, roadmap by phase, architecture, test-target rules and manifest, decisions and open questions, literature.
- Contribution rules, security policy with responsible use, agent instructions, CI (fmt, clippy, tests, MSRV, audit).
