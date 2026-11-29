# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may break the API).

## [Unreleased]

### Changed

- Roadmap phases renamed to versions: MVP is v0.1.0, v1 is v0.2.0, v2 is v0.3.0.

### Added

- `camazotz-sim` replay simulator (N0–N1) on `tokio`: serves the specification as the device (listening server or dialing client, TCP or UDP), matches each received message to a type and a recorded request, answers with the recorded response and recomputes the v0.1.0 dynamic fields (size and counter). Each response is tagged with the level that produced it and the fallback reason; the session log (JSON lines) records every message received and sent. A response plan is accepted only if it reproduces its own recordings, otherwise that type falls back to replay with `plan_did_not_reproduce`. No CLI subcommand yet.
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
