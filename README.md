# Camazotz

**English** · [Português (Brasil)](README.pt-BR.md)

Protocol reverse engineering from traffic, and device simulators built from the result.

Camazotz takes the traffic between a device and its legitimate client and produces:

1. a **specification** of the protocol: message types, fields and what each field means, and the state machine of the conversation;
2. a **simulator** generated from that specification, which stands in for the device in front of the legitimate client;
3. a **fidelity measure**: how closely the generated simulator behaves like the original device.

The main goal is item 2: get as close as possible to a simulator written by hand by someone who knows the device.

> **Status:** design phase. The workspace compiles, but no command is implemented yet. See [docs/roadmap.md](docs/roadmap.md).

The name comes from Camazotz, the Maya bat god of Xibalba. A bat understands a space it cannot see from the echo that comes back; Camazotz does the same with protocols.

## How it works

```
capture ─► messages ─► message types ─► fields ─► field meaning ─► conversation state ─► specification
                                                                                            │
                                         simulate ◄── emit simulator ◄──────────────────────┤
                                            │                                               │
                                          diff ──► fidelity report                report, dissector
```

1. **Capture.** Read a `pcap`/`pcapng`, or record a live conversation with `relay`, a TCP proxy between the client and the device that knows the direction of every message.
2. **Infer.** Find message boundaries, group messages into types, split them into fields and classify each field (constant, length, counter, enumeration, string, checksum, timestamp, session id, echo). Every inference carries a confidence score.
3. **Simulate.** Serve the specification as a fake device, or as a fake client when the device is the one that dials out.
4. **Measure.** Send the same sequence to the real target and to the simulator and compare, level by level.

## Fidelity levels

| Level | The simulator can |
|---|---|
| **N0 Replay** | Repeat recorded responses for identical requests |
| **N1 Dynamic fields** | Recompute counters, lengths, CRCs, timestamps and echoed session ids |
| **N2 Conversation state** | Follow handshake, authentication, keepalive and reconnection in the right order |
| **N3 Stateful data** | Keep what was written and return it in later reads |
| **N4 Timing and spontaneous events** | Honour intervals and timeouts and send messages nobody asked for |
| **N5 Behaviour** | React like the original to new input, through hooks a human fills in |

The first milestone is N4 against a reference simulator. N5 always needs a human. Details in [docs/fidelity.md](docs/fidelity.md).

## Crates

| Crate | Role |
|---|---|
| `camazotz-capture` | pcap, stream reassembly, `relay` |
| `camazotz-infer` | framing, types, fields, detectors, states |
| `camazotz-spec` | specification model and serialization |
| `camazotz-sim` | generic simulator and `diff` |
| `camazotz-emit` | report, dissector, generated simulator crate |
| `camazotz-cli` | command line and terminal UI |

See [docs/architecture.md](docs/architecture.md).

## Scope and limits

- Encrypted traffic without the key is detected and reported, not analysed.
- The internal logic of a device (N5) and anything that never appeared in a capture are not inferred.
- Active modes (probing, mutation) exist only to validate, and run only with an explicit flag against a declared target.

## Responsible use

Capture only traffic you are authorised to capture. On production devices, capture passively; `relay` and active modes belong on bench or staging equipment. A simulator must never present the identity (serial, MAC) of a real device in production. See [SECURITY.md](SECURITY.md).

## Development

Rust 1.88 or newer. The commands CI runs are listed in [CONTRIBUTING.md](CONTRIBUTING.md).

Test targets (reference simulators, captures, results) live outside the repository; see [docs/targets.md](docs/targets.md).

## Documentation

- [docs/roadmap.md](docs/roadmap.md): features by version (v0.1.0, v0.2.0, v0.3.0).
- [docs/fidelity.md](docs/fidelity.md): fidelity levels and how they are measured.
- [docs/architecture.md](docs/architecture.md): pipeline and crates.
- [docs/targets.md](docs/targets.md): test targets, target manifest and validation routine.
- [docs/decisions.md](docs/decisions.md): decisions taken and open questions.
- [docs/literature.md](docs/literature.md): research and related tools.
