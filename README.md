<p align="center">
  <img src="assets/banner.svg" alt="Zotz: hear the echo, rebuild the device. Protocol spec, device simulator and fidelity score, inferred from pcap traffic. In Rust." width="100%">
</p>

# Zotz

**English** · [Português (Brasil)](README.pt-BR.md)

Zotz turns captured traffic into a device simulator. Give it a pcap of a device talking to its client. It infers the message types, the fields and the states of the conversation, then serves a simulator that answers in the device's place and measures how closely it matches the recording. It also writes a Wireshark dissector, a Kaitai Struct description and a Rust parser.

[Website](https://zotz-hades.vercel.app)

> **Status:** pre-1.0, current version 0.5.1. Fidelity depends on the protocol: see the [measured results](#measured-results) before relying on a simulator. Known limits are in [CHANGELOG.md](CHANGELOG.md) and the next steps in [docs/roadmap.md](docs/roadmap.md).

The project was called Camazotz until version 0.5.0. *Zotz* is the word for bat in several Mayan languages, and Camazotz is the bat god of Xibalba. A bat understands a space it cannot see from the echo that comes back; Zotz does the same with protocols.

## Install

On Linux, x86_64 or aarch64, download the binary of the [latest release](https://github.com/The-Hades-Organization/Zotz/releases/latest). It is static, so it needs neither Rust nor a particular glibc:

```sh
curl -fL --remote-name-all "https://github.com/The-Hades-Organization/Zotz/releases/latest/download/{zotz-x86_64-unknown-linux-musl,SHA256SUMS}" &&
sha256sum --check --ignore-missing SHA256SUMS &&
install -Dm755 zotz-x86_64-unknown-linux-musl ~/.local/bin/zotz
```

On aarch64, replace `x86_64` with `aarch64`. `~/.local/bin` has to be in your `PATH`. You can also build it from the repository with Rust 1.88 or newer. CI only tests Linux:

```sh
git clone https://github.com/The-Hades-Organization/Zotz zotz
cd zotz
cargo install --locked --path crates/zotz
```

The binary has every command, with these limits:

| To do this | You also need |
|---|---|
| Infer, simulate, measure, compare, review, write the dissector, the Kaitai description, the parser source and the reports | Nothing |
| `emit simulator` | The source of the Zotz crates, which the generated crate depends on: a clone (`--zotz-path DIR`), or the repository at a tag (`--zotz-git https://github.com/The-Hades-Organization/Zotz --zotz-rev v0.5.1`) |
| Compile the generated simulator (`emit simulator --build`, `sims build`) | Rust 1.88 or newer and a C linker. The executable that comes out needs neither, nor the source |
| `capture`, from a network interface | A build from the repository with `--features live` and libpcap. `relay` works in the binary |
| The desktop interface | A build from [`gui/`](docs/sims-manager.md#the-desktop-interface), with Rust 1.100 or newer and the system libraries listed there |

## Quick start

The examples use the captures of the repository. Clone it to follow them, also when you installed the binary:

```sh
git clone --depth 1 --branch v0.5.1 https://github.com/The-Hades-Organization/Zotz zotz
cd zotz
```

Infer the protocol of a Modbus/TCP capture of the test corpus, and measure the simulator against it:

```sh
zotz infer corpus/modbus/capture.pcap -o spec.json
zotz fidelity --spec spec.json corpus/modbus/capture.pcap
```

```
| Level | Check | Passed | Share |
|---|---|---|---|
| N0 | response identical to the recorded one | 145/147 | 98.6% |
| N1 | response equivalent field by field (dynamic fields checked by their rule) | 145/147 | 98.6% |
| N2 | request accepted by the state machine | 150/150 | 100.0% |
| N3 | read returns what was written | 12/12 | 100.0% |
| N4 | spontaneous messages at the recorded rhythm | 0/5 | 0.0% |
```

Serve the simulator:

```sh
zotz simulate --spec spec.json --recording corpus/modbus/capture.pcap --listen 127.0.0.1:5020
```

From another terminal, read seven input registers with transaction id `0x0063`:

```sh
python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 5020))
s.sendall(bytes.fromhex("0063 0000 0006 03 04 0085 0007"))
print(s.recv(256).hex(" "))'
```

```
00 63 00 00 00 11 03 04 0e 47 1c 5e 58 66 07 96 79 ee 1a be d6 e3 c9
```

The registers are the recorded ones, and the transaction id is the one just sent.

The other outputs come from the same specification:

```sh
zotz emit dissector --spec spec.json --capture corpus/modbus/capture.pcap -o modbus.lua
zotz emit simulator --spec spec.json --recording corpus/modbus/capture.pcap -o device-sim --zotz-path "$PWD" --build
```

The second command compiles the simulator, so it needs Rust. It leaves a standalone executable in `device-sim/bin/device-simulator`.

## What you get

| Output | Command |
|---|---|
| Specification in JSON: message types, fields, states, each inference with its confidence | `infer` |
| Running simulator, of one device or thousands | `simulate` |
| Simulator as a Rust crate and an executable, with hooks for your own behaviour | [`emit simulator`](docs/emit-simulator.md) |
| Fidelity report per level | [`fidelity`](docs/fidelity.md) |
| Wireshark dissector in Lua | [`emit dissector`](docs/dissector.md) |
| Kaitai Struct description, Rust `nom` parser, fuzzing grammar | [`emit kaitai`, `emit nom`, `emit fuzz`](docs/emit.md) |
| Report in Markdown and state diagram | `emit report`, `emit diagram` |
| Differences between two versions of a protocol | `compare` |

[docs/cli.md](docs/cli.md) has an example of every command.

## How it works

```
capture ─► messages ─► message types ─► fields ─► field meaning ─► conversation state ─► specification
                                                                                            │
                                         simulate ◄── emit simulator ◄──────────────────────┤
                                            │                                               │
                                          diff ──► fidelity report                report, dissector
```

1. **Capture.** Read a `pcap`/`pcapng`, or record a live conversation with `relay`, a TCP or UDP proxy between the client and the device that knows the direction of every message.
2. **Infer.** Find message boundaries, group messages into types, split them into fields and classify each field (constant, length, counter, enumeration, string, checksum, timestamp, session id, echo). Every inference carries a confidence score.
3. **Simulate.** Serve the specification as a fake device, or as a fake client when the device is the one that dials out. `emit simulator` is the main output: it writes a Rust crate and, with `--build`, a ready executable with the same options as `simulate` ([docs/emit-simulator.md](docs/emit-simulator.md)).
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

## Measured results

Share of the exchanges that pass at each level, on part of the [test corpus](corpus/README.md):

| Corpus | Protocol | N1 | N2 | N3 | N4 |
|---|---|---|---|---|---|
| `dns` | DNS over UDP | 100.0% | 100.0% | - | - |
| `modbus` | Modbus/TCP | 98.6% | 100.0% | 100.0% | 0.0% |
| `mqtt` | MQTT 3.1.1 | 98.1% | 90.5% | - | 0.0% |
| `textrpc-real` | Text with irregular headers, one session | 100.0% | 22.2% | - | - |
| `twover` (v1) | Binary with a length prefix | 66.8% | 100.0% | 100.0% | - |
| `tlsrpc` | Text lines in TLS, with the key log | 66.7% | 100.0% | - | - |
| `statusbyte` | Binary framed by status bytes | 47.2% | 100.0% | - | 0.0% |
| `bannerbin` | Binary, no length prefix, device speaks first | 22.6% | 0.0% | 38.3% | 58.3% |
| `mixseg` | Binary, request and response not paired by the inference | - | 0.7% | - | 95.3% |

`-` means that the level does not apply or could not be measured. Of the 31 corpus folders, 21 measure 100% in N1. The [full table](docs/fidelity.md#measured-on-the-corpus) has all of them, with the counts and the commands.

These figures come from `zotz infer` followed by `zotz fidelity` on the same capture, with version 0.5.0. They say how well the simulator reproduces what was recorded, not how it answers requests that were never captured. Most of the corpus is synthetic, made for this project.

## When to use it

It fits when you have to test or integrate software against a device you do not have at hand, need many copies of a device for a load test, or want a first dissector or parser of an undocumented protocol.

It does not fit when the traffic is encrypted and you do not have the key, when the protocol already has a good simulator, or when the simulator must reproduce logic that never appears in the capture. That part you write in [hooks](docs/hooks.md).

## Related tools

| Tool | What it does | Difference |
|---|---|---|
| [Netzob](https://github.com/netzob/netzob) | Infers message formats and state machines, generates traffic as client or server, and fuzzes | A Python library, driven by scripts. It also does active inference, which Zotz does not. Last commit in January 2023 |
| [Pulsar](https://github.com/hgascon/pulsar) | Learns a model of a protocol from pcap, simulates it and fuzzes | Its focus is stateful fuzzing. Last commit in June 2022 |
| [tcpreplay](https://github.com/appneta/tcpreplay) | Sends the packets of a pcap back to the network | Replays packets; it does not infer the protocol to answer a new request |

Zotz measures its own simulator against the recording, level by level, and builds it as an executable. [docs/literature.md](docs/literature.md) has the research behind it and more tools.

## Simulator fleets and MCP

`zotz sims` manages a folder of generated simulators: it builds versions, runs fleets in the background and saves configurations ([docs/sims-manager.md](docs/sims-manager.md)). There is a desktop interface in `gui/`, and `zotz sims mcp` offers the same operations to an assistant over MCP ([docs/sims-mcp.md](docs/sims-mcp.md)). The MCP server manages simulators; it does not infer protocols.

## Crates

| Crate | Role |
|---|---|
| `zotz-capture` | pcap, stream reassembly, `relay` |
| `zotz-infer` | framing, types, fields, detectors, states |
| `zotz-spec` | specification model and serialization |
| `zotz-sim` | generic simulator and `diff` |
| `zotz-emit` | report, dissector, generated simulator crate |
| `zotz-review` | specification over a capture, and its manual review |
| `zotz-sims` | manager of generated simulators, MCP server |
| `zotz` | command line and terminal UI |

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

- [docs/cli.md](docs/cli.md): every command, with examples and exit codes.
- [docs/roadmap.md](docs/roadmap.md): features by version.
- [docs/fidelity.md](docs/fidelity.md): fidelity levels and how they are measured.
- [docs/architecture.md](docs/architecture.md): pipeline and crates.
- [docs/sims-manager.md](docs/sims-manager.md) and [docs/sims-mcp.md](docs/sims-mcp.md): the simulator manager, from the CLI, over MCP and as a desktop interface (`gui/`).
- [docs/sanitizing.md](docs/sanitizing.md): masking sensitive values in captures and specifications.
- [docs/targets.md](docs/targets.md): test targets, target manifest and validation routine.
- [docs/decisions.md](docs/decisions.md): decisions taken and open questions.
- [docs/literature.md](docs/literature.md): research and related tools.

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

Zotz observes, relays, replays and imitates network traffic. Use it only on equipment, networks and traffic that you own or are expressly authorised to work with. Capturing or intercepting communications, accessing devices or running active modes without that authorisation can be illegal where you are, and can breach contracts, licences or terms of service.

Do not use Zotz or the simulators it generates to:

- access, control or disrupt systems you are not authorised to use;
- bypass authentication, encryption, licensing or other protections;
- present a simulator to a production system as a real device, or under the identity (serial, MAC, credentials) of one;
- publish captures, specifications or reports that contain credentials, identities or data from third parties without their consent.

You are solely responsible for how you use Zotz and for complying with the laws, contracts and policies that apply to you. The software is provided "as is", without warranty of any kind; the authors and contributors are not liable for any damage, loss or legal consequence arising from its use or misuse (see [LICENSE](LICENSE)). Zotz is not affiliated with, endorsed by or sponsored by any device manufacturer or protocol owner.
