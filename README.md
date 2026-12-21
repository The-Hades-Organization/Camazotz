<p align="center">
  <img src="assets/banner.svg" alt="Camazotz: hear the echo, rebuild the device. Protocol spec, device simulator and fidelity score, inferred from pcap traffic. In Rust." width="100%">
</p>

# Camazotz

**English** · [Português (Brasil)](README.pt-BR.md)

Protocol reverse engineering from traffic, and device simulators built from the result.

Camazotz takes the traffic between a device and its legitimate client and produces:

1. a **specification** of the protocol: message types, fields and what each field means, and the state machine of the conversation;
2. a **simulator** generated from that specification, which stands in for the device in front of the legitimate client;
3. a **fidelity measure**: how closely the generated simulator behaves like the original device.

The main goal is item 2: get as close as possible to a simulator written by hand by someone who knows the device.

> **Status:** pre-1.0, current version 0.4.0. The commands below are implemented; see [CHANGELOG.md](CHANGELOG.md) for the known limits and [docs/roadmap.md](docs/roadmap.md) for what comes next.

The name comes from Camazotz, the Maya bat god of Xibalba. A bat understands a space it cannot see from the echo that comes back; Camazotz does the same with protocols.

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

## Usage

```sh
# Infer a specification from a capture (summary on the terminal, JSON in the file)
camazotz infer corpus/modbus/capture.pcap -o spec.json
camazotz infer capture.pcapng --filter ip=192.0.2.10 --filter port=502 --manifest target.toml -o spec.json

# Record a conversation between a legitimate client and a device, then infer from the recording
camazotz relay --listen 127.0.0.1:5020 --upstream 192.0.2.10:502 --role server -o session.rec
# From another terminal, label the actions as the client performs them; infer can then use one of them
camazotz mark "login" -o session.rec
camazotz infer session.rec --label login -o login.json

# A device that speaks UDP: same routine, one datagram per record (--udp-idle-ms ends the session of a silent peer)
camazotz relay --transport udp --listen 127.0.0.1:5683 --upstream 192.0.2.10:5683 --role server -o udp.rec

# Capture from a network interface without eBPF (needs a build with `--features live` and libpcap)
camazotz capture --interface eth0 --filter "tcp port 502" -o out.pcapng --duration 60

# Serve the specification as the device, answering by replay (session log in JSON lines)
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --log session.jsonl
# Same, refusing requests the conversation state machine does not allow at that point (default: lenient, replay and log the deviation)
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --state-policy strict
# Same, checking the password proof inside each request: a wrong one gets the recorded refusal (see docs/fidelity.md)
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --password-file password.txt

# Same, at the measured rhythm (default), as fast as possible, or scaled; the seed repeats a run; scripted device messages
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --timing scaled:0.5 --seed 7 --events events.toml

# Same, with fictitious identities: one device, or N devices (ports 5020, 5021, 5022) with an identity each
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --serial ZZ000001 --mac 02:00:5e:10:00:01
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --instances 3 --identity-seed 7

# Same, as a load target for a client other than the recorded one: 2000 devices, loose matching, a quiet log and counts every 10 s
camazotz simulate --spec spec.json --recording capture.pcap --listen 0.0.0.0:20000 --instances 2000 --timing none --loose-match --log-detail errors --stats 10

# Look at the spec over a capture, and correct it by hand (see docs/review.md)
camazotz view --spec spec.json capture.pcap --plain
camazotz review --spec spec.json capture.pcap

# Validate: how much of a capture the spec explains, and how far a simulator is from the reference
camazotz coverage --spec spec.json capture.pcap [--json] [--min-percent 90]
camazotz diff --spec spec.json --a 192.0.2.10:502 --b 127.0.0.1:5020 --requests capture.pcap [--json]
# Same, for devices that dial the server: listen on two ports, one device dials each (active mode, needs --allow-active)
camazotz diff --spec spec.json --listen-a 0.0.0.0:7400 --listen-b 0.0.0.0:7401 --allow-active --requests capture.pcap [--json]
camazotz accept --spec spec.json --script client.jsonl --capture capture.pcap --target 127.0.0.1:5020
# What changed between two versions of a protocol (specifications or captures); exit 3 with --fail-on-change
camazotz compare --old v1.json --new v2.pcap [--json] [--fail-on-change breaking]
# Fidelity per level (N0 to N4) of the simulator against a recording; compare with an earlier run
camazotz fidelity --spec spec.json capture.pcap [--json] [--baseline previous.json --fail-on-regression] [--min-percent 90]

# Stateful data: keep what the client writes in editable files, and inspect or clear them
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --state-dir ./state
camazotz state show --state-dir ./state
camazotz state reset --state-dir ./state

# Report in Markdown
camazotz emit report --spec spec.json --capture capture.pcap -o report.md

# Conversation state machine as a diagram (Mermaid or Graphviz DOT; `infer --states-k 1..4` tunes the merge)
camazotz emit diagram --spec spec.json --format mermaid -o conversation.mmd

# The simulator as a Rust crate and a ready executable, with hooks for the device's own behaviour (N5; see docs/hooks.md).
# The executable takes every option of `simulate`; with --manifest it serves every channel. See docs/emit-simulator.md
camazotz emit simulator --spec spec.json --recording capture.pcap -o ./device-sim --camazotz-path /path/to/camazotz --build
./device-sim/bin/device-simulator --listen 127.0.0.1:5020
# Several channels on one port: each connection goes to the channel that recognises its first request
./device-sim/bin/device-simulator --listen web=127.0.0.1:20000 --listen media=127.0.0.1:20000 --instances 50

# Manage a folder of generated simulators: build versions, run fleets in the background, save named configurations
# (see docs/sims-manager.md; the same over MCP with `camazotz sims mcp`, see docs/sims-mcp.md)
camazotz sims --root ./simulators list
camazotz sims build sensor@v1.1.0
camazotz sims run sensor --instances 500 --set timing=none --save night
camazotz sims ps
camazotz sims stop --all

# Wireshark dissector in Lua, with TCP reassembly (see docs/dissector.md)
camazotz emit dissector --spec spec.json --capture capture.pcap -o proto.lua
# Kaitai Struct description, Rust `nom` parser crate and fuzzing grammar (see docs/emit.md)
camazotz emit kaitai --spec spec.json [--name NAME] [-o protocol.ksy]
camazotz emit nom --spec spec.json -o ./protocol-parser [--name NAME] [--capture capture.pcap]
camazotz emit fuzz --spec spec.json -o ./grammar [--direction client_to_device|device_to_client] [--max-depth 16]
# Share safely: replace credentials, serials, MACs and IPs with consistent fictitious values
camazotz export --sanitize -o shareable.pcap capture.pcap
camazotz mask spec.json -o masked-spec.json [--mask-file rules.txt] [--seed 1]
# Traffic encrypted with a key you hold: TLS from a key log (SSLKEYLOGFILE), or any cipher through a plugin
camazotz infer capture.pcap --tls-keylog keys.log -o spec.json
camazotz infer capture.pcap --decrypt-plugin ./cipher.py --decrypt-plugin-arg=--key --decrypt-plugin-arg=k -o spec.json
```

`--tls-keylog` and `--decrypt-plugin` (with `--decrypt-plugin-arg`, repeatable, and `--decrypt-plugin-timeout-ms`) work on every command that reads a capture or recording; they conflict with each other, and a manifest channel can carry them as `tls_keylog` and `decrypt_plugin`. The plugin protocol is in [docs/v0.3.0/decrypt.md](docs/v0.3.0/decrypt.md#cipher-plugins). `--filter` takes `ip=<address>`, `port=<port>` or `transport=tcp|udp` and can be repeated. `--manifest` (with `--channel` when the manifest has several) supplies the device role, port and transport; without it, use `--role server|client`. `accept` reads a script in JSON lines (`{"request": "<hex>", "expect": {"response": "<hex>"}}`). With `compare`, the key log or plugin applies to both captures, so it has to cover both. `infer --label` does not combine with decryption.

Exit codes: `0` success; `1` failure (unreadable or invalid input, network, output file); `2` invalid usage; `3` the command ran but the result did not pass (an `accept` session that did not complete, or a result below `--min-percent`); `4` nothing to do: `fidelity` measured nothing (no exchange or level applied), or `infer` found no request type in a capture with messages on both sides (the specification is still written).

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

- [docs/roadmap.md](docs/roadmap.md): features by version (v0.1.0 to v0.4.0).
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

Camazotz observes, relays, replays and imitates network traffic. Use it only on equipment, networks and traffic that you own or are expressly authorised to work with. Capturing or intercepting communications, accessing devices or running active modes without that authorisation can be illegal where you are, and can breach contracts, licences or terms of service.

Do not use Camazotz or the simulators it generates to:

- access, control or disrupt systems you are not authorised to use;
- bypass authentication, encryption, licensing or other protections;
- present a simulator to a production system as a real device, or under the identity (serial, MAC, credentials) of one;
- publish captures, specifications or reports that contain credentials, identities or data from third parties without their consent.

You are solely responsible for how you use Camazotz and for complying with the laws, contracts and policies that apply to you. The software is provided "as is", without warranty of any kind; the authors and contributors are not liable for any damage, loss or legal consequence arising from its use or misuse (see [LICENSE](LICENSE)). Camazotz is not affiliated with, endorsed by or sponsored by any device manufacturer or protocol owner.
