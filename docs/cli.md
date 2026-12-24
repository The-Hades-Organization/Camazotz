# Command reference

One example of each command. `zotz --help` and `zotz <command> --help` list every option. Paths are relative to the root of the repository; `capture.pcap` stands for your own capture.

```sh
# Infer a specification from a capture (summary on the terminal, JSON in the file)
zotz infer corpus/modbus/capture.pcap -o spec.json
zotz infer capture.pcapng --filter ip=192.0.2.10 --filter port=502 --manifest target.toml -o spec.json

# Record a conversation between a legitimate client and a device, then infer from the recording
zotz relay --listen 127.0.0.1:5020 --upstream 192.0.2.10:502 --role server -o session.rec
# From another terminal, label the actions as the client performs them; infer can then use one of them
zotz mark "login" -o session.rec
zotz infer session.rec --label login -o login.json

# A device that speaks UDP: same routine, one datagram per record (--udp-idle-ms ends the session of a silent peer)
zotz relay --transport udp --listen 127.0.0.1:5683 --upstream 192.0.2.10:5683 --role server -o udp.rec

# Capture from a network interface without eBPF (needs a build with `--features live` and libpcap)
zotz capture --interface eth0 --filter "tcp port 502" -o out.pcapng --duration 60

# Serve the specification as the device, answering by replay (session log in JSON lines)
zotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --log session.jsonl
# Same, refusing requests the conversation state machine does not allow at that point (default: lenient, replay and log the deviation)
zotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --state-policy strict
# Same, checking the password proof inside each request: a wrong one gets the recorded refusal (see fidelity.md)
zotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --password-file password.txt

# Same, at the measured rhythm (default), as fast as possible, or scaled; the seed repeats a run; scripted device messages
zotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --timing scaled:0.5 --seed 7 --events events.toml

# Same, with fictitious identities: one device, or N devices (ports 5020, 5021, 5022) with an identity each
zotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --serial ZZ000001 --mac 02:00:5e:10:00:01
zotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --instances 3 --identity-seed 7

# Same, as a load target for a client other than the recorded one: 2000 devices, loose matching, a quiet log and counts every 10 s
zotz simulate --spec spec.json --recording capture.pcap --listen 0.0.0.0:20000 --instances 2000 --timing none --loose-match --log-detail errors --stats 10

# Look at the spec over a capture, and correct it by hand (see review.md)
zotz view --spec spec.json capture.pcap --plain
zotz review --spec spec.json capture.pcap

# Validate: how much of a capture the spec explains, and how far a simulator is from the reference
zotz coverage --spec spec.json capture.pcap [--json] [--min-percent 90]
zotz diff --spec spec.json --a 192.0.2.10:502 --b 127.0.0.1:5020 --requests capture.pcap [--json]
# Same, for devices that dial the server: listen on two ports, one device dials each (active mode, needs --allow-active)
zotz diff --spec spec.json --listen-a 0.0.0.0:7400 --listen-b 0.0.0.0:7401 --allow-active --requests capture.pcap [--json]
zotz accept --spec spec.json --script client.jsonl --capture capture.pcap --target 127.0.0.1:5020
# What changed between two versions of a protocol (specifications or captures); exit 3 with --fail-on-change
zotz compare --old v1.json --new v2.pcap [--json] [--fail-on-change breaking]
# Fidelity per level (N0 to N4) of the simulator against a recording; compare with an earlier run
zotz fidelity --spec spec.json capture.pcap [--json] [--baseline previous.json --fail-on-regression] [--min-percent 90]

# Stateful data: keep what the client writes in editable files, and inspect or clear them
zotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --state-dir ./state
zotz state show --state-dir ./state
zotz state reset --state-dir ./state

# Report in Markdown
zotz emit report --spec spec.json --capture capture.pcap -o report.md

# Conversation state machine as a diagram (Mermaid or Graphviz DOT; `infer --states-k 1..4` tunes the merge)
zotz emit diagram --spec spec.json --format mermaid -o conversation.mmd

# The simulator as a Rust crate and a ready executable, with hooks for the device's own behaviour (N5; see hooks.md).
# The executable takes every option of `simulate`; with --manifest it serves every channel. See emit-simulator.md
zotz emit simulator --spec spec.json --recording capture.pcap -o ./device-sim --zotz-path /path/to/zotz --build
./device-sim/bin/device-simulator --listen 127.0.0.1:5020
# Several channels on one port: each connection goes to the channel that recognises its first request
./device-sim/bin/device-simulator --listen web=127.0.0.1:20000 --listen media=127.0.0.1:20000 --instances 50

# Manage a folder of generated simulators: build versions, run fleets in the background, save named configurations
# (see sims-manager.md; the same over MCP with `zotz sims mcp`, see sims-mcp.md)
zotz sims --root ./simulators list
zotz sims build sensor@v1.1.0
zotz sims run sensor --instances 500 --set timing=none --save night
zotz sims ps
zotz sims stop --all

# Wireshark dissector in Lua, with TCP reassembly (see dissector.md)
zotz emit dissector --spec spec.json --capture capture.pcap -o proto.lua
# Kaitai Struct description, Rust `nom` parser crate and fuzzing grammar (see emit.md)
zotz emit kaitai --spec spec.json [--name NAME] [-o protocol.ksy]
zotz emit nom --spec spec.json -o ./protocol-parser [--name NAME] [--capture capture.pcap]
zotz emit fuzz --spec spec.json -o ./grammar [--direction client_to_device|device_to_client] [--max-depth 16]
# Share safely: replace credentials, serials, MACs and IPs with consistent fictitious values
zotz export --sanitize -o shareable.pcap capture.pcap
zotz mask spec.json -o masked-spec.json [--mask-file rules.txt] [--seed 1]
# Traffic encrypted with a key you hold: TLS from a key log (SSLKEYLOGFILE), or any cipher through a plugin
zotz infer capture.pcap --tls-keylog keys.log -o spec.json
zotz infer capture.pcap --decrypt-plugin ./cipher.py --decrypt-plugin-arg=--key --decrypt-plugin-arg=k -o spec.json
```

`--tls-keylog` and `--decrypt-plugin` (with `--decrypt-plugin-arg`, repeatable, and `--decrypt-plugin-timeout-ms`) work on every command that reads a capture or recording; they conflict with each other, and a manifest channel can carry them as `tls_keylog` and `decrypt_plugin`. The plugin protocol is in [docs/v0.3.0/decrypt.md](v0.3.0/decrypt.md#cipher-plugins). `--filter` takes `ip=<address>`, `port=<port>` or `transport=tcp|udp` and can be repeated. `--manifest` (with `--channel` when the manifest has several) supplies the device role, port and transport; without it, use `--role server|client`. `accept` reads a script in JSON lines (`{"request": "<hex>", "expect": {"response": "<hex>"}}`). With `compare`, the key log or plugin applies to both captures, so it has to cover both. `infer --label` does not combine with decryption.

Exit codes: `0` success; `1` failure (unreadable or invalid input, network, output file); `2` invalid usage; `3` the command ran but the result did not pass (an `accept` session that did not complete, or a result below `--min-percent`); `4` nothing to do: `fidelity` measured nothing (no exchange or level applied), or `infer` found no request type in a capture with messages on both sides (the specification is still written).
