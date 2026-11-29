# Test targets

Camazotz is validated against **reference simulators**: programs that already imitate a real device and talk to a legitimate client. Each one becomes a test case: Camazotz infers the protocol blind, generates a simulator, and the generated simulator is compared with the reference.

## Rules

- **Nothing about a test target enters the repository.** Binaries, captures, specifications inferred from them and their results stay in a local directory ignored by git (`/targets/` and `/captures/` are in `.gitignore`).
- **No names.** Code, documentation, commits, issues and examples never name the company, product or proprietary protocol behind a target. Targets are referred to by a neutral local id (`target-01`, ...).
- **Identity.** A generated simulator never uses the serial or MAC of a real device in production.
- **Production equipment** is captured passively and only with authorisation from whoever operates it. `relay` and active modes are for bench or staging equipment.

The repository keeps only the code and a corpus of **public** protocols (DNS, MQTT, Modbus/TCP) for automated tests; see [`corpus/`](../corpus/README.md).

## Local layout

```
targets/
  target-01/
    manifest.toml      # see below
    bin/               # reference simulator, if any
    captures/          # labelled captures
    results/           # specifications, reports, diff results per Camazotz version
```

## Target manifest

The manifest describes a target so every target goes through the same routine. The format is a draft until v0.1.0 fixes it; the parser lives in the `manifest` module of `camazotz-cli` and enforces the rules below.

```toml
id = "target-01"
description = "reference simulator, three channels of increasing difficulty"

[[channel]]
name = "bus"
role = "client"            # the device dials out
transport = "tcp"
port = 21000
expected_level = "N4"

[[channel]]
name = "control"
role = "client"
transport = "tcp"
port = 21001
expected_level = "N2"
notes = "text framing, authentication, partly encrypted"

[script]
# actions run through the legitimate client while recording, each one becomes a label
actions = ["connect", "read-state", "write-config", "read-config", "idle-120s"]
```

| Field | Required | Rule |
|---|---|---|
| `id` | yes | Not empty |
| `description` | no | Free text |
| `[[channel]]` | yes, at least one | |
| `channel.name` | yes | Not empty, unique within the manifest |
| `channel.role` | yes | `client` (the device dials out) or `server` (the device listens) |
| `channel.transport` | yes | `tcp` or `udp` |
| `channel.port` | yes | 1 to 65535; a (transport, port) pair is used by one channel only, so the same number may appear once on TCP and once on UDP |
| `channel.expected_level` | yes | `N0` to `N5`, upper case ([fidelity.md](fidelity.md)) |
| `channel.notes` | no | Free text |
| `[script].actions` | no | Each action is not empty; the table may be omitted |

Unknown keys are rejected, so a misspelt field is reported instead of ignored.

## Validation routine

1. Record the conversation between the legitimate client and the reference simulator with `relay`, labelling each action.
2. Infer the specification with Camazotz, with no prior information.
3. Generate the simulator.
4. Replace the reference simulator with the generated one and run the same action script.
5. Measure per level: `diff` equivalence, acceptance by the legitimate client, session stability ([fidelity.md](fidelity.md)).

## Known targets

| Id | Kind | Channels | Notes |
|---|---|---|---|
| `target-01` | Reference simulator with debug symbols | Minimal binary bus (two message types, fixed size); binary panel channel (opcodes, bitmasks); text control channel with framing, authentication and partial encryption | Symbols allow checking inferred specifications against the code |

More targets, for other kinds of device, will be added.
