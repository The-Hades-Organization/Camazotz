# Simulator manager (`camazotz sims`)

`camazotz sims` manages a folder of simulators made with `emit simulator`: it builds the versions you choose, runs fleets of them in the background with any of their options, saves run configurations under a name, and shows what each running fleet uses. The same operations are served over MCP by `camazotz sims mcp` ([sims-mcp.md](sims-mcp.md)). The core is the `camazotz-sims` crate; the CLI and the MCP server are thin layers over it.

## The desktop interface

`gui/` holds a desktop interface over the same crate, built with [GPUI Kit](https://gpui-kit.com/) in the colours of the README banner (light or dark, following the system). It is a workspace of its own because GPUI Kit needs Rust 1.100 while the rest of the project keeps the 1.88 minimum:

```sh
cd gui && cargo run --release -- /path/to/simulators   # or CAMAZOTZ_SIMS_ROOT, or the current directory
```

A sidebar holds the four flows, one screen at a time:

| Screen | Does |
|---|---|
| Build | packages and their versions (✓ built, ◦ ready executable only, ✕ last build failed); mark versions and build them in a queue, one at a time, with the cargo output |
| Run | pick a version; **Simple** shows the instances, the first address and the options marked simple, **Advanced** every option of the simulator and of the package. The address plan, conflicts with running fleets and the changes from the defaults update as you type. *Copy as command* gives the exact command line; *Save* keeps the configuration under a name |
| Saved configurations | each configuration with what it changes from the defaults (default struck through, value next to it); *Edit* loads it into Run, *Run* starts it |
| Running | the runs with CPU (share of one core over the last second), resident memory, time up and state; *Stop*, *Stop all*, *Remove exited*, and the output of the selected run |

The footer of the sidebar adds up the instances, CPU and memory of everything running. The interface keeps nothing of its own: it reads and writes the same configurations and run records as the CLI and the MCP server, so the three can be used side by side.

## The folder

```text
<root>/
  sensor/                     a package: one simulated device
    v1.0.0/                   a version
      src/                    the crate written by `emit simulator` (optional)
        Cargo.toml
        src/channels/<name>/  one directory per channel, for a multi-channel simulator
      bin/sensor              a ready executable (optional)
      sims.toml               package options (optional)
    v1.1.0/
  gateway/
    v0.2.0/
```

The root is `--root DIR`, else `CAMAZOTZ_SIMS_ROOT`, else the current directory. A version needs `src/Cargo.toml` (it can be built) or an executable in `bin/` (it can run as is); with both, a release build in `src/target/release/` wins over `bin/`. Versions are ordered as `vX.Y.Z` (a pre-release such as `v1.1.0-dev` before `v1.1.0`); `latest`, or no version, means the newest. Wherever a version is asked for, `sensor@v1.0.0`, `sensor@1.0.0` and `sensor` (the newest) all work.

### Package options: `sims.toml`

A package can declare options of its own, read by its hooks from the environment:

```toml
[[env]]
name = "SENSOR_PROFILE"
help = "Which firmware the device reports"
default = "a"
choices = ["a", "b"]
simple = true            # shown in the Simple mode of the interface
```

Unknown keys are refused, so a typo does not go unnoticed.

## Commands

| Command | Does |
|---|---|
| `sims list [--json]` | packages, versions and whether each is built, prebuilt or not built yet, with its channels |
| `sims options <version> [--json]` | every option the version accepts: the simulator's own (`--set`) and the package's (`--env`) |
| `sims build <version>... [--jobs N]` | `cargo build --release` in each generated crate; prints the executable |
| `sims plan <version> [run flags]` | what `run` would do, without starting anything: addresses per channel, conflicts with running fleets, the command line and what differs from the defaults |
| `sims run <version> [run flags] [--save NAME [--description TEXT]]` | starts the fleet in the background and records the run |
| `sims ps [--json]` | the runs: alive or exited, pid, instances, CPU time, resident memory, threads |
| `sims logs <id> [--lines N] [--session]` | the end of a run's output (where the simulator prints its addresses, warnings and errors), or of its session log |
| `sims stop <id>` / `sims stop --all` | interrupts the run (as Ctrl-C), kills it after 5 s if it is still there, and removes it from the list |
| `sims clean` | removes from the list the runs whose process has exited |
| `sims config list\|show\|save\|delete` | saved configurations (below) |
| `sims mcp` | the MCP server on standard input and output |

Run flags, shared by `plan`, `run` and `config save`:

| Flag | Meaning |
|---|---|
| `--config NAME` | start from a saved configuration; the other flags change it, and the version may be left out |
| `--instances N` | devices in the process, 1 to 4 294 967 295 |
| `--listen ADDR` | the first instance's address (default `127.0.0.1:20000`) |
| `--separate-ports` | with several channels, each channel gets its own port range, one after the other, instead of all channels sharing each instance's port |
| `--set NAME=VALUE` | a simulator option by its long name without `--` (`--set timing=none`, `--set loose-match=true`); repeat for several; a repeatable option takes one value per line |
| `--env NAME=VALUE` | a package option from `sims.toml` |

Options the manager sets itself are not available through `--set`: `listen`, `instances`, `connect`, `role`, `manifest`, `channel`, `filter`, and the decryption options, which only matter when reading a capture. Without `--set log=...`, each channel writes its session log next to the run record.

### Options follow the executable

The simulator options are those of the running Camazotz, filtered by what the version's executable lists in its `--help`. A version built with an older Camazotz does not offer the options it does not know, and `--set` refuses them before anything starts (exit code 2) instead of the fleet failing to start. A version not built yet offers every option.

### Addresses

The plan is the one of `--instances` ([architecture.md](architecture.md)): instance *i* listens on the listen port + *i*; when the ports up to 65535 run out, the fleet continues on the next IP address from the same port. A fleet that needs more than one address must listen on a specific address, not `0.0.0.0`. Port 0 gives every instance a port chosen by the system and never changes address. `run` refuses a fleet whose addresses overlap those of a running fleet started by the manager; `plan` lists the overlap.

```console
$ camazotz sims plan sensor --instances 70000 --listen 127.0.0.1:40000 --set timing=none
sensor@v1.1.0 — 70000 instance(s)
  listen: 127.0.0.1:40000–65535 (25536), 127.0.0.2:40000–65535 (25536), 127.0.0.3:40000–58927 (18928)
changes:
  instances = 70000 (default 1)
  listen = 127.0.0.1:40000 (default 127.0.0.1:20000)
  --timing = none (default recorded)
command: <root>/sensor/v1.1.0/src/target/release/sensor --listen 127.0.0.1:40000 --instances 70000 --timing none
```

## Saved configurations

A configuration is a version and its run settings, saved under a name with an optional note. `run --save NAME` saves what it starts; `config save NAME <version> [run flags]` saves without starting. A name has 1 to 64 letters, digits, spaces, `-`, `_` or `.`; names are compared without case, and saving under an existing name replaces it. Every listing shows what the configuration changes from the defaults, with the default next to each value:

```console
$ camazotz sims config list
night (sensor@v1.1.0) — slow polling, 500 devices
  instances = 500 (default 1)
  --log-detail = errors (default full)
  SENSOR_PROFILE = b (default a)
```

`run --config night --instances 50` starts it with one change; the record of the run keeps the name it came from.

## Where things are kept

| What | Where |
|---|---|
| saved configurations | `$XDG_CONFIG_HOME/camazotz/sims/configs/<name>.toml` (`~/.config/...`) |
| runs | `$XDG_STATE_HOME/camazotz/sims/runs/` (`~/.local/state/...`): `<id>.json` (the record), `<id>.out` (the process output), `<id>[.<channel>].jsonl` (session logs) |

A run is a process in its own process group, so closing the terminal or pressing Ctrl-C where it was started does not stop it. A run is alive while its pid exists and still runs the recorded executable, so a pid reused by another program does not count. `stop` and `clean` remove the record; the output and the logs stay.

## Usage figures

`ps` reads `/proc` (Linux): CPU time (user and system) and resident memory now and at peak. Elsewhere the figures are left out.
