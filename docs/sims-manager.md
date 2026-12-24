# Simulator manager (`zotz sims`)

`zotz sims` manages a folder of simulators made with `emit simulator`: it builds the versions you choose, runs fleets of them in the background with any of their options, saves run configurations under a name, and shows what each running fleet uses. The same operations are served over MCP by `zotz sims mcp` ([sims-mcp.md](sims-mcp.md)). The core is the `zotz-sims` crate; the CLI and the MCP server are thin layers over it.

## The desktop interface

`gui/` holds a desktop interface over the same crate, built with [GPUI Kit](https://gpui-kit.com/) in the colours of the README banner, with the bat of the banner in the sidebar. It is a workspace of its own because GPUI Kit needs Rust 1.100 while the rest of the project keeps the 1.88 minimum:

```sh
cd gui && cargo run --release -- /path/to/simulators   # or ZOTZ_SIMS_ROOT, or the current directory
```

The build needs the development files of the system libraries GPUI uses. These are the Debian and Ubuntu packages that CI installs:

```sh
sudo apt-get install libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libvulkan-dev \
  libx11-xcb-dev libxcb1-dev libfontconfig-dev libfreetype-dev
```

A sidebar holds the four flows, one screen at a time:

| Screen | Does |
|---|---|
| Build | packages and their versions (✓ built, ◦ ready executable only, ✕ last build failed); mark versions and build them in a queue, one at a time, with the cargo output |
| Run | pick a version; **Simple** shows the instances, the first address and the options marked simple, **Advanced** every option of the simulator and of the package. The address plan, conflicts with running fleets and the changes from the defaults update as you type. *Copy as command* gives the exact command line; *Save* keeps the configuration under a name |
| Saved configurations | each configuration with what it changes from the defaults (default struck through, value next to it); *Edit* loads it into Run, *Run* starts it |
| Running | the runs with CPU (share of one core over the last second), resident memory, time up and state; *Stop*, *Stop all*, *Remove exited*, and the output of the selected run |

The interface speaks English and Portuguese (the first start follows `LANG`), and opens with a full-window, four-step introduction: each step plays a short scene of the window at work (with made-up simulators) beside the text, and it comes back on every start until *Don't show this again* is ticked. *Settings* in the sidebar holds the language, the theme, the moving background, the introduction (switch it back on, or show it now) and the agent link (its state and a button that copies the command that registers the MCP server with Claude Code); the sidebar keeps only a Light/Dark switch.

On Run, pick the simulator first and then one of its versions, newest first; the newest is marked with a sparkle, and a version without an executable is greyed out until it is built. Under the addresses, the preview checks the ports on this machine: it says how many addresses other programs already hold (the fleet would fail with "address already in use"), warns when the range enters the system's ephemeral ports (on Linux, `/proc/sys/net/ipv4/ip_local_port_range`; outgoing connections can take any of them), and offers *Start at …*, a first address where the whole fleet is free, on a round thousand and outside the ephemeral range when one fits. Starting a run with taken addresses is refused with the same suggestion. Running fleets show a pulsing *Running* badge, and every state badge carries an icon; *Output* has a button that copies the folder path.

On Run the options come in groups, each with a line saying what it is for: Fleet (instances, first address, separate ports), Timing and repetition, How requests are answered, Device identity, State and logs, Network, options the simulator adds, and Package options. Every field has a plain name, the command-line option on its right, a short hint under it (the default, or the expected format) and a **?** that shows the whole explanation on hover. Simple mode says how many more options Advanced would show.

On Build the newest version of each package carries the same sparkle. Right-click a version for *Mark for build*, *Build now*, *Open in Run*, *Copy folder path* and *Delete build…*. Deleting asks first, naming the folder and its size: it removes the crate's `target` folder (the compiled executable and cargo's intermediate files) and keeps the source and any ready executable in `bin/`. It is refused while a running fleet uses that executable. Deleting a saved configuration and *Stop all* ask too.

### Driving the interface from an agent

While the interface is open it listens on a Unix socket, `~/.local/state/zotz/sims/gui.sock` (one JSON request per line, one JSON reply per line), and the sidebar shows *Agent link on*. The MCP server (`zotz sims mcp`, see [sims-mcp.md](sims-mcp.md)) uses it: with the window open, `sims_build` joins the window's build queue, `sims_run` loads the configuration into the Run form and starts it from there (building first when asked or when the version has no executable), and `sims_ui_status`, `sims_ui_show` and `sims_ui_form` read the window, switch screens and fill the form for review. So a Claude agent in a terminal can be asked to "build the cameras of v0.5.0 and run 1,000 of them from 127.0.0.1:41000 with seed 42", and the queue, the form and the fleet show in the window as it works. With the window closed, the same tools act on their own as before. A second window does not take the socket and works without the link.

The footer of the sidebar adds up the instances, CPU and memory of everything running, and holds two switches: **Light**/**Dark** flips the theme (the first start follows the system) and **Still**/**Animate** stops or resumes the background, sonar arcs rising faintly from the bottom of the window that brighten under the pointer. The background is drawn on the CPU at a seventh of the window's resolution, 20 times a second, and only while the window has focus: in a release build that is about 5% of one core with the window focused and under 1% with it in the background or the animation stopped. The theme, the background, the language and the introduction choice are kept in `gui.json`, next to the saved configurations folder (`~/.config/zotz/sims/`). Every button carries an icon, and screens, notices and state tags fade in when they change. The interface keeps nothing of its own: it reads and writes the same configurations and run records as the CLI and the MCP server, so the three can be used side by side.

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

The root is `--root DIR`, else `ZOTZ_SIMS_ROOT` (or `CAMAZOTZ_SIMS_ROOT`, its name before the project was renamed), else the current directory. A version needs `src/Cargo.toml` (it can be built) or an executable in `bin/` (it can run as is); with both, a release build in `src/target/release/` wins over `bin/`. Versions are ordered as `vX.Y.Z` (a pre-release such as `v1.1.0-dev` before `v1.1.0`); `latest`, or no version, means the newest. Wherever a version is asked for, `sensor@v1.0.0`, `sensor@1.0.0` and `sensor` (the newest) all work.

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
| `sims build <version>... --delete` | deletes each version's build (the crate's `target` folder) and prints the space freed; refused while a running fleet uses it |
| `sims plan <version> [run flags]` | what `run` would do, without starting anything: addresses per channel, conflicts with running fleets, addresses other programs already hold, whether the range enters the ephemeral ports and a free first address to use instead, the command line and what differs from the defaults |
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

The simulator options are those of the running Zotz, filtered by what the version's executable lists in its `--help`. A version built with an older Zotz does not offer the options it does not know, and `--set` refuses them before anything starts (exit code 2) instead of the fleet failing to start. A version not built yet offers every option.

### Addresses

The plan is the one of `--instances` ([architecture.md](architecture.md)): instance *i* listens on the listen port + *i*; when the ports up to 65535 run out, the fleet continues on the next IP address from the same port. A fleet that needs more than one address must listen on a specific address, not `0.0.0.0`. Port 0 gives every instance a port chosen by the system and never changes address. `run` refuses a fleet whose addresses overlap those of a running fleet started by the manager; `plan` lists the overlap.

```console
$ zotz sims plan sensor --instances 70000 --listen 127.0.0.1:40000 --set timing=none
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
$ zotz sims config list
night (sensor@v1.1.0) — slow polling, 500 devices
  instances = 500 (default 1)
  --log-detail = errors (default full)
  SENSOR_PROFILE = b (default a)
```

`run --config night --instances 50` starts it with one change; the record of the run keeps the name it came from.

## Where things are kept

| What | Where |
|---|---|
| saved configurations | `$XDG_CONFIG_HOME/zotz/sims/configs/<name>.toml` (`~/.config/...`) |
| runs | `$XDG_STATE_HOME/zotz/sims/runs/` (`~/.local/state/...`): `<id>.json` (the record), `<id>.out` (the process output), `<id>[.<channel>].jsonl` (session logs) |

If a `zotz/sims` folder does not exist and the one from before the rename (`camazotz/sims`) does, the old one stays in use. To move to the new name, stop the fleets and rename the folders.

A run is a process in its own process group, so closing the terminal or pressing Ctrl-C where it was started does not stop it. A run is alive while its pid exists and still runs the recorded executable, so a pid reused by another program does not count. `stop` and `clean` remove the record; the output and the logs stay.

## Usage figures

`ps` reads `/proc` (Linux): CPU time (user and system) and resident memory now and at peak. Elsewhere the figures are left out.
