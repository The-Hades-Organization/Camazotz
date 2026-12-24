# Emit simulator

`zotz emit simulator` writes a Rust crate whose executable is the simulator of a device: the same code as
`zotz simulate`, with the specification and the recording built in and a place for the device's own behavior
([hooks](hooks.md)). With `--build` it also compiles the crate and leaves the executable in `<out>/bin/`.

## Generate

```sh
zotz emit simulator --spec spec.json --recording capture.pcap -o ./device-sim \
    --name device-sim --zotz-path /path/to/zotz
```

| Flag | Meaning |
|---|---|
| `--spec FILE`, `--recording FILE` | What the executable has built in. The recording is stored as `recording.jsonl` |
| `-o DIR`, `--name NAME` | Crate directory and crate name (default `device-simulator`). The executable has the crate's name |
| `--zotz-path DIR` | Zotz checkout the crate depends on |
| `--zotz-git URL --zotz-rev REV` | Zotz at a git revision (commit or tag) instead. `--zotz-rev` is required with `--zotz-git` |
| `--build`, `--release` | Compile the crate; `--release` builds in release mode and needs `--build` |
| `--filter`, `--role`, `--tls-keylog`, `--decrypt-plugin`, ... | How to read the recording, as in `simulate` |
| `--manifest FILE`, `--channel NAME` | The same, from a target manifest |

`--zotz-path` and `--zotz-git` exclude each other, and one of the two is required: the Zotz crates are
not published on crates.io, so without a source the command refuses to generate the crate.
`--zotz-git` and `--zotz-rev` go inside the generated `Cargo.toml`, so they may not hold spaces, quotes or
backslashes.

With the binary of a release and no checkout, point to the tag of the same version. Cargo downloads the repository when it builds the crate:

```sh
zotz emit simulator --spec spec.json --recording capture.pcap -o ./device-sim \
    --zotz-git https://github.com/The-Hades-Organization/Zotz --zotz-rev v0.5.1 --build
```

`src/hooks.rs` (or `src/hooks/<channel>.rs`) is written only when it does not exist. Everything else is generated
again on every run.

### Crates generated before the rename

Zotz was called Camazotz, and its crates `camazotz-*`. A crate generated then keeps building if it points to a git revision from that time. To move it to the current engine, run `emit simulator` again with the same `-o` and replace `camazotz_` with `zotz_` in the hooks files: they are yours, so the command does not change them, but it warns about each one that still has the old names. A revision from before the rename does not work with `--zotz-git`, because it has no crate called `zotz-sim`. The flags `--camazotz-path`, `--camazotz-git` and `--camazotz-rev` are still accepted.

## Options of the executable

The executable takes every option of `zotz simulate`. Run it with `--help` for the list: it is the reference. The
sources differ: `--spec` and `--recording` are optional and replace what is built in, and capture options
(`--filter`, `--role`, `--manifest`, `--tls-keylog`, ...) only apply together with `--recording FILE`.

```sh
./device-sim/bin/device-sim --listen 127.0.0.1:4000 --log session.jsonl
```

## Several channels

With a manifest of two or more channels and no `--channel`, one executable serves every channel. Give `--spec` and
`--recording` once per channel as `<channel>=FILE`:

```sh
zotz emit simulator --manifest manifest.toml \
    --spec bus=bus.json --recording bus=capture.pcap \
    --spec mgmt=mgmt.json --recording mgmt=capture.pcap \
    -o ./device-sim --zotz-path /path/to/zotz --build
```

At run time `--channel NAME` serves one channel only. `--listen`, `--connect`, `--log`, `--events`, `--password-file`
and `--state-dir` take `NAME=VALUE` per channel; the other options apply to every channel. A channel that fails does
not stop the others. The table of options per channel is in [emit.md](emit.md#several-channels-in-one-executable).

TCP channels given the same address share the port: each connection goes to the channel that recognises its first
request, or to the first channel given ([emit.md](emit.md#one-port-for-several-channels)):

```sh
./device-sim/bin/device-sim --listen web=127.0.0.1:20000 --listen media=127.0.0.1:20000
```

## Hooks

Hooks are Rust methods on a `Behavior` type, one per message type, called around each reply. With several channels
each channel has its own module. See [hooks.md](hooks.md) for the hook points, the `Call` type and what the log shows.
Regenerating the crate keeps the hooks files you wrote. Before serving a large fleet, read
[simulator-performance.md](simulator-performance.md).

## Build

```sh
zotz emit simulator ... --zotz-path /path/to/zotz --build --release
# Built ./device-sim/bin/device-sim
```

`--build` runs `cargo build` (with `--release` when asked) in the generated crate, then copies the executable to
`<out>/bin/<name>`.

- `CARGO_TARGET_DIR` is respected: the executable is read from there. Without it the crate builds in its own
  `<out>/target`. A relative `CARGO_TARGET_DIR` is taken from the directory you ran `zotz` in.
- The output of cargo is passed on as it is. When the build fails, `emit` exits with `1` and prints the command to
  reproduce it, for example `cd ./device-sim && cargo build --release`. The generated crate stays.
- Without `cargo` in `PATH`, `emit` exits with `1` saying so; the crate is generated and stays.
- Regenerate and rebuild after changing hooks: `emit` keeps them, and `cargo build` picks them up.

## Package example

A directory you can hand to someone who has no Zotz checkout:

```text
device-sim/
├── README.md        what it is, how to run it, the options (copy from the generated README)
├── bin/
│   └── device-sim   the executable (--build)
└── src/             the crate: main.rs, handlers.rs, hooks.rs (yours)
```

`Cargo.toml`, `spec.json` and `recording.jsonl` sit next to `src/`. Ship `bin/` for people who only run the
simulator and the whole directory to those who edit hooks. A crate built with `--zotz-git` needs network access to
that repository the first time it is built; with `--zotz-path` it needs the checkout.
