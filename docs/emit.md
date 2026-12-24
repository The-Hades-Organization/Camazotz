# Emit outputs

`emit simulator` writes a [simulator crate](#simulator-crate). Three other `emit` subcommands turn a specification into a description other tools read. Each writes only what the
specification can express; the rest becomes comments or documentation, and stderr says how many parts that was.

| Command | Flags | Output |
|---|---|---|
| `emit kaitai` | `--spec FILE`, `--name NAME`, `-o FILE` | One `.ksy` file (standard output by default) |
| `emit nom` | `--spec FILE`, `-o DIR`, `--name NAME`, `--capture FILE` | A Rust crate with a `nom` 8 parser |
| `emit fuzz` | `--spec FILE`, `-o DIR`, `--direction`, `--max-depth N` | `grammar.json`, `fixups.json`, `README.md` |

- `--name` is a Kaitai id (`emit kaitai`, default: the protocol name) or a crate name (`emit nom`, default
  `<protocol>-parser`). An invalid name exits `2`; a specification without message types exits `1`.
- `emit nom --capture` stores recorded messages as tests of the generated crate; sensitive fields are zeroed. A message is left out when the extent of one of its sensitive fields is not known.
  Without it the crate keeps only tests it can build from the specification.
- `emit fuzz --direction` picks `client_to_device` (default) or `device_to_client`. `--max-depth` (1 to 64, default
  16) bounds nested blocks.
- A directory given with `-o` is written over, except files the generator does not write.

## Fuzzing grammar

`grammar.json` maps each rule to a list of alternatives. A delimited field is generated at its reference width and the
next field supplies the delimiter. A JSON body gets up to 8 documents built from its schema. `fixups.json` lists what a
fuzzer must recompute after mutation: sizes (with the measured `offset` and `width` for a `next_field` size), counters,
checksums, record counts (`{"kind": "count", ...}`) and the lengths of nested blocks, which the generator fences with the
private characters U+E000 and U+E001 and a `tlv` rule replaces by the encoded length, inner blocks first.

See [v0.3.0/emit.md](v0.3.0/emit.md) for the table of what each output expresses.

## Simulator crate

The whole guide (options, several channels, hooks, `--build`, git dependency) is in [emit-simulator.md](emit-simulator.md).

```sh
camazotz emit simulator --spec spec.json --recording capture.pcap -o ./device-sim \
    --name device-sim --camazotz-path /path/to/camazotz
cd device-sim && cargo run --release -- --listen 127.0.0.1:0
```

| Flag | Meaning |
|---|---|
| `--spec FILE`, `--recording FILE` | What the executable has built in. The recording is stored as `recording.jsonl` |
| `-o DIR`, `--name NAME` | Crate directory and crate name (default `device-simulator`) |
| `--camazotz-path DIR` | Camazotz checkout the crate depends on. This or `--camazotz-git` is required |
| `--camazotz-git URL --camazotz-rev REV` | Camazotz at a git revision instead of a path |
| `--build [--release]` | Compile the crate and copy the executable to `<out>/bin/<name>` |
| `--filter`, `--role`, `--tls-keylog`, `--decrypt-plugin`, ... | How to read the recording, as in `simulate` |
| `--manifest FILE`, `--channel NAME` | The same, from a target manifest. The whole file is stored as `manifest.toml`. With several channels and no `--channel`, one executable serves them all ([below](#several-channels-in-one-executable)) |

`src/hooks.rs` is written only when it does not exist ([hooks.md](hooks.md)). Everything else is generated on every run.
A `manifest.toml` left by an earlier run stays in the directory, unused, when you regenerate without `--manifest`.

Each line of `recording.jsonl` is one message, `{"direction": "client_to_device", "hex": "0a0b"}`, with optional
`delay_ms` (time since the previous message) and `session` (the connection; written when the recording has more than
one). `--recording` reads `delay_ms` from such a file too.

### Options of the generated executable

The executable takes every option of `camazotz simulate` ([README](../README.md); `--help` lists them) and runs the same
code. The difference is the sources: `--spec` and `--recording` are optional and replace what is built in, and
`--manifest` applies only together with `--recording FILE`. The hooks are matched by the message type ids of the
specification used to generate the crate: with another `--spec`, a hook whose id is gone is not called.

| Run with | Capture options (`--filter`, `--role`, `--manifest`, `--channel`, `--tls-keylog`, `--decrypt-plugin`, `--decrypt-plugin-timeout-ms`) |
|---|---|
| The built-in recording | Usage error (exit `2`): there is no capture to read. The built-in manifest is not consulted |
| `--recording FILE` | They apply to the file, as in `simulate` |

With `--recording FILE` and a built-in manifest:

- the manifest applies unless `--manifest` replaces it, so `--role` is a usage error;
- a manifest with several channels needs `--channel NAME`;
- relative paths in it (`tls_keylog`, `decrypt_plugin`) are resolved from the current directory, not from where the
  manifest was when you generated the crate.

The flags given to `emit simulator` to read the recording are not remembered: pass them again with `--recording FILE`,
unless they are in the manifest.

### Several channels in one executable

With a manifest of two or more channels and no `--channel`, `emit simulator` builds every channel into the crate. The
manifest names no specification or recording, so give both once per channel; the same capture may serve several.
`--filter` is refused here: the manifest says which packets belong to each channel.

```sh
camazotz emit simulator --manifest manifest.toml \
    --spec bus=bus.json --recording bus=capture.pcap \
    --spec mgmt=mgmt.json --recording mgmt=capture.pcap \
    -o ./device-sim --camazotz-path /path/to/camazotz
cd device-sim && cargo run --release
```

The crate holds `channels/<channel>/spec.json` and `recording.jsonl`, `manifest.toml`, and one hooks module per
channel ([hooks.md](hooks.md#several-channels)). With `--channel`, or with a manifest of one channel, the crate is the
single-channel one described above.

Run with no arguments, each channel listens on its manifest port on `127.0.0.1`, and prints
`simulator listening on <addr> (<transport>, channel <name>)` to stderr. A channel whose role is `client` listens too;
it dials only with `--connect`.

| Option | With several channels |
|---|---|
| `--channel NAME` | Serves only that channel. The values below may then omit `NAME=` |
| `--listen [NAME=]ADDR`, `--connect [NAME=]ADDR` | One per channel, repeatable. A channel takes one of the two |
| `--log [NAME=]FILE` | One file per channel; two channels cannot share one |
| `--events [NAME=]FILE` | The events name message type ids, which belong to one specification |
| `--password-file [NAME=]FILE` | The proof is part of one protocol |
| `--state-dir [NAME=]DIR` | A plain `DIR` gives each channel `DIR/<channel>`, also with `--channel` |
| `--spec FILE`, `--recording FILE` | Replace the source of one channel: need `--channel`. With `--recording` there is no default address, as in `simulate` |
| Every other option | Applies to every channel served. The same `--seed` and identity make them one device |

A value is read as `NAME=VALUE` when what comes before the first `=` has only letters, digits, `-` and `_`; write a
path that contains `=` as `./a=b`.

#### One port for several channels

Two or more TCP channels given the same `--listen` address share one port. One listener accepts, reads the first bytes
of each connection and hands it, with those bytes replayed, to the channel whose specification recognises them as a
request. When no channel recognises them (the bytes close a message for every channel, 16 KiB arrive, the peer stops
sending or 1 s passes with nothing), the connection goes to the first of those channels in `--listen` order:

```sh
./device-sim/bin/device-sim --listen web=127.0.0.1:20000 --listen media=127.0.0.1:20000 --instances 50
```

Here an HTTP request reaches `web`, a media control request reaches `media`, and anything else goes to `web`. With
`--instances`, every instance port (`20000`, `20001`, ...) is shared the same way, and every channel on the port must
have the same number of instances. Each shared port is announced once, as
`simulator listening on <addr> (tcp, channels <a>, <b> on one port)`. A UDP channel cannot share an address (usage
error). Port `0` is never shared: each channel gets its own free port. A protocol in which the device speaks first
gets the first channel after the 1 s wait.

A channel that fails (a taken port, a fatal error in its loop) does not stop the others: it is reported at once, and
when the others end the process exits with `1` (`2` when every failure is a usage error) and names each failed channel
and the reason. Ctrl-C ends them all. Sessions are numbered per channel, and warnings and the `seed:` line on stderr do
not name the channel.
