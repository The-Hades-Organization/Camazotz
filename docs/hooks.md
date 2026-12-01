# Behaviour hooks (N5)

N0–N4 follow the specification. N5 is what a human knows about the device and a capture cannot show: a range a write
must respect, a value that depends on an internal rule, a message that must not be sent in some condition. It is never
inferred; you write it in hooks.

## Two ways to use hooks

- **Library.** Implement `camazotz_sim::Hooks` and install it with `Simulator::with_hooks` (or `Fleet::with_hooks`).
  Every method has a default that changes nothing, so a simulator without hooks behaves as N0–N4.
- **Generated crate.** `camazotz emit simulator` writes a standalone crate with the hooks already wired.

```sh
camazotz emit simulator --spec spec.json --recording capture.pcap -o ./device-sim \
    --name device-sim --camazotz-path /path/to/camazotz
cd device-sim && cargo run --release -- --listen 127.0.0.1:0
```

The crate embeds `spec.json` and a `recording.jsonl` made from the recording (the specification alone is not enough:
the simulator replays recorded responses). `--recording FILE` at run time swaps it. Each line of the file is one
message, `{"direction": "client_to_device", "hex": "0a0b"}`, with optional `delay_ms` and `session` (the connection;
written when the recording has more than one). The run options are the ones of `camazotz simulate` except
`--identity-file` and the target profile options.

| File | Who owns it |
|---|---|
| `src/hooks.rs` | You. Written once; `emit simulator` never overwrites it |
| `src/handlers.rs` | Generated on every run: one method per message type of the specification (`<type>_respond`, `<type>_write`, `<type>_spontaneous`) with every default empty |
| `src/main.rs`, `spec.json`, `recording.jsonl`, `Cargo.toml`, `README.md` | Generated on every run |

Override in `impl Handlers for Behavior` only what you need. Regenerating after a new inference adds methods to
`handlers.rs`; your `hooks.rs` keeps compiling because the new methods have defaults.

## The hook points

| Hook | Called | Can |
|---|---|---|
| `session_opened`, `session_closed` | Connection accepted or dialled (UDP: first datagram of a peer; end of the server run) | Count, set up or tear down your own state |
| `on_write` | A request the specification links to a store (N3), before it is stored or answered | `Accept`, or `Reject` with a reason and, optionally, a reply you build. Nothing is stored and the session state does not move |
| `before_respond` | The reply is assembled | Read the draft (`call.draft_field`), then `set_field`, `set_json`, `replace_all` or `suppress` |
| `on_spontaneous` | A device-initiated message (recorded, periodic or scripted) | Same edits as `before_respond` |

`Call` also gives the session number, the message type, the conversation state and the request
(`call.request_field(name)`). After `set_field` or `set_json` the simulator recomputes size and checksum fields;
counters, echoes and timestamps stay as you left them. `replace_all` sends your bytes untouched.

## What the log shows

A reply a hook changed is logged with `level` `behavior` and `detail` `hook: <hook name>`; a refused write is logged as
`refused` with the reason. Hooks run inside the session loop: keep them fast, and keep your own state behind a `Mutex`
or atomics, because one instance serves every session.
