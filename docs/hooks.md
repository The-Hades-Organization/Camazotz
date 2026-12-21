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
the simulator replays recorded responses). The executable runs the same code as `camazotz simulate` and takes all of its
options; see [emit.md](emit.md#simulator-crate) for the built-in sources and how to replace them.

| File | Who owns it |
|---|---|
| `src/hooks.rs` | You. Written once; `emit simulator` never overwrites it |
| `src/handlers.rs` | Generated on every run: one method per message type of the specification (`<type>_respond`, `<type>_write`, `<type>_spontaneous`) with every default empty |
| `src/main.rs`, `spec.json`, `recording.jsonl`, `manifest.toml` (with `--manifest`), `Cargo.toml`, `README.md` | Generated on every run |

Override in `impl Handlers for Behavior` only what you need. Regenerating after a new inference adds methods to
`handlers.rs`; your `hooks.rs` keeps compiling because the new methods have defaults.

## Several channels

An executable with several channels ([emit.md](emit.md#several-channels-in-one-executable)) has one module per channel,
because message type ids are unique only within one specification:

| File | Who owns it |
|---|---|
| `src/hooks/<module>.rs` | You. Written once, with its own `Behavior` |
| `src/handlers/<module>.rs` | Generated on every run, with that channel's methods |

`<module>` is the channel name in lowercase, with each run of `-` and `_` turned into one `_` and none at the ends. A
name starting with a digit gets `t_` in front, and a Rust keyword gets `_channel` appended. The crate `README.md`
lists the file of each channel. Channels share no state; to share some, keep it in a `static` or a module of your own. Regenerating a single-channel crate as a
multi-channel one leaves `src/hooks.rs` unused: move its methods to the channel's file.

## The hook points

| Hook | Called | Can |
|---|---|---|
| `session_opened`, `session_closed` | Connection accepted or dialled (UDP: first datagram of a peer; end of the server run) | Count, set up or tear down your own state |
| `on_write` | A request the specification links to a store (N3), before it is stored or answered | `Accept`, or `Reject` with a reason and, optionally, a reply you build. Nothing is stored and the session state does not move |
| `before_respond` | The reply is assembled | Read the draft (`call.draft_field`), then `set_field`, `set_json`, `replace_all`, `suppress` or `delay` |
| `on_spontaneous` | A device-initiated message (recorded, periodic or scripted) | Same edits as `before_respond`, except `delay` |
| `answer_unknown` | A request gets no reply from the specification: its type is unknown (`call.message_type` is empty), or no recorded exchange fits it | Return `Some(HookReply)` with the whole reply and, optionally, a wait before it (`HookReply::after`); `None` keeps the silence |

The generated `Handlers` trait has one `<type>_respond` method per request type, plus `respond_other`, called before a
reply whose type has no method of its own (a reply type that answers no declared request).

`delay` and `HookReply::after` hold the reply for that long instead of the timing model's response time, even with
`--timing none`: that is how a long poll is simulated. The wait belongs to the session; other sessions are still served.
`answer_unknown` is not called for a refused request (wrong password, `strict` state policy, write refused by
`on_write`), and a request it answers no longer counts in the session's `unknown_requests`.

A reply type that answers several requests calls the `<type>_respond` of the request received. A method you do not
override there falls back to the first request's, so hooks that handle every case in that one method keep working. The
first request is the one listed first in the specification's `messages`, which need not be the reply's `responds_to`. A
request the specification does not recognise goes to the first one's too. The generated `handlers` file shows which
methods fall back.

`Call` also gives the session number, the instance (`call.instance`, from 1 with `--instances`, `None` otherwise; each
instance numbers its sessions from 1, so the pair identifies a session), the message type, the conversation state and the request:
`call.request_type()` is the id of its type (`None` for a spontaneous message or an unrecognised request) and
`call.request_field(name)` reads one of its fields. After `set_field` or `set_json` the simulator recomputes size and checksum fields;
counters, echoes and timestamps stay as you left them. `replace_all` sends your bytes untouched.

## Device streams

Some devices send a continuous stream on the same connection once a request starts it: media over RTSP interleaved
RTP, a telemetry feed. The recording holds only a few seconds of it, and a replay stops there. A hook can start such a
stream itself:

```rust
use std::time::Duration;
use camazotz_sim::{DeviceStream, StreamItem, StreamSource};

struct Ticks(u8);

impl StreamSource for Ticks {
    fn next_item(&mut self) -> Option<StreamItem> {
        self.0 = self.0.wrapping_add(1);
        // Wait 40 ms after the previous item, then send these bytes as they are.
        Some(StreamItem::new(Duration::from_millis(40), vec![b'T', self.0]))
    }
}

// In before_respond (the reply to "start"):  edit.start_stream(DeviceStream::new("ticks", Ticks(0)));
// In before_respond (the reply to "stop"):   edit.stop_stream();
// In answer_unknown:  Some(HookReply::new("ok", bytes).with_stream(stream)) or .stopping_stream()
```

| Rule | Behaviour |
|---|---|
| Start | `ReplyEdit::start_stream` or `HookReply::with_stream`. The stream starts after the reply is written (also when `suppress` drops the reply). A new stream replaces the one running |
| Pace | Each item waits `wait` after the previous one; the first waits after the reply. The schedule does not drift with write time. A stream more than 1 s late resumes from now instead of sending the backlog at once |
| Interleaving | Items go out whole, between replies. The session keeps reading and answering requests on the same connection while the stream runs |
| Stop | `ReplyEdit::stop_stream`, `HookReply::stopping_stream`, the source returning `None`, or the end of the session. A peer that resets the connection during a stream, or after one ran in the session, ends the session without an error entry |
| Idle | A session with a running stream does not time out for silence: the device is the one talking |
| Limits | Every item is written with the session's write timeout. Each session has at most one stream; other sessions are not blocked. TCP only: in UDP and for spontaneous messages the stream command is ignored |
| Log | `hook` entries when a stream starts and ends (`stream started`, `stream ended: <why>`), none per item. `--stats` counts items in `streamed`, `streamed_bytes` and `streamed_by_type` (by the stream name) |

`next_item` runs in the session loop: keep it cheap (prepare the items up front). A reply delayed by `delay` or
`HookReply::after` pauses the stream of that session for the wait. `DeviceStream` can be cloned, but only the first
session that receives it sends it.

## Connection upgrades

Some protocols switch the connection to another protocol after one reply: HTTP `101 Switching Protocols` to a
WebSocket, a text command that starts a binary mode. The specification only knows the first protocol, so after the
switch its framing no longer applies. A hook that builds the switching reply can hand the rest of the connection to its
own handler:

```rust
use camazotz_sim::{ConnectionUpgrade, HookReply, UpgradeReply, UpgradedConnection};

struct Echo;

impl UpgradedConnection for Echo {
    fn on_bytes(&mut self, input: &mut Vec<u8>) -> UpgradeReply {
        // Take what forms whole messages out of `input`; leave a partial one for the next read.
        let bytes: Vec<u8> = input.drain(..).collect();
        UpgradeReply::send(bytes) // or UpgradeReply::close(last_bytes), or UpgradeReply::nothing()
    }
}

// In answer_unknown:  Some(HookReply::new("switch", reply_bytes).upgrading(ConnectionUpgrade::new("echo", Echo)))
// In before_respond:  edit.upgrade_connection(ConnectionUpgrade::new("echo", Echo));
```

| Rule | Behaviour |
|---|---|
| Start | `HookReply::upgrading` or `ReplyEdit::upgrade_connection`. The switch takes effect after the reply is written (also when `suppress` drops the reply). Bytes already read behind the request go to the handler at once |
| Input | Every read appends to the unconsumed bytes and calls `on_bytes`. The specification no longer frames, matches or logs what the peer sends; hooks such as `answer_unknown` are not called for it |
| Output | `UpgradeReply` bytes go out whole, with the session's write timeout. A device stream (`with_stream`, `start_stream`) can run on the same connection to push data the peer did not ask for |
| End | `UpgradeReply::close` closes the connection after its bytes. A peer that closes or resets the connection ends the session without an error entry. Unconsumed bytes above the session's message limit end it with an error |
| Idle | The session still ends after the idle timeout without bytes from the peer, unless a device stream is running. A protocol with its own keepalive (WebSocket ping) keeps it open |
| Log | `hook` entries when the connection is upgraded and when it ends (`connection upgraded`, `upgraded connection ended: <why>`), none per message |

`on_bytes` runs in the session loop: keep it fast. The upgrade mechanism does not know any protocol: the handshake
reply (for a WebSocket, `Sec-WebSocket-Accept`) and the framing after it are the hook's. `ConnectionUpgrade` can be
cloned, but only the first session that receives it uses the handler. TCP only: in UDP and for spontaneous messages
the upgrade is ignored.

## What the log shows

A reply a hook changed or built is logged with `level` `behavior` and `detail` `hook: <hook name>`; a refused write is logged as
`refused` with the reason. Hooks run inside the session loop: keep them fast, and keep your own state behind a `Mutex`
or atomics, because one instance serves every session. [simulator-performance.md](simulator-performance.md) lists what
makes a hook slow with thousands of instances (work that grows with the fleet or the recording, copies of shared data,
timers per instance) and the cycle to check a change.
