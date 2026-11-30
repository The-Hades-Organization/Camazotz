# UDP: relay, sessions and validation (unit `udp`)

Status: in review.

## Problem

Camazotz reads UDP from a capture and the simulator already answers datagrams, but the rest of the routine of [targets.md](../targets.md) stops at TCP: `relay` cannot record a UDP device, a UDP session never ends in a capture, and `diff` in listen mode refuses UDP. A target channel declared with `transport = "udp"` therefore cannot go through record, infer, simulate and measure.

## What exists today

| Piece | Where | State |
|---|---|---|
| UDP sessions in a capture | `crates/camazotz-capture/src/stream.rs`, `Messages::process_udp` | One session per endpoint pair (`FlowKey`), for the whole capture. No idle split: a client that sends again an hour later is the same session |
| Datagram as message | `crates/camazotz-infer/src/flow.rs` (`Flow::datagrams`), `analyze.rs` (`datagram_decision`, `Framing::Datagram`) | Done. Each datagram is one message, with no framing detection |
| `relay` | `crates/camazotz-capture/src/relay.rs`, `crates/camazotz-cli/src/commands/relay.rs` | TCP only (`TcpListener`, `TcpStream`) |
| Relay recording | `crates/camazotz-capture/src/relay/recording.rs` | Version 2: header `CMZRELAY`, version, role. No transport byte. `crates/camazotz-cli/src/dataset.rs` (`from_relay_recording`) always builds a byte stream (`Flow::stream`), so datagram boundaries would be lost |
| `simulate` over UDP | `crates/camazotz-sim/src/session.rs` (`serve_udp`, `dial_udp`), `instances.rs` | Server role: one session per peer address, at most `max_udp_peers` (1024), never expired; peers served in series; no unprompted or spontaneous messages. Client role: one session, sends initiative and events, ends after the idle timeout |
| `diff`, `accept`, `fidelity --a/--b` | `crates/camazotz-sim/src/diff_link.rs` (`Wire::Udp`) | Dialing works: one datagram out, one datagram back, silence after `--response-timeout-ms` |
| `diff`/`fidelity` listen mode | `crates/camazotz-sim/src/diff_listen.rs` | Refuses any transport other than TCP |
| Manifest | `crates/camazotz-cli/src/manifest.rs`, `profile.rs` | Already accepts `transport = "udp"` and filters by it |

## CLI contract

### `relay`

| Flag | Values | Default | Meaning |
|---|---|---|---|
| `--transport` | `tcp`, `udp` | `tcp` | Transport of the relayed channel |
| `--manifest`, `--channel` | as in `infer` | none | Take role, transport and port from a manifest channel. `--role` and `--transport` conflict with `--manifest` |
| `--udp-idle-ms` | 1 to 3 600 000 | 60 000 | UDP only: a peer silent for this long ends its session; its next datagram opens a new one |
| `--max-sessions` | 1 to 4096 | 64 | Peers relayed at once (TCP already has this limit internally; the flag exposes it for both transports) |

UDP relay behaviour:

- `server` role: the relay binds `--listen`. Each new source address of the legitimate client gets its own upstream socket, bound to an ephemeral port and connected to `--upstream`, so the device sees one peer per client and the reply goes back to the right client.
- `client` role: the device sends to `--listen`; the relay forwards to `--upstream` (the real server) from one socket per device address.
- A datagram is forwarded whole, in one `send`, and recorded as one record. Datagrams larger than `MAX_PAYLOAD` (64 KiB) cannot occur on IPv4/IPv6 UDP; a read truncated by the buffer is an error, logged and counted in `sessions_failed`.
- Over `--max-sessions`, a datagram from a new peer is dropped and stderr prints `relay: ignored datagram from <addr>: too many sessions`. It is counted in `sessions_rejected`.
- `--udp-idle-ms` is also the lifetime of each upstream socket: when it expires the socket is closed.
- The final summary line is the same as TCP: `sessions: N accepted, N failed, N rejected`.

### `infer`, `coverage`, `simulate`, `diff`, `emit`, `fidelity`

New flag in `TargetArgs` (shared): `--udp-idle-ms <MS>`, default 60 000, applies to captures only (a relay recording already carries the session of each record). It splits a UDP endpoint pair into sessions when the gap between two datagrams of the pair is larger than the value. Out of range (0 or above 3 600 000) exits `2`.

### Listen mode of `diff` and `fidelity`

`--listen-a`/`--listen-b` gain UDP: each binds a UDP socket, and the first datagram that arrives on it declares the device (its source address). The rest is as for TCP: `--allow-active` required, `--accept-timeout-ms` bounds the wait for that first datagram. It is not a request, but `diff` compares the two first datagrams as one more exchange (since 0.3.1): they count in `total`, and their divergences carry `exchange` 0 and `first datagram of the device` in `detail`, while requests keep their numbering. A first datagram that no message type explains is compared byte for byte. `fidelity` in listen mode scores only the replies to its requests. Without `--allow-active` no socket is bound (same check as TCP, same message).

### Exit codes and messages

No new codes. `relay --transport udp --role server` with a `--listen` address in use exits `1` with `cannot listen on <addr>: <error>` (the text `simulate` already uses).

## Relay recording, version 3

```
header   magic "CMZRELAY" (8 bytes) | version u8 (=3) | role u8 | transport u8 (0 = tcp, 1 = udp)
record   unchanged from version 2
```

- In a UDP recording each data record is one datagram; `session` is the session the relay assigned to the peer (a new number after an idle expiry).
- Versions 1 and 2 keep reading as TCP. The writer writes version 3 for both transports.
- `Dataset::from_relay_recording` builds `Flow::datagrams` for a UDP recording, so framing is `Datagram` as in a capture.
- A reader of version 2 that receives version 3 stops with its existing unsupported-version error; no tool in the repository is in that position after this unit.

## Specification format

No change. `protocol.transport` already takes `udp`, and every other section applies to datagrams as it is.

## Simulator

| Topic | Behaviour |
|---|---|
| Sessions, server role | One session per peer address, as today, plus expiry: a peer silent for the idle timeout (the `idle_timeout` of the timing model when recorded, else `--udp-idle-ms`, default 60 s) has its session closed (hooks see `SessionClosed`, the log writes the summary) and the next datagram opens a new one at the initial state |
| Unprompted messages, server role | Sent to every live peer, by the same schedule as the client role (`due_initiatives`, events). A peer is live from its first datagram until expiry |
| Concurrency | Peers stay served in series on one socket. The response delay of one peer may delay another; this is logged once per run as `note: UDP peers are served in series` |
| Repeated request | A datagram identical to the previous request of the same session, arriving within the retransmission window, is a retransmission: the simulator sends the same response bytes again, does not advance the state machine, the counters or the stored data, and logs it with reason `retransmission`. An identical request after the window is a new request. The window is twice the recorded `response_time` mean of the response type, and never under 1 s (also the value without timing); `simulate --udp-retransmit-ms MS` replaces it. The rule applies only to request types whose responses echo a request field (`rule: echo`, the request id): for a type without one an identical request is new and takes the next recorded exchange of its selector in turn, as `docs/spec-format.md` describes |
| Lost request | Nothing to do: the client retransmits, and the rule above answers |
| Reordered requests | Each datagram is answered on its own. A request the state machine does not expect in the current state is a deviation handled by `--state-policy`, as in TCP. Selectors and echo already tie the response to the request that carries the id |
| Lost response | Not detectable by the simulator; the retransmission rule covers it |

`retransmission` is a new value of the session log reason (an additive enum value, as with `selector_nearest`). It is not a `FallbackReason` of the specification.

## Synthetic corpus: `mgmtudp`

A generic binary management agent over UDP, generated by `corpus/scripts/generate_mgmtudp.py` (no third-party packages, fixed seed, `--check`).

| Property | Content |
|---|---|
| Transport, role | UDP, device listens on one port, two clients with different source ports |
| Request header | version byte, request id (4 bytes, big-endian, echoed by the response), opcode `GET`, `SET`, `GETNEXT` (1 byte), table id (1 byte), row index (2 bytes) |
| `SET` | carries a value (2-byte length + bytes); a later `GET` of the same row returns it |
| `GETNEXT` | returns the next row of the table and its index, or an end-of-table status |
| Response | same request id, opcode byte (echoed), status byte, value with 2-byte length |
| Irregularities | one request retransmitted with the same id after a 400 ms silence (the device answers both); two requests answered out of order; one client silent for 90 s and then active again (two sessions at the default idle) |
| Size | about 200 datagrams, `capture.pcap`, `truth.json` with the true fields, `NOTES.md` |

## Acceptance criteria

1. Unit tests: recording version 3 round trip for both transports; version 1 and 2 files still read as TCP; `--udp-idle-ms` splits a pair at the gap and not below it.
2. `relay --transport udp` end to end in a test: a UDP echo device on loopback, a client sends 20 datagrams through the relay, the recording holds 40 records in 1 session and `infer` on it finds `Framing::Datagram`.
3. `infer` on `corpus/mgmtudp` gives three request types (`GET`, `SET`, `GETNEXT`) by opcode, the request id as `echo` and the value length as `size`.
4. `fidelity --spec <inferred> corpus/mgmtudp/capture.pcap --min-percent 90` exits `0`; N3 is measured (the `SET`/`GET` link) and at least 90%.
5. e2e: `simulate` on the inferred spec over UDP on loopback, `accept` with a script taken from the capture completes; the retransmitted request gets the same bytes twice and the log line has `retransmission`.
6. e2e: `diff --a <simulator> --b <simulator>` over UDP gives 100%; `diff --listen-a --listen-b --allow-active` over UDP with two simulators in client role gives 100%.
7. The DNS corpus results do not change (sessions there are shorter than the default idle): `fidelity` on `corpus/dns` gives the same per-level numbers before and after.
8. Validation on the local UDP targets: record with `relay --transport udp`, infer, simulate, and `fidelity` at the level the manifest expects. The result goes into the local results directory only.

## Out of scope

- Multicast and broadcast discovery (a client that sends to a group address and learns the device from the reply).
- Fragmented IP datagrams (already skipped by the capture and counted in `skipped_fragments`).
- DTLS and any encryption over UDP (see [decrypt.md](decrypt.md) for TLS over TCP).
- Several UDP ports per channel (a device that answers from another port).
- Active probing over UDP: v0.4.0 ([roadmap](../roadmap.md#v040-active-modes-and-other-buses)).

## Files and ownership

Owner: `crates/camazotz-capture/src/relay*`, `relay/recording.rs`, `stream.rs` (idle split), `crates/camazotz-cli/src/commands/relay.rs`, `profile.rs` (`--udp-idle-ms`), `dataset.rs` (UDP recording), `crates/camazotz-sim/src/session.rs` (UDP expiry, retransmission), `diff_listen.rs` (UDP listen). [decrypt.md](decrypt.md) also adds a step to `dataset.rs`; its change is additive and comes after this one.
