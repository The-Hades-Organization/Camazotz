# Fidelity

A generated simulator is judged by one question: does the legitimate client behave the same way talking to it as talking to the real device? Fidelity is measured in levels. Each level adds one kind of behaviour, and each roadmap phase delivers the next levels.

## Levels

| Level | The simulator can | Failure the level removes |
|---|---|---|
| **N0 Replay** | Repeat the recorded response for an identical request | — |
| **N1 Dynamic fields** | Recompute counters, lengths, CRCs, timestamps and echoed session ids | The client rejects a response because a counter or CRC is stale |
| **N2 Conversation state** | Follow handshake, authentication, keepalive and reconnection in order | The client drops the connection over an out-of-order message |
| **N3 Stateful data** | Keep what was written and return it in later reads | The client writes a value and reads back the old one |
| **N4 Timing and spontaneous events** | Honour intervals and timeouts; send messages nobody asked for | The client marks the device offline for lack of keepalive |
| **N5 Behaviour** | React to new input like the original, through human-written hooks | Plausible values that do not follow the device's rules |

N5 is never inferred. `emit simulator` generates the hooks (Rust traits); a human writes what goes in them.

## Every response says where it came from

Each response the simulator sends is tagged with the level that produced it. When the simulator falls back to a lower level (for example, to replay because a write could not be tied to any read), the session log records the reason. This makes the gap to the next level visible message by message, instead of a single score.

A response plan (for example, "this read returns the stored value of that field") is accepted only if it reproduces the recorded responses it was inferred from. A plan that does not reproduce its own recordings falls back to replay, with the reason.

## How fidelity is measured

| Measure | How |
|---|---|
| **Equivalence per level** | `diff` sends the same sequence to the real target and to the simulator and counts equivalent responses, ignoring fields known to be dynamic. Reported per level and per message type. |
| **Acceptance** | The legitimate client connects to the simulator and completes its session without error. |
| **Stability** | How long the session with the legitimate client stays up without a reconnect, a timeout or an error. |
| **Coverage** | Share of the messages in a fresh capture that the specification explains. |

What counts as an "equivalent response" (byte equality outside dynamic fields, or field-by-field equivalence with tolerance) is still open; see [decisions.md](decisions.md).
