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

N5 is never inferred. `emit simulator` generates the hooks (Rust traits); a human writes what goes in them ([hooks.md](hooks.md)). A reply a hook changed is logged at level `behavior`.

## Conversation state (N2)

The simulator keeps a current state per session, taken from the `states` section of the spec, and starts at the initial state. Each request is checked against the transitions of that state:

- A valid transition answers and advances the state.
- A request type the spec does not expect in that state is a deviation. The policy, set with `simulate --state-policy`, decides what happens: `lenient` (default) answers by replay, keeps the state and logs the deviation; `strict` does not answer and logs the refusal.
- When the spec marks handshake or authentication states, `strict` refuses loop messages (`setup_incomplete`) until the session has passed through them. A new connection starts again at the initial state.
- When several recorded responses fit a request, the one recorded in the same state wins. If the state decided between different responses, the response is tagged N2.
- A recorded response belongs to a request of its own connection: with simultaneous connections, the simulator and `fidelity` never pair across them.
- Among text header-block replies of the same type and start line that request content, selectors and state leave tied, one whose headers are a strict subset of another's is dropped, so the fuller reply is served.

The session log records the state before and after each message and, at the end, a summary of deviations. `diff` (normal and listening modes) reports state divergences: a message one target accepted and the other refused.

## Response chosen by selector

When the spec has `selectors` for a request type, the simulator picks the recorded exchange by the selector values of the request (for example the resource path) before any other criterion, so a request answers with the body of the resource it asked for even when the order differs from the recording. A request with a known selector but unseen parameters is answered by the nearest exchange of the same selector instead of falling back to replay. The session log marks the reason as `selector` or `selector_nearest`. Specs without `selectors` keep the previous choice. Without a selector (a type whose values never repeat, such as writes seen once per path) and without a recorded exchange of the same content, the simulator compares the header of the request with the recorded ones ignoring the body, echoed fields and fields that change by themselves, and among those with the same header answers with the one that shares the most fields, the resource path included; it logs `nearest`. A header field that differs and is not echoed (an address, a parameter) still leaves the request unanswered, as before.

## Password proofs

Some clients prove the password inside each request with a digest over values that change every time, such as a nonce and a date. Such requests differ from each other only in those values, so without the password a wrong proof looks like a right one and gets the response of the operation.

`camazotz simulate --password-file <FILE>` (first line of the file) closes that gap. At startup the simulator looks for the digest in the recorded requests: SHA-1 or SHA-256, written in base64 or hex, over the password and up to two other values of the same request (as text or decoded), at least one of which changes between requests. Values are found by the name the text gives them (element, key, attribute or header), not by offset. The search covers the first 64 recorded requests that carry a value the size of a digest. For each new request it repeats the calculation:

- a proof that checks out is answered as before, never with a recorded refusal;
- a proof that does not is answered with the recorded refusal (logged `proof_refused`). The proof is checked before anything else: the refused request does not move the conversation state, does not set the session id, releases no unprompted message, does not reach the `on_write` hook and writes nothing to the device state. A refusal is a response a wrong proof received in the recording, with a type and first line that no passing request received. A failing request counts as a wrong proof there only when it does not contradict the values that every passing request shares (a user name, a header), leaving out values that never repeat: a failing request with another user name may be the right password of that user, so its response is never a refusal. Without a refusal in the recording the request gets no response;
- a request that has the proof field but lacks one of the values of the digest, names one differently (letter case included), or carries a proof that is empty, unreadable or of the other hash function counts as a wrong proof;
- a request without the proof field is not judged.

The simulator does not start when no recorded request proves the given password. Not covered: HMAC, other hash functions, digests over three or more values or over values joined with separators, and refusals that share the first line with accepted responses. The recorded refusal is also lost when every failing request differs from the passing ones in one of those shared values (a header that only one operation sends with that value, an attempt with an unknown user name). A user the request does not name cannot be told apart from a wrong password.

## Every response says where it came from

Each response the simulator sends is tagged with the level that produced it. When the simulator falls back to a lower level (for example, to replay because a write could not be tied to any read), the session log records the reason. This makes the gap to the next level visible message by message, instead of a single score.

A response plan (for example, "this read returns the stored value of that field") is accepted only if it reproduces the recorded responses it was inferred from. A plan that does not reproduce its own recordings falls back to replay, with the reason.

## How fidelity is measured

| Measure | How |
|---|---|
| **Equivalence per level** | `diff` sends the same sequence to the real target and to the simulator and counts equivalent responses, field by field. Reported per level and per message type. |
| **Acceptance** | The legitimate client connects to the simulator and completes its session without error. |
| **Stability** | How long the session with the legitimate client stays up without a reconnect, a timeout or an error. |
| **Coverage** | Share of the messages in a fresh capture that the specification explains. |

Responses are compared field by field: a dynamic field is checked by its rule (a counter grows, a CRC matches) instead of being ignored. See [decisions.md](decisions.md).

## Measuring fidelity

`camazotz fidelity --spec spec.json capture.pcap` scores the simulator against the recorded conversation and prints a
Markdown table per level and per message type (`--json` for the machine-readable report). It runs in process: it
drives the same plan the simulator serves, with no socket, because only the plan knows the matched type, the
conversation state and the level of each response. The network path stays covered by `diff` and `accept`.

| Level | What counts as a pass |
|---|---|
| N0 | The response has the same bytes as the recorded one. A recalculated dynamic field changes bytes without breaking the response, so N0 is not part of `--min-percent`. |
| N1 | Identical, or equivalent by the field-by-field comparison. |
| N2 | The request raised no state deviation. Applies only when the specification has a state machine. |
| N3 | A read after a write shows the same values as the recorded read. Applies only when the specification links writes to reads. |
| N4 | The unprompted messages of each type keep the recorded count and average interval within the tolerance (`--timing-tolerance`, default 25%), in virtual time seeded by `--seed`. Applies only when the recording has timestamps. |

A level that does not apply is reported as `not measured (<reason>)` in the table, instead of counting as 100%.

What the N0 and N1 denominators contain:

- An exchange whose request no message type explains counts as **failed** in N0 and N1, even when replay returns the recorded bytes: without a type there is no field-by-field comparison, and a byte match does not show the simulator understood the request. The report carries `unclassified` (the count) and lists them under `<unmatched>`.
- An exchange with no recorded response, to which the simulator also did not answer, has nothing to compare. It is **left out** of the N0 and N1 denominators and counted in `unpaired`, instead of passing as "equal silence". If the simulator answers where the device did not, it fails as before.
- The Markdown states both counts under the title, so a high share over few exchanges cannot hide how many were left aside.

A run in which no request/response exchange was measured prints `warning: no request/response exchange was measured` on stderr and in the report. If no level applied at all, `fidelity` exits with code `4` (nothing measured); the report is still printed. The code `4` is shared with `infer` (no request type found) and means "nothing to do" in both commands. The check comes before `--fail-on-regression` and `--min-percent`: a run where nothing was measured exits `4` even when those flags are given, never `3`.

### Response for the right request (`request_keyed`)

N0 and N1 replay the requests in the recorded order, so a simulator that picks the response body by the order of the
conversation passes them while it fails as soon as the order changes. `request_keyed` measures that: the recorded
requests are replayed again in a shuffled order (fixed seed, `--shuffle=SEED` to change it; the bare `--shuffle` keeps
the default) and each response of the simulator counts when it has the body and shape recorded for **that same
request**, by the same field-by-field comparison as N1. The result is reported per request type and in total, next
to the levels, in the Markdown and in the `--json` report (`request_keyed`: `seed`, `total`, `by_type`). It is not a
level and does not enter `--min-percent`. When no exchange has a recorded response, or when measuring two targets,
the report says `request_keyed` was not measured and why, instead of omitting the section.

When pairing recorded requests with their responses, a response that echoes fields of a request (for example a
transaction id) is tied to the pending request with the most equal echo fields, so a device that answers a burst out
of order is paired correctly. A tie, or a response with no echo match, goes to the most recent pending request. Exchanges
without a recorded response are left out of the metric.

`--min-percent` applies to the lowest of N1 to N4 that were measured. `--baseline previous.json` compares with an
earlier `--json` report and lists the levels, and the `request_keyed` total and types, that went up or down (a baseline
without the metric shows it as `new`, not as a drop); with `--fail-on-regression` a drop exits with code 3.

To measure two real targets against each other, pass `--a`/`--b` (dialing) or `--listen-a`/`--listen-b --allow-active`
(devices that dial the server) with the capture whose requests are sent. This measures N0 to N2 between the targets;
N3 and N4 need the plan and are reported as not measured. Use it to measure the reference simulator itself against the
physical device.
