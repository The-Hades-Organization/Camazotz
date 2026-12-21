# Simulator performance

A simulator serves one device or ten thousand of them from one process (`--instances`). What is harmless with one
instance and a short recording becomes the whole cost with thousands of instances and a recording of thousands of
exchanges. This page lists what a simulator, and the hooks you write for it, should avoid, and the cycle used to check a
change.

The budget to aim for: a request costs tens of microseconds of CPU, whatever the size of the recording and the number
of instances; an idle instance costs no CPU and a few kilobytes.

## What to avoid

### Work per request that grows with the recording

The replay search must not decode the recording again for each request. Anything derived from a recorded exchange
(the key a request is compared with, the blocks a response copies, a parsed layout) depends only on that exchange:
compute it once, at plan build or on first use (`OnceLock`), and share it.

Measured on an SNMP recording of 2252 exchanges: when every request re-decoded the recorded requests of its type,
`Plan::respond` cost about 4.4 ms; with the keys kept per exchange it costs about 55 µs. With 1000 instances read once a
second, that is eleven cores against a tenth of one.

What still depends on the incoming request (its own content, under each distinct set of blocks the recording leaves
out) is computed once per request, not once per recorded exchange.

### Work per request that grows with the fleet

- Find the instance by index (`Call::instance`), never by scanning a list of instances.
- Keep one lock per instance. A fleet-wide lock is held only to find or create the instance, never while it answers.
- Create an instance's state on its first request: a fleet of ten thousand that only some clients talk to pays for those.

### Copying what instances share

- Data every instance starts with (a factory configuration, a table of objects, fonts, a parsed specification) lives
  once behind an `Arc`. Each instance keeps only what it changed: an overlay over the shared base, read as "own value,
  else base".
- Several device variants mean one shared base per variant, not one per instance.

`--instances` already shares the specification, the recorded exchanges and the type plans.

### Linear walks over ordered data

A read that asks for "the next object after this one" (a table walk, a bulk read, a directory listing) needs an
ordered structure: a `BTreeMap` range, or a binary search in a sorted vector, merged with the instance's overlay. A
linear scan per step turns a walk of N objects into N² work.

### Timers and threads per instance

Behaviour driven by time (a message that expires, a schedule, a fault that comes and goes, a value that drifts) is
computed from the clock when a request arrives, not by a timer or a thread per instance. Ten thousand timers cost CPU
while every device is idle; the clock costs nothing until someone asks. When the device must speak unprompted, use the
event schedule (`--events`) or a device stream, which the session paces.

### Writing everything on every change

Persisted state is written only when something changed, only what changed (the overlay, not the whole device), and
through a temporary file renamed over the old one so a crash never leaves half a file.

### Allocation and formatting in the hot path

Tokenizing, `format!`, building a `String` to compare two byte slices, or cloning a buffer per request add up at
thousands of requests a second. Compare slices, reuse buffers, format only what goes into the reply.

### Logging every message

With thousands of instances the full session log is several MB per second. Measure and run large fleets with
`--log-detail errors` (or `sessions`), and `--stats` for counts.

### Request ids that repeat

On UDP, an identical request inside the retransmission window gets the same response without reaching the hooks
(`--udp-retransmit-ms`). A load generator must vary the request id, or it measures the retransmission cache and not the
simulator.

## The cycle for a change

1. **Reproduce the recording.** A test feeds every recorded request to the hooks and compares the answer with the
   recorded one, object by object. Differences that are expected (the host clock, a value that changes by itself in the
   reference device) are listed by name, each with its reason; everything else fails.
2. **Compare with the previous version.** `camazotz fidelity --a <previous> --b <new>` sends the recorded requests to
   both and reports, level by level, where they differ. It learns the framing from the capture, so give it a capture
   (`pcap`, `pcapng` or a relay recording); JSON lines of already separated messages carry no framing.
3. **Time the request path alone.** Before a profiler, time `Plan::respond` and your hook's handler directly in a test
   (`Instant`, a few hundred requests). It separates the engine's cost from the hook's and needs no tracing permission
   (with `kernel.yama.ptrace_scope = 1`, tools that attach to a running process are refused).
4. **Measure the fleet.** CPU idle, while reading and while writing, CPU time of start-up, idle memory and peak memory
   while reading and writing, from 1 to 10 000 instances. Read the process's own counters (CPU clock, `VmHWM` reset per
   phase), drive each instance once a second, and count failures: a row with failures is not a valid row.

A change that moves the request cost by an order of magnitude shows in step 3 in seconds; step 4 confirms it at scale.
