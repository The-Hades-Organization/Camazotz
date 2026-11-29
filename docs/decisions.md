# Decisions

## Taken

| Date | Decision | Why |
|---|---|---|
| 2026-11-28 | Camazotz is a protocol reverse engineering tool that generates simulators | Large gap between research and usable tools; directly useful to the maintainer |
| 2026-11-28 | Written in Rust, as a workspace of six crates | Performance on large captures; detectors and outputs evolve and are tested independently |
| 2026-11-28 | Priority: simulator fidelity, measured by levels N0–N5 | A specification is only as good as the simulator it produces; levels make progress measurable |
| 2026-11-28 | First milestone: N4 against a reference simulator | N5 always needs a human |
| 2026-11-28 | `relay` is in v0.1.0; active learning and mutation are v0.3.0, behind an explicit flag | Direction-aware recording is needed from the start; active modes carry more risk |
| 2026-11-28 | Generic tool: no company, product or proprietary protocol of a test target is named anywhere in the repository | Camazotz is independent of the targets used to test it |
| 2026-11-28 | Test targets, captures and results stay outside the repository; only public protocols go into the corpus | Targets may be confidential; the corpus must be shareable |
| 2026-11-28 | Every simulator response records its level and fallback reason; a response plan is accepted only if it reproduces its own recordings | Makes the gap to the next level visible per message; validation built into inference |
| 2026-11-28 | Repository private, crates not published (`publish = false`) | Design phase; licence not chosen yet |
| 2026-11-28 | Specification format: JSON (`serde_json`) | Unambiguous, easy to validate and to read from other tools |
| 2026-11-28 | `relay`, `simulate` and `diff` run on `tokio` | Many connections, many instances (v0.2.0) and keepalive/timeout timers (N4) |
| 2026-11-28 | `diff` compares field by field: dynamic fields are checked by their rule (a counter grows, a CRC matches) instead of being ignored | Catches a simulator that sends a wrong counter or CRC, which byte equality with dynamic fields masked would hide |
| 2026-11-28 | Provisional: when a request matches a known type but no recorded request has that content, the simulator sends nothing and logs `unknown_request` | Does not invent a response and `diff` shows the gap; the maintainer may switch to answering with the first recorded response of the type, through an additive `FallbackReason` value |

## Open questions

1. **Generated simulator:** does the crate from `emit simulator` share the `camazotz-sim` engine, or stand alone with no dependency on Camazotz?
2. **Licence** of the repository.
3. **Labelling captures:** a command that marks the start and end of each action during `relay` (`camazotz mark "<action>"`), or a file of timestamps applied afterwards.
4. **Reproducible events:** should spontaneous events in the simulator take a seed?
5. **Target manifest:** final format and required fields ([targets.md](targets.md)).
6. **Minimum Rust version:** 1.88 for now, following the other repositories of the organisation.
