# v0.3.0 implementation specifications

v0.3.0 works offline, on captures and relay recordings that already exist. Active learning, mutated resend, non-IP buses and live capture with eBPF move to v0.4.0 ([roadmap](../roadmap.md#v040-active-modes-and-other-buses)).

One document per implementation unit. Each one states the problem, what the code has today, the CLI contract, the changes to `spec.json` (optional and additive: older specifications load and behave as before), the simulator behaviour, the synthetic corpus it adds, measurable acceptance criteria and what stays out.

| Unit | Document | Delivers |
|---|---|---|
| `udp` | [udp.md](udp.md) | `relay` over UDP, idle split of UDP sessions, relay recording version 3, UDP listen mode for `diff`/`fidelity`, retransmission handling in the simulator; corpus `mgmtudp` |
| `tlv` | [nested.md](nested.md) | Nested structures (TLV blocks with short and long lengths, base-128 identifiers, record lists), the `structures` section, rebuilding every nested length in the simulator; corpus `nesttlv` |
| `segmenta` | [segment.md](segment.md) | Alignment-free segmentation (bit congruence delta) and consensus with alignment, `infer --segmenter`, the `segmentation` key; corpus `mixseg` |
| `compara` | [compare.md](compare.md) | `camazotz compare` between two specifications or captures, text and JSON output; corpus `twover` |
| `emite` | [emit.md](emit.md) | `emit kaitai`, `emit nom`, `emit fuzz` |
| `cifra` | [decrypt.md](decrypt.md) | TLS decryption from a key log, cipher plugins over standard input and output, `protocol.decryption`; corpus `tlsrpc` |

## Shared files

Where two units change the same file, the owner lands first and the other unit's change is additive.

| File | Owner | Also changed by |
|---|---|---|
| `docs/spec-format.md` | `tlv` | `segmenta` (`segmentation`), `cifra` (`protocol.decryption`), each in its own section and validation lines |
| `crates/camazotz-cli/src/dataset.rs` | `udp` | `cifra` (decryption step) |
| `crates/camazotz-cli/src/profile.rs` | `udp` (`--udp-idle-ms`) | `cifra` (decryption flags) |
| `crates/camazotz-emit/src/report.rs` | `tlv` (structure tree) | `segmenta` (segmentation subsection), `cifra` (overview row) |
| `crates/camazotz-spec` | `tlv` (`structure` module) | `segmenta` (`message.rs`), `cifra` (`protocol.rs`), `compara` (new `compare.rs`) |
| `crates/camazotz-review` | `tlv` (node colours) | `segmenta` (boundary marker) |
| `crates/camazotz-cli/src/commands/emit.rs` | `emite` | none |
| `crates/camazotz-sim` | `udp` (`session.rs`, `diff_listen.rs`), `tlv` (`dynamic.rs`) | `cifra` (startup note) |

Order where it matters: `udp` before `cifra`; `tlv` before the structure rows of `emite`. The other units are independent.

## Common rules

- New corpus directories follow [corpus/README.md](../../corpus/README.md): a generator in `corpus/scripts/` with no third-party packages, a fixed seed and `--check`, plus `capture.pcap`, `truth.json` and `NOTES.md`. Names and data are generic and fictitious.
- Acceptance criteria are proved by tests in the repository. Validation on the local targets is run by hand and its results stay in the ignored local directories.
- Every user-visible change gets its line under `Unreleased` in `CHANGELOG.md`.
