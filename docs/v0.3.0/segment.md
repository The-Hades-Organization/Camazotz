# Alignment-free segmentation and consensus (unit `segmenta`)

Status: in review.

## Problem

The field stage finds field boundaries with one method: it aligns the messages of a type (Needleman-Wunsch) and reads the columns. That works when the type has a fixed size or a stable prefix, and fails in three cases:

- A variable region becomes one opaque field, even when it holds a short name followed by fixed-width numbers.
- Messages are cut at 256 bytes for alignment, so nothing past that point of a variable-size type is split.
- A type with few messages has weak column statistics, so a boundary between two numbers that vary alike is missed.

NEMESYS (Kleber, Kopp, Kargl, WOOT 2018, see [literature.md](../literature.md#message-format-inference)) segments each message on its own, from the change of bit congruence between neighbouring bytes, without alignment. This unit adds that segmenter and a consensus step that combines both and records where they disagree.

## What exists today

| Piece | Where | State |
|---|---|---|
| Field stage entry | `crates/camazotz-infer/src/fields.rs`, `infer_fields` | Per type: text types go to `fields_text.rs` (tokenizer); binary types go to `infer_type` |
| Alignment | `crates/camazotz-infer/src/align.rs` (`align_after_prefix`, `identity`, `unstable_regions`) | Score +2/-1/-2, reference is the longest message, `MAX_ALIGN_BYTES` 256, `MAX_ALIGN_MESSAGES` 512 |
| Split of clean regions | `fields.rs` (`column_stats`, `split_clean`, `pieces_of_clean`, `known_fields`) | Columns split by variability and trend; known fields (length prefix, opcode) are kept as they are |
| Output | `fields.rs` (`TypeFields`, `InferredField`, `to_fields`) | Fixed `offset`/`width` in the reference message, or `delimiter` for a variable field |
| Report | `crates/camazotz-emit/src/report.rs` (`write_message`, `write_field_table`) | One field table per type. No trace of how a boundary was found |

## Segmenters

### `alignment` (existing)

Unchanged. Its boundaries are the starts of the pieces `infer_type` produces today.

### `delta` (new)

Per message `m` of length `n`, with `n` at least 3 (shorter messages are one segment):

1. Bit congruence of each pair of neighbours: `bc[i] = 1 - popcount(m[i] xor m[i+1]) / 8`, for `i` in `0..n-1`.
2. Delta: `d[i] = bc[i+1] - bc[i]`, for `i` in `0..n-2`.
3. Smoothing: Gaussian kernel with `sigma = 0.6`, radius 2, normalised, edges repeated.
4. Boundaries: for every local minimum of the smoothed delta followed by a local maximum, a boundary goes before byte `k + 1`, where `k` is the index of the steepest rise between the two.
5. Printable runs: a run of at least 3 printable ASCII bytes (`0x20` to `0x7e`) is one segment. Boundaries inside it are removed; its two edges are boundaries.
6. Zero runs: a run of at least 2 `0x00` bytes stays inside the segment it starts in (a high-order zero byte belongs to the number after it only when the alignment segmenter says so, see the consensus rules).

The whole message is segmented (no 256-byte cut). Cost is linear in the message length. Messages longer than 65 536 bytes are segmented up to that length and the type gets the warning `delta segmentation stopped at 65536 bytes`.

The per-message boundaries of a type are projected on the reference message (the longest, as for alignment):

- In a type whose messages all have the same size, a boundary offset is counted directly.
- In a variable-size type, a boundary is anchored to the nearest fixed point before it: the message start, or the end of the variable region that precedes it, or a delimiter byte that ends that region in every message.

The **support** of a projected boundary is the share of the type's messages that have it. A boundary with support of at least 0.6 is a candidate of the type.

## Consensus

The `consensus` segmenter takes the candidate boundaries of `alignment` and `delta` for each binary type and builds one field list:

| Order | Rule |
|---|---|
| 1 | Known fields (length prefix of the framing, opcode) are never moved or split |
| 2 | A boundary both segmenters propose (same offset, or within 1 byte, in which case the alignment offset is kept) is kept |
| 3 | In a region where all messages have the same size, a boundary only `alignment` proposes is kept, unless it cuts inside a number that `delta` sees whole (two `delta` boundaries with support of at least 0.8, 1, 2, 4 or 8 bytes apart, none between them), in which case it is disputed with `proposed_by` `alignment`; one only `delta` proposes is kept when its support is at least 0.8 and it does not split a field of numeric width (1, 2, 4, 8) that alignment found with a decided endianness |
| 4 | In a variable region, a boundary only `delta` proposes is kept when its support is at least 0.8 and the result is representable (below); `alignment` proposes no boundary there |
| 5 | Anything else is dropped from the fields and recorded as a disputed boundary |

A boundary inside a variable region is **representable** in the specification only in two forms, because a field has a fixed `offset` and `width` in the reference message or a `delimiter`:

- a leading sub-field of fixed width: the boundary has the same distance from the region start in every message;
- a delimited sub-field: the byte right after the boundary is the same value in every message, and that value does not occur earlier in the region (it becomes the field's `delimiter`).

A boundary that fits neither stays a disputed boundary.

Confidence of a field after consensus: the confidence the alignment stage gives today, times an agreement factor.

| Agreement | Factor |
|---|---|
| Both ends proposed by both segmenters | 1.0 |
| One end proposed by only one segmenter | 0.85 |
| Field exists only because of `delta` (rule 4) | `0.7 * support` |

Text types (`fields_text.rs`) and JSON bodies are not touched by any segmenter choice: the tokenizer already splits them.

## CLI contract

New flag on `infer`:

| Flag | Values | Default | Meaning |
|---|---|---|---|
| `--segmenter` | `consensus`, `alignment`, `delta` | `alignment` | How binary types are split into fields |

- `alignment` reproduces the current specification byte for byte.
- `delta` uses only the new segmenter (known fields are still kept); it exists to compare and to inspect.
- An unknown value exits `2` (clap). No new exit code.

`infer` prints one stderr line when any type has disputed boundaries: `segmentation: N type(s) with disputed boundaries (see the report)`.

## Specification format

New optional key on a message type, `segmentation`, written only when the segmenter is `consensus` or `delta` and at least one boundary is disputed. A specification without it loads and behaves as before; the simulator ignores it. `schema_version` stays 1.

```json
"segmentation": {
  "method": "consensus",
  "agreement": 0.83,
  "disputed": [
    { "offset": 12, "proposed_by": "delta", "support": 0.71 },
    { "offset": 30, "proposed_by": "alignment" }
  ]
}
```

| Key | Meaning |
|---|---|
| `method` | `consensus` or `delta` |
| `agreement` | Boundaries both segmenters proposed, divided by all distinct boundaries proposed for the type, 0 to 1 |
| `disputed[].offset` | Offset of the boundary in the reference message |
| `disputed[].proposed_by` | `alignment` or `delta` |
| `disputed[].support` | `delta` only: share of messages with the boundary |

Validation (added to the list in `docs/spec-format.md` by this unit): `agreement` outside 0 to 1; a disputed `offset` at or beyond the longest field end of the type; `support` on an `alignment` entry or outside 0 to 1.

## Report

`emit report` adds, under each message type that has `segmentation`, a subsection `### Segmentation` with the method, the agreement as a percentage, and one row per disputed boundary: offset, proposer, support, and the bytes around it in the first example message (`... 3f 00 | 1a 2b ...`). The `## Warnings` section lists types with agreement below 0.5.

`camazotz view` draws a disputed boundary as a thin marker between bytes; it does not change the field colours.

## Synthetic corpus: `mixseg`

Generated by `corpus/scripts/generate_mixseg.py` (no third-party packages, fixed seed, `--check`). TCP, device listens, 2-byte big-endian length prefix per frame.

| Property | Content |
|---|---|
| Request | opcode (1 byte, 4 values), request id (2 bytes, echoed), item id (4 bytes, big-endian), name (3 to 24 printable bytes, NUL-terminated), flags (2 bytes, 6 values), value (4 bytes, big-endian, two numbers that grow alike) |
| Response | opcode + `0x80`, request id, status (1 byte), name echoed (NUL-terminated), reading (8 bytes: two 4-byte numbers), timestamp (4 bytes, seconds) |
| What it exercises | fixed fields after a variable name; two neighbouring numbers that vary alike; one response type whose messages exceed 256 bytes (a block of 300 to 400 bytes of readings after the name) |
| Size | about 300 messages, `capture.pcap`, `truth.json` with every true field start, `NOTES.md` |

## Acceptance criteria

The boundary score of a type is the precision and recall of the field starts of the inferred type against the field starts in `truth.json`, in the reference message; the corpus score is their F1 over all types. A test helper in `crates/camazotz-cli/tests` computes it.

1. Unit tests of `delta`: bit congruence and delta on hand-made bytes; a printable run is one segment; a 2-byte and a 4-byte number after a 1-byte constant are split at the right offsets; a message of 1, 2 and 65 537 bytes.
2. Unit tests of consensus: each rule of the table above with a two-type fixture; a non-representable boundary goes to `disputed`; known fields are never split.
3. `infer --segmenter alignment` on every corpus directory writes the same specification as before this unit (byte-identical JSON), asserted by a test.
4. Target, measured (see below): on `corpus/mixseg`, consensus F1 is at least 0.85 and at least 0.10 above the alignment F1.
5. Target, measured (see below): on every existing corpus directory, consensus F1 is not lower than alignment F1, and `fidelity` with the consensus specification gives per-level numbers not lower than with the alignment one (the current floors in `crates/camazotz-cli/tests` keep passing).
6. `emit report` on the `mixseg` specification has a `### Segmentation` subsection for each type with disputed boundaries, and none for the others.
7. A specification without `segmentation` loads, simulates and reports exactly as before (round-trip test).
8. Validation on the local targets: infer with both `--segmenter alignment` and `--segmenter consensus`, compare the field tables of the reports and the `fidelity` numbers. The result goes into the local results directory only.

Criteria 4 and 5 are not met by the rules above: `consensus` stays opt-in and `alignment` is the default of `--segmenter` until they are. Instead of the targets, the tests assert the measured floors (`mixseg` consensus F1 at least 0.62 and not below alignment, `xorlen` at least 0.15, every other corpus not below alignment), so a regression fails; the measured values are in the report of the unit.

## Out of scope

- Clustering of segments across types to infer field types (the second half of the NEMESYS follow-up work).
- Using `delta` on text tokens or JSON bodies.
- Sub-fields of a variable region whose offset varies and that end in no delimiter (they are reported as disputed, not represented).
- Changing the alignment scores or limits.

## Files and ownership

Owner: `crates/camazotz-infer` (new modules `segment_delta.rs` and `segment_consensus.rs`, call site in `fields.rs::infer_type`), `crates/camazotz-spec/src/message.rs` (optional `segmentation`), `docs/spec-format.md` (a section on `segmentation` and its validation lines, added beside the sections the `tlv` unit writes), `crates/camazotz-cli/src/commands/infer.rs` (`--segmenter`), `crates/camazotz-emit/src/report.rs` (segmentation subsection), `crates/camazotz-review` (boundary marker). [nested.md](nested.md) also adds a section to `report.rs` and a module to `camazotz-spec`; both changes are additive and independent. The nested-structure detectors run after the field stage and read its fields, whichever segmenter produced them.
