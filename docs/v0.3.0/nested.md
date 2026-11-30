# Nested structures: TLV blocks and record lists (unit `tlv`)

Status: in review.

## Problem

The field stage sees a message as a flat row of fields. A message made of tag-length-value blocks, with blocks inside blocks and lists of records, comes out as one variable region of class `unknown`. The simulator then replays it as recorded, and when a value inside changes width (an echoed request id, a stored value of another size) every length that encloses it is wrong: the inner length, the length of each enclosing block and the message size.

## What exists today

| Piece | Where | State |
|---|---|---|
| Field split | `crates/camazotz-infer/src/fields.rs` (`infer_fields`, `infer_type`), `align.rs` | Flat fields; a variable region is one field (`FieldLength::Variable`). Alignment covers the first 256 bytes (`MAX_ALIGN_BYTES`) |
| Size detector | `crates/camazotz-infer/src/detect_size.rs` | One size field per message, with `SizeRule { span, scale, delta }`, `span` in `whole_message`, `after_field`, `next_field` |
| Field model | `crates/camazotz-spec/src/field.rs` | `Field`, `SemanticClass`, `FieldRule` |
| Precedent for a nested description | `bodies` (`crates/camazotz-spec/src/body.rs`, `docs/spec-format.md` "JSON bodies") | A body is addressed by `message` and `field` index, its values by a path. This unit follows the same shape |
| Response assembly | `crates/camazotz-sim/src/dynamic.rs` (`assemble`) | Rewrites echo and timestamp at their new width, re-resolves the layout once, then recomputes size, counter, session id and checksum. One level only |

## Encodings covered

| Part | Forms |
|---|---|
| Tag | Fixed width of 1, 2 or 4 bytes; or `base128`: a byte with the high bit set continues the tag into the next byte (multi-byte tags) |
| Length | `fixed`: 1, 2 or 4 bytes with an endianness. `short_long`: one byte below `0x80` is the length; a byte `0x80 + n` (n from 1 to 4) says the length follows in n big-endian bytes. Indefinite form (`0x80` alone) is out of scope |
| Value | Bytes; or another block sequence (constructed); or an identifier coded in base 128 (each group of 7 bits, high bit set on every byte but the last) |

A record list is a run of records of the same layout: either preceded by a count field, or filling the rest of an enclosing span.

## Specification format

New optional top-level array `structures`, absent when empty. A specification without it loads and behaves as before; a reader that does not know it treats the field as it is in `fields`. `schema_version` stays 1. The text of `docs/spec-format.md` is written by this unit.

```json
"structures": [
  {
    "message": "get-response",
    "field": 3,
    "kind": "tlv",
    "tag": { "form": "fixed", "width": 1 },
    "length": { "form": "short_long" },
    "max_depth": 4,
    "nodes": [
      { "path": "/30", "constructed": true, "occurs": "one" },
      { "path": "/30/02", "class": "echo", "request_path": "/30/02", "confidence": 0.95, "evidence": [1, 5] },
      { "path": "/30/30", "constructed": true, "occurs": "many" },
      { "path": "/30/30[]/06", "class": "identifier", "encoding": "base128", "confidence": 0.9, "evidence": [1] },
      { "path": "/30/30[]/04", "class": "unknown", "length_range": { "min": 0, "max": 64 } }
    ]
  },
  {
    "message": "table-response",
    "field": 4,
    "kind": "records",
    "count_field": 3,
    "record": [
      { "name": "row", "offset": 0, "width": 2, "endianness": "big", "class": "counter", "confidence": 0.9, "evidence": [2] },
      { "name": "value", "offset": 2, "width": 4, "endianness": "big", "class": "unknown", "confidence": 0.7, "evidence": [2] }
    ]
  }
]
```

| Key | Meaning |
|---|---|
| `message`, `field` | Type `id` and index, in its `fields`, of the field that holds the structure. The structure starts at that field's offset and ends at the end of that field |
| `kind` | `tlv` or `records` |
| `tag` | `tlv` only. `form`: `fixed` (`width` 1, 2 or 4, `endianness` when wider than 1) or `base128` |
| `length` | `tlv` only. `form`: `fixed` (`width`, `endianness`) or `short_long` |
| `max_depth` | `tlv` only. Deepest nesting seen, 1 to 8. A reader refuses to walk deeper |
| `nodes[].path` | Stable identifier of a node: `/` followed by the tag in lowercase hex, one step per level. `[]` after a step means the tag repeats at that level (like `[]` in JSON paths). Never renamed once published |
| `nodes[].constructed` | The value is itself a block sequence |
| `nodes[].occurs` | `one`, `optional` or `many` |
| `nodes[].class` | For leaf values: `constant` (`value`), `enumeration` (`values`), `counter`, `echo` (`request_path` in the paired request structure, or `request_field`), `identifier` (`encoding`: `base128`), `string` (`encoding`), `volatile` or `unknown` |
| `nodes[].length_range` | Smallest and largest value length seen |
| `count_field` | `records` only, optional: index in the type's `fields` of the field holding the number of records. Absent: the records fill the field |
| `record` | `records` only: the fields of one record, with the keys of a message field, offsets from the record start |
| `confidence`, `evidence` | As in a message field |

The field that holds the structure keeps its own class (`unknown` with `delimiter` absent and `width` of the reference message). The outer size field of the message keeps its existing `size` rule.

**Validation** (added to the list in `docs/spec-format.md`): a structure names a type or field that does not exist; two structures name the same field; a path does not start with `/`, repeats, or names a parent that is not `constructed`; `max_depth` outside 1 to 8 or below the depth of a path; a `fixed` tag or length of width other than 1, 2 or 4; `short_long` on a tag; an `echo` node whose type has no `responds_to`, or whose `request_path` is not a node of a structure of the request type; a `count_field` that does not exist or is not before `field`; a record field with width 0.

## Inference

New detector `detect_tlv` (own module, own tests), run after the field stage on every type whose fields include a variable region or a region longer than 8 bytes:

1. For each candidate encoding (tag `fixed` 1 or `base128`; length `short_long`, `fixed` 1, `fixed` 2 big-endian), parse the region of every message as a block sequence. The candidate holds when it consumes the region exactly in at least 95% of the messages and in at least 3 messages.
2. A value is `constructed` when it parses exactly as a block sequence under the same encoding in every message where the tag appears, recursively, down to depth 8. Recursion and total node count per message (4096) are capped; a message over the cap leaves the type flat with a warning.
3. Among the candidates that hold, the one that consumes more messages wins; between candidates that consume the same number, the one with the fewest leaf bytes left unexplained, then the deeper tree, then `short_long`. A base-128 tag is at most 5 bytes. When one encoding covers more than half of the structured messages, a type that picked another one takes it too, as long as it closes at least the same messages.
4. Leaf classes reuse the existing detectors on the leaf values grouped by path (constant, enumeration, counter, string), plus echo against the paired request structure and `identifier` when every value of a path is valid base 128 and ends with a byte below `0x80`.

New detector `detect_records`: a field followed by a region whose length equals `count * k + c` in every message, for a constant record width `k` from 1 to 64 and `c` 0, gives a `records` structure; the record is split with the existing fixed-width field split on the stacked records.

Both detectors must not fire on the existing corpus types where the truth has no nesting: `textrpc`, `crcframe`, `modbus` and `mqtt` keep the specification they have today, and a test asserts it.

## Report

`emit report` prints each structure under its message as an indented tree: path, class, length range, an example value (hex, or the decoded identifier as dotted decimal numbers for `base128`), and `masked (<kind>)` for sensitive values. `camazotz view` colours the node bytes by class and the tag and length bytes as `size`.

## Simulator

The response is assembled from the recorded one as today, with one change in `assemble`: when a structure is present, the field that holds it is rebuilt from its tree.

1. Parse the recorded field into the tree with the structure's encoding.
2. Write the dynamic leaves: `echo` copies the value bytes of `request_path` from the request being answered (any width); `counter` advances; stored data (N3 links that name a node, `target: "tlv"` with a `path`) replaces the value.
3. Re-encode bottom up: each length is written with the new value length, in the same form as recorded. With `short_long`, a length that crosses 127 moves to the long form with the smallest byte count, and back. A `fixed` length that no longer fits fails the response.
4. A `records` structure with a `count_field` writes the new count.
5. Then the existing order continues: message size, counter, session id, checksum.

A tree that does not parse, a value that does not fit a fixed length, or a depth over `max_depth` falls back to replay with `plan_did_not_reproduce`. The plan is accepted only if rebuilding every recorded response from its own recorded request gives the recorded bytes.

The data model gains a link target: `target: "tlv"` with `path`, beside `json` and `field` ([spec-format.md](../spec-format.md#data)). Additive.

## Request types that share the outer tag

When the outer tag is shared, the types have no opcode of their own and the simulator used to answer `unknown_request` to all of them. The optional `tlv_keys` array ([spec-format.md](../spec-format.md#type-keys-by-tlv-node)) records, per request type, the depth-2 node that separates it. `camazotz-infer` (`node_key.rs`, after `with_structures`) gathers the tag, or the short leaf value, of each direct child of the outer block; a candidate becomes the key of a type when it is in at least 90% of its messages and at most 10% of those of the others, and the group gets keys all or nothing. The simulator (`classify_in`) matches a request by its key first and recomputes the nested lengths as for any other structure. Type inference also links a response type that answers several request types of the same outer tag (one response tag for every request), by the echoed id or, without it, by session order when every session alternates one request and one response.

When the responses also share the depth-2 tag, nothing but the content tells them apart, so they are one response type (at least 4 responses; the requests must use two or more depth-2 tags). The id echoed inside the blocks links each one to its request: the pairing looks for the value by child position, not by byte offset, so short and long length forms do not move it. When a fixed byte window pairs only part of the responses because a longer header shifts the id, a block after the first child replaces it, but only if it keeps every pair of the window and adds more. When it is the only response type it has no opcode and is keyed by its depth-2 block; with other response types the opcode stays, because it is what classifies them. Its `echo` leaves use `*` for the step that differs between request types (`/30/*/02`), and the simulator picks the recorded response by the pair and rewrites the id and the enclosing lengths. With an echoed id every pair is proven, so a request type that is only a few percent of the shared response (a write) is linked too; the 10% floor applies only to pairs found by session order. The minimum number of pairs for an `echo` leaf counts all the linked request types together, so a rare one does not remove the echo of the others. Corpus `tlvwrite` (`corpus/scripts/generate_tlvwrite.py`) covers both, and the copied bindings of a write response ([spec-format.md](../spec-format.md), "Copied blocks").

Limits: `diff` (`compare`, `coverage`) and `view`/`review` still match types without the keys; over a stream transport a request split inside the envelope before the key node arrives is not held back for more bytes.

## Synthetic corpus: `tlvkeyed`

Three request types (get, get-next, set) under one outer tag `0x30`, separated only by the tag of the request block (`0xa0`, `0xa1`, `0xa3`), and one response tag (`0xa2`) for all, generated by `corpus/scripts/generate_tlvkeyed.py` (fixed seed, `--check`).

## Synthetic corpus: `tlvshared`

Four request types (get, get-next, set, bulk) separated only by the tag of the request block, and every response with the same depth-2 tag and the 4-byte id of its request. Requests leave in bursts and part of the responses come back out of order, generated by `corpus/scripts/generate_tlvshared.py` (fixed seed, `--check`).

## Synthetic corpus: `tlvshortid`

Two read request types (get, get-next) with a 1-byte echoed id. 2.5% of the requests are long enough to need the long length form; the others also close with a fixed 1-byte length. Generated by `corpus/scripts/generate_tlvshortid.py` (fixed seed, `--check`).

## Synthetic corpus: `nesttlv`

A fictitious management agent over UDP whose messages are nested tag-length-value blocks, generated by `corpus/scripts/generate_nesttlv.py` (no third-party packages, fixed seed, `--check`). UDP keeps framing out of the way: one datagram, one message.

| Property | Content |
|---|---|
| Outer block | tag `0x30`, `short_long` length, holding: version (tag `0x02`), a community-like token (tag `0x04`, fictitious), and a request block |
| Request block | request id (tag `0x02`, minimal-length integer: 1 to 4 bytes, so its width varies), status and index, then a list of bindings |
| Binding | constructed `0x30`: an identifier (tag `0x06`, base 128, 4 to 12 groups) and a value (integer, string or empty) |
| Long form | at least 20% of the responses exceed 127 bytes, so their outer lengths use `0x81 xx` or `0x82 xx xx` |
| Echo | the response repeats the request id and the identifiers of the request bindings |
| Records | a second request type answers with a fixed-width record table preceded by a 1-byte count |
| Size | about 240 datagrams in `capture.pcap`, `truth.json` with every node path and its class, `NOTES.md` |

## Acceptance criteria

1. Unit tests of the detectors: each encoding form parsed and refused on a near miss; a record list with and without a count; caps on depth and node count; and the no-fire test on `textrpc`, `crcframe`, `modbus` and `mqtt`.
2. Unit tests of the re-encoder: an echoed id that grows from 1 to 3 bytes makes the outer length cross from short to long form and the message stays parseable; a shrink goes back to short form.
3. `infer` on `corpus/nesttlv` finds the `tlv` structure with at least 90% of the true leaf paths and their class, and the `records` structure with the right record width.
4. `fidelity --spec <inferred> corpus/nesttlv/capture.pcap --min-percent 95` exits `0`; `request_keyed` is at least 95%.
5. e2e: `simulate` on loopback, a request with a request id of a width never recorded gets a response that parses, echoes the id, and has every length right (checked by an independent parser in the test).
6. A specification written before this unit (any corpus spec) loads, validates and is written back byte for byte.
7. Validation on the local targets with nested blocks: the report shows the tree and `fidelity` N1 does not drop against the previous release.

## Out of scope

- Indefinite length (end-of-contents marker) and the canonical encoding rules of any standard.
- Bit-level fields inside a value (flags packed in one byte).
- Structures that start in one message and continue in another.
- `emit dissector` for structures (the Lua dissector prints the field as bytes); `emit kaitai` covers it ([emit.md](emit.md)).

## Files and ownership

Owner: `crates/camazotz-spec` (new `structure` module and validation), `docs/spec-format.md` (section "Nested structures" and the validation list), `crates/camazotz-infer` (new `detect_tlv`, `detect_records`, wiring after `detect_fields`), `crates/camazotz-sim/src/dynamic.rs` (rebuild step in `assemble`), `crates/camazotz-emit/src/report.rs` (tree section), `crates/camazotz-review` (colours). [emit.md](emit.md) reads `structures`; it does not change them.
