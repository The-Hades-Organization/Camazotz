# Kaitai, Rust parser and fuzzing grammar (unit `emite`)

Status: in review.

## Problem

A specification can become a report, a diagram, a simulator crate and a Lua dissector. Three uses are still missing: reading the protocol in the Kaitai tools, parsing it from Rust code without the Camazotz runtime, and fuzzing an implementation of it. This unit adds `emit kaitai`, `emit nom` and `emit fuzz`, and states for each output which parts of the specification it can express and which become comments.

## What exists today

| Piece | Where | State |
|---|---|---|
| `emit` subcommands | `crates/camazotz-cli/src/commands/emit.rs` (`EmitCommand`: `report`, `diagram`, `simulator`, `dissector`) | Each takes `--spec`; outputs go to `-o` (file or directory) or standard output |
| Generators | `crates/camazotz-emit/src/{report,diagram,dissector,dissector_lua,simulator}.rs` | Pure functions from `Spec` (and context) to text or files |
| Generated crate test | `crates/camazotz-cli/tests/emit_simulator.rs` | Builds the generated crate with `cargo build --offline`, `RUSTFLAGS=-D warnings` |
| Dissector snapshots | `crates/camazotz-cli/tests/dissector.rs` | Golden files, `UPDATE_SNAPSHOTS=1` to rewrite |
| Stream framing | `crates/camazotz-spec/src/framing.rs` | Only the header-block framing is stored; a length prefix is a field with a `size` rule |
| Nested structures | [nested.md](nested.md) | Optional `structures` section (`tlv`, `records`) |

## CLI contract

| Command | Flags | Output |
|---|---|---|
| `emit kaitai` | `--spec FILE`, `--name NAME` (Kaitai id, default from `protocol.name`), `-o FILE` | One `.ksy` file, standard output by default |
| `emit nom` | `--spec FILE`, `-o DIR` (required), `--name NAME` (crate name, default `<protocol>-parser`), `--capture FILE` with the target options of `infer` | A Rust crate |
| `emit fuzz` | `--spec FILE`, `-o DIR` (required), `--direction client_to_device\|device_to_client` (default `client_to_device`), `--max-depth N` (1 to 64, default 16) | `grammar.json`, `fixups.json`, `README.md` |

- Names are normalised the way the dissector does it today: Kaitai ids and Rust identifiers to `[a-z][a-z0-9_]*`, crate names to letters, digits, `-` and `_`. An invalid `--name` exits `2`.
- A specification with no message type exits `1` with `specification has no message type`.
- Each command prints on stderr how many parts went to comments: `kaitai: 7 rule(s) and 1 state machine kept as documentation only`.
- An existing `-o DIR` is written over, except files the user added (any file the generator does not write is left alone), as `emit simulator` does.
- No new exit code.

## What each output expresses

| Specification part | `emit kaitai` | `emit nom` | `emit fuzz` |
|---|---|---|---|
| Message type with opcode | Case of a `switch-on` on the opcode field | Variant of `Message`, chosen by opcode | Alternative of `<message>` |
| Type with a text key | `switch-on` on the key token (`str` with `terminator`) | Variant chosen by token | Alternative |
| Type with neither | Own type, not in the switch; `doc` says so | `parse_<type>` function, tried in order after the dispatch fails | Alternative |
| Fixed numeric field (1, 2, 4, 8 bytes) | `u1`, `u2be`, `u4le`... | `be_u16`, `le_u32`... | Byte terminals |
| Other fixed width | `size: n` | `take(n)` | `n` byte terminals |
| `delimiter` | `terminator`, `include: false`, `consume: false` | `take_till` | Bytes without the delimiter, then the delimiter |
| `constant` | `contents` | `tag` | Literal |
| `enumeration` | `enum` with the values | Integer plus `pub const` per value; unknown values are kept, not rejected | One literal per value, plus one random value with weight 1 in 10 |
| `variants` | `doc` with the values | Bytes plus `pub const` | One literal per value |
| `string` | `str` with `encoding` | `&str` (UTF-8 checked) or bytes for other encodings | Printable bytes |
| `size` rule | `size` expression on the measured span (`whole_message`, `after_field`, `next_field`, scale and delta) | Length-checked `take` | Random bytes, then a fixup |
| `counter`, `timestamp`, `session_id`, `volatile` | `doc` | Doc comment | Random value of the width, plus a fixup for `counter` |
| `echo` | `doc` naming the request field | Doc comment | Random value; the grammar has no request context |
| `checksum` | `doc` with algorithm, range and position | `verify_checksum()` on the message for the algorithms `camazotz-sim` computes | Random bytes, then a fixup |
| JSON body | `str`, `size-eos`, `doc` with the schema | Bytes plus doc comment | One literal per recorded example (at most 8), masked |
| `structures` (`tlv`) | Recursive type: tag, length (`short_long` as a computed `len` instance), `switch-on` by tag, `repeat: eos` | Recursive function with a depth limit of `max_depth` | Recursive nonterminals, depth bounded by `--max-depth` |
| `structures` (`records`) | `repeat: expr` with the count field, or `repeat: eos` | `count` / `many0` | `<record>` repeated 0 to 8 times, then a fixup of the count |
| Header-block framing | `doc` | Parse the header block and the body by `length_header` | Header lines as literals, length by fixup |
| States | `doc` on the top-level type | `pub const TRANSITIONS: &[(&str, &str, &str)]` | `<session>`: sequences of messages of `--direction` that follow the state machine, at most 32 messages |
| Selectors, timing, data, actions, overrides, fidelity, `segmentation` | Not emitted | Not emitted | Not emitted |
| Sensitive fields | `doc`: `masked (<kind>)`; no recorded value is written | Same | Random value; no recorded value is written |

Endianness: Kaitai `meta.endian` is set when every numeric field agrees; otherwise each field carries its own. A message type of the `device_to_client` direction is a type of the same `.ksy`; the top-level type parses `client_to_device`, and its `doc` names the other one.

## Fuzzing grammar format

`grammar.json` uses the JSON grammar format of grammar-based fuzzers: an object whose keys are nonterminals in angle brackets, each mapped to a list of alternatives, each alternative a list of symbols; a symbol in angle brackets is a nonterminal, any other string is a terminal. The start symbol is `<start>`.

```json
{
  "<start>": [["<session>"], ["<message>"]],
  "<message>": [["<get_item>"], ["<set_item>"]],
  "<get_item>": [["\u0000\u0004", "\u0001", "<request_id>", "<item_id>"]],
  "<request_id>": [["<byte>", "<byte>"]],
  "<byte>": [["\u0000"], ["\u0001"], ["..."], ["ÿ"]]
}
```

Why this format: it is open and plain JSON, several grammar-based fuzzers and the reference textbook on grammar fuzzing read it as it is, and it needs no tool of ours to be useful. The alternatives were an XML data model tied to one fuzzer, and ABNF, which has no common binary convention and few fuzzers that read it.

Rules the generator follows, written in `README.md`:

- **Bytes.** A terminal is a JSON string whose code points are all between U+0000 and U+00FF; each code point is one byte (Latin-1). A harness must encode the output as Latin-1, not UTF-8.
- **Fixups.** Length, count, counter and checksum values cannot be expressed in a context-free grammar. `fixups.json` lists them per message nonterminal, applied after generation in the order written: each fixup is the field's `offset`, `width` and `endianness` plus its `rule` exactly as the specification writes it (`size`, `counter`, `checksum`), and for a record list the count field. Example: `{"message": "<get_item>", "fixups": [{"offset": 0, "width": 2, "endianness": "big", "rule": {"kind": "size", "span": "after_field", "scale": 1, "delta": 0}}]}`. Checksums go last, so they cover the fixed lengths. A message without its fixups is still in the language; it is just likely to be rejected early by the target.
- **Nested blocks.** A block inside another has no fixed offset, so the generator writes the value of each block between the private markers U+E000 and U+E001 (outside Latin-1). The `tlv` rule `{"kind": "tlv", "tag": {...}, "length": {...}, "constructed": [...], "open": "\ue000", "close": "\ue001"}` (entry `offset`: where the blocks start; `tag` and `length` as the specification writes them, `constructed` the block paths that hold blocks) tells the harness to replace each pair of markers by the length of the value between them, in the `short_long` or `fixed` form, inner blocks first. It runs before every other fixup of the message, so later offsets are those of the final bytes.
- **Weights.** None. Every alternative is equally likely in the format; the generator repeats an alternative to weigh it only for the random enumeration value above.

## Validation in tests

| Output | Test |
|---|---|
| Kaitai | (1) Golden file per corpus protocol, as the dissector snapshots. (2) The generator builds the `.ksy` from a typed model (`KsyType`, `KsySeq`, ...); an interpreter of that model in the test module of `camazotz-emit` parses every message of the corpus capture and must reach the end of the message, with the type the specification assigns. (3) When `kaitai-struct-compiler` is on `PATH`, the test also compiles the file (`--target python`, output in a temporary directory) and must succeed; when it is absent the test prints `kaitai-struct-compiler not found: compile check skipped` and passes. No YAML or Kaitai crate is added |
| nom | `emit nom --capture` on the corpus capture writes `tests/recorded.rs` and `tests/messages.txt` (up to 200 messages, hex, direction and expected type, sensitive values masked) into the crate. The repository test runs `cargo test --offline` in it with `RUSTFLAGS=-D warnings`: every message parses, consumes all its bytes and gets the expected type |
| fuzz | The test expands `<message>` 1 000 times with a fixed seed, applies the fixups, encodes Latin-1, and each result must be matched to a type of the same direction by the simulator's request matcher. `<session>` is expanded 100 times and each sequence must be accepted by the state machine |

## Dependencies

`nom` (version 8) is added as a dev-dependency of `camazotz-cli`, only so that it is in `Cargo.lock` and in the local registry when the test builds the generated crate offline. The generated crate depends on `nom = "8"` and nothing else. `camazotz-emit` itself writes text and needs no new dependency.

## Specification format

No change.

## Synthetic corpus

No new corpus. The tests run on `corpus/modbus` (opcode, fixed fields), `corpus/crcframe` (checksum), `corpus/textrpc` (text key, delimiters), `corpus/nesttlv` ([nested.md](nested.md)) and `corpus/mixseg` ([segment.md](segment.md)).

## Acceptance criteria

1. Unit tests: each row of the expressibility table, on a hand-made specification, gives the listed construct in each output.
2. Kaitai: the model interpreter parses 100% of the messages of the five corpus captures to the end with the right type; golden files committed.
3. nom: the generated crate builds and its tests pass offline with `-D warnings` for the five corpus captures.
4. fuzz: 100% of 1 000 generated messages per corpus protocol are matched to a type; 100% of 100 sessions are accepted by the state machine.
5. On `corpus/nesttlv`, the three outputs parse or generate the nested blocks to depth 3 and above, and a generated message with a value longer than 127 bytes has its length in the long form after the fixups.
6. No recorded value of a field marked sensitive appears in any output (test with a specification that has a masked serial).
7. Validation on the local targets: emit the three outputs for each inferred specification; the nom crate parses the target capture, and, where `kaitai-struct-compiler` is installed, the `.ksy` compiles. The result goes into the local results directory only.

## Out of scope

- Running a fuzzer, or sending generated messages to a target (that is active mode, v0.4.0, see [roadmap](../roadmap.md#v040-active-modes-and-other-buses)).
- Serialisers in the generated crate (it parses only).
- Kaitai `process` routines for checksums or decryption.
- Grammars in other formats.

## Files and ownership

Owner: `crates/camazotz-emit` (new modules `kaitai.rs`, `nom_crate.rs`, `fuzz.rs`), `crates/camazotz-cli/src/commands/emit.rs` (three new subcommands), `crates/camazotz-cli/Cargo.toml` (dev-dependency `nom`), `crates/camazotz-cli/tests` (new test files). Reads `structures` from [nested.md](nested.md) without changing them; the `tlv` unit lands first, and the structure rows of the table are tested once it is in.

## Implementation notes

- The Kaitai interpreter used by the tests is public in `camazotz-emit`, so the golden files and the corpus parse test share it.
- A delimited field is generated at its reference width; the next field supplies the delimiter byte.
- `emit fuzz` reads only `--spec`: a JSON body gets up to 8 documents built from the body schema (constants, enumeration values, typed placeholders).
- `fixups.json` additions, all optional: `measures` (`offset`, `width`) on a `next_field` size fixup; the rule `{"kind": "count", "record_offset": N, "record_width": W}` for a record list; the rule `tlv` (`tag`, `length`, `constructed`, `open`, `close`) for nested blocks, whose values the generator fences with U+E000 and U+E001.
- Limits: header-block framing is not part of the fuzz grammar; on `corpus/modbus` the Kaitai output covers the messages the specification explains and leaves the rest out.
