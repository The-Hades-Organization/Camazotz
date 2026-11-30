# Kaitai, nom and fuzzing outputs

Three `emit` subcommands turn a specification into a description other tools read. Each writes only what the
specification can express; the rest becomes comments or documentation, and stderr says how many parts that was.

| Command | Flags | Output |
|---|---|---|
| `emit kaitai` | `--spec FILE`, `--name NAME`, `-o FILE` | One `.ksy` file (standard output by default) |
| `emit nom` | `--spec FILE`, `-o DIR`, `--name NAME`, `--capture FILE` | A Rust crate with a `nom` 8 parser |
| `emit fuzz` | `--spec FILE`, `-o DIR`, `--direction`, `--max-depth N` | `grammar.json`, `fixups.json`, `README.md` |

- `--name` is a Kaitai id (`emit kaitai`, default: the protocol name) or a crate name (`emit nom`, default
  `<protocol>-parser`). An invalid name exits `2`; a specification without message types exits `1`.
- `emit nom --capture` stores recorded messages as tests of the generated crate; sensitive fields are zeroed. A message is left out when the extent of one of its sensitive fields is not known.
  Without it the crate keeps only tests it can build from the specification.
- `emit fuzz --direction` picks `client_to_device` (default) or `device_to_client`. `--max-depth` (1 to 64, default
  16) bounds nested blocks.
- A directory given with `-o` is written over, except files the generator does not write.

## Fuzzing grammar

`grammar.json` maps each rule to a list of alternatives. A delimited field is generated at its reference width and the
next field supplies the delimiter. A JSON body gets up to 8 documents built from its schema. `fixups.json` lists what a
fuzzer must recompute after mutation: sizes (with the measured `offset` and `width` for a `next_field` size), counters,
checksums, record counts (`{"kind": "count", ...}`) and the lengths of nested blocks, which the generator fences with the
private characters U+E000 and U+E001 and a `tlv` rule replaces by the encoded length, inner blocks first.

See [v0.3.0/emit.md](v0.3.0/emit.md) for the table of what each output expresses.
