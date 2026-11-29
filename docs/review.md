# View and review

`camazotz view` shows a specification over the messages of a capture; `camazotz review` does the same and lets you correct the inference. Both match each message to a message type (opcode, text key, constants; the most specific type wins) and show the bytes by field.

## View

```
camazotz view --spec spec.json capture.pcap [--plain] [--type ID] [--message N] [--samples N] [--color auto|always|never]
```

With a terminal the view is interactive and read-only. Without one, or with `--plain`, it prints text: for each message the type, the bytes in rows of 16, and a table of fields (name, byte range, class, decoded value, confidence). `--color` paints each byte by the class of its field; without colour, a line under each row of bytes carries the letter of the field class (`C` constant, `V` variants, `S` size, `N` counter, `E` enumeration, `T` string, `O` echo, `D` timestamp, `L` volatile, `K` checksum, `I` session id, `?` unknown, `.` outside any field). `--samples` limits the messages shown per type (default 3); `--type` and `--message` (1 is the first) select.

## Review

```
camazotz review --spec spec.json capture.pcap [-o reviewed.json]
```

Needs a terminal. Keys: `j`/`k` message, `h`/`l` field, `r` rename, `c` class, `m` merge with the next field, `s` split, `w` resize, `u` undo, `q` quit and save. The class is one of `unknown`, `constant`, `string`, `volatile`, `counter`, `size[:whole|after|next]`, `timestamp:<date_dmy|time_hms|iso8601>`, `enumeration`; `constant` and `enumeration` take their values from the messages of the type. An edit the specification would not accept is refused with the reason and nothing changes.

Edits are saved in the `overrides` section ([spec-format.md](spec-format.md#overrides)). Nothing is written when there were no changes.

## Reanalysis

`camazotz infer capture.pcap -o spec.json` reads the `overrides` of an existing `spec.json` (or of `--overrides FILE`) and reapplies them over the fresh inference; the summary has an `Overrides: N applied, M not matched` line. An unreadable existing output is an error that says to move it away or pass `--overrides`.
