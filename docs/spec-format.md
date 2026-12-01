# Specification format

The specification is one JSON file, the single source of every Camazotz output ([architecture.md](architecture.md)). The model lives in `crates/camazotz-spec`; this page describes what ends up on disk. v0.1.0 covers protocol, message types, fields and the per-response fidelity record. Checksums and session ids arrived in v0.2.0 as additions; the state machine follows in the same release.

## Schema version

`schema_version` is the first key of the file and the only thing a reader checks before interpreting the rest. The current version is **1**.

- A reader that finds another number stops with `unsupported schema version`, without trying to read the remaining keys.
- Adding an optional key or an enum value does not change the version. Removing a key, renaming one or changing what it means does.

## Shape

```json
{
  "schema_version": 1,
  "protocol": {
    "name": "target-01",
    "transport": "tcp",
    "device_role": "server",
    "port": 9000
  },
  "messages": [
    {
      "id": "read-request",
      "opcode": { "offset": 0, "width": 1, "endianness": "big", "value": 16 },
      "direction": "client_to_device",
      "role": "request",
      "fields": [
        {
          "name": "magic", "offset": 0, "width": 2, "endianness": "big",
          "class": "constant", "value": "cafe",
          "confidence": 0.98, "evidence": [0, 3, 7]
        }
      ]
    },
    {
      "id": "read-response",
      "direction": "device_to_client",
      "role": "response",
      "responds_to": "read-request",
      "fidelity": { "level": "replay", "fallback_reason": "unlinked_write" },
      "fields": []
    }
  ]
}
```

## Protocol

| Key | Values | Meaning |
|---|---|---|
| `name` | string | Neutral name chosen by the user, such as `target-01` |
| `transport` | `tcp`, `udp` | |
| `device_role` | `server`, `client` | `server`: the client connects to the device. `client`: the device dials out |
| `port` | integer, optional | Server-side port, when known |
| `decryption` | object, optional | Written by `infer` when a decryption step produced the dataset; see below |

### Decryption

`protocol.decryption` records that the specification describes the plaintext of an encrypted protocol. Absent: the traffic was read as captured. `schema_version` stays 1 and older specifications load unchanged.

| Key | Values |
|---|---|
| `method` | `tls` or `plugin` |
| `versions` | `tls` only: the TLS versions seen in the decrypted sessions, `["1.2", "1.3"]` |
| `name` | `plugin` only: the name the plugin gave in its first answer (`[a-z0-9-]`, 1 to 32 characters) |

No key, secret or plugin path is written. `simulate` serves plaintext and prints a note at startup saying so; `emit report` adds a `Decryption` row to the overview. See [v0.3.0/decrypt.md](v0.3.0/decrypt.md).

## Message type

| Key | Values | Meaning |
|---|---|---|
| `id` | string | Unique in the file |
| `opcode` | object, optional | `offset`, `width`, `endianness`, optional `mask`, `value` of the field that identifies the type. `mask` selects the bits that carry the type (the rest are flags, for example `240` for the high nibble of a byte) and `value` is stored already masked; when `mask` is absent the whole field is the type. Absent when the protocol has none |
| `type_key` | object, optional | Textual type key for text/hybrid protocols with no binary opcode: `index` (0-based position of the token), `separator` (byte that splits the header into tokens: `0` NUL, `32` space, `47` `/`) and `value` (the token in this type, for example a resource path). The header is the first 128 bytes. Request and response types of one exchange carry the same key. Absent when the type comes from an opcode or from structure only |
| `direction` | `client_to_device`, `device_to_client` | |
| `role` | `request`, `response` | |
| `responds_to` | string, optional | `id` of the request type. Only on responses, and it must exist |
| `responds_to_also` | array of strings, optional | Further request types the same response type answers, besides `responds_to`. For protocols whose response carries no method (JSON per line: `{"id":N,"result":[...]}`), where one response type answers every method. Only on a response that has `responds_to`, which keeps the most frequent request type; each `id` must be a request type of the opposite direction, listed once. Absent in a specification written before the field existed, which reads and behaves as before. See [Response to several request types](#response-to-several-request-types) |
| `answered_opcodes` | array of integers, optional | Only on a request whose `opcode` has a `mask`: the values of the whole opcode field (flag bits included) that get a response. For protocols where the flag bits decide whether the device answers (the QoS of a publication), without one type per flag combination. Empty or absent: every value of the type is answered, as in a specification written before the field existed. Each value must equal `value` under `mask`. The simulator stays silent on a request whose whole opcode is not listed; `infer` writes the list when some values of the type are answered and others are not. See [Answered opcode values](#answered-opcode-values) |
| `fidelity` | object, optional | Level and fallback reason of the simulator's answer to this type. Only on responses |
| `initiative` | object, optional | Present only when the recording shows the device sending this type without being asked: `basis` (`first_of_session`: first device message of a session with no request before it; `unsolicited_repeated`: it appears with no pending request on more than one occasion) and `evidence` (indices of the recorded messages that show it, optional). Only on `device_to_client` types. The simulator sends on its own only the types marked this way, in the recorded order and rhythm; every other device message is sent only in answer to a request. A specification without it makes the simulator wait for the first request |
| `fields` | array | In the order they appear in the message |

### Response to several request types

A response type answers the request types in `responds_to` and `responds_to_also`. `infer` writes the list when the response has no key of its own, the pairs it found answer requests of several types keyed by a JSON token (the method), and the id the request sends comes back in the response in almost every pair (a token that changes from one request to the next). The simulator then pairs a response with any of those request types, and an `echo` field must exist in every one of them. `emit report` lists all of them under "Responds to". A pairing by arrival order alone does not write the list, since nothing proves which method the response answers.

A response type of a header block protocol whose messages all open with a status line, and that has no opcode, is the exception: a status line names no operation, so `infer` links it to every request type it was paired with.

When those responses have no `type_key` either, `infer` splits them by the list of header names, in order and ignoring case, so that a value only some replies carry gets a field of its own. A list that continues another stays with it, as optional headers at the end: replies with `CSeq, Session` and `CSeq, Session, Stream-Info` are one type, replies with `CSeq, Public` are another. Responses with a `type_key` are not split, since two types with the same key could not be told apart.

### Answered opcode values

A type whose `opcode` has a `mask` covers every flag combination of that opcode. When the recording shows that only some of those values are answered, `infer` lists them in `answered_opcodes`: a value counts as answered when most of its requests have a response. The list is written only when it separates answered values from unanswered ones. The simulator classifies the request by the type as usual, advances the state machine, and sends nothing when the whole opcode is not in the list.

### Initiative inference

`infer` marks a device type with `initiative` only on evidence that the device speaks without being asked:

- a device message that arrives right after a client message, in most of the occurrences of its type, is a response, even when no request type pairs with it (this needs the arrival order of the capture; without it only the pairing counts);
- `unsolicited_repeated` also needs a rhythm that does not come from the client: the intervals between the type's messages in a session, with no client message in between, must be regular when there are enough of them to tell;
- a specification with no request type carries no initiative inferred from responses. `infer` then warns on stderr and, when the capture has messages on both sides, exits with code `4` (the specification is still written); `simulate` refuses a specification with no request type and no initiative.

## Field

| Key | Meaning |
|---|---|
| `name` | Name within the message type |
| `offset` | Byte position of the first byte, from the start of the message |
| `width` | Width in bytes, at least 1 |
| `endianness` | `big` or `little` |
| `class` | Semantic class, one of the table below. Its own keys sit next to it in the same object |
| `confidence` | Number from 0 to 1 inclusive |
| `evidence` | Indexes of the capture messages that support the classification |
| `rule` | Optional, only with `size`, `counter`, `echo`, `timestamp`, `checksum` or `session_id`: how to recompute the field, see below |
| `delimiter` | Optional byte value (0 to 255): the field has variable width and ends before the first occurrence of this byte, see below |
| `width_from` | Optional integer: index, in the same `fields` list, of an earlier field whose value is the width of this one, see below |

### Semantic classes

| `class` | Extra keys | Meaning |
|---|---|---|
| `constant` | `value`: hex string | Same bytes in every message of the type |
| `variants` | `values`: array of hex strings | Delimited token seen in a few forms in the type, the empty one among them (an optional parameter present in most messages and empty in others). Each value is a hex string, `""` for the empty token. Additive: a reader that does not know it can treat the field as `unknown` |
| `size` | none | Length of the message or of a part of it |
| `counter` | none | Grows with each message |
| `enumeration` | `values`: array of integers | Small closed set of observed values |
| `string` | `encoding`: `ascii` or `utf8` | Text |
| `echo` | none | Copy of a field of the paired request; the rule names which |
| `timestamp` | none | Date or time as text; the rule gives the format |
| `checksum` | none | Checksum or CRC over a range of the message, in the field itself; the rule gives algorithm, range and position. The simulator recomputes it after every other dynamic field |
| `session_id` | none | Identifier constant inside a session, different between sessions, present in requests and responses; the rule says who assigns it. The simulator keeps one per connection and a request is matched ignoring it |
| `volatile` | none | Text that changes per session and has no rule (for example an ephemeral `address:port` of the client). A simulator ignores it when matching a request |
| `unknown` | none | No detector explained the field |

### Variable-width fields

Text and hybrid protocols carry tokens whose width changes from message to message. A field with `delimiter` runs from where the previous field ended up to (not including) the first byte equal to `delimiter`, or to the end of the message when the byte does not occur. `offset` and `width` describe the reference message the field was inferred from; for any other message they are recomputed by walking the fields in order, keeping the gap between fields. A reader that does not know `delimiter` treats the field as fixed-width, which is exact only for messages of the reference length. In the file the field always has `width` of at least 1; in a message where the token is empty (two delimiters in a row) the walk gives it width 0, and the simulator accepts that.

A field with `width_from` runs from where the previous field ended for as many bytes as the value of the field it names (read as an unsigned integer in that field's `endianness`), as in a text preceded by its length. The named field comes earlier in the list, has fixed width of at most 8 bytes, and a field never has both `delimiter` and `width_from`. A value of 0 gives an empty field; a value that runs past the end of the message means the message does not fit the type. Offsets of the following fields are recomputed as for `delimiter`, and a reader that does not know `width_from` treats the field as fixed-width.

### Field rule

`rule` is an object tagged by `kind`. It is absent for every other class (including `volatile`), and a reader that does not know it can ignore it.

| `kind` | Keys | Meaning |
|---|---|---|
| `size` | `span`, `scale`, `delta` | `value * scale + delta` is the length in bytes of `span`. `span` is `whole_message`, `after_field` (from the end of the field to the end of the message) or `next_field` |
| `echo` | `request_field` | The field repeats field number `request_field` (position in the `fields` list, from 0) of the request type the message `responds_to`. A specification is rejected if the type has no `responds_to` or the position does not exist |
| `timestamp` | `format` | Text format: `date_dmy` (`dd/mm/yyyy`), `time_hms` (`hh:mm:ss`) or `iso8601` (date and time such as `2025-03-01T12:30:45`, fraction and zone optional) |
| `checksum` | `algorithm`, `start`, `position`, `endianness` | The field holds `algorithm` applied to the bytes from `start` (counted from the start of the message) up to the first byte of the field. `algorithm` is tagged by `type`: `sum` (`bits`: 8 or 16), `twos_complement_sum` (`bits`: 8 or 16, the sum of the range plus the field is zero), `xor` (1 byte) or `crc` with the Rocksoft parameters `width` (16 or 32), `poly`, `init`, `reflect_in`, `reflect_out`, `xor_out` (a variant is a set of parameters, never a product name; the detector tries MODBUS, CCITT-FALSE, XMODEM, X-25, KERMIT, ARC, CRC-32 IEEE and Castagnoli). `position` is `end` (the field is the last `width` bytes) or `fixed` (at the field's `offset`); `endianness` is the byte order of the value on the wire. A specification is rejected if the algorithm width differs from the field width |
| `session_id` | `origin` | `client`: the client picks the value and the device repeats it. `device`: the device assigns it in its first response and the client repeats it afterwards |
| `counter` | `step`, `wrap`, `shared_across_types` | `step`: usual increment per message, absent when it varies. `wrap`: value at which the counter returns to zero, absent when the capture never showed it. `shared_across_types`: the sequence runs across message types of the same direction |

Hex strings use lowercase digits on output; uppercase is accepted on input. An odd number of digits is an error.

## Timing

Optional `timing` section, measured from the capture timestamps (absent when the source has none, for example a plain list of messages).

| Key | Content |
|---|---|
| `types[]` | Per message type: `message` (type `id`), `interval` (gap between consecutive messages of the type in one session: keepalive, polling; needs at least two gaps) and `response_time` (request to this response) |
| `idle_timeout` | Silence between the last message of a session and its close; only measured when the source reports closes (a capture does not) |
| `reconnect_delay` | End of a session to the start of the next one from the same device (the device that dials again) |

Each measure is `samples`, `mean_ms`, `stddev_ms`, `min_ms` and `max_ms`. A specification without `timing` loads as before.

## States

Optional `states` section: the conversation as a deterministic automaton, learned by k-tails over the sessions of the capture.

| Key | Meaning |
|---|---|
| `initial` | `id` of the state every session starts in (`s0`) |
| `k` | Length of the tails compared when states are merged |
| `sessions` | Sessions that support the automaton |
| `confidence` | 0–1; grows with the number of sessions, drops when the order between directions was rebuilt instead of observed |
| `states` | `{id, tags?, ends?}`; ids follow a breadth-first search from `s0`; `tags`: `handshake`, `loop`, `end`; `ends`: sessions that ended there |
| `transitions` | `{from, to, message_type, direction, count, evidence, tags?}`; `message_type` is a message `id`; `tags`: `handshake`, `loop`, `authentication`, `closing` |
| `notes` | Caveats of the inference (few sessions, rebuilt order, truncated session) |

```json
"states": {
  "initial": "s0", "k": 2, "sessions": 3, "confidence": 0.55,
  "states": [{ "id": "s0" }, { "id": "s1", "tags": ["loop"] }, { "id": "s2", "tags": ["end"], "ends": 3 }],
  "transitions": [
    { "from": "s0", "to": "s1", "message_type": "hello", "direction": "client_to_device",
      "count": 3, "evidence": [0, 7, 15], "tags": ["handshake"] }
  ]
}
```

## Sensitive fields

Optional top-level array `sensitive`, absent when empty. Each entry marks a field, or one leaf of its TLV structure, whose values must not leave the machine:

| Key | Values | Meaning |
|---|---|---|
| `message` | string | `id` of the message type |
| `field` | string | `name` of a field of that type |
| `kind` | `credential`, `serial`, `mac`, `ip`, `custom` | Class of the value; decides the shape of its pseudonym and the label in reports |
| `path` | string, optional | Path of a leaf in the TLV structure of the field, as in a structure node. Absent: the whole field is marked |

With `path`, the report, `mask`, the `emit nom` crate and the simulator identity act on that leaf only. The path is not validated against the structure when the specification is read, and a build older than 0.3.1 ignores it.

`infer` marks fields it recognises (credentials after keys such as `user`, `pass`, `token`, `key`, `secret`; constant per-device serials; MACs; IP addresses). A specification is rejected if a mark names a type or field that does not exist. The report prints `masked (<kind>)` instead of examples for marked fields, and `camazotz mask` replaces their constants, enumerations and examples. See [sanitizing.md](sanitizing.md).

## Actions

Optional top-level array `actions`, absent when the recording has no action marks. Each entry says in which actions of the operator a message type appeared:

| Key | Values | Meaning |
|---|---|---|
| `message` | string | `id` of the message type |
| `actions` | array of strings | Names given to `camazotz mark`, without repeats, in the order they appeared in the recording |

It only records where a type came from; the simulator does not read it. `infer --label <action>` builds the specification from one action, so every entry then lists that action alone. See [labels.md](labels.md).

## Overrides

Optional top-level array `overrides`, absent when nobody adjusted the inference. Each entry is a change a person made to a field, saved by `camazotz review` and reapplied by `camazotz infer` over a fresh inference, so a reanalysis keeps the work. A field is named by a stable key, never by its generated name, which changes between inferences.

| Key | Values | Meaning |
|---|---|---|
| `message` | string | `id` of the message type |
| `by` | `offset`, `token`, `json_path` | How the field is found: `offset` (the field that starts at byte `offset` of the reference message), `token` (position `index` in the field list of a delimited text type) or `json_path` (`path` of a JSON body field) |
| `op` | `rename`, `set_class`, `resize`, `merge`, `split`, `set_json_class` | The change |

Operation keys: `rename` takes `name` (unique in the type); `set_class` takes `semantics` and, for classes that have one, `rule`; `resize` takes `width` (moves the border with the next field); `merge` joins the field with the next; `split` takes `at` (bytes kept in the first part); `set_json_class` takes `semantics`. Resize, merge and split work on fixed-width fields only. Overrides apply in list order, each over the layout the previous one left. A reclassified field gets confidence 1.

An override that matches nothing in the new inference (the type or field is gone) is reported as a warning and stays in the list. Validation checks only the shape of each entry.

## Fidelity record

| Key | Values |
|---|---|
| `level` | `replay`, `dynamic_fields`, `conversation_state`, `stateful_data`, `timing_and_events`, `behavior` (N0–N5 in [fidelity.md](fidelity.md)) |
| `fallback_reason` | Optional, only with `level: replay`: `unknown_request`, `plan_did_not_reproduce`, `unlinked_write` |

## JSON bodies

A text or hybrid message may carry a JSON body: the field holds an object or a list, framed by its length field or by balanced braces. The optional top-level array `bodies` describes it by JSON path instead of leaving it an opaque block. A specification without `bodies` loads and behaves as before.

```json
"bodies": [
  {
    "message": "time-sync-response",
    "field": 4,
    "kind": "json",
    "fields": [
      { "path": "$.epoch", "json_type": "integer", "range": { "min": 1700000000, "max": 1700000090 },
        "class": "timestamp", "format": "epoch_seconds", "confidence": 0.95, "evidence": [3, 9] },
      { "path": "$.args.channel", "json_type": "string", "optional": true,
        "class": "echo", "request_path": "$.args.channel", "confidence": 0.9, "evidence": [4] }
    ]
  }
]
```

| Key | Meaning |
|---|---|
| `message` | `id` of the message type. |
| `field` | Index, in the type's `fields`, of the field that holds the body. The body starts at that field's offset and ends where the braces balance. |
| `kind` | `json`. |
| `fields[].path` | Stable identifier of the value (see below). |
| `fields[].json_type` | `null`, `bool`, `integer`, `number`, `string`, `array`, `object` or `mixed`. |
| `fields[].optional` | Present only when the path is absent from part of the messages of the type. |
| `fields[].range`, `length` | Numeric range of a number, or length range of a string, list or object. |
| `fields[].class` | `constant` (`value`), `enumeration` (`values`), `counter` (`step`), `timestamp` (`format`: `epoch_seconds`, `epoch_milliseconds`, `date_dmy`, `time_hms`, `iso8601`), `timestamp_offset` (`format`, `offset_from`: another `timestamp` path of the same body, `seconds`: this instant minus that one), `volatile`, `echo` (`request_path`, a path in the paired request body), `list_length` (`of`) or `unknown`. |
| `fields[].confidence`, `evidence` | As in a message field. |

**Paths.** `$` is the root, `.key` descends into an object, `["key"]` is used when the key is not a plain identifier, and `[]` descends into the items of a list without an index, because lists vary in length. Examples: `$.args.channel`, `$["odd key"]`, `$.rows[].v`. A path is the stable identifier of a body field: the data waves (`data-rw`) read and write the body by it, so a path is never renamed once published.

**Constant offset between timestamps.** When two timestamp paths of a body keep a fixed difference in every recorded message (for example a local time that is a UTC time minus a fixed shift), inference marks the later one `timestamp_offset` with the earlier one as `offset_from` and the difference in whole `seconds` (at least two messages with both paths, non-zero, constant; `epoch_seconds`, `epoch_milliseconds` and `iso8601` only). The simulator then writes the instant of the base path plus `seconds` instead of generating "now" for both. Limit: only inside a JSON body; timestamp fields of a binary or text header are not linked yet.

**Simulator.** For `timestamp`, `counter` and `echo` paths the simulator rewrites only the span of the value in the recorded body: the current time in the recorded format and unit (epoch seconds with the recorded decimals, milliseconds, ISO 8601 with the recorded separator, fraction and `Z` or `+00:00`, `dd/mm/yyyy`, `hh:mm:ss`), the counter advanced by its step per emitted message, and the request value copied verbatim. Key order, spacing and space padding of strings stay as recorded, and the size field of the message is recomputed on the new body by the existing size rule. Other classes (`constant`, `enumeration`, `list_length`, `volatile`) come out as recorded. A body whose dynamic path no longer has the type of its class falls back to replay with `plan_did_not_reproduce`.

## Nested structures

A message made of tag-length-value blocks (blocks inside blocks) or of a count-prefixed table of fixed-width records would otherwise be one variable field of class `unknown`. The optional top-level array `structures` describes it, like `bodies` does for JSON: a structure names the type (`message`) and the field that holds it (`field`, an index in the type's `fields`), starts at that field's offset and ends at the end of the field. A specification without `structures` loads and behaves as before.

```json
"structures": [
  {
    "message": "from_device.t01",
    "field": 3,
    "kind": "tlv",
    "tag": { "form": "fixed", "width": 1 },
    "length": { "form": "short_long" },
    "max_depth": 4,
    "nodes": [
      { "path": "/30", "constructed": true, "occurs": "one" },
      { "path": "/30/a2", "constructed": true, "occurs": "one" },
      { "path": "/30/a2/02", "class": "echo", "request_path": "/30/a0/02", "confidence": 0.95, "evidence": [1, 5] },
      { "path": "/30/a2/30/30[]/06", "class": "identifier", "encoding": "base128", "confidence": 0.9 }
    ]
  },
  {
    "message": "from_device.op_0xa1",
    "field": 3,
    "kind": "records",
    "count_field": 2,
    "record": [
      { "name": "row", "offset": 0, "width": 2, "endianness": "big", "class": "counter", "confidence": 0.9 },
      { "name": "value", "offset": 2, "width": 4, "endianness": "big", "class": "unknown", "confidence": 0.7 }
    ]
  }
]
```

| Key | Meaning |
|---|---|
| `message`, `field` | Type `id` and index of the field that holds the structure. |
| `kind` | `tlv` or `records`. |
| `tag` | `tlv` only. `form`: `fixed` (`width` 1, 2 or 4, `endianness` when wider than 1) or `base128` (a byte with the high bit set continues the tag, up to 5 bytes). |
| `length` | `tlv` only. `form`: `fixed` (`width` 1, 2 or 4, `endianness`) or `short_long` (a byte below `0x80` is the length; `0x80 + n`, n from 1 to 4, says the length follows in n big-endian bytes). The indefinite form is not read. |
| `max_depth` | `tlv` only. Deepest nesting seen, 1 to 8; a reader refuses to walk deeper. |
| `nodes[].path` | Stable identifier of a node: `/` and the tag in lowercase hex, one step per level. `[]` after a step means the tag repeats at that level (not on the last step). Never renamed once published. |
| `nodes[].constructed` | The value is itself a block sequence. |
| `nodes[].occurs` | `one`, `optional` or `many`. |
| `nodes[].class` | For leaves: `constant` (`value`), `enumeration` (`values`), `counter`, `echo` (`request_path`, a node of a structure of the paired request type, or `request_field`; a middle step of `request_path` may be `*`, any tag at that level, for a response shared by request types that differ at that step), `identifier` (`encoding`: `base128`), `string` (`encoding`), `volatile` or `unknown`. |
| `nodes[].length_range` | Smallest and largest value length seen. |
| `count_field` | `records` only, optional: index in the type's `fields` of the field that holds the number of records, which must come before `field`. Absent: the records fill the field. |
| `record` | `records` only: the fields of one record, with the keys of a message field and offsets from the record start. |
| `confidence`, `evidence` | As in a message field. |

**Inference.** `infer` tries each tag and length form on the region of every message (at least 3 messages, 95% of them consumed exactly), descends into a value that parses as blocks in every message where its tag appears (down to depth 8, at most 4096 nodes per message; past that the type stays flat), keeps the encoding that consumes the most messages (between equals, the one that leaves the fewest leaf bytes unexplained, then the deeper tree, then `short_long`). When one encoding covers more than half of the structured messages, a type that picked another one takes it too, as long as it closes at least the same messages: a type whose lengths are all in the long form also closes with `base128` tags that swallow the length bytes. `infer` then classifies each leaf by path with the field detectors. A structure is kept only with at least 2 recurring leaves when nested (4 when flat) and only when the specification still validates with it. The message type of a single-block message comes from the first byte and the tag of the first inner block that varies, not from the length byte. A table whose size is `count * k` with a constant record width `k` (2 to 64) becomes a `records` structure. Types with no nesting keep the specification they had.

**Simulator.** The field is rebuilt from its tree: the recorded bytes are parsed, the dynamic leaves are written, and every length is re-encoded from the bottom up, in the form it had (a length that crosses 127 moves to the long form and back); a `fixed` length that no longer fits fails the response. Only `echo` and `counter` leaves are rewritten, and only the first occurrence of a path among siblings with the same tag: the echo copies the value, of any width, of `request_path` from the request being answered. A request is matched without its echoed leaves, so an id of a width never recorded still finds its type.

**Copied blocks.** A constructed block of a recorded response whose content equals a block of the request it answered (same depth, same root tag and same last tag, such as the list of bindings of a write) takes the content of that block in the current request, and the enclosing lengths follow. Nothing in the specification declares the copy: the recorded exchange is the evidence. When no recorded request has the same content, the exchanges whose response copied a block are compared without that block, so a write with a value never recorded is answered with it (logged `nearest`). A node listed as `constructed` whose value does not parse as blocks is read as a leaf.

A tree that does not parse or a plan that does not reproduce the recorded responses falls back to replay with `plan_did_not_reproduce`.

**Limits.** A `records` structure is replayed as recorded (the count is not rewritten), and a data link with `target: "tlv"` is read and validated but not applied by the simulator yet. A structure does not span two messages, and `emit dissector` shows the field as bytes.


### Type keys by TLV node

Several request types can share the outer tag of their structure (a get, a set and a get-next inside one common envelope) and differ only by a direct child of the outer block, at depth 2 of the tree. The optional top-level array `tlv_keys` names that child per request type:

```json
"tlv_keys": [
  { "message": "to_device.t02", "path": "/30/a0" },
  { "message": "to_device.t01", "path": "/30/a1" },
  { "message": "to_device.t03", "path": "/30/a3" }
]
```

| Field | Meaning |
|---|---|
| `message` | `id` of a type with a `tlv` structure: a request, or a response that has `responds_to_also`; at most one key per type. |
| `path` | Node of the structure, always two hexadecimal tag steps (`/30/a0`), as in `structures`, without `[]`. |
| `value` | Optional, lowercase hexadecimal: the node must be a leaf with exactly this value. Without it the key is "the node exists". |

A message has the type when its structure holds the node. Types with a key match only by it (and by their opcode, if they have one); the other types are chosen as before. `infer` writes the keys only when every type of a group sharing an outer tag has one (tag or short leaf value present in at least 90% of the type and in at most 10% of the others, and distinct between types) and the keys recognise the recorded requests of each type. When a single response type answers several request types and every message opens with the outer tag, that type has no opcode. Its only depth-2 block is written as its key, which happens only if no other response type has that node. A specification without `tlv_keys` loads and behaves as before.

## Type keys by body element

Requests of a header block protocol can share a text key (the same path) and ask for different operations in an XML body. The optional top-level array `body_keys` names the element per request type:

```json
"body_keys": [
  { "message": "to_device.t01", "element": "GetClock" }
]
```

| Field | Meaning |
|---|---|
| `message` | `id` of a type with a `type_key`; at most one key per type. |
| `element` | Local name (no namespace prefix) of the first child of the `Body` of an XML envelope (`Envelope`), or of the root element otherwise. |

A request has the type only when the element of its body is `element`. A specification without `body_keys` loads and behaves as before. The exporters, the `diff` rules, `coverage`, `fidelity` between two targets and the review matching ignore it.

`compare` makes the element part of the type identity (`key=/svc+body=GetClock`): an operation present in only one version is reported as `type_removed` or `type_added`. When only one of the two versions names an element for a path (`infer` writes none for a path with a single operation), the types of that path are paired by the rest of the identity, the most similar layout first, so replacing the only operation of a path may not be reported as `type_removed`.

## Data

Optional `data` section: which message types read or write the device's data, and which written field shows up in which read. It is what lets the simulator reach N3 (stateful data). Omitted when `infer` finds no link.

```json
"data": {
  "access": [{ "message": "set", "kind": "write", "confidence": 0.9, "evidence": [0, 2] }],
  "links": [{
    "write": { "message": "set", "target": "json", "path": "$.setpoint" },
    "read":  { "message": "val", "target": "json", "path": "$.setpoint" },
    "confidence": 0.9,
    "evidence": [0, 3]
  }]
}
```

| Field | Meaning |
|---|---|
| `access[].message`, `kind` | A message `id` and `write` (a request whose fields change what a later read returns) or `read` (a request or response that shows stored values). |
| `access[].confidence`, `evidence` | Confidence 0–1 and the capture message indices behind the classification. |
| `links[].write`, `links[].read` | The two ends of a link: a message `id` plus `target`: `json` with a `path` (see [JSON bodies](#json-bodies)), `tlv` with a `path` (see [Nested structures](#nested-structures)) or `field` with the `index` of the field in the type's `fields`. |
| `links[].confidence`, `evidence` | As in `access`; the evidence is the write and the later read that shows its value. |

**Simulator.** The device state is a map from a read field to its value: `"<read message> <path>"` for a JSON path and `"<read message> field <index>"` for a field. The state starts from the last value each linked read showed in the recording and is updated by every write the simulator accepts, in memory or, with `simulate --state-dir DIR`, in `DIR/<device>.json` (`{"values": {"val $.setpoint": 21}}`), which can be edited by hand between reads. A read answers with the stored value in place of the recorded one and regenerates the rest of the message as usual (a size field follows a value of another width). A write is matched to a recorded request ignoring the linked values, and answered as recorded. The plan is accepted only if replaying the recording against it, starting from the first recorded values, reproduces every read; a read type that does not falls back to replay with `plan_did_not_reproduce`. A state file that cannot be read leaves the response as recorded, with the reason in the session log. `camazotz state show|reset --state-dir DIR` prints or clears the files.

## Selectors

Optional top-level array `selectors`: for a request type, the fields whose value decides the response (the resource path of a text request, the code of a reading, a JSON path of the request body). Two requests of the type with the same selector values get the same response shape. Omitted when `infer` finds none; a specification without `selectors` loads and behaves as before.

```json
"selectors": [{
  "message": "item-request",
  "selectors": [
    { "kind": "field", "field": 2, "echoed": true, "distinct_values": 12,
      "coverage": 0.9, "confidence": 0.95, "evidence": [0, 2, 4] }
  ]
}]
```

| Key | Meaning |
|---|---|
| `message` | `id` of a request type. |
| `selectors[].kind` | `field` (`field`: index in the type's `fields`) or `json_path` (`path`: a path in the request body, see [JSON bodies](#json-bodies)). |
| `selectors[].echoed` | Present when the response also copies the value; a field can echo and select at once. |
| `selectors[].distinct_values`, `coverage` | Distinct values among the paired requests, and the share of paired requests whose value appears in more than one request (the only ones that prove the dependency). |
| `selectors[].confidence`, `evidence` | As in a message field. |

**Inference.** A field is a selector when the response body (or response type) is a function of its value in the paired exchanges, with enough repeated values and a purity above chance. Pairing uses a request field that the response echoes and that is unique per exchange (a transaction id) when there is one, and the order otherwise.

**Simulator.** Among the recorded exchanges of the request type, the simulator keeps those with the same selector values as the request, then applies the usual criteria (non-dynamic fields, then state). A request with a known selector value but tokens or parameters never recorded is answered by the exchange with the same selector that shares the most tokens (logged `selector_nearest`; an exact match is logged `selector`); echo and width rules build the response as usual. When several exchanges share the selector values, each session takes them in turn, starting from the first.

A type with no `selectors` entry (the detector needs values that repeat, so a type whose paths each appear once gets none) falls back, when no recorded request has the same content, to the exchanges whose header equals the request's once the body, the echoed fields and the fields that change by themselves are ignored; among them the one sharing the most equal fields (the resource path included) answers, logged `nearest`. No spec change is needed.

## Framing

The optional `framing` object says how the messages of a direction are separated in a TCP stream when the type alone does not tell. Each direction is optional (`to_device` for the requests of a device that serves, `from_device` for the responses); a direction without an entry follows the rules of each type, and a specification without `framing` behaves as before.

```json
"framing": {
  "to_device": { "kind": "header_block", "length_header": "Body-Length" },
  "from_device": { "kind": "header_block", "length_header": "Body-Length" }
}
```

| Key | Type | Meaning |
|---|---|---|
| `kind` | string | `header_block`, `interleaved_header_block` or `status_byte` |
| `length_header` | string, optional | `header_block` and `interleaved_header_block`: name of the header whose decimal value is the body size in bytes (compared ignoring case; letters, digits, `-` and `_` only). A message without that header has an empty body. Absent: every message ends at the empty line |
| `transfer_header` | string, optional | `header_block` and `interleaved_header_block`: name of the header that announces a chunked body (compared ignoring case, same character rules, different from `length_header`). A message where the last item of that header's list is `chunked` has a body of chunks, `<hex size>[;ext]` CRLF, data, CRLF, up to the zero-size chunk, optional trailer headers and an empty line; the declared length is ignored in that message. Other messages follow `length_header` |
| `marker` | number | `interleaved_header_block`: the byte that opens a binary frame between two header blocks. It is followed by a 1-byte channel, the content size in 16 bits (big endian) and the content |
| `block` | object, optional | `status_byte`: `start` and `end`, the status bytes that open and close a block with no size field |
| `data_bytes` | array, optional | `status_byte`: entries `from`, `to` (status range, inclusive) and `count`, the number of data bytes after those status bytes. A status outside every range has no fixed number |

`header_block` is a start line, headers `Name: value` ended by CRLF, an empty line and a body. `status_byte` is a binary stream where each message opens with a status byte (0x80 or above) and its data bytes are below 0x80:

```json
"framing": {
  "to_device": {
    "kind": "status_byte",
    "block": { "start": 240, "end": 247 },
    "data_bytes": [ { "from": 144, "to": 159, "count": 2 }, { "from": 192, "to": 207, "count": 1 } ]
  }
}
```

**Inference (header block).** The detector reads the stream of each direction, splits it into header blocks and picks as size header the one whose value matches the bytes up to the next block in the large majority of the blocks; the name comes from the data, never from a fixed list. A direction where no block has a body is accepted without a size header when every block has at least one header line. Chunked bodies are read when some header has the value `chunked`; the same stream may mix them with sized and empty bodies, and a chunk cut by the capture stays in the remainder. A response that announces a chunked body and carries none (the answer to a `HEAD` request) is not recognized. Binary frames between blocks are accepted when the same marker byte opens them. The block reading wins over a byte delimiter only when it explains the message boundaries better (a line delimiter would turn every header line into a message). The decision carries a confidence and its evidence.

**Inference (status byte).** The detector requires every flow to open with a status byte, at least two different status values outside blocks a fixed number of data bytes for most of the messages and data bytes making up at least half of the stream. The block pair is the one whose end status only ever follows the start status. The number of data bytes comes from the recording, per status value, and covers the whole 16-value range (same high four bits) when every value seen in a range below 0xF0 agrees.

**Simulator.** It separates the requests by the declared framing (`from_device` only records what inference found). With a header block, a request of a type it does not know is still separated; the type of a request comes from the tokens of the start line (method and resource) through `type_key`. With `status_byte`, a request ends after its fixed number of data bytes, or at the next status byte; a status with no fixed number takes the data bytes that have arrived.

Limits: `status_byte` does not cover data bytes sent without their status byte, nor a single status byte inserted inside a block (the block is cut there). `interleaved_header_block` reads only the marker, channel and 16-bit size layout, and the simulator does not separate interleaved frames sent by the client. `emit dissector` declares no reassembly for a stream with `framing`, so over TCP it reads each segment as one message, and `diff`, `accept` and `fidelity` against real targets do not frame a header block or `status_byte` response stream and say so. `compare` reports a change in `framing` as `framing_changed`.

## Segmentation

The optional `segmentation` object on a message type records where the two field segmenters disagreed. `infer` writes it only when `--segmenter consensus` or `--segmenter delta` is used and at least one boundary stayed out of the fields; a specification without it loads and behaves as before, and the simulator ignores it. It feeds `emit report` and `camazotz view`.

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

| Key | Type | Meaning |
|---|---|---|
| `method` | string | `consensus` or `delta` |
| `agreement` | number | Boundaries both segmenters proposed, divided by all distinct boundaries proposed for the type, 0 to 1 |
| `disputed[].offset` | integer | Offset of the boundary in the reference message |
| `disputed[].proposed_by` | string | `alignment` or `delta` |
| `disputed[].support` | number, optional | `delta` only: share of messages that have the boundary, 0 to 1 |

## Validation

`Spec::from_json` and `Spec::to_json` both validate, so a file that does not read back is never written. Beyond the JSON types, a specification is rejected when:

- two message types share an `id`;
- `responds_to` or `fidelity` sits on a request, or `responds_to` names a type that does not exist;
- `responds_to_also` sits on a request or on a response with no `responds_to`, names a type that is not a request of the opposite direction, or repeats a type (the primary one included);
- `answered_opcodes` sits on a type that is not a request, on a type whose opcode has no `mask`, or lists a value that does not equal the opcode `value` under the `mask`;
- `initiative` sits on a type that is not `device_to_client`;
- `fallback_reason` is set at a level other than `replay`;
- a body names a type or field that does not exist, repeats a path or has a path that does not start with `$`;
- a `tlv_keys` entry names a type that does not exist, is neither a request nor a response with `responds_to_also` or has no `tlv` structure, repeats a type, has a `path` that is not two hexadecimal steps or not a node of the structure, or a `value` that is not lowercase hexadecimal (or sits on a block);
- a `body_keys` entry names a type that does not exist or has no `type_key`, has an empty `element` or repeats a type;
- a structure names a type or field that does not exist, two structures name the same field, a path is malformed, repeats or names a parent that is not `constructed`, `max_depth` is outside 1 to 8 or below the depth of a path, a `fixed` tag or length has a width other than 1, 2 or 4, an `echo` node names a `request_path` that is not a node of a structure of the request type, a `count_field` does not exist or is not before `field`, or a record has no field of width above 0;
- a field has width 0 or an `offset + width` that overflows;
- a `segmentation` has an `agreement` outside 0–1, a disputed `offset` at or beyond the end of the longest field of the type, or a `support` on an `alignment` entry or outside 0–1;
- a `states` section has a duplicate state `id`, an `initial` that does not exist, a transition to or from an unknown state, a `message_type` that is not a message `id` or whose `direction` differs from the type's, or two transitions for the same state and type;
- `actions` names a message `id` that does not exist, names the same message twice, or has an empty list or an empty action name;
- `confidence` is outside 0–1, a hex string is malformed, or a `class` is unknown.
