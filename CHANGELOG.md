# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may break the API).

## [Unreleased]

## [0.5.1] - 2026-12-24

Zotz can now be installed without compiling. The commands, the specification format and the hooks are the same as in 0.5.0.

### Added

- Static binaries of the `zotz` command for Linux on x86_64 and aarch64, with `SHA256SUMS`, in the GitHub releases. Live capture (`zotz capture`) and the desktop interface still need a build from the repository, and `emit simulator` still needs the source of the Zotz crates. Both READMEs say what each command needs.
- Link to the website in both READMEs.

## [0.5.0] - 2026-12-24

The project is now called Zotz. This version adds the manager of generated simulators, for the command line, MCP and the desktop, and makes large fleets lighter.

### Added

- `docs/simulator-performance.md`: what a simulator and its hooks should avoid with thousands of instances (work per request that grows with the recording or the fleet, copies of shared data, linear walks, timers per instance, full rewrites of persisted state, logging every message, repeated request ids) and the cycle to check a change.
- README banner (`assets/banner.svg`), with light and dark variants, and the social preview image (`assets/social-preview.png`).
- MIT license (`LICENSE`, `license` in every crate) and a disclaimer at the end of the README on authorised use and liability.
- Hook `answer_unknown`: a request the specification cannot answer (unknown type, or no recorded exchange that fits) goes to the hook, which can reply with a `HookReply`. The generated `Handlers` trait forwards it. This is how a service the capture never saw, such as an event subscription, is added by hand.
- Hooks can hold a reply: `ReplyEdit::delay` in `before_respond` and `HookReply::after` in `answer_unknown` wait that long before sending, instead of the timing model's response time, also with `--timing none` (long poll).
- `Call::instance`: the instance serving the call with `--instances` (from 1), so one hooks value can keep state per device.
- `simulate --loose-match`: a request of a known type that resembles no recorded request closely enough gets the response of the most similar recorded request of its type, logged as `loose`, instead of no response. It serves a client other than the recorded one. A wrong password is still refused.
- `simulate --log-detail full|sessions|errors`: `sessions` leaves the messages out of the session log, `errors` keeps only errors, notes and stats. With thousands of instances the full log is several MB per second.
- Device streams from hooks: `ReplyEdit::start_stream` / `stop_stream` and `HookReply::with_stream` / `stopping_stream` start and stop a `DeviceStream`, a `StreamSource` of paced `StreamItem`s that the session writes on the same TCP connection, between replies, until stopped, the source ends or the session ends. Items are not logged one by one; `--stats` counts them in `streamed`, `streamed_bytes` and `streamed_by_type`. This is how media over RTSP interleaved RTP plays for as long as the client wants.
- Connection upgrades from hooks: `HookReply::upgrading` / `ReplyEdit::upgrade_connection` switch the TCP connection, after the reply, from the specification's framing to a `ConnectionUpgrade`, an `UpgradedConnection` handler that receives the peer's raw bytes and answers with an `UpgradeReply` (bytes, and whether to close). It composes with device streams. This is how a simulator serves a WebSocket behind HTTP `101 Switching Protocols`: the hook writes the handshake and the WebSocket framing.
- `Simulator::serve_incoming` and `Fleet::serve_incoming`: serve connections accepted elsewhere, received over a channel.
- Multi-channel executables: TCP channels given the same `--listen` address (`--listen web=127.0.0.1:20000 --listen media=127.0.0.1:20000`) share the port, per instance with `--instances`. Each connection goes to the channel whose specification recognises its first bytes as a request, or to the first of them in `--listen` order.
- The generated `Handlers` trait has `respond_other`, called before a reply whose type has no method of its own.
- `zotz sims`: a manager for a folder of simulators made with `emit simulator` (new crate `zotz-sims`). It lists packages and versions, builds the chosen ones in release, plans and starts fleets in the background with any simulator option (`--set`) or package option (`--env`, declared in an optional `sims.toml`), refuses a fleet whose addresses overlap a running one, shows CPU time and memory of each run, prints its output and logs, stops it, and saves run configurations under a name with a summary of what each changes from the defaults. The options offered are the ones the version's executable accepts. See `docs/sims-manager.md`.
- `zotz sims mcp`: the same manager as an MCP server over stdio (JSON-RPC 2.0, fifteen tools, four of them for the desktop interface). See `docs/sims-mcp.md`.
- Desktop interface for the manager (`gui/`, GPUI Kit, banner colours, light and dark): build queue, run form in Simple and Advanced modes with a live address plan and the changes from the defaults, saved configurations, and the running fleets with CPU and memory. It is a workspace of its own, with its own CI job, because GPUI Kit needs Rust 1.100.
- The desktop interface is in English and Portuguese, opens with a four-step introduction (until "Don't show this again"), groups the Run options by purpose with a plain name, a hint and a **?** tooltip on every field, deletes a version's build from a right-click menu after asking (also `zotz sims build --delete` and the MCP tool `sims_build_delete`), and asks before deleting a saved configuration or stopping all fleets.
- The desktop interface has a Settings screen (language, theme, moving background, introduction, agent link with the setup command to copy), a full-window introduction that plays a scene of each flow, a simulator-then-version picker on Run with the newest version marked, icons on every state badge, a pulsing *Running*, aligned columns on Running and a button that copies a run's output folder.
- Texts with a count in the desktop interface use the singular or the plural from the number ("1 version", "3 versions", in both languages) instead of "version(s)".
- `sims plan`, `sims_plan` and the desktop interface check the ports on this machine: addresses other programs already hold, a range inside the system's ephemeral ports, and a suggested first address where the whole fleet is free (one click in the interface). Starting a run whose addresses are taken is refused with that suggestion instead of the simulator failing with "address already in use".
- An agent can drive the open desktop interface: the interface listens on `~/.local/state/zotz/sims/gui.sock`, and the MCP server sends builds and runs through it (`sims_build`, `sims_run` with `build`) and gains `sims_ui_status`, `sims_ui_show` and `sims_ui_form`.
- The desktop interface shows the bat of the banner, has a Light/Dark switch and an animated sonar background (with a switch to stop it; it pauses when the window loses focus), icons on every button and fade-in transitions on screen, notice and state changes. The choices are kept in `~/.config/zotz/sims/gui.json`.
- `simulate --stats <SECONDS>`: a `stats` entry in the session log every window, with messages received and sent, unanswered requests, errors, sessions opened, closed and open, and messages sent by type. The counts include what `--log-detail` leaves out.

### Changed

- **The project is now called Zotz** (it was Camazotz). What changes for who already uses it:
  - The command is `zotz`, and the desktop interface `zotz-sims-gui`. Scripts and MCP client configurations that call `camazotz` need the new name.
  - The crates are `zotz` (the command line, was `camazotz-cli`) and `zotz-capture`, `-emit`, `-infer`, `-review`, `-sim`, `-sims` and `-spec`. Code that uses `camazotz_sim`, such as the hooks of a generated simulator, moves to `zotz_sim`. `emit simulator` warns when it keeps a hooks file with the old names.
  - The flags of `emit simulator` are `--zotz-path`, `--zotz-git` and `--zotz-rev`. The `--camazotz-*` ones still work.
  - `ZOTZ_SIMS_ROOT` replaces `CAMAZOTZ_SIMS_ROOT`, which is still read when the new one is not set. The folders `~/.config/camazotz/sims` and `~/.local/state/camazotz/sims` stay in use until the ones named `zotz` exist.
  - Decryption plugins written for `camazotz_decrypt` keep working: the first line carries both keys, and either is accepted in the answer.
  - `compare --json` writes `"format": "zotz-compare"`, was `camazotz-compare`. The MCP server presents itself as `zotz-sims`.
  - Specifications and relay recordings (`CMZRELAY`) are unchanged.
- README with a quick start and the measured fidelity of every corpus protocol. The command reference moved to `docs/cli.md`.
- The active modes and the non-IP buses, planned for 0.5.0, move to 0.6.0.
- `--instances` takes up to 4 294 967 295 devices (`u32`, was `u16`). When the ports from the listen port up run out, the fleet continues on the next IP address from the same port; a fleet that needs more than one address must listen on a specific address. The plan is public as `zotz_sim::addresses`.
- Less CPU and memory per request and per instance: an instance of a fleet prepares its identity swap from a preparation shared by all of them (starting 10 000 instances: 14.5 s of CPU to 0.4 s); the search keeps, per recorded exchange, the field ranges and the token counts it scores a request with, and reads the incoming request once per search (an HTTP fleet at 10 000 instances: 147% of a core to 61% while reading); a layout of a type without variable-width fields is borrowed, not copied (`MessageType::resolved_layout`); a body bound to several state values is scanned once; a TLV request is parsed once for every set of copied blocks; the session log encodes a message in hex only when it writes the line; a connection on a shared port is classified without a fixed 4 KB read array in its task.
- The replay search keeps, per recorded exchange, the keys it compares a request against (content, header without the body, and the blocks a reply copies), computed on the first search and shared by every session and instance, instead of decoding the whole recording again for each request. The exchange chosen does not change, so no fidelity level moves. On an SNMP recording of 2252 exchanges, `Plan::respond` fell from about 4.4 ms to about 55 µs per request.
- With `--instances`, the instances share the specification, the recorded exchanges and the type plans instead of each holding a copy: 2000 instances of a 230 KB specification with a 530 KB recording drop from about 1.3 GB to about 40 MB.
- With `--instances`, the instances also share the plans derived from the specification (data links, selectors, timing) and the recorded values. Cloning the plan for an instance no longer copies them: 2000 instances of a 95 KB specification drop from about 122 MB to about 33 MB idle, and from about 133 MB to about 44 MB under polling, with less CPU. The shared plans that every reply reads sit on cache lines of their own.

### Fixed

- `diff`, `accept` and `fidelity` compare a date or time inside a JSON body like one in a field of its own: with the 5 s tolerance or, against a recording, by its format only. The body was compared byte for byte, so two equal devices diverged when the second changed between their responses, and `fidelity` failed every response with a clock in the body. In the `textrpc` corpus N1 goes from 93.0% to 100%.
- `emit simulator` refuses to run without `--zotz-path` or `--zotz-git`. Without them the generated `Cargo.toml` asked crates.io for `camazotz-sim` and `camazotz-spec`, which this project has not published: anyone who registered those names would have run code in the build of every simulator generated that way. The `Version` source is gone from the library that generates the crate.

## [0.4.0] - 2026-12-02

The simulator now comes out as a Rust crate and a ready executable: `emit simulator` generates the crate, `--build` compiles it, and the executable takes every option of `camazotz simulate`.

### Added

- The executable generated by `emit simulator` takes every option of `camazotz simulate`. `--spec`, `--recording` and `--manifest` are optional and replace what is built in, and `emit simulator --manifest` embeds the whole manifest.
- `emit simulator --manifest` without `--channel` builds one executable that serves every channel of the manifest, each with its own specification, recording and hooks module. `--listen <channel>=<addr>` moves one channel, `--channel` on the executable serves only that one, and `--connect`, `--log`, `--events`, `--password-file` and `--state-dir` also take `<channel>=`. A channel that fails does not stop the others; the process exits `1` after they end.
- Hooks can read `Call::request_type()`. A reply type that answers several requests calls the `<type>_respond` of the request being answered; a method that is not overridden falls back to the first request's.
- `emit simulator --build [--release]` compiles the generated crate and copies the executable to `<out>/bin/<name>`. `CARGO_TARGET_DIR` is respected, and a failed build prints the command to reproduce it. A relative `-o` works without `CARGO_TARGET_DIR`.
- `emit simulator --camazotz-git <url> --camazotz-rev <rev>` makes the generated crate depend on Camazotz at a git revision (exclusive with `--camazotz-path`).
- New guide `docs/emit-simulator.md`.
- In the Rust API, the options and the execution of `simulate` live in the `cli` module of `camazotz-sim` (feature `cli`): `SimulateArgs`, `SimulateOptions`, `Sources` and `run`. `camazotz-cli` re-exports `dataset`, `decryption`, `error`, `manifest` and `profile`, and no longer depends on `toml`.

### Changed

- `compare` makes the body element of `body_keys` part of the type identity, so an operation removed from a shared path is reported as `type_removed` and fails `--fail-on-change breaking`. When only one of the two versions names an element for a path, the types of that path are paired by the rest of the identity. Specifications without `body_keys` compare as before.
- A JSON lines recording read from a file by the generated executable keeps its `delay_ms`.

### Fixed

- `infer` splits status line responses without a text key by their header names, so a value that only some replies carry (such as a session id assigned by the device) gets a field of its own. `playvariant` is back to 100% N1 and `request_keyed`.
- `emit simulator` no longer repeats a match arm in `handlers.rs` for a reply type that answers several requests.

The specification format is unchanged: specifications written by 0.3.3 still load. Splitting status line responses changes the specifications inferred for `playvariant`; the other corpora infer the same specification as before.

### Known limits

The 0.3.3 limits still apply, except these:

- Where every status-line reply fell into one response type, a value that only some replies carry was compared byte for byte, and `playvariant` read 89–91% in N1 and `request_keyed`. Responses are now split by their header names, so that value has a field and the corpus reads 100%.
- `compare` took types that share a path for the same type and paired them by layout. It now pairs them by the body element.

New in this version:

- `compare`: `infer` writes no `body_keys` entry for a path with a single operation. Replacing that operation with others may not be reported as `type_removed`, and with equal layouts the pair may take the wrong type. A response type that answers several operations of a path lists each of them in `responds_to`, so adding or removing one of those operations also reports `responds_to_changed`, which is breaking.
- Splitting responses by header names: responses with a `type_key` are not split, so a value that only some of them carry still has no field. A header that is optional in the middle of the block puts the replies with and without it in different types, so the simulator does not prefer the fuller one between them. A reply with no headers is a prefix of every list, so its presence keeps the group whole.
- Splitting responses by header names: a constant field at a fixed offset that most of the members of its type do not reach is not given the field it would need.
- Generated executable with several channels: `--instances` can make neighbouring channels collide on ports (the bind fails and the error names the channel). In a one-channel run, `--spec bus=FILE` is read as a file name, not as a channel. Sessions are numbered per channel and, without `--log`, the session logs of all channels share stdout without the channel name. Warnings and the `seed:` line on stderr do not name the channel. `--tls-keylog` and `--decrypt-plugin` given to `emit simulator` apply to every channel. With a built-in manifest of several channels, `--recording FILE` needs `--channel`, even for a JSON lines file. The flags given to `emit simulator` to read the recording are not remembered.
- With `--instances`, one `hooks` value serves every instance, and each instance numbers its sessions from 1.
- `emit simulator --build`: the executable is looked for at `<target>/<profile>/<name>`, so a `build.target` in the cargo configuration, or Windows (`.exe`), is not handled. The command printed for a failed build does not carry `CARGO_TARGET_DIR` and does not quote a path with spaces. `--camazotz-path` is not checked before it goes into the generated `Cargo.toml`, as `--camazotz-git` and `--camazotz-rev` are.
- `emit simulator --build` needs `cargo` in the PATH and a Camazotz the crate can depend on (`--camazotz-path` or `--camazotz-git`) until the matching version is published.

## [0.3.3] - 2026-12-01

### Added

- Optional `body_keys` in the specification: requests that share a path are split into one type each by the first element of the XML body, and the simulator matches those types by it. See `docs/spec-format.md`, "Type keys by body element".
- JSON lines recordings accept an optional `session` field (the connection of each message), which `emit simulator` writes when the recording has more than one connection.
- `compare` reports a sensitive mark that disappears from a field (`sensitive_mark_removed`), a change in the `kind` of a mark (`sensitive_kind_changed`) and a change of `delimiter` (`field_delimiter_changed`), all breaking, so `--fail-on-change breaking` exits non-zero on them. A mark that appears is reported as `sensitive_mark_added`, not breaking.
- New synthetic corpora `soapweb` and `streamctl` (three captures each), `interleaved` (one capture) and `playvariant` (three captures).

The specification and recording format changes are additive: specifications written by 0.3.2 still load. An older build ignores `body_keys` and `session` without an error: it does not tell apart the operations that share a path, and it can pair across simultaneous connections. In the Rust API, `Spec` gains the field `body_keys` and `ChangeKind` gains four variants.

### Fixed

- Text protocols made of header blocks are typed by the start line, so header values no longer become message types. A request line with an absolute target (or `*`) is keyed by its method, one with a path target by the whole line, and a status line up to the status code.
- A status-line response type is linked to every request type it was paired with, not only to the most frequent one, so the simulator has a recorded response for each operation. Response types identified by an opcode keep the previous rule.
- A recording with simultaneous connections pairs each response with a request of its own connection, in the simulator and in `fidelity`.
- Ties in TLV echo pairing no longer let a repeated value replace the field that identifies the request.
- When neither the request nor the conversation state tells recorded replies apart, one whose header names are a strict subset of another's, with the same type and start line, is no longer served, whatever the header values and the body.
- `simulate --password-file`: a recorded response is a refusal only when a wrong password of the same credential received it, so the success of another user is no longer served to a wrong password.
- `simulate --password-file`: a value glued to its `:` or `=` (`"ts":1700`, `ts=1700`) is read without the sign.

### Known limits

The 0.3.2 limits still apply, except these:

- Password proofs: a value glued to its `:` or `=` is now read without the sign, and the success of another user is no longer taken for a refusal.
- `compare` now reports a sensitive mark that appears or disappears from a field, a change in the `kind` of a mark and a change of `delimiter`.

New in this version:

- `compare`, the exporters, the `diff` rules, `coverage`, `fidelity` between two targets and the review matching ignore `body_keys`. In `compare`, types that share a path are paired by layout, so a removed operation may not be reported as `type_removed`.
- The recorded conversation state is still computed over the whole recording, not per connection.
- Password proofs: the recorded refusal is lost when every failing request differs from the passing ones in a value they all share (another header, a session cookie, an unknown user name), and a user the request does not name cannot be told apart from a wrong password. With a single passing request, a volatile value that repeats in the recording can be taken as part of the credential.
- Preference for the fuller reply: it applies to text header blocks only, and the body does not count. A request identical to a recorded one still gets that request's recorded reply. A reply that only adds a header such as `Connection: close` is preferred too. An inferred counter has a fixed width, so a request whose number has another count of digits falls to the similar-request rule, which can still serve the shorter reply.
- Where every status-line reply falls into one response type, a value that only some replies carry (such as a session id assigned by the device) is no longer classed as volatile and is compared byte for byte. On `playvariant` the session setup passes 1 of 4 in `fidelity`, and N1 and `request_keyed` read 89–91% where 0.3.2, which measured only 8 of the 28 to 32 exchanges, read 100%.
- Without a key log, the `tlsrpc` corpus is measured over ciphertext and its N2 goes from 49/83 to 47/83 (N0 goes from 3/83 to 24/83). With the key log the numbers do not change.

## [0.3.2] - 2026-12-01

### Added

- `camazotz simulate --password-file <FILE>`: the simulator finds the password proof carried inside the recorded requests (SHA-1 or SHA-256, base64 or hex, over the password and up to two other values of the request) and answers a request whose proof does not check out with the recorded refusal (logged `proof_refused`). The proof is checked before anything else, so a refused request has no effect on the conversation state, the session id, unprompted messages, the `on_write` hook or the device state. A proof that is incomplete, unreadable or of the other hash function is a wrong proof, and a request without the proof field is not judged. Without a recorded refusal that request gets no response, and the simulator does not start when no recorded request proves the password. See `docs/fidelity.md`, "Password proofs".
- Optional `transfer_header` in the `header_block` and `interleaved_header_block` framing, for bodies sent with `Transfer-Encoding: chunked`.
- New synthetic corpora `tlvrandid` (five captures), `httpchunked` and `httpauth`.

The specification format change is additive: specifications written by 0.3.1 still load. An older build ignores `transfer_header` and so does not read a chunked body as one. In the Rust API, the `HeaderBlock` and `InterleavedHeaderBlock` variants of `StreamFraming` gain a field.

### Fixed

- TLV pairing and the echo of a random correlation id no longer depend on which values a capture holds: a TLV block after the first child replaces a fixed byte window when it pairs at least as many responses and as many distinct values, and is used when no other echo is found and it pairs at least 90% of the responses.
- Header block framing reads `Transfer-Encoding: chunked` bodies, mixed with sized and empty ones in one stream, so the stream is no longer cut line by line and the simulator sends each recorded response whole.
- `compare` reports a change in the width source of a field (`width_from`, as `field_width_source_changed`), in the `path`s of a field marked sensitive in both versions (`sensitive_path_changed`) and in the `framing` of a direction (`framing_changed`, which belongs to no message type). All three are breaking, so `--fail-on-change breaking` exits non-zero on them.

### Known limits

The 0.3.1 limits still apply, except these:

- TLV bulk read pairing that depended on the capture is fixed.
- A fixed byte window that disagrees with a TLV block on some pairs no longer always stays (see Fixed).
- `compare` now reports changes in `width_from` and in `framing`.

New in this version:

- Password proofs: no HMAC, no other hash functions, no digests over three or more values or over values joined with separators. A refusal that shares the first line with accepted responses is not recognised. `fidelity`, `diff` and the emitted simulator do not take the password.
- Password proofs: an unquoted value glued to its `:` or `=` is read with that sign, so the simulator may find no proof and not start; and a success that no request with a passing proof received can be taken for a refusal and served to a wrong password.
- `compare` marks every framing difference as breaking, including one that only comes from what each capture held (for example, a chunked body present in one of them). A change of sensitive `path`s depends in the same way on the paths each capture held.
- `compare` does not report a sensitive mark that appears or disappears from a field, a change in the `kind` of a mark, or a change of `delimiter`.
- Chunked bodies: a response to `HEAD` that announces a chunked body and has none is not recognised, and an echoed value of a different length inside a chunked body does not rewrite the chunk size (not measured).
- TLV: the number of response types inferred for `tlvrandid` still differs between its captures (3 or 4), although all of them echo the id.

## [0.3.1] - 2026-11-30

### Added

- Status byte framing: `infer` detects streams where each message opens with a status byte and data bytes are 7-bit, including blocks with no size field, and the simulator frames them. New synthetic corpus `statusbyte`.
- Header blocks without a body and with binary frames interleaved between them are framed. New synthetic corpus `headermix`.
- Optional `width_from` field attribute, for a field whose width is given by an earlier size field. A 2-byte length followed by that many printable bytes is split into length, text and tail. See `docs/spec-format.md`.
- Optional `path` of a sensitive mark, which points at one leaf of a TLV structure.
- `decrypt_plugin.timeout_ms` in the manifest; `--decrypt-plugin-timeout-ms` overrides it.
- New synthetic corpora `tlvshortid`, `tlvreplies`, `tlvsibling` and `tlvwrite` (two captures).

The specification format changes are additive: specifications written by 0.3.0 still load. An older build refuses a specification that uses `status_byte` or `interleaved_header_block` framing, and ignores `width_from` and the `path` of a mark (it treats the mark as covering the whole field).

### Fixed

- TLV encoding: the detector picks the encoding that consumes the most messages instead of one that closes part of them by chance, and the base-128 tag width limit (5 bytes) is the same in the detector, the specification walker and the simulator.
- A correlation id that is the first of sibling TLV integers is echoed: a type whose lengths all use the long form takes the encoding of the other types, and a TLV block replaces a fixed byte window when it keeps the window's pairs and adds more.
- TLV write and bulk read requests with a new correlation id are answered. A rare write request is linked to the shared responses that echo its id (the 10% share floor for TLV links now applies only to responses paired by order), a response that omits an optional echoed leaf is still paired, and the simulator answers a write with the values sent in the current request.
- The simulator answers every request type when all responses share the outer tag and only one response type had a signature.
- For a request type with a masked opcode, the recorded response is chosen among exchanges with the same flag bits, and a request the reference never answers no longer takes the response of another request.
- An id that follows a length-prefixed text (the `mqtt` publish acknowledgement) is inferred and echoed.
- Status byte streams and header blocks with interleaved frames no longer get a wrong or missing framing that left the recording without request/response pairs.
- Sensitive values in TLV leaves are detected, hidden in the report, left out of the generated `nom` crate, masked by `mask` and replaced by the simulator identity.
- `diff` in listen mode over UDP compares the first datagram of each device.
- With `--tls-keylog`, a flow that ends while still in TLS detection is no longer lost.
- `emit nom --capture` zeroes a sensitive field with `width_from` or a delimiter, and the fields after a `width_from` one, where each message has them. A marked message is left out of the generated crate when the extent of a sensitive field is not known: its fields cannot be located, or the field is covered by a size rule and has neither `width_from` nor a delimiter.
- Fidelity on the corpus: `mqtt` N1 76.0% to 98.1% (N2 84.4% to 90.5%).

### Known limits

The 0.3.0 limits not covered by the entries above still apply.

- Field width from a size field: a variable-length size of up to 2 bytes does not fit the layout (the specification has no variable-length integer), and text prefixed by a 1-byte length is not inferred. The Wireshark dissector, Kaitai, `nom` and fuzz outputs treat a `width_from` field as fixed width, and `compare` does not report a change in `width_from`. Pairing by a repeated value links only responses sent by the device, and `fidelity` on `mqtt` warns that one echo rule has no request to check it against.
- `mqtt`: 2 of 104 measured exchanges still differ (the simulator answers where the recording has no response).
- TLV: inference sometimes marks a value as constructed when it is not (the simulator tolerates it); when several response types share the outer tag, only one of them gets it as opcode; only the first sibling of a repeated tag is echoed; a fixed byte window that disagrees with a block on any pair stays.
- TLV bulk read: whether the bulk read request gets a response type depends on the capture. Over two captures of the same exchanges, one paired it and one did not, and without the pairing the simulator does not answer bulk reads.
- TLV: a single response type with no second-level block that answers several request types under a common tag gets no opcode, and `fidelity` finds no request/response pair.
- The parser written by `emit nom` accepts base-128 tags of any width.
- Sensitive TLV leaves: the `emit fuzz` output still carries the constant or the enumeration values of a marked leaf, reading a specification does not validate the `path` of a mark, a leaf classified as string or volatile is not detected, and a leaf only takes a simulator identity value of the same width.
- Status byte framing: the message type comes from the high four bits of the status, the channel in the low bits is not echoed, requests sent in one segment are paired as a group, and streams whose data is under half of the bytes are not detected. A binary protocol with high header bytes and mostly low data can be read as status bytes.
- Interleaved header blocks: there is one response type with no request link, so the sequence header in a reply is the recorded one; interleaved frames are not sent at the recorded pace, and the simulator does not separate interleaved frames sent by the client.
- Neither new framing is supported by `emit dissector` (the dissector declares no reassembly) or by `diff`, `accept` and `fidelity` against real targets, and `compare` does not report a change in `framing`.
- `diff` in listen mode: `fidelity` does not score the first datagram over UDP.
- The write-to-read check (N3) classifies a recorded response without the pending request.

## [0.3.0] - 2026-11-30

### Added

- Request types that share the outer TLV tag are recognised by a second-level node. `infer` writes the optional `tlv_keys` (per request type, the tag or short value of a direct child of the outer block that separates it), the simulator matches a request by it instead of answering `unknown_request`, and a request type keyed by a second-level node matches only when its outer constants match too, and a response type that answers several request types of one outer tag is linked to all of them, ignoring request types with under 10% of the pairs; the evidence says whether the echoed id or the session order paired them. `compare` reads `tlv_keys` as part of a request type's identity (a changed tag or value reports the type as removed and added, and `--fail-on-change breaking` exits non-zero). New corpus protocol `tlvkeyed` (generator `corpus/scripts/generate_tlvkeyed.py`). See `docs/spec-format.md` and `docs/v0.3.0/nested.md`.
- `camazotz compare --old <FILE> --new <FILE>` compares two versions of a protocol, from specifications or captures (detected by content), matching types, fields and transitions by content and listing what changed (type, field, constant, enumeration and transition changes, each marked breaking or not, and uncertain when the evidence is thin). Text and `--json` output; `--fail-on-change any|breaking` exits 3. Adds the synthetic corpus `twover` (two versions of one protocol with known differences).
- `camazotz emit kaitai`, `emit nom` and `emit fuzz`. `emit kaitai` writes a Kaitai Struct description (`.ksy`) of the specification, `emit nom` a standalone Rust crate with a `nom` 8 parser (and, with `--capture`, tests from recorded messages with sensitive fields zeroed), and `emit fuzz` a grammar (`grammar.json`) plus the fixups a fuzzer must recompute after mutation (`fixups.json`: sizes, counters, checksums, record counts, nested block lengths). Parts an output cannot express become comments and are counted on stderr. See `docs/emit.md` and `docs/v0.3.0/emit.md`.
- UDP end to end. `relay --transport udp` records a UDP device (recording version 3, which carries the transport; versions 1 and 2 still read as TCP) and `infer` on it frames by datagram. A UDP session in a capture or recording ends after `--udp-idle-ms` of silence (the next datagram opens a new one). The retransmission window is `max(2 x recorded response time, 1 s)` (`simulate --udp-retransmit-ms` overrides it), and only request types whose responses echo a request field count as retransmitted. The simulator in server role expires silent peers, repeats the same bytes for a retransmitted request without advancing its state (logged as `retransmission`), and sends the initiatives and events that are due to each live peer. `diff --listen-a --listen-b --allow-active` works over UDP. New corpus protocol `mgmtudp` (generator `corpus/scripts/generate_mgmtudp.py`): request id as echo, opcode, value length and out-of-order responses.
- Echo detection tolerates reordered responses in large samples: a field is an echo when at least 90% of the pairs match, with a minimum of 20 pairs. Corpora with fewer pairs still need all of them to match.
- Alignment-free field segmentation for binary types. `camazotz-infer` gains a delta segmenter (the change of bit congruence between neighbouring bytes of each message, after NEMESYS) and a consensus step that combines it with the alignment segmenter and records where they disagree. `infer --segmenter alignment|consensus|delta` chooses the segmenter; the default is `alignment`, which writes the same specification as before, and `consensus` is opt-in (measured: on `mixseg` its boundary F1 is 0.641 against 0.628 for `alignment`, on `xorlen` 0.163 against 0.273; the acceptance bar was 0.85). The optional `segmentation` object of a message type (`method`, `agreement`, `disputed` boundaries) is written only with `consensus` or `delta`; the simulator ignores it. `emit report` prints a `### Segmentation` subsection per type and warns on agreement below 0.5, and `camazotz view` draws a disputed boundary as a bar between bytes without changing the field colours. New corpus protocol `mixseg` (generator `corpus/scripts/generate_mixseg.py`). See `docs/spec-format.md` and `docs/v0.3.0/segment.md`.
- Nested structures: the optional `structures` section of the specification describes a field made of tag-length-value blocks (tags of 1, 2 or 4 bytes or base 128; lengths fixed or in the short/long form) or of a count-prefixed table of fixed-width records, by node path and class. `infer` detects both, the message type of a single-block message no longer comes from its length byte, `emit report` prints the block tree, `view` and `review` colour tag and length bytes as `size` and each leaf by its class, and the simulator rebuilds the field with every enclosing length re-encoded, so an echoed id of a width never recorded gets a well-formed response. New corpus protocol `nesttlv` (generator `corpus/scripts/generate_nesttlv.py`). `simulate` prints a warning, with the message type and the node path, for a data link that targets a TLV node (it is dropped; the specification is still accepted). See `docs/spec-format.md`.
- Decryption with a known key. `--tls-keylog <file>` (`SSLKEYLOGFILE` format) decrypts TLS 1.2 and 1.3 sessions (AES-GCM, ChaCha20-Poly1305 and, for TLS 1.2, CBC suites) before inference, `fidelity` and the other commands that read a capture; `--decrypt-plugin <program>` (with `--decrypt-plugin-arg` and `--decrypt-plugin-timeout-ms`) hands any other cipher to an external program over JSON lines on standard input and output. The manifest channel takes `tls_keylog` and `decrypt_plugin`. The specification records it in the optional `protocol.decryption`; `simulate` prints a note and `emit report` adds an overview row. New corpus `tlsrpc` (text lines inside TLS, with its key log) and the example plugin `examples/decrypt-plugins/xor_autokey.py` for `xorlen`. No secret from a key log is written to the specification, the report or the logs.

### Fixed

- Request types that share the outer TLV tag, answered by responses that also share the depth-2 tag: `infer` now writes one response type linked to every request type by the id echoed inside the blocks (it used to emit an `opcode` on the byte every message starts with and link responses to the wrong requests), and the simulator answers with the response of the recorded pair, rewriting the id and the lengths. `request_path` accepts `*` for a middle step and `tlv_keys` accepts a shared response type. New corpus protocol `tlvshared`. Specifications written before still load; earlier builds refuse one that uses either.
- `infer --label` together with decryption (`--tls-keylog`, `--decrypt-plugin` or a manifest channel with either) is refused with a usage error (exit 2): the label filter ran before the decryptor and lost the handshake and the record sequence. Run `infer` without `--label` on decrypted traffic.
- `answered_requests` no longer counts any later device message as the answer to a request: only a message of a response type linked to a request type, and covering at least a third of that request type's messages, closes the pending request. A spontaneous notice after an unacknowledged publication no longer makes its opcode count as answered. `mqtt` fidelity is unchanged from 0.2.2.
- Base64 and hex text is no longer reported as encrypted: the entropy check requires the sample to fall outside the base64/hex alphabet before declaring a cipher, and stream ciphers over `xorlen` text are still detected.
- A length prefix that explains every stream with no leftover bytes is no longer penalised in short captures with a rotating header byte; the penalty applies to weak structures only.
- `bannerbin` now yields request/response pairs (143 unpaired exchanges drop to 10): the greeting and periodic reports are separated from replies to requests, and the end-to-end test has a floor for the pairs. N4 reads 58.3% (it was 100% only because no pair was measured).
- The simulator no longer misses a recorded request over line padding: when every recorded text request ends in a line
  feed and most start with a space or tab, the received request is aligned to that padding before it is matched.
- The simulator answers with the recorded exchange whose request is most similar to the received one (words compared,
  at least 60% in common) when no exchange has the same header, instead of staying silent on a value that changes by
  itself, such as a nonce or a timestamp. It applies to text request types only; a binary or TLV request that no exchange matches stays unanswered.
- A text request type keyed by its first word now ends the word at the line terminator, in `infer` and in the simulator: a command with no argument (`LIST`) was never detected as a key nor matched.

### Known limits

- `mqtt` N1 stays at 76%: the echo of an id that follows a variable-length field is not done yet.
- On a private UDP target, outside the public corpus, the simulator still answers most operations with a status that differs from the device's.
- Segmentation by consensus is opt-in. The boundary F1 measured on `mixseg` and `xorlen` is below the target of the specification, and those values stand as floors.
- TLV: a records table is replayed as recorded; a data link to a TLV path is not applied; repeated records are replicated as recorded; `DataTarget::Tlv` is outside the `data_plan`; the tree is capped at 4096 nodes; request types with no signature that split the outer tag get no opcode; the base-128 tag limit differs between the detector (4), the simulator (5) and the structure walker (none).
- Decryption, measured limits: on `tlsrpc` with its key log N1 is 66.7% (goal 95%) and on `xorlen` with the example plugin 93.3% (goal 95%). The floors in `tests/tlsrpc.rs` and `tests/xorlen_plugin.rs` stand at those values. The cause is in the simulator, not in decryption: it leaves the first request of a session unanswered (`candidate did not answer`) and does not reproduce some `GET` responses (`plan_did_not_reproduce`).
- Decryption: a manifest plugin cannot set a timeout (the flag applies to the command line only); a message still in detection at the end of a decrypted capture is not emitted, and a first message of a few bytes that only prefixes a ClientHello is dropped at the end of a read.
- `compare` samples a bounded number of messages: the type level holds, the field level depends on symmetric sessions, and a small sample can change the class `infer` gives a field and report a field change that is not real.
- `infer` on a single-session capture picks a text key that contains the address and port, so two single-session captures of one version report their types as removed and added in `compare`; compare captures with several sessions each.
- Sensitive values inside TLV structures are not masked: a serial, MAC or credential carried as a TLV leaf is merged into one field with no sensitive mark, so `emit report` prints its constant and `emit nom --capture` writes the recorded bytes unzeroed. First item of the next version; do not share a report or a capture crate from a TLV protocol without checking them.
- `diff --listen-a --listen-b` over UDP: the first datagram of each device only declares its address; it is not compared. The comparison starts with the first request that `diff` sends.
- The second-level TLV keys (`tlv_keys`) are not read by `diff`, `coverage`, `view` and `review`, which still match request types without them.
- `emit kaitai`, `emit nom` and `emit fuzz` do not read the second-level TLV keys (`tlv_keys`): request types told apart only by them are parsed as the first type. The `kept as documentation only` line on stderr counts the keys.
- `compare` applies one `--tls-keylog` or plugin to both captures, so it has to cover both; there are no `--old-*` / `--new-*` flags.
- `emit`: `modbus` has 62 of 300 messages outside what the specification explains, left out of the Kaitai check; header-block framing is not in the fuzz grammar.

## [0.2.2] - 2026-11-29

### Added

- A response type can answer several request types: the optional `responds_to_also` list of the specification (see `docs/spec-format.md`). For JSON per line, where the response carries no method, `infer` links the single response type to every method when the echoed id confirms the pairs, and the simulator, `fidelity`, `diff` and `emit` read all the links. Specifications without the field read, write and behave as before.
- New corpus protocol `jsonline` (generator `corpus/scripts/generate_jsonline.py`): a device that listens and speaks one JSON object per line, with 15 methods seen a few times each, an echoed id, errors and unsolicited notifications.
- Header-block framing: `camazotz-infer` detects a stream made of a start line, `Name: value` headers ended by CRLF, an empty line and a body whose size is declared in a header (the header name comes from the data; no body when it is absent) in both directions, and prefers it to a byte delimiter when it explains the boundaries better. The specification gets the optional `framing` object (`header_block`), the simulator separates the requests by it (the `to_device` direction; `from_device` only records what inference found), and the request type comes from the method and resource of the start line. New corpus protocol `headertext` (generator `corpus/scripts/generate_headertext.py`). Limits: binary frames interleaved in the same stream are not framed, `emit dissector` skips such a stream and `validate` does not frame it. See `docs/spec-format.md`.

### Fixed

- `camazotz fidelity` no longer reports more than the simulator delivers. A request with no recorded response that the simulator also left unanswered is left out of the N0 and N1 denominators and counted apart (`unpaired`) instead of passing; a request no message type explains counts as failed in N0 and N1 (`unclassified`); the Markdown says how many of each. A level that was not measured now reads `not measured (<reason>)` in the table, and `request_keyed` appears as not measured with its reason when no exchange has a recorded response. A run with no request/response exchange prints a warning, and a run where no level applied exits with the new code `4` (it exited `0`). Two-target measurements (`--a/--b`) keep counting shared silence as identical. See `docs/fidelity.md`.
- A constant field whose recorded value is longer than its width no longer stops the simulator from matching: the matcher compares the constant over the width of the field only, and the inference keeps a constant value within the width of its field.
- A stream cipher over short text is now reported as encrypted. The entropy check compares a sample with the maximum entropy a sample of that size can reach (a fixed 7.0 bits per byte missed short JSON encrypted with a simple key), and messages shorter than the 256-byte window are judged together. New corpus protocol `xorlen` (generator `corpus/scripts/generate_xorlen.py`): a 4-byte length prefix and a JSON body encrypted with an XOR autokey cipher.
- Request direction, framing and request separation for a binary protocol in which the device speaks first. When the device opens every session but sends more messages than the client, its first message is read as an unanswered greeting and the client direction carries the requests (a warning says so). A length prefix that fits only by chance (the steadiest header byte repeats less than four times per value) loses confidence, so start/end delimiters win. Short commands of varying length between the same start and end bytes are framed by those bytes, so several commands arriving in one buffer are answered one by one. New corpus protocol `bannerbin` (generator `corpus/scripts/generate_bannerbin.py`).
- `infer` no longer turns recorded replies into spontaneous device messages: a device message that arrives right after a client message (in most of its occurrences) is not initiative even when no request type pairs with it, a periodic rhythm needs regular intervals without a client message before, and a specification with no request type infers no initiative at all.
- `infer` prints a warning on stderr when it finds no request/response pair, and exits with the new code `4` when a capture with messages on both sides yields no request type (the specification is still written). `simulate` refuses a specification with no request type and no device initiative.
- Responses that existed but did not pair with their request. The simulator's matcher stops reading constants at the first gap between fields (a name or another variable-length region), so a type is no longer lost because of bytes past that gap. A request no type matches strictly is classified by the type whose opcode agrees and that has the most matching constants; the opcode alone is not enough when the type declares constants and none matches. A request that opens a conversation after a session reached its `end` state restarts the state cursor.
- The simulator classifies a request by its whole opcode byte when the type's opcode is masked and the byte is one of the values the opcode field lists (the QoS levels of an `mqtt` publication), so no request is left without a type for its flag bits; field detection keeps the masked opcode. A masked request type gains an optional `answered_opcodes` (additive; see `docs/spec-format.md`): `infer` writes the whole-opcode values that get a response when others do not, and the simulator stays silent on the rest (a QoS 0 publication gets no PUBACK). `mqtt` N1 goes from 50.0% to 76.0%; the PUBACK identifier (not an echo of the request) and a publication answered by the broker's forwarded publication stay as known limits.
- Fidelity on the corpus: N1 for `dns` 79.3% to 100%, `mqtt` 50.0% to 76.0%, `xorlen` 0% to 100%; the floors are back in the end-to-end tests. Limit: `bannerbin` still has no request/response pair (its replies are tagged as device initiative).
- In JSON-per-line text (`{"id":N,"method":"...","params":[...]}`) the message type is now the value of `method`, one request type per method (`to_device.key_get_item`...), instead of a type cut by a fixed byte or by a quote/comma byte. The type key scans the quotes as a fourth separator, and a fixed byte whose values spread almost evenly over many values (an encrypted or hashed byte) is no longer taken as an opcode.
- A request type with no recorded sample is no longer framed as a header block because the stream declares that framing.
- `camazotz --help` and `docs/fidelity.md` say that `fidelity` exits `4` when no level was measured, also with `--min-percent` or `--fail-on-regression` (the docs said `3`).
- `infer` on JSON per line: when the echoed id does not confirm every method, the response is linked to its most common request type like any other and a warning says so, instead of being left unlinked in silence. The "no request/response pair" warning reads the links of the written specification.

### Known limits

- `mqtt` N1 stays at 76%: the echo of an identifier at a variable position of the request and the choice of a response by content are left for the next version.
- `bannerbin` has no request/response pair: its responses are tagged as device initiative.
- RTP over UDP is not covered.
- The window that decides which opcode values get an answer (`answered_opcodes`) counts any later message of the other direction as the answer, so an unsolicited device message can mark an unanswered request as answered. Planned for 0.3.0.
- The entropy ratio for short samples can flag base64 text as encrypted or compressed. Planned for 0.3.0.
- A length prefix over a short capture with a rolling header byte loses confidence and can lose to a delimiter reading. Planned for 0.3.0.

## [0.2.1] - 2026-11-29

### Added

- `request_keyed` in `camazotz fidelity`: replays the recorded requests in a shuffled order (`--shuffle=SEED`) and reports, per type and in total, the share of responses that match the response recorded for the same request, in the Markdown, the `--json` report and the `--baseline` comparison; recorded exchanges are now paired by the echoed transaction id. New corpus protocol `textrpc-keyed` (generator `corpus/scripts/generate_keyed.py`): a burst of requests answered out of order, with a resource path and changing parameter tokens in the header.

### Fixed

- The simulator answers with the body of the resource requested. `camazotz-infer` detects the selector fields of a request type (a header token, a binary field or a JSON path whose value decides the response) into the new optional `selectors` section of the specification, pairs requests and responses by a unique echoed field (transaction id) when there is one, and `emit report` lists them. The simulator restricts the candidates to the exchanges with the same selector values, answers a request with unseen parameters by the nearest exchange of the same selector (logged `selector` and `selector_nearest`) and rotates among exchanges recorded with the same selector. Specifications without `selectors` behave as before. See `docs/spec-format.md`. The signature of a response ignores the fields that a rule derives (echo, size, checksum), the values copied from a request field and the fields that change on almost every reply, so a header clock or a copied parameter no longer hides the dependency. `request_keyed` accepts a body that differs from the recording only in a JSON counter path (the counter follows the order of the conversation).
- A request larger than the read buffer, or than any recorded one, now arrives in any number of pieces (even with the header split) and is matched. A type whose messages open and close with the same control bytes and whose body is text (for example `0x01` ... `0x04`) is framed by those markers instead of a fixed length or a decimal size whose position moves with the header; a marker that opens a new message before the end shows the end was lost, and bytes that open no request are skipped up to the next start marker instead of swallowing the rest. Short binary messages are never framed this way.
- In the client role (`--connect`), the simulator dials again when the connection ends (closed by the peer, I/O error or end of session): after the `reconnect_delay` of the timing model or, without a model, after 1 s, 2 s, 4 s ... up to 30 s, until Ctrl-C, and logs `reconnect`. `--no-reconnect` keeps the old behaviour (one session, then exit).
- End-to-end tests of `camazotz-cli` wrote their specification to a fixed path under the shared target directory, so parallel runs read an empty file; each call now uses a directory of its own.
- A write request seen once per path, with a body that changes on every call (an epoch), no longer falls back to replay. No selector can be detected for such a type (no value repeats), so the simulator, when no recorded exchange has the same content, compares the header ignoring the body and the fields that change by itself, answers with the exchange of the same header that shares the most fields (the resource path counts), repeats it as recorded even when it is a device error message, and logs `nearest`. See `docs/fidelity.md`.

## [0.2.0] - 2026-11-29

### Added

#### Simulator

- Behaviour hooks (N5) and `camazotz emit simulator`. `camazotz-sim` gains the `Hooks` trait (`session_opened`, `session_closed`, `on_write`, `before_respond`, `on_spontaneous`; all default to no change) installed with `Simulator::with_hooks` or `Fleet::with_hooks`: a hook can edit a field or JSON path of the reply (size and checksum follow), replace or suppress it, refuse a write, and the log marks the reply `behavior` with `hook: <name>`. `emit simulator --spec --recording -o DIR [--name N] [--camazotz-path P]` writes a standalone crate (embedded specification and recording, the `simulate` options, one handler method per message type); `src/hooks.rs` is yours and is never overwritten. Limits: `--identity-file` and the target profile options are not in the generated crate. See `docs/hooks.md`.
- The simulator follows the conversation state machine (N2). Each session has a current state, starting at the initial one. A request whose type the spec does not expect in that state is a deviation: `simulate --state-policy lenient` (default) answers by replay and logs it, `strict` does not answer and logs it; in `strict`, loop messages are refused until the handshake and authentication states were passed, and a reconnection starts again at the initial state. Among several recorded responses the simulator prefers the one recorded in the same state, and tags the response N2 when the state decided. The session log records the state before and after each message and a summary of deviations; `diff` reports state divergences (one target accepted a message, the other refused it).
- Timing model and scripted events. `camazotz-infer` measures, from the capture timestamps, the interval of repeating device messages (keepalive, polling), the response time per type, and the reconnection delay (`infer_timing`, `with_timing`); `camazotz-spec` gains the optional `timing` section (older specifications load unchanged). `camazotz simulate` follows it: `--timing recorded|none|scaled:F` (response delay, periodic messages at the measured rhythm with jitter, reconnection when dialing), `--seed N` (the seed is printed and logged, and repeats the run) and `--events FILE` (TOML or JSON script of device messages at chosen instants, with fixed fields and JSON body paths replaced; format in `docs/simulator-events.md`). Limits: a capture has no session close, so `idle_timeout` is only measured when the source reports closes; the UDP server serves peers in series, so a response delay holds the others back.
- Stateful data (N3). `camazotz-infer` tells read from write message types and links each written field (JSON path or binary field) to the field of a later read that shows the same value, with confidence and evidence per link, in the new optional `data` section of the specification (`docs/spec-format.md`; the `infer` summary has a `Data links:` line). The simulator keeps the written values in memory, or with `simulate --state-dir DIR` in one editable JSON file per device, starts from the last recorded read values, answers reads with the stored value (the size field follows) and falls back to replay with `plan_did_not_reproduce` when the plan does not reproduce the recording. `camazotz state show|reset --state-dir DIR` prints or clears the files.
- Own identity and several instances. `simulate` answers with a fictitious serial and MAC instead of the recorded ones (`--serial`, `--mac`, `--identity-file`, or derived from `--identity-seed`): the fields marked `sensitive` as serial or MAC and the same values anywhere in the message (JSON body included) are replaced with the same shape, and size and checksum follow. It refuses to start with an identifier seen in the capture unless `--allow-captured-identity` is given. `--instances N` (or a list in the identity file) serves N devices in one process, each with its own identity and state: one port per instance from the listen port up, or one connection per instance when the device dials; session log entries carry `instance`. Library: `Identity`, `Plan::with_identity`, `Fleet`.

#### Inference

- Conversation state machine. `camazotz-infer` learns it by k-tails over the sessions of the capture (`infer_states`, `StatesOptions`; `infer --states-k` sets the window, 1 to 4, default 2): states `s0`, `s1`, ... in breadth-first order, transitions labelled by message type with the number of times the capture walked them and the first messages as evidence, and roles tagged on states and transitions (handshake, stable loop, authentication, closing). The order between directions comes from the capture's real arrival order; without it the machine is rebuilt by alternation and its confidence drops. `camazotz-spec` gains the optional `states` section (validated against the message types) and the query API `next`, `accepts` and `allowed`. `camazotz emit diagram` draws it in Mermaid or DOT, the report gets a "Conversation states" section with the Mermaid diagram, and the `infer` summary has a `States:` line.
- JSON bodies as fields by path. `camazotz-infer` unions the JSON objects of each message type into a schema (path, JSON type, required or optional, value range, enumeration) and classifies each path as constant, enumeration, counter, timestamp (epoch in seconds or milliseconds, ISO 8601, `dd/mm/yyyy`, `hh:mm:ss`), volatile, echo of the paired request body or list length. The specification gains the optional top-level `bodies` (additive; documented in `docs/spec-format.md`, with the path syntax as the stable field identifier for `data-rw`). The simulator rewrites the timestamp, counter and echo paths of the recorded body in place, keeping key order and spacing, and the size field follows the new body; `emit report` gets a "JSON body" table per type. The `textrpc` time resource carries an epoch and an ISO timestamp in its response body.
- Checksum/CRC and session id detection (`camazotz-infer`) and recomputation (`camazotz-sim`): sum of 8/16 bits, two's complement, XOR, CRC-16 and CRC-32 variants given by parameters, over the range from the start (or after a header) up to the field, at the end or at a fixed offset; a session id constant inside a session, different between sessions and repeated by the other direction, assigned by the client or by the device. New field classes `checksum` and `session_id` with rules (additive, documented in `docs/spec-format.md`). The simulator recomputes the checksum after every other dynamic field and keeps one session id per connection (the client's, or a new one when the device assigns it); `diff` checks the checksum by the rule and ignores the session id. New corpus protocol `crcframe`.
- Constant offset between timestamps of a JSON body. `camazotz-infer` detects a path whose date or time keeps a fixed difference from another timestamp path in every recorded message and marks it `timestamp_offset` (`offset_from`, `seconds`; new optional class, older specifications load unchanged and a reference to a non-timestamp path is rejected); the simulator derives it from the base instead of generating "now" for both. Limit: JSON bodies only; header or binary timestamp fields are not linked yet.

#### Capture and sharing

- Capture labels and live capture. `camazotz mark "<action>"` tags the traffic of a running `relay` recording through a local control socket (`CMZRELAY` version 2, version 1 still read); `infer --label <action>` uses only that action and the specification records the actions of each message type (`actions`, optional); `camazotz capture --interface <if> --filter <bpf> -o out.pcapng` captures without eBPF behind the `live` feature (libpcap, off by default). See `docs/labels.md`.
- `camazotz mask` and `camazotz export --sanitize`: replace credentials, serials, MACs and IP addresses (found by rule or named in a mask file) with consistent fictitious values of the same shape and width, recomputing lengths and checksums, in captures (`pcap`/`pcapng`), relay recordings and specifications; the report lists classes and counts, never values. `infer` marks such fields in the new optional `sensitive` array of the specification, and `emit report` withholds their examples (see `docs/sanitizing.md`).

#### Output

- `camazotz emit dissector --format lua` writes a Wireshark dissector from a specification: protocol and port registration (`--name`, `--port`, optional `--heuristic`), TCP reassembly for the detected framings (the framing is read from `--capture`), one tree per message with the type, the fields by offset, width and display type, the class in the field label, and the JSON body as text and through the Wireshark JSON dissector. The output is deterministic and says it was generated. See `docs/dissector.md`.

#### Review and validation

- `camazotz view` and `camazotz review` (new crate `camazotz-review`): the specification over a capture with bytes coloured by field class and a table of fields (`view --plain` for text), and a terminal interface to rename, merge, split, resize and reclassify fields. Edits are saved in the new optional `overrides` section of the specification, which `infer` reapplies over a fresh inference (`--overrides FILE`, or the existing `--output`; summary line `Overrides: N applied, M not matched`). See `docs/review.md`.
- `camazotz fidelity`: measures the simulator against a recording in process, per level (N0 to N4) and per message type, in Markdown or `--json`; `--baseline` compares with an earlier run and `--fail-on-regression` exits with code 3 on a drop; `--min-percent`, `--timing-tolerance` and `--seed` as documented in `docs/fidelity.md`. With `--a/--b` or `--listen-a/--listen-b --allow-active` it measures two real targets (N0 to N2; N3 and N4 not measured). `diff` in listen mode gains `ListenedPair::collect`, which returns the replies.

### Changed

- The simulator assembles a response whose echo or timestamp field is a delimited text token with the width the new value has, instead of copying the value into the recorded width: a request with a client endpoint of another width is answered with the endpoint echoed whole, the rest of the message shifted, and size fields recomputed over the result (a size that measures the part after its field, or the next field, stays exact; a decimal ASCII size keeps its width). A value that holds the field delimiter, or another width in a fixed field, falls back to the recorded response (`plan_did_not_reproduce`). The session log records the field, the recorded width and the new width in `detail` when a response was rewritten with another width.

### Fixed

- A response with a JSON body is no longer rejected by the plan's self-check when it also carries a checksum, session id or timestamp after the body: those bytes are blanked before the body is neutralized, and the checksum is verified over the real message. The simulator assembles a response in this order: JSON body, echo and timestamp widths, size, checksum last.
- `camazotz-infer` cuts a text token that glues a transaction id to the next token with no separator (an id followed by an endpoint in the request, by a serial in the response): when the digit run has the same width in every message of the direction, the id becomes its own field (counter in the request, echo in the response) and the rest keeps its shape (an endpoint stays volatile and echoed). A digit run of varying width, with nothing after it, shorter than three digits or in a token that never changes is left alone; the cut is decided over the whole direction, so a type seen once is cut like its siblings. The cut also covers an alphanumeric id: when the values of a token share a constant suffix of four bytes or more and differ only in a fixed-width alphanumeric head of five or more characters (or the mirror, a constant prefix and a fixed-width alphanumeric tail of four or more), the token is split there; a token of equal width with a date or time shape is not. A fixed-width alphanumeric field that grows in base-62 order (0-9, a-z, A-Z) within each session is volatile, so a type seen once inherits it.
- `camazotz-infer` classifies a textual timestamp of an unambiguous format (`dd/mm/yyyy`, `hh:mm:ss`, ISO 8601) from a single message, so a type seen once no longer keeps the recorded date and time as constants, and a request with the current date and time is matched. A type seen once takes the classes of its siblings by token position (counted from the start up to the type key, from the end after it), not by the number of fields, so a layout with one token less still inherits.
- `corpus/textrpc-real` now glues the id to the endpoint (request) and to the serial (response) and the handshake has a layout of its own (no scope token); the end-to-end test sends the handshake with a new endpoint, id and the current date and time. The id is six alphanumeric characters (a constant prefix and a two-character base-62 counter), glued in the request to a constant server endpoint, with the client endpoint in a token of its own; in the response it is glued to a serial that ends in a digit.
- A delimited text token that is empty in some messages of a type (an optional parameter: one character in most, empty in the first request after the handshake) no longer comes out as a constant of the common value. `camazotz-infer` keeps the empty samples and the token gets the new additive class `variants` with the observed values (documented in `docs/spec-format.md`). The simulator now resolves a message with an empty delimited token against the type, so a request in the empty form is matched to the recorded request of the same form, comparing the other tokens with the recorded ones (size, counter, echo, timestamp and volatile fields aside), and answered with the echo, time and size reapplied.
- `corpus/textrpc-real` gains a resource with two parameter tokens, empty in the first request after the handshake and present afterwards; the end-to-end test asks for both forms with a new id, endpoint and time.

## [0.1.2]

### Added

- `corpus/textrpc-real`: a realistic variant of the `textrpc` corpus in two relay recordings (one session of 90 requests, and six sessions) with an extra token in the device response, variable-width header fields, bodies from 47 bytes to about 10 KB split across read blocks, and a per-session handshake; `corpus/scripts/generate.py` writes and checks it, and `crates/camazotz-cli/tests/textrpc_real.rs` holds the v0.1.2 end-to-end targets: framing, types, coverage, the simulator dialing out and answering every resource to a new client endpoint, and `diff` in listen mode between two simulators.
- `camazotz-spec`: optional field `delimiter` for variable-width text tokens, and `MessageType::resolved` to recompute field offsets and widths for a given message.
- `camazotz diff` listen mode for devices that dial the server (`--listen-a`, `--listen-b`, `--allow-active`; library `ListenConfig`): it opens two ports, waits for one device to dial each, sends both the same recorded requests with new transaction ids that keep counting after the recorded ones, and compares the responses by the specification, checking the echo of both devices against the request actually sent. It is an active mode: without `--allow-active` it refuses to start and opens nothing.

- `camazotz-spec`: optional `initiative` on device message types (`first_of_session` or `unsolicited_repeated`, with the evidence), filled by `infer` from the recording and documented in `docs/spec-format.md`. Recordings accept an optional `delay_ms` per line, which sets the rhythm of device-initiated messages.
- `camazotz simulate` session log: each message the simulator sends unprompted carries the reason (`device-initiated: <basis>`), a request with no recorded response logs its resolved type and bytes, and every session ends with a `summary` entry counting unknown requests and unprompted messages.

### Fixed

- `camazotz-infer` picks the type key at the position whose token separates the messages best, instead of the first position, so a client endpoint that has two spellings no longer wins over the resource path; empty text tokens are optional fields (an empty token in every message is not a field) and the field width is the widest among the messages.
- `camazotz-infer` treats a text token shaped like an endpoint (IPv4, IPv6, IPv4-mapped IPv6 or hostname, followed by `:port`) as a volatile field even when the recording has a single session, as a variable-width field, and as an echo of the request when the response repeats it (one pair is enough). A token such as `12:30` or `1.2` is not an endpoint.
- `camazotz-infer` accepts a response field as an echo after two pairs when it is at least four bytes wide (types seen twice, such as an alarm acknowledgement), instead of three.
- `camazotz-sim` pairs a response with the oldest pending request of the type it answers when the recording proves a burst (two responses back to back), so a server that sends two or three requests before the first response no longer breaks the pairing; without that proof the response belongs to the request right before it, so a request that went unanswered does not steal the next response (Modbus-style traffic); and a request field that a response echoes is ignored when matching the request, like the other dynamic fields.
- `camazotz-infer` framing: a start/end byte pair that cuts every frame now beats a coincident length prefix or digit field whose frames share no markers (the discarded readings stay in the evidence); a header position only counts as stable with at most 16 distinct values, so a wrong cut into thousands of pieces no longer passes as a 1-byte length prefix; the ASCII decimal length can be anchored on the first digit token after a separator (`LengthAnchor::DigitToken`, also in `ResponseFraming` for `diff`), so header fields of variable width no longer hide it.
- `camazotz-infer` turns a text key value seen only once (the handshake, a resource read once) into its own type, in both directions, once the key position is settled by the other messages: lower confidence, the count in the evidence, still paired by the echoed transaction id. Its dynamic fields inherit the class of the same position in sibling types with the same key; the rest stay low-confidence constants. Without a stable key, rare messages still do not become types.
- `camazotz-sim` no longer sends device messages the specification does not mark as device-initiated: a device that dials out waits for the first request instead of replaying recorded responses unasked.
- `camazotz-infer` splits text and hybrid messages into variable-width token fields, so the transaction id, endpoint, date, time and decimal length are found as their own fields; decimal ASCII sizes and counters are read as numbers. On the `textrpc` corpus the capture is fully explained by its own specification (was 56.0%).
- `camazotz-sim` resolves the layout of each recorded message, so a response with variable-width fields echoes the request id and carries the current time; a decimal ASCII counter wraps at a power of ten instead of masking bits.
- `camazotz diff` (both modes) measures each response, and the request it echoes, in its own resolved layout, so variable-width text fields are compared field by field.

### Known limitations

- `camazotz-sim`: when the client endpoint echoed by a response has a different width than the recorded one, the simulator answers with the recorded value instead of rewriting it. Planned for 0.1.3.

## [0.1.1]

### Fixed

- `camazotz` `diff` and `accept` frame responses that use an ASCII decimal length field (`ResponseFraming::AsciiLength`), so text/hybrid protocols no longer stop at "cannot frame yet".
- `camazotz-sim` and the coverage/diff matcher recognise a message type by its textual type key (`type_key`); a type with a key no longer depends on where its constant fields were recorded, so requests with longer or shorter variable parts still match. Resources that share a prefix (`/A/1`, `/A/2`) are distinct types.

### Changed

- `camazotz-infer` framing for text/hybrid protocols: start/end delimiter pairs are scored by the quality of the cut, so an end byte that closes every message beats a frequent internal separator, and a new detector finds a fixed-width ASCII decimal length field (fixed offset or after a separator, optional constant trailer). The chosen framing records the equivalent and discarded alternatives in its evidence; the binary corpus results are unchanged. `Framing` gains an `AsciiLength` variant.
- `camazotz-sim` matches a request to a recorded one by type and non-dynamic fields only (counter, echo, timestamp, volatile and size fields are ignored, so an ephemeral port or a new transaction id still matches) and builds the response from the rules: echo fields are copied from the request being answered, timestamps are rendered from the current UTC time in the rule's format (injectable clock via `Plan::with_clock`), and size and counter fields written as fixed-width ASCII decimal are recomputed at their width. `diff` and `accept` check an echo against the request (`compare_replies_to`), a timestamp by format and a 5 s tolerance, ignore volatile fields with a warning and read an ASCII decimal size.
- Roadmap phases renamed to versions: MVP is v0.1.0, v1 is v0.2.0, v2 is v0.3.0.
- `camazotz-sim` diff: a counter field is equivalent when the candidate follows the reference's rule (same value, or same step from the previous response of that type), instead of requiring an absolute advance. Two simulators of the same recording now diff as 100% equivalent.

### Added

- Public corpus: synthetic `textrpc` capture (fictitious text/hybrid request-response protocol over TCP, device dials the server) with `0x00`-separated header fields, a per-session ephemeral client port, decimal ASCII transaction id and body length, resource path as type, JSON bodies, text date and time, and a ground truth that also records each field's class.
- `camazotz-infer` textual type key: when no binary opcode separates the messages, the type stage looks for a header token (split by NUL, space or `/`) with a few recurring values shared by requests and responses, ignores tokens that always change or only identify the session, and groups the messages by it. Pairing matches a request header token echoed in the response (transaction id) and requires the same key. `camazotz-spec` message types gain an optional `type_key` (additive).
- `camazotz-infer` detectors for echo (a response field equal to a field of the paired request, with the field pair in the rule), textual timestamp (`dd/mm/yyyy`, `hh:mm:ss`, ISO 8601, with the format in the rule) and volatile text (a string that changes per session and repeats within it, with no rule). `camazotz-spec` gains the `echo`, `timestamp` and `volatile` classes and the `echo` and `timestamp` rules, all additive and documented in `docs/spec-format.md`; echo and timestamp rank above counter, size, string and weak constants. Binary epoch timestamps wait for per-message capture time in the flow stage.
- `camazotz` command line (`camazotz-cli`): `infer`, `relay`, `simulate`, `diff`, `coverage`, `accept` and `emit report` wire the capture, inference, simulation and report stages together, with `--json` output for the validation commands, `--min-percent` thresholds and documented exit codes (0 success, 1 failure, 2 usage, 3 result below the requirement).
- `camazotz-emit` report (`render_report`): deterministic Markdown from the specification with a protocol overview, one section per message type (opcode, direction, request/response pair, field table with offset, width, endianness, class and confidence, real hex examples taken from the evidence), warnings (high entropy, low-confidence fields, unexplained fields and messages) and the expected fidelity level. Snapshot-tested on synthetic specifications.
- `camazotz-spec` fields carry an optional `rule` (size span, scale and delta; counter step, wrap and cross-type sequence) so the simulator can recompute `size` and `counter` fields; no existing key or class changes.
- `camazotz-infer` semantic detectors (constant, size, counter, enumeration, string) with confidence and evidence per field, a documented conflict order, and `infer_spec`/`build_spec`, which assemble the full specification from framing, types, fields and detectors.
- `camazotz-infer` field stage (`infer_fields`): for each message type, aligns the messages (Needleman-Wunsch against the longest message, match +2, mismatch -1, gap -2; same-size types skip the alignment), splits them into fields by per-position variability and alignment boundaries, and infers width (1, 2, 4, 8 bytes) and endianness of each field. Variable-length regions are flagged and, when they run to the end of the message, tied to the framing length field. Every field carries offset, width, endianness, confidence and evidence and maps to `camazotz-spec` fields with the `unknown` class (semantic classes belong to the detectors).
- `camazotz-sim` validation: `run_diff` sends the same requests to two targets (real device, simulator or two real ones) and compares the responses field by field (constants, enumerations and unknown fields by equality with a warning; sizes and counters by their rule), reporting the percentage of equivalent responses and the divergences per field; `measure_coverage` applies a specification to a new capture and lists the messages it does not explain; `run_acceptance` checks that a client script completes its session against a target. Reports serialize to JSON. Only devices that accept connections (server role) over TCP or UDP are supported.
- `camazotz-sim` replay simulator (N0–N1) on `tokio`: serves the specification as the device (listening server or dialing client, TCP or UDP), matches each received message to a type and a recorded request, answers with the recorded response and recomputes the v0.1.0 dynamic fields (size and counter). Each response is tagged with the level that produced it and the fallback reason; the session log (JSON lines) records every message received and sent. A response plan is accepted only if it reproduces its own recordings, otherwise that type falls back to replay with `plan_did_not_reproduce`. No CLI subcommand yet.
- `camazotz-infer` type stage (`infer_types`): clusters the separated messages into types per direction (opcode field with offset, width, endianness and optional mask, or byte similarity when there is none), pairs requests with responses by an echoed field or by order, records the direction and role of each type and maps the result to the `camazotz-spec` message types. Every decision carries a confidence score and message indices as evidence. `camazotz-spec` gains an optional `mask` on `Opcode` (additive), documented in `docs/spec-format.md`.
- `camazotz-infer` message stage: groups captured messages into directional flows, detects framing (length prefix with width, endianness and varint, delimiter, fixed size, UDP datagram), splits messages, classifies each flow as text or binary and flags high-entropy spans as likely encrypted or compressed. Every decision carries a confidence score and evidence; flows with no framing evidence are reported as such.
- Target manifest parser in `camazotz-cli` (`manifest` module): reads `manifest.toml` and validates id, channels (role, transport, port, expected level) and script, with clear errors. Format in `docs/targets.md`.
- `relay` in `camazotz-capture`: TCP proxy between the legitimate client and the device for both device roles, recording every block of bytes with session, UTC timestamp and direction in a documented binary format and forwarding it unaltered.
- `camazotz-capture` reads `pcap` and `pcapng` (memory-mapped, lazy iterators), filters by IP, port and transport protocol, reassembles TCP streams (order, retransmission, flagged holes) and groups UDP sessions, labelling each message with timestamp, session and direction.
- Specification model in `camazotz-spec`: message types, fields with semantic class, confidence and evidence, per-response fidelity record, JSON with a schema version. Format in `docs/spec-format.md`.
- Public corpus under `corpus/`: synthetic DNS, MQTT and Modbus/TCP captures with per-message ground truth and a generator that runs offline.
- Workspace with six crates (`camazotz-capture`, `camazotz-infer`, `camazotz-spec`, `camazotz-sim`, `camazotz-emit`, `camazotz-cli`), no features implemented yet. `camazotz` prints the planned commands.
- Design documentation: fidelity levels, roadmap by phase, architecture, test-target rules and manifest, decisions and open questions, literature.
- Contribution rules, security policy with responsible use, agent instructions, CI (fmt, clippy, tests, MSRV, audit).
