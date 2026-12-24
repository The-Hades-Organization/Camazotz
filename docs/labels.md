# Capture labels and live capture

## Labels: `zotz mark`

A recording made by `relay` can say which action of the legitimate client produced which traffic. While the relay
records, the operator marks the start of each action from another terminal:

```sh
zotz relay --listen 127.0.0.1:5020 --upstream 192.0.2.10:502 --role server -o session.rec   # terminal 1
zotz mark "login"  -o session.rec        # terminal 2: the traffic from now on belongs to `login`
zotz mark "read-status" -o session.rec   # starts `read-status`; `login` ends here
zotz mark --end -o session.rec           # ends the open action without starting another
```

`infer` then reports the actions and can use only one of them:

```sh
zotz infer session.rec -o spec.json                    # all traffic; the summary lists the actions
zotz infer session.rec --label login -o login.json     # only the traffic recorded under `login`
```

`--label` needs a relay recording: a `pcap` carries no marks, and the command says so. A label the recording does
not have fails and lists the actions it has. The specification records, for each message type, the actions it appeared
in (`actions`, see [spec-format.md](spec-format.md#actions)).

### Control channel

The relay opens a Unix socket for the marks, next to the recording (`<recording>.sock`) or at the path given by
`relay --control`. The socket is created with mode 0600, so only the user who runs the relay can mark, and it is removed
when the relay exits. `zotz mark` finds it from `-o <recording>` or `--control <path>`. Unix only.

The protocol is one text line per command, answered by one line:

| Request | Meaning | Answer |
|---|---|---|
| `MARK <action>\n` | Start `<action>`; the open action ends. | `OK` or `ERR <reason>` |
| `END\n` | End the open action. | `OK` or `ERR <reason>` |

An action name is 1 to 256 bytes of UTF-8 with no control character. The relay stamps the mark with its own clock when it
receives it, so the mark and the traffic share one timeline.

### Recording format, version 2

The `CMZRELAY` header, which keeps the abbreviation of the project's former name, carries a version byte. Version 2 adds one value to the direction byte of a record: `2` is a mark
(session 0, payload = the action name in UTF-8, empty payload = end of action). Everything else is as in version 1.
This version of Zotz reads versions 1 and 2; a reader of version 1 rejects a version 2 file by its version. Code that
walks records with `RecordingReader::next_record` (or iterates the reader) never sees marks; `next_entry` returns both.
`export` to `pcap` drops the marks, and `mask` and `export --sanitize` keep them.

### Recording format, version 3

Version 3 adds the transport of the recording (TCP or UDP) to the header. Version 1 and 2 files read as TCP. For UDP, one
record is one datagram and the session is the pair of endpoints, split by `--udp-idle-ms`.

## Live capture: `zotz capture`

```sh
zotz capture --interface eth0 --filter "tcp port 502" -o out.pcapng --duration 60
zotz infer out.pcapng -o spec.json
```

This captures from a network interface without eBPF and writes a `pcapng` file (nanosecond timestamps) that `infer`
reads like any other capture. It stops at Ctrl-C, after `--count` packets or after `--duration` seconds.

Live capture uses libpcap through the `pcap` crate, so it is behind the `live` feature, off by default: a plain build
needs no libpcap. Build with it and the libpcap development files installed:

```sh
cargo build --release --features live
```

Without the feature, `zotz capture` fails and says to rebuild with `--features live`. Opening an interface
needs privilege (root, or `CAP_NET_RAW` on Linux). Capture only traffic you are authorised to capture.
