# Sanitizing captures and specifications

Captures and specifications carry credentials, serial numbers, MAC and IP addresses. `camazotz mask` and
`camazotz export --sanitize` replace them with fictitious values before anything is shared.

```sh
camazotz export --sanitize -o shareable.pcap capture.pcap     # pcap, pcapng or relay recording in, pcap out
camazotz mask capture.pcap -o masked.pcap                     # same kind in and out
camazotz mask session.rec -o masked.rec                       # a recording stays a recording
camazotz mask spec.json -o masked-spec.json --mask-file rules.txt
```

Options: `--mask-file <FILE>` (manual rules), `--spec <FILE>` (also mask the constants of the fields the spec marks as
sensitive), `--seed <N>` (reproducible mapping; random by default), `--json` (the report as JSON).

## What is masked

- Credentials: the value after keys such as `user`, `pass`, `password`, `token`, `key`, `secret` in text and JSON, and
  authentication headers.
- Serials: constant alphanumeric identifiers in identification responses.
- MACs (`xx:xx:..`, `xx-xx-..`) and IP addresses, in payloads and in the Ethernet and IP headers.
- Anything a mask file names.

## Guarantees

- The same original value becomes the same pseudonym across the whole input, with the same shape and width.
- Length fields and checksums (IP, TCP, UDP) are recomputed; everything outside the masked fields is byte-identical.
- Frames that are not whole, unfragmented IPv4/IPv6 with TCP or UDP are dropped from a sanitized `pcap`; the summary says
  how many.
- A recording exported as `pcap` becomes a synthetic TCP conversation between `192.0.2.x` addresses.
- Reports and logs list classes and counts only, never original values, and never the seed.

## Mask file

One rule per line; `#` starts a comment (except inside a `re:` rule).

```text
login.password        # type.field of a specification
$.auth.token          # JSON path
re:(?-u)SN-([0-9]{6}) # byte regex; group 1, when present, is the value
```
