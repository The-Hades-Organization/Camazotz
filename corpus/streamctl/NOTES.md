# streamctl

Synthetic media control text protocol (port 8554), invented for the corpus: a request line with an absolute target
(`<method> stc://<host>/<stream> STC/1.0`), headers in an order that changes from message to message, a `User-Agent`
per session, a digest header after the `401` and a session header. 3 sessions per capture, six methods.

`capture.pcap`, `capture-b.pcap` and `capture-c.pcap` come from three different seeds, each with its `truth*.json`.
Inference is expected to key the requests by method and the responses by status code in the three.

## Regenerate

`python3 corpus/scripts/generate_texthdr.py` (and `--check`). The seeds are fixed, so the bytes do not change.
