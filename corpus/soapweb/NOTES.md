# soapweb

Synthetic HTTP traffic (port 7440), invented for the corpus: `POST` to four service paths, each path serving two or
three operations told apart only by the first element of the XML envelope body. The client changes the order of its
headers, its `User-Agent` and whether it sends an envelope header with a token, so request lengths vary; every
operation answers with its own number of items. 3 sessions, 108 exchanges per capture.

`capture.pcap`, `capture-b.pcap` and `capture-c.pcap` come from three different seeds, each with its `truth*.json`.
Inference is expected to give the same request types in the three: one per path and operation.

## Regenerate

`python3 corpus/scripts/generate_texthdr.py` (and `--check`). The seeds are fixed, so the bytes do not change.
