# httpauth

Synthetic, generic HTTP/1.1 service over TCP (port 8080), invented for the corpus: one path, four read operations, a
fictitious user, password (`corpus-passphrase`, used nowhere else) and serial.

## Message

`POST /service HTTP/1.1` with an XML body: `<Request><Auth>` (`User`, `Proof`, `Nonce`, `Issued`) `</Auth>` and the
operation element. `Proof` is `base64(SHA-256(nonce bytes + Issued text + password))`, with a random 16-byte nonce per
request. The right password gets `200 OK` with the operation's response; a wrong one gets `401 Unauthorized` with the
same fault body for every operation.

## Capture

4 sessions of 16 exchanges, one TCP flow per session, one message per segment; 56 accepted and 8 refused. A refused
request differs from an accepted one only in values that also change between accepted ones.

## Regenerate

`python3 corpus/scripts/generate_httpauth.py` (and `--check`, which also verifies that every status follows from the
proof). The seed is fixed, so the bytes do not change.

## Limits

One user, one digest formula. `fidelity` runs without the password, so it does not exercise the check; the end-to-end
test does, with nonces that are not in the capture.
