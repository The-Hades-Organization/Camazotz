# Decrypt plugins

Examples of the external programs that `--decrypt-plugin` starts. The protocol (JSON lines on standard input and output, bytes as lowercase hex) is described in [docs/v0.3.0/decrypt.md](../../docs/v0.3.0/decrypt.md#cipher-plugins).

## xor_autokey.py

Decrypts `corpus/xorlen` (Python standard library only). Per session and direction it buffers bytes until a whole frame `[length:4][body]` is in, decrypts the body with the XOR autokey cipher and answers the same length prefix followed by the plaintext body. The initial key comes from `--key`; without it the plugin exits `2`.

```
camazotz infer corpus/xorlen/capture.pcap \
  --decrypt-plugin examples/decrypt-plugins/xor_autokey.py --decrypt-plugin-arg=--key --decrypt-plugin-arg=demo-key \
  -o spec.json
```

The key `demo-key` is public and fictitious.
