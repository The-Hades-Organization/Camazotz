#!/usr/bin/env python3
"""Cipher plugin for corpus/xorlen: frames `[length:4 big-endian][body]` whose body is XOR autokey encrypted.

Speaks the Camazotz decrypt plugin protocol (JSON lines on stdin/stdout, bytes as lowercase hex).

Usage:
    xor_autokey.py --key <text>
"""

import argparse
import json
import sys

PROTOCOL_VERSION = 1
NAME = "xor-autokey"


def autokey_decrypt(cipher, initial_key):
    """XOR autokey: o fluxo de chave é a chave inicial seguida do próprio texto claro."""
    plain = bytearray()
    for index, byte in enumerate(cipher):
        if index < len(initial_key):
            key = initial_key[index]
        else:
            key = plain[index - len(initial_key)]
        plain.append(byte ^ key)
    return bytes(plain)


class Plugin:
    def __init__(self, initial_key):
        self.initial_key = initial_key
        # Um buffer por (sessão, sentido): bytes à espera de um quadro inteiro.
        self.buffers = {}

    def feed(self, session, direction, data):
        buf = self.buffers.setdefault((session, direction), bytearray())
        buf += data
        out = bytearray()
        while len(buf) >= 4:
            length = int.from_bytes(buf[:4], "big")
            if len(buf) < 4 + length:
                break
            out += bytes(buf[:4]) + autokey_decrypt(bytes(buf[4:4 + length]), self.initial_key)
            del buf[:4 + length]
        return bytes(out)

    def handle(self, request):
        if "camazotz_decrypt" in request:
            if request["camazotz_decrypt"] != PROTOCOL_VERSION:
                raise ValueError("unsupported protocol version")
            return {"camazotz_decrypt": PROTOCOL_VERSION, "name": NAME}
        session = request["session"]
        if request.get("end"):
            for key in [key for key in self.buffers if key[0] == session]:
                del self.buffers[key]
            return {}
        direction = request["direction"]
        if "gap" in request:
            # Bytes perdidos: o quadro em curso não fecha mais, então descarta o que havia.
            self.buffers.pop((session, direction), None)
            return {"data": ""}
        return {"data": self.feed(session, direction, bytes.fromhex(request["data"])).hex()}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--key", help="initial key text (required)")
    args = parser.parse_args()
    if args.key is None:
        print("xor_autokey.py: --key <text> is required", file=sys.stderr)
        return 2
    plugin = Plugin(args.key.encode("utf-8"))
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            answer = plugin.handle(json.loads(line))
        except (ValueError, KeyError, TypeError) as error:
            answer = {"error": f"bad request: {error}"}
        sys.stdout.write(json.dumps(answer, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
