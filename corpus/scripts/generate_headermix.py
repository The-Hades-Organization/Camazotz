#!/usr/bin/env python3
"""Gera o corpus `headermix`: protocolo de texto inventado (linha inicial, cabeçalhos, linha vazia) em que o cliente
só manda pedidos sem corpo e o dispositivo intercala, entre os blocos, quadros binários: `$`, canal (1 byte), tamanho
do conteúdo em 16 bits (ordem de rede) e o conteúdo.

Reaproveita as peças de `generate.py` (pcap, TCP, gabarito) e o envio em rajada de `generate_bannerbin.py`. Não usa
rede nem dependências externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_headermix.py            # regenera headermix/capture.pcap e headermix/truth.json
    python3 corpus/scripts/generate_headermix.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar os geradores vizinhos

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth
from generate_bannerbin import send_burst

generate.GENERATOR = "corpus/scripts/generate_headermix.py"  # depois do import acima, que define o dele
PROTOCOL = "headermix"
PORT = 7430
VERSION = "MXT/1.0"
CRLF = b"\r\n"
SIZE_HEADER = "Body-Length"
MARKER = 0x24
SESSIONS = 3
CHANNELS = 2
SEQ_BASE = {0: 10, 1: 400, 2: 9000}
CLIENT_NAME = "console-1"  # fictício
DEVICE_ID = "device-1"  # fictício
FEEDS = ["/feed/1", "/feed/2", "/feed/3"]


def text_message(start_line, headers, body=""):
    msg = Msg()
    for index, (name, text) in enumerate(start_line):
        msg.ascii(name, text, "constant" if name in ("method", "version") else "string")
        msg.raw(f"start_sep[{index}]", b" " if index + 1 < len(start_line) else CRLF, "constant")
    for name, text in headers:
        msg.ascii(f"{name}_name", f"{name}: ", "constant")
        msg.ascii(f"{name}_value", text, "string")
        msg.raw(f"{name}_end", CRLF, "constant")
    msg.raw("blank_line", CRLF, "constant")
    if body:
        msg.ascii("body", body, "string")
    return msg


def request(method, path, seq):
    return text_message(
        [("method", method), ("path", path), ("version", VERSION)], [("Seq", str(seq)), ("Client", CLIENT_NAME)]
    )


def response(seq, body=None):
    headers = [("Seq", str(seq)), ("Server", DEVICE_ID)]
    if body:
        headers.append((SIZE_HEADER, str(len(body))))
    return text_message([("version", VERSION), ("status", "200"), ("reason", "OK")], headers, body)


def binary_frame(rng):
    channel = rng.randrange(CHANNELS)
    payload = bytes(rng.randrange(256) for _ in range(rng.randrange(24, 160)))
    msg = Msg()
    msg.uint("marker", MARKER, 1)
    msg.uint("channel", channel, 1)
    msg.uint("length", len(payload), 2)
    msg.raw("payload", payload)
    return msg


def describe(rng, path):
    return json.dumps(
        {"path": path, "channels": CHANNELS, "rate": rng.choice([8000, 16000, 48000])}, separators=(",", ":")
    )


def frames_of(rng, flow, low, high):
    """Quadros do dispositivo, às vezes vários no mesmo segmento."""
    left = rng.randrange(low, high)
    while left:
        size = min(left, rng.choice([1, 1, 2]))
        send_burst(flow, False, [("frame", binary_frame(rng)) for _ in range(size)])
        left -= size


def generate_headermix(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    for stream in range(SESSIONS):
        flow = TcpFlow(cap, stream, rng.randrange(40000, 60000))
        seq = SEQ_BASE[stream]

        def ask(method, path, body=None):
            nonlocal seq
            kind = f"{method} {path}"
            flow.send(True, kind, request(method, path, seq))
            flow.send(False, kind, response(seq, body))
            seq += 1

        ask("HELLO", "/")
        for path in rng.sample(FEEDS, len(FEEDS)):
            ask("QUERY", path, describe(rng, path))
            ask("OPEN", path)
            ask("START", path)
            frames_of(rng, flow, 3, 8)
            for _ in range(rng.randrange(1, 4)):
                ask("PING", "/")
                frames_of(rng, flow, 1, 4)
            ask("STOP", path)
        flow.close()
    return cap


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0

    def fail(frame, text):
        nonlocal problems
        print(f"{PROTOCOL} frame {frame}: {text}")
        problems += 1

    binary = with_body = 0
    pending = set()
    for entry in truth["messages"]:
        payload = generate.application_payload(frames[entry["frame"] - 1])
        payload = payload[entry.get("payload_offset", 0):][: entry["payload_length"]]
        if len(payload) != entry["payload_length"]:
            fail(entry["frame"], "payload length differs")
            continue
        for field in entry["fields"]:
            if not generate.field_matches(payload, field):
                fail(entry["frame"], f"field {field['name']} differs")
        request_side = entry["direction"] == generate.DIR_REQUEST
        if entry["type"] == "frame":
            binary += 1
            if request_side or payload[0] != MARKER or int.from_bytes(payload[2:4], "big") != len(payload) - 4:
                fail(entry["frame"], "binary frame header differs")
            continue
        head, blank, body = payload.partition(CRLF + CRLF)
        if not blank:
            fail(entry["frame"], "no blank line after the headers")
            continue
        declared = f"{SIZE_HEADER}: ".encode()
        sizes = [line[len(declared):] for line in head.split(CRLF) if line.startswith(declared)]
        with_body += bool(sizes)
        if (sizes and int(sizes[0]) != len(body)) or (not sizes and body) or (request_side and body):
            fail(entry["frame"], "body differs from the declared size, or a request has a body")
        seq = next(field["value"] for field in entry["fields"] if field["name"] == "Seq_value")
        key = (entry["stream"], seq)
        if request_side:
            pending.add(key)
        elif key in pending:
            pending.remove(key)
        else:
            fail(entry["frame"], "response without a pending request")
    if pending:
        print(f"{PROTOCOL}: {len(pending)} request(s) without a response")
        problems += 1
    if not (binary and with_body):
        print(f"{PROTOCOL}: the capture lacks binary frames or responses with a body")
        problems += 1
    print(f"{PROTOCOL}: {len(truth['messages'])} messages checked, {binary} binary frames, {with_body} with a body")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    cap = generate_headermix(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
