#!/usr/bin/env python3
"""Gera o corpus `interleaved`: um protocolo de texto inventado em que três tipos de pedido são respondidos com 200 e um
com 400, em duas conexões simultâneas. Nada na resposta repete o pedido: só a conexão e o tipo dizem de quem ela é.

Reaproveita as peças de `generate.py` (pcap, TCP, gabarito) e de `generate_headertext.py` (mensagem de texto). Não usa
rede nem dependências externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_interleaved.py            # regenera interleaved/capture.pcap e truth.json
    python3 corpus/scripts/generate_interleaved.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth
from generate_headertext import SIZE_HEADER, js, message

generate.GENERATOR = "corpus/scripts/generate_interleaved.py"
PROTOCOL = "interleaved"
PORT = 7411
VERSION = "ILV/1.0"
DEVICE_ID = "device-1"  # fictício
ROUNDS = 6
PATHS = {"LIST": "/items", "READ": "/items/1", "SAVE": "/config", "DROP": "/items/9"}


def request_message(method):
    msg = Msg()
    message(msg, [("method", method), ("path", PATHS[method]), ("version", VERSION)], [("Host", DEVICE_ID)], "")
    return msg


def response_message(method):
    """O corpo diz de que tipo de pedido é a resposta."""
    status, reason = ("400", "Bad Request") if method == "DROP" else ("200", "OK")
    body = js({
        "LIST": {"items": ["item-1", "item-2"]},
        "READ": {"id": 1, "qty": 10},
        "SAVE": {"saved": True},
        "DROP": {"error": "cannot drop"},
    }[method])
    msg = Msg()
    headers = [("Server", DEVICE_ID), (SIZE_HEADER, str(len(body)))]
    message(msg, [("version", VERSION), ("status", status), ("reason", reason)], headers, body)
    return msg


def generate_interleaved(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    flows = [TcpFlow(cap, stream, 41000 + stream) for stream in range(2)]
    for _ in range(ROUNDS):
        orders = [rng.sample(list(PATHS), len(PATHS)) for _ in flows]
        for pair in zip(*orders):
            # Os dois pedidos saem antes de qualquer resposta, e quem perguntou primeiro nem sempre ouve primeiro.
            for stream in rng.sample(range(2), 2):
                flows[stream].send(True, f"{pair[stream]} {PATHS[pair[stream]]}", request_message(pair[stream]))
            for stream in rng.sample(range(2), 2):
                method = pair[stream]
                flows[stream].send(False, f"{method} {PATHS[method]}", response_message(method))
    for flow in flows:
        flow.close()
    return cap


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0
    pending = {}
    for entry in truth["messages"]:
        payload = generate.application_payload(frames[entry["frame"] - 1])
        if len(payload) != entry["payload_length"] or not all(
            generate.field_matches(payload, field) for field in entry["fields"]
        ):
            print(f"{PROTOCOL} frame {entry['frame']}: differs from the truth")
            problems += 1
        if entry["direction"] == generate.DIR_REQUEST:
            pending[entry["stream"]] = entry
        elif pending.pop(entry["stream"], None) is None:
            print(f"{PROTOCOL} frame {entry['frame']}: response without a pending request")
            problems += 1
    if pending:
        print(f"{PROTOCOL}: {len(pending)} request(s) without a response")
        problems += 1
    print(f"{PROTOCOL}: {len(truth['messages'])} messages checked")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    cap = generate_interleaved(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
