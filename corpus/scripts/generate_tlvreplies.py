#!/usr/bin/env python3
"""Gera o corpus `tlvreplies`: o mesmo agente de gerência fictício de `tlvshared`, mas com uma tag de segundo nível de
resposta para cada tipo de pedido. Todas as respostas abrem com a mesma tag externa, então o primeiro byte não separa
uma resposta da outra: só o bloco de segundo nível e o pedido pendente dizem qual é qual.

Reaproveita as peças de `generate_tlvshared.py` e `generate_nesttlv.py`. Não usa rede nem dependências externas.

Uso:
    python3 corpus/scripts/generate_tlvreplies.py            # regenera tlvreplies/capture.pcap e tlvreplies/truth.json
    python3 corpus/scripts/generate_tlvreplies.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar os geradores vizinhos

import generate
import generate_nesttlv as base
import generate_tlvshared as shared
from generate import Capture, write_pcap

generate.GENERATOR = "corpus/scripts/generate_tlvreplies.py"
PROTOCOL = "tlvreplies"
PORT = 16121
# Tag do bloco de segundo nível da resposta de cada tipo de pedido.
REPLIES = {"request.get": 0xB0, "request.getnext": 0xB1, "request.set": 0xB3, "request.bulk": 0xB5}


def reply_type(kind):
    return f"response.{kind.split('.', 1)[1]}"


def build_pair(kind, ident, query):
    request, shared_response = shared.build_pair(kind, ident, query)
    (_, outer), = base.parse_blocks(shared_response)
    (_, body), = base.parse_blocks(outer)
    return request, shared.message(REPLIES[kind], body)


def generate_tlvreplies(rng):
    cap = Capture(PROTOCOL, "udp", PORT, rng)
    catalog = shared.queries(rng)
    for stream in range(shared.SESSIONS):
        port = rng.randrange(40000, 60000)
        used = set()
        for _ in range(shared.BURSTS_PER_SESSION):
            burst = []
            for _ in range(rng.choice(shared.BURST_SIZES)):
                kind = rng.choice(shared.KINDS)
                ident = shared.request_ident(rng, used)
                request, response = build_pair(kind, ident, rng.choice(catalog[kind]))
                burst.append((kind, ident, request, response))
            for kind, ident, request, _ in burst:
                cap.udp(stream, port, True, kind, base.tlv_msg(request))
                cap.messages[-1]["request_id"] = f"{ident:08x}"
            answers = list(burst)
            if len(answers) > 1 and rng.random() < shared.OUT_OF_ORDER_SHARE:
                rng.shuffle(answers)
            for kind, ident, _, response in answers:
                cap.udp(stream, port, False, reply_type(kind), base.tlv_msg(response))
                cap.messages[-1]["request_id"] = f"{ident:08x}"
    return cap


def second_level_tags():
    """Tag de segundo nível esperada em cada tipo de mensagem do gabarito."""
    return shared.OPERATIONS | {reply_type(kind): tag for kind, tag in REPLIES.items()}


def write_truth(path, cap):
    header = {
        "protocol": PROTOCOL, "generator": generate.GENERATOR, "seed": generate.SEED, "transport": "udp",
        "server_port": PORT, "capture": "capture.pcap", "message_count": len(cap.messages),
        "operations": {kind: f"{tag:02x}" for kind, tag in second_level_tags().items()},
        "echoed_id": {"path": "/30/<second level>/02", "width": 4},
    }
    lines = [json.dumps(message, separators=(",", ":")) for message in cap.messages]
    head = json.dumps(header, separators=(",", ":"))[:-1]
    path.write_text(head + ',"messages":[\n' + ",\n".join(lines) + "\n]}\n", encoding="utf-8")


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    expected = second_level_tags()
    problems = 0
    seen = dict.fromkeys(expected, 0)
    for message in truth["messages"]:
        payload = generate.application_payload(frames[message["frame"] - 1])
        if len(payload) != message["payload_length"]:
            print(f"{PROTOCOL} frame {message['frame']}: payload length differs")
            problems += 1
        try:
            (outer_tag, outer), = base.parse_blocks(payload)
            (second_tag, second), = base.parse_blocks(outer)
            (id_tag, ident), *_ = base.parse_blocks(second)
        except (ValueError, IndexError) as err:
            print(f"{PROTOCOL} frame {message['frame']}: does not parse ({err})")
            problems += 1
            continue
        kind = message["type"]
        if outer_tag != base.TAG_SEQ or second_tag != expected.get(kind):
            print(f"{PROTOCOL} frame {message['frame']}: {kind} does not carry its second-level tag")
            problems += 1
        if id_tag != base.TAG_INT or ident.hex() != message["request_id"]:
            print(f"{PROTOCOL} frame {message['frame']}: the id does not match the ground truth")
            problems += 1
        if kind in seen:
            seen[kind] += 1
    for kind, count in seen.items():
        if count < 10:
            print(f"{PROTOCOL}: only {count} messages of type {kind}")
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
    cap = generate_tlvreplies(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
