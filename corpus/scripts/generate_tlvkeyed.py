#!/usr/bin/env python3
"""Gera o corpus `tlvkeyed`: agente de gerência fictício sobre UDP em que três tipos de pedido (leitura, leitura da
próxima e escrita) dividem o mesmo envelope TLV externo e só se distinguem pela tag do bloco de segundo nível (a
operação). A resposta usa uma tag própria e muda de conteúdo conforme o tipo do pedido.

Reaproveita as peças de `generate_nesttlv.py` (blocos, identificadores, pcap, gabarito). Não usa rede nem dependências
externas.

Uso:
    python3 corpus/scripts/generate_tlvkeyed.py            # regenera tlvkeyed/capture.pcap e tlvkeyed/truth.json
    python3 corpus/scripts/generate_tlvkeyed.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
import generate_nesttlv as base
from generate import Capture, write_pcap

generate.GENERATOR = "corpus/scripts/generate_tlvkeyed.py"
PROTOCOL = "tlvkeyed"
PORT = 16110
SESSIONS = 8
PAIRS_PER_SESSION = 15
# Tag da operação (segundo nível) de cada tipo de pedido.
OPERATIONS = {"request.get": 0xA0, "request.getnext": 0xA1, "request.set": 0xA3}
TAG_RESP = 0xA2
KINDS = list(OPERATIONS)


def envelope(token, pdu):
    return base.block(base.TAG_SEQ, base.block(base.TAG_INT, b"\x01") + base.block(base.TAG_STR, token) + pdu)


def pdu_body(ident, bindings):
    head = base.block(base.TAG_INT, base.minimal_int(ident)) + base.block(base.TAG_INT, b"\x00")
    head += base.block(base.TAG_INT, b"\x00")
    return head + base.block(base.TAG_SEQ, bindings)


def value_of(rng):
    if rng.random() < 0.5:
        return base.block(base.TAG_INT, base.minimal_int(rng.randrange(0, 1 << rng.choice([7, 15, 31]))))
    size = rng.choice([3, 8, 20, 45, 60])
    return base.block(base.TAG_STR, bytes(rng.randrange(97, 123) for _ in range(size)))


def build_pair(rng, kind, ident, token, oids):
    """O pedido do tipo e a resposta: leitura devolve valores, a próxima devolve o identificador seguinte e a
    escrita devolve o que recebeu."""
    null = base.block(base.TAG_NULL, b"")
    if kind == "request.set":
        values = [value_of(rng) for _ in oids]
        asked = b"".join(base.binding(oid, value) for oid, value in zip(oids, values))
        answered = asked
    elif kind == "request.getnext":
        asked = b"".join(base.binding(oid, null) for oid in oids)
        answered = b"".join(base.binding(base.OID_POOL[(base.OID_POOL.index(oid) + 1) % len(base.OID_POOL)], value_of(rng))
                            for oid in oids)
    else:
        asked = b"".join(base.binding(oid, null) for oid in oids)
        answered = b"".join(base.binding(oid, value_of(rng)) for oid in oids)
    request = envelope(token, base.block(OPERATIONS[kind], pdu_body(ident, asked)))
    response = envelope(token, base.block(TAG_RESP, pdu_body(ident, answered)))
    return request, response


def generate_tlvkeyed(rng):
    cap = Capture(PROTOCOL, "udp", PORT, rng)
    for stream in range(SESSIONS):
        port = rng.randrange(40000, 60000)
        for _ in range(PAIRS_PER_SESSION):
            kind = rng.choice(KINDS)
            ident = base.request_id(rng)
            token = rng.choice(base.TOKENS)
            oids = rng.sample(base.OID_POOL, rng.randrange(1, 7))
            request, response = build_pair(rng, kind, ident, token, oids)
            suffix = kind.split(".", 1)[1]
            cap.udp(stream, port, True, kind, base.tlv_msg(request))
            cap.udp(stream, port, False, f"response.{suffix}", base.tlv_msg(response))
    return cap


def write_truth(path, cap):
    header = {
        "protocol": PROTOCOL, "generator": generate.GENERATOR, "seed": generate.SEED, "transport": "udp",
        "server_port": PORT, "capture": "capture.pcap", "message_count": len(cap.messages),
        "operations": {kind: f"{tag:02x}" for kind, tag in OPERATIONS.items()},
        "response_tag": f"{TAG_RESP:02x}",
    }
    lines = [json.dumps(message, separators=(",", ":")) for message in cap.messages]
    head = json.dumps(header, separators=(",", ":"))[:-1]
    path.write_text(head + ',"messages":[\n' + ",\n".join(lines) + "\n]}\n", encoding="utf-8")


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0
    seen = {kind: 0 for kind in KINDS}
    for message in truth["messages"]:
        payload = generate.application_payload(frames[message["frame"] - 1])
        if len(payload) != message["payload_length"]:
            print(f"{PROTOCOL} frame {message['frame']}: payload length differs")
            problems += 1
        try:
            (outer_tag, outer), = base.parse_blocks(payload)
            tags = [tag for tag, _ in base.parse_blocks(outer)]
        except (ValueError, IndexError) as err:
            print(f"{PROTOCOL} frame {message['frame']}: does not parse ({err})")
            problems += 1
            continue
        kind = message["type"]
        expected = OPERATIONS.get(kind, TAG_RESP)
        if outer_tag != base.TAG_SEQ or tags[-1] != expected:
            print(f"{PROTOCOL} frame {message['frame']}: {kind} does not carry operation {expected:02x}")
            problems += 1
        if kind in seen:
            seen[kind] += 1
    for kind, count in seen.items():
        if count < 10:
            print(f"{PROTOCOL}: only {count} requests of type {kind}")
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
    cap = generate_tlvkeyed(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
