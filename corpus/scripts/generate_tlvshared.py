#!/usr/bin/env python3
"""Gera o corpus `tlvshared`: agente de gerência fictício sobre UDP em que quatro tipos de pedido dividem o envelope
TLV externo e só se distinguem pela tag do bloco de segundo nível. Todas as respostas usam uma tag de segundo nível só
e carregam, logo depois dela, o id de 4 bytes do pedido. Os pedidos saem em rajadas e parte das respostas volta fora
de ordem, então só o id ecoado liga cada resposta ao seu pedido.

Reaproveita as peças de `generate_nesttlv.py` (blocos, identificadores, pcap, gabarito). Não usa rede nem dependências
externas.

Uso:
    python3 corpus/scripts/generate_tlvshared.py            # regenera tlvshared/capture.pcap e tlvshared/truth.json
    python3 corpus/scripts/generate_tlvshared.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import hashlib
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
import generate_nesttlv as base
from generate import Capture, write_pcap

generate.GENERATOR = "corpus/scripts/generate_tlvshared.py"
PROTOCOL = "tlvshared"
PORT = 16120
SESSIONS = 8
BURSTS_PER_SESSION = 9
BURST_SIZES = [1, 2, 3, 4]
OUT_OF_ORDER_SHARE = 0.4
# Tag do bloco de segundo nível (a operação) de cada tipo de pedido.
OPERATIONS = {"request.get": 0xA0, "request.getnext": 0xA1, "request.set": 0xA3, "request.bulk": 0xA5}
TAG_RESP = 0xA2
KINDS = list(OPERATIONS)
# Cada tipo pergunta por um conjunto pequeno de identificadores; pedidos iguais voltam ao longo da captura.
QUERIES_PER_KIND = 5


def request_ident(rng, used):
    """Inteiro de 4 bytes, sempre com o primeiro byte abaixo de 0x80, único na sessão."""
    while True:
        value = rng.randrange(1 << 24, 1 << 31)
        if value not in used:
            used.add(value)
            return value


def ident_block(value):
    return base.block(base.TAG_INT, value.to_bytes(4, "big"))


def value_for(kind, oid, salt=""):
    """Valor que o dispositivo devolve para o identificador: função só do tipo e do identificador, para que o mesmo
    pedido tenha sempre a mesma resposta."""
    digest = hashlib.sha256(f"{kind}/{oid}/{salt}".encode()).digest()
    if digest[0] % 2 == 0:
        return base.block(base.TAG_INT, base.minimal_int(int.from_bytes(digest[1:4], "big")))
    size = (3, 8, 20, 45, 90, 140)[digest[1] % 6]
    return base.block(base.TAG_STR, bytes(97 + digest[2 + index % 28] % 26 for index in range(size)))


def pdu(ident, bindings):
    return ident_block(ident) + base.block(base.TAG_SEQ, bindings)


def message(tag, body):
    return base.block(base.TAG_SEQ, base.block(tag, body))


def queries(rng):
    """Conjuntos de identificadores de cada tipo de pedido."""
    pool = base.OID_POOL
    return {
        kind: [rng.sample(range(len(pool)), rng.randrange(1, 5)) for _ in range(QUERIES_PER_KIND)] for kind in KINDS
    }


def build_pair(kind, ident, query):
    null = base.block(base.TAG_NULL, b"")
    oids = [base.OID_POOL[index] for index in query]
    if kind == "request.set":
        values = [value_for(kind, index) for index in query]
        asked = b"".join(base.binding(oid, value) for oid, value in zip(oids, values))
        answered = asked
    elif kind == "request.bulk":
        asked = b"".join(base.binding(oid, null) for oid in oids)
        # Três linhas por identificador: o pedido leva uma só.
        answered = b"".join(
            base.binding(oid, value_for(kind, index, str(step))) for oid, index in zip(oids, query) for step in range(3)
        )
    elif kind == "request.getnext":
        asked = b"".join(base.binding(oid, null) for oid in oids)
        answered = b"".join(
            base.binding(base.OID_POOL[(index + 1) % len(base.OID_POOL)], value_for(kind, index))
            for index in query
        )
    else:
        asked = b"".join(base.binding(oid, null) for oid in oids)
        answered = b"".join(base.binding(oid, value_for(kind, index)) for oid, index in zip(oids, query))
    request = message(OPERATIONS[kind], pdu(ident, asked))
    response = message(TAG_RESP, pdu(ident, answered))
    return request, response


def generate_tlvshared(rng):
    cap = Capture(PROTOCOL, "udp", PORT, rng)
    catalog = queries(rng)
    for stream in range(SESSIONS):
        port = rng.randrange(40000, 60000)
        used = set()
        for _ in range(BURSTS_PER_SESSION):
            burst = []
            for _ in range(rng.choice(BURST_SIZES)):
                kind = rng.choice(KINDS)
                ident = request_ident(rng, used)
                request, response = build_pair(kind, ident, rng.choice(catalog[kind]))
                burst.append((kind, ident, request, response))
            for kind, ident, request, _ in burst:
                cap.udp(stream, port, True, kind, base.tlv_msg(request))
                cap.messages[-1]["request_id"] = f"{ident:08x}"
            answers = list(burst)
            if len(answers) > 1 and rng.random() < OUT_OF_ORDER_SHARE:
                rng.shuffle(answers)
            for kind, ident, _, response in answers:
                cap.udp(stream, port, False, f"response.{kind.split('.', 1)[1]}", base.tlv_msg(response))
                cap.messages[-1]["request_id"] = f"{ident:08x}"
    return cap


def write_truth(path, cap):
    header = {
        "protocol": PROTOCOL, "generator": generate.GENERATOR, "seed": generate.SEED, "transport": "udp",
        "server_port": PORT, "capture": "capture.pcap", "message_count": len(cap.messages),
        "operations": {kind: f"{tag:02x}" for kind, tag in OPERATIONS.items()},
        "response_tag": f"{TAG_RESP:02x}",
        "echoed_id": {"path": "/30/<second level>/02", "width": 4},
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
            (second_tag, second), = base.parse_blocks(outer)
            (id_tag, ident), *_ = base.parse_blocks(second)
        except (ValueError, IndexError) as err:
            print(f"{PROTOCOL} frame {message['frame']}: does not parse ({err})")
            problems += 1
            continue
        kind = message["type"]
        expected = OPERATIONS.get(kind, TAG_RESP)
        if outer_tag != base.TAG_SEQ or second_tag != expected:
            print(f"{PROTOCOL} frame {message['frame']}: {kind} does not carry operation {expected:02x}")
            problems += 1
        if id_tag != base.TAG_INT or ident.hex() != message["request_id"]:
            print(f"{PROTOCOL} frame {message['frame']}: the id does not match the ground truth")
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
    cap = generate_tlvshared(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
