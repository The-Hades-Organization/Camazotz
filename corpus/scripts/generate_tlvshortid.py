#!/usr/bin/env python3
"""Gera o corpus `tlvshortid`: o envelope TLV de `tlvshared` com pedidos de leitura (valores nulos) e id de um byte.
Com todos os comprimentos abaixo de 128 os pedidos também fecham, por acaso, como "tag de um byte e comprimento fixo de
um byte" ou como "tag em base 128" (que engole o byte de comprimento). Os poucos pedidos em lote, com comprimento na
forma longa, não fecham nessas leituras; a leitura certa (tag de um byte, comprimento curto ou longo) fecha todos.

Reaproveita as peças de `generate_tlvshared.py` e de `generate_nesttlv.py`. Não usa rede nem dependências externas.

Uso:
    python3 corpus/scripts/generate_tlvshortid.py            # regenera tlvshortid/capture.pcap e tlvshortid/truth.json
    python3 corpus/scripts/generate_tlvshortid.py --check    # confere o que está no disco contra o gabarito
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

GENERATOR = "corpus/scripts/generate_tlvshortid.py"
PROTOCOL = "tlvshortid"
PORT = 16130
SESSIONS = 8
REQUESTS_PER_SESSION = 25
# Um pedido em cada tantos é um lote: 2,5% do total, dentro da folga de 5% que uma codificação tolera.
BULK_EVERY = 40
BULK_BINDINGS = 12
QUERIES_PER_KIND = 5
# Pedidos de leitura: o valor de cada binding vai vazio.
OPERATIONS = {"request.get": 0xA0, "request.getnext": 0xA1}
TAG_RESP = 0xA2


def message(tag, ident, bindings):
    pdu = base.block(base.TAG_INT, bytes([ident])) + base.block(base.TAG_SEQ, bindings)
    return base.block(base.TAG_SEQ, base.block(tag, pdu))


def build_pair(kind, ident, query):
    null = base.block(base.TAG_NULL, b"")
    asked = b"".join(base.binding(base.OID_POOL[index], null) for index in query)
    step = 1 if kind == "request.getnext" else 0
    answered = b"".join(
        base.binding(base.OID_POOL[(index + step) % len(base.OID_POOL)], shared.value_for(kind, index))
        for index in query
    )
    return message(OPERATIONS[kind], ident, asked), message(TAG_RESP, ident, answered)


def generate_tlvshortid(rng):
    cap = Capture(PROTOCOL, "udp", PORT, rng)
    pool = range(len(base.OID_POOL))
    catalog = {
        kind: [rng.sample(pool, rng.randrange(1, 4)) for _ in range(QUERIES_PER_KIND)] for kind in OPERATIONS
    }
    count = 0
    for stream in range(SESSIONS):
        port = rng.randrange(40000, 60000)
        for ident in rng.sample(range(1, 0x80), REQUESTS_PER_SESSION):
            count += 1
            kind = rng.choice(list(OPERATIONS))
            query = rng.choice(catalog[kind])
            if count % BULK_EVERY == 0:
                query = [index % len(base.OID_POOL) for index in range(BULK_BINDINGS)]
            request, response = build_pair(kind, ident, query)
            for to_device, name, payload in (
                (True, kind, request),
                (False, f"response.{kind.split('.', 1)[1]}", response),
            ):
                cap.udp(stream, port, to_device, name, base.tlv_msg(payload))
                cap.messages[-1]["request_id"] = f"{ident:02x}"
    return cap


def write_truth(path, cap):
    header = {
        "protocol": PROTOCOL, "generator": GENERATOR, "seed": generate.SEED, "transport": "udp",
        "server_port": PORT, "capture": "capture.pcap", "message_count": len(cap.messages),
        "operations": {kind: f"{tag:02x}" for kind, tag in OPERATIONS.items()},
        "response_tag": f"{TAG_RESP:02x}",
        "echoed_id": {"path": "/30/<second level>/02", "width": 1},
    }
    lines = [json.dumps(entry, separators=(",", ":")) for entry in cap.messages]
    head = json.dumps(header, separators=(",", ":"))[:-1]
    path.write_text(head + ',"messages":[\n' + ",\n".join(lines) + "\n]}\n", encoding="utf-8")


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0
    requests = long_requests = 0
    for entry in truth["messages"]:
        payload = generate.application_payload(frames[entry["frame"] - 1])
        if len(payload) != entry["payload_length"]:
            print(f"{PROTOCOL} frame {entry['frame']}: payload length differs")
            problems += 1
        try:
            (outer_tag, outer), = base.parse_blocks(payload)
            (second_tag, second), = base.parse_blocks(outer)
            (id_tag, ident), *_ = base.parse_blocks(second)
        except (ValueError, IndexError) as err:
            print(f"{PROTOCOL} frame {entry['frame']}: does not parse ({err})")
            problems += 1
            continue
        expected = OPERATIONS.get(entry["type"], TAG_RESP)
        if outer_tag != base.TAG_SEQ or second_tag != expected:
            print(f"{PROTOCOL} frame {entry['frame']}: {entry['type']} does not carry operation {expected:02x}")
            problems += 1
        if id_tag != base.TAG_INT or ident.hex() != entry["request_id"] or len(ident) != 1:
            print(f"{PROTOCOL} frame {entry['frame']}: the id does not match the ground truth")
            problems += 1
        if entry["type"] in OPERATIONS:
            requests += 1
            long_requests += payload[1] >= 0x80
    if not long_requests or long_requests * 20 >= requests:
        print(f"{PROTOCOL}: {long_requests} of {requests} requests use the long length form (some, but under 5%)")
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
    generate.GENERATOR = GENERATOR  # o `tlvshared` importado acima também ajusta este nome
    cap = generate_tlvshortid(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
