#!/usr/bin/env python3
"""Gera o corpus `tlvrandid`: o mesmo protocolo do `tlvwrite`, com o id de correlação como um cliente comum o sorteia.
O id é um inteiro aleatório que sai com 4 bytes na maioria dos pedidos e com 1 a 3 nos demais, a leitura em bloco e a
escrita são raras e a resposta da leitura em bloco é longa, o que desloca tudo o que vem depois do comprimento externo.

São cinco gravações das mesmas operações, uma por seed: o que se infere delas não pode depender de qual valor saiu.

Reaproveita as peças de `generate_tlvwrite.py`. Não usa rede nem dependências externas.

Uso:
    python3 corpus/scripts/generate_tlvrandid.py            # regenera as capturas e os gabaritos de tlvrandid/
    python3 corpus/scripts/generate_tlvrandid.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar os geradores vizinhos

import generate
import generate_nesttlv as base
import generate_tlvsibling as sibling
import generate_tlvwrite as write
from generate import Capture, write_pcap

GENERATOR = "corpus/scripts/generate_tlvrandid.py"
PROTOCOL = "tlvrandid"
PORT = 16161
SESSIONS = 6
REQUESTS_PER_SESSION = 50
QUERIES = 6
# Parcela dos ids com menos de 4 bytes.
SHORT_ID_SHARE = 0.08
# Em cada lote de 25 pedidos: 22 leituras simples, 2 em bloco e 1 escrita, em ordem sorteada.
MIX = ["request.get"] * 22 + ["request.bulk"] * 2 + ["request.set"]
SUFFIXES = ("", "-b", "-c", "-d", "-e")
RECORDINGS = tuple((f"capture{suffix}.pcap", f"truth{suffix}.json", suffix or "-a") for suffix in SUFFIXES)


def request_ident(rng, used):
    """Id sem repetição, com o primeiro byte abaixo de 0x80 em qualquer largura."""
    while True:
        width = rng.randrange(1, 4) if rng.random() < SHORT_ID_SHARE else 4
        ident = rng.randrange(1 << (8 * (width - 1)), 1 << (8 * width - 1))
        if ident not in used:
            used.add(ident)
            return ident


def generate_tlvrandid(rng):
    cap = Capture(PROTOCOL, "udp", PORT, rng)
    pool = range(len(base.OID_POOL))
    catalog = {kind: [rng.sample(pool, rng.randrange(1, 4)) for _ in range(QUERIES)] for kind in write.OPERATIONS}
    used = set()
    for stream in range(SESSIONS):
        port = rng.randrange(40000, 60000)
        kinds = []
        while len(kinds) < REQUESTS_PER_SESSION:
            kinds += rng.sample(MIX, len(MIX))
        for kind in kinds[:REQUESTS_PER_SESSION]:
            ident = request_ident(rng, used)
            request, response = write.build_pair(rng, kind, ident, rng.choice(catalog[kind]))
            for to_device, name, payload in (
                (True, kind, request),
                (False, f"response.{kind.split('.', 1)[1]}", response),
            ):
                cap.udp(stream, port, to_device, name, base.tlv_msg(payload))
                cap.messages[-1]["request_id"] = base.minimal_int(ident).hex()
    return cap


def write_truth(path, cap, capture_name, seed):
    header = {
        "protocol": PROTOCOL, "generator": GENERATOR, "seed": seed, "transport": "udp",
        "server_port": PORT, "capture": capture_name, "message_count": len(cap.messages),
        "operations": {kind: f"{tag:02x}" for kind, tag in write.OPERATIONS.items()},
        "response_tag": f"{sibling.TAG_RESP:02x}",
        "echoed_id": {"path": "/30/<second level>/02", "occurrence": 0, "widths": [1, 4]},
    }
    lines = [json.dumps(entry, separators=(",", ":")) for entry in cap.messages]
    head = json.dumps(header, separators=(",", ":"))[:-1]
    path.write_text(head + ',"messages":[\n' + ",\n".join(lines) + "\n]}\n", encoding="utf-8")


def check(root):
    folder = root / PROTOCOL
    problems = 0
    for capture_name, truth_name, _ in RECORDINGS:
        frames = generate.read_pcap(folder / capture_name)
        truth = json.loads((folder / truth_name).read_text(encoding="utf-8"))
        widths = set()
        for entry in truth["messages"]:
            where = f"{PROTOCOL} {capture_name} frame {entry['frame']}"
            payload = generate.application_payload(frames[entry["frame"] - 1])
            if len(payload) != entry["payload_length"]:
                print(f"{where}: payload length differs")
                problems += 1
            try:
                tag, ident, _ = write.operation_of(payload)
            except (ValueError, IndexError) as err:
                print(f"{where}: does not parse ({err})")
                problems += 1
                continue
            if tag != write.OPERATIONS.get(entry["type"], sibling.TAG_RESP):
                print(f"{where}: {entry['type']} carries operation {tag:02x}")
                problems += 1
            if ident.hex() != entry["request_id"]:
                print(f"{where}: the id does not match the ground truth")
                problems += 1
            widths.add(len(ident))
        if widths != {1, 2, 3, 4}:
            print(f"{PROTOCOL} {capture_name}: id widths seen are {sorted(widths)}, expected 1 to 4")
            problems += 1
        print(f"{PROTOCOL} {capture_name}: {len(truth['messages'])} messages checked")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    generate.GENERATOR = GENERATOR  # os geradores importados acima também ajustam este nome
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    for capture_name, truth_name, suffix in RECORDINGS:
        seed = f"{generate.SEED}-{PROTOCOL}{suffix}"
        cap = generate_tlvrandid(random.Random(seed))
        write_pcap(folder / capture_name, cap.frames)
        write_truth(folder / truth_name, cap, capture_name, seed)
        print(f"{PROTOCOL} {capture_name}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
