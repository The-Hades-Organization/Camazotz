#!/usr/bin/env python3
"""Gera o corpus `tlvwrite`: leitura simples, leitura em bloco e escrita sob o mesmo envelope TLV, com todas as
respostas no mesmo bloco de operação. O id de correlação é aleatório, de 1 a 4 bytes, e volta na resposta. A leitura
simples domina o tráfego; a leitura em bloco e a escrita são poucas por cento cada. A resposta à escrita repete a lista
de variáveis do pedido (identificador e valor), e o valor muda a cada escrita.

São duas gravações com seeds diferentes (`capture.pcap` e `capture-b.pcap`), cada uma com o seu gabarito.

Reaproveita as peças de `generate_nesttlv.py` e de `generate_tlvsibling.py`. Não usa rede nem dependências externas.

Uso:
    python3 corpus/scripts/generate_tlvwrite.py            # regenera as capturas e os gabaritos de tlvwrite/
    python3 corpus/scripts/generate_tlvwrite.py --check    # confere o que está no disco contra o gabarito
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
import generate_tlvsibling as sibling
from generate import Capture, write_pcap

GENERATOR = "corpus/scripts/generate_tlvwrite.py"
PROTOCOL = "tlvwrite"
PORT = 16160
SESSIONS = 8
REQUESTS_PER_SESSION = 50
QUERIES = 6
BULK_REPETITIONS = 10
OPERATIONS = {"request.get": 0xA0, "request.set": 0xA3, "request.bulk": 0xA5}
# Em cada lote de 25 pedidos: 21 leituras simples, 2 em bloco e 2 escritas, em ordem sorteada.
MIX = ["request.get"] * 21 + ["request.bulk"] * 2 + ["request.set"] * 2
RECORDINGS = (("capture.pcap", "truth.json", "a"), ("capture-b.pcap", "truth-b.json", "b"))


def written_value(rng):
    """Valor de uma escrita: inteiro ou texto, novo a cada vez."""
    if rng.random() < 0.5:
        return base.block(base.TAG_INT, base.minimal_int(rng.randrange(0, 1 << rng.choice([7, 15, 31]))))
    size = rng.choice([3, 8, 20, 45, 90, 140])
    return base.block(base.TAG_STR, bytes(rng.randrange(97, 123) for _ in range(size)))


def build_pair(rng, kind, ident, query):
    null = base.block(base.TAG_NULL, b"")
    codes = (0, BULK_REPETITIONS) if kind == "request.bulk" else (0, 0)
    if kind == "request.set":
        asked = answered = b"".join(base.binding(base.OID_POOL[index], written_value(rng)) for index in query)
    else:
        asked = b"".join(base.binding(base.OID_POOL[index], null) for index in query)
        if kind == "request.bulk":
            walked = [(query[0] + step + 1) % len(base.OID_POOL) for step in range(BULK_REPETITIONS)]
        else:
            walked = query
        answered = b"".join(base.binding(base.OID_POOL[index], shared.value_for(kind, index)) for index in walked)
    return (
        sibling.message(OPERATIONS[kind], ident, *codes, asked),
        sibling.message(sibling.TAG_RESP, ident, 0, 0, answered),
    )


def generate_tlvwrite(rng):
    cap = Capture(PROTOCOL, "udp", PORT, rng)
    pool = range(len(base.OID_POOL))
    catalog = {kind: [rng.sample(pool, rng.randrange(1, 4)) for _ in range(QUERIES)] for kind in OPERATIONS}
    used = set()
    for stream in range(SESSIONS):
        port = rng.randrange(40000, 60000)
        kinds = []
        while len(kinds) < REQUESTS_PER_SESSION:
            kinds += rng.sample(MIX, len(MIX))
        for kind in kinds[:REQUESTS_PER_SESSION]:
            ident = sibling.request_ident(rng, used)
            request, response = build_pair(rng, kind, ident, rng.choice(catalog[kind]))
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
        "operations": {kind: f"{tag:02x}" for kind, tag in OPERATIONS.items()},
        "response_tag": f"{sibling.TAG_RESP:02x}",
        "echoed_id": {"path": "/30/<second level>/02", "occurrence": 0, "widths": [1, 4]},
    }
    lines = [json.dumps(entry, separators=(",", ":")) for entry in cap.messages]
    head = json.dumps(header, separators=(",", ":"))[:-1]
    path.write_text(head + ',"messages":[\n' + ",\n".join(lines) + "\n]}\n", encoding="utf-8")


def operation_of(payload):
    """(tag da operação, id, lista de variáveis) de uma mensagem do corpus."""
    (_, outer), = base.parse_blocks(payload)
    _, _, (tag, operation) = base.parse_blocks(outer)
    (_, ident), _, _, (_, bindings) = base.parse_blocks(operation)
    return tag, ident, bindings


def check(root):
    folder = root / PROTOCOL
    problems = 0
    for capture_name, truth_name, _ in RECORDINGS:
        frames = generate.read_pcap(folder / capture_name)
        truth = json.loads((folder / truth_name).read_text(encoding="utf-8"))
        widths = set()
        written = None
        for entry in truth["messages"]:
            where = f"{PROTOCOL} {capture_name} frame {entry['frame']}"
            payload = generate.application_payload(frames[entry["frame"] - 1])
            if len(payload) != entry["payload_length"]:
                print(f"{where}: payload length differs")
                problems += 1
            try:
                tag, ident, bindings = operation_of(payload)
            except (ValueError, IndexError) as err:
                print(f"{where}: does not parse ({err})")
                problems += 1
                continue
            if tag != OPERATIONS.get(entry["type"], sibling.TAG_RESP):
                print(f"{where}: {entry['type']} carries operation {tag:02x}")
                problems += 1
            if ident.hex() != entry["request_id"]:
                print(f"{where}: the id does not match the ground truth")
                problems += 1
            if entry["type"] == "request.set":
                written = bindings
            elif entry["type"] == "response.set" and bindings != written:
                print(f"{where}: the write response does not repeat the bindings")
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
        seed = f"{generate.SEED}-{PROTOCOL}-{suffix}"
        cap = generate_tlvwrite(random.Random(seed))
        write_pcap(folder / capture_name, cap.frames)
        write_truth(folder / truth_name, cap, capture_name, seed)
        print(f"{PROTOCOL} {capture_name}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
