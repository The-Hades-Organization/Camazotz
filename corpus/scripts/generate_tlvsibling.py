#!/usr/bin/env python3
"""Gera o corpus `tlvsibling`: o id de correlação é a primeira de três folhas inteiras irmãs, de mesma tag, dentro do
bloco de operação. O id é aleatório e ocupa de 1 a 4 bytes; as outras duas folhas são códigos (zero na leitura, os
parâmetros de repetição na leitura em lote, o erro na resposta de um identificador que não existe). Três tipos de pedido
dividem o envelope e a tag de resposta.

Reaproveita as peças de `generate_nesttlv.py` e de `generate_tlvshared.py`. Não usa rede nem dependências externas.

Uso:
    python3 corpus/scripts/generate_tlvsibling.py            # regenera tlvsibling/capture.pcap e tlvsibling/truth.json
    python3 corpus/scripts/generate_tlvsibling.py --check    # confere o que está no disco contra o gabarito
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

GENERATOR = "corpus/scripts/generate_tlvsibling.py"
PROTOCOL = "tlvsibling"
PORT = 16150
SESSIONS = 8
REQUESTS_PER_SESSION = 40
QUERIES_PER_KIND = 6
OPERATIONS = {"request.get": 0xA0, "request.getnext": 0xA1, "request.bulk": 0xA5}
TAG_RESP = 0xA2
ENVELOPE = base.block(base.TAG_INT, b"\x01") + base.block(base.TAG_STR, b"public")
# Um identificador em cada consulta com este índice não existe: a resposta traz o código de erro.
MISSING = len(base.OID_POOL) - 1


def integer(value):
    return base.block(base.TAG_INT, base.minimal_int(value))


def request_ident(rng, used):
    """Inteiro aleatório cuja forma mínima ocupa de 1 a 4 bytes, com as quatro larguras na mesma proporção."""
    while True:
        width = rng.randrange(1, 5)
        low = 1 if width == 1 else 1 << (8 * width - 9)
        value = rng.randrange(low, 1 << (8 * width - 1))
        if value not in used:
            used.add(value)
            return value


def message(tag, ident, first_code, second_code, bindings):
    body = integer(ident) + integer(first_code) + integer(second_code) + base.block(base.TAG_SEQ, bindings)
    return base.block(base.TAG_SEQ, ENVELOPE + base.block(tag, body))


def build_pair(kind, ident, query):
    null = base.block(base.TAG_NULL, b"")
    oids = [base.OID_POOL[index] for index in query]
    asked = b"".join(base.binding(oid, null) for oid in oids)
    codes = (0, 10) if kind == "request.bulk" else (0, 0)
    status = (0, 0)
    if kind == "request.getnext":
        answered = b"".join(
            base.binding(base.OID_POOL[(index + 1) % len(base.OID_POOL)], shared.value_for(kind, index))
            for index in query
        )
    elif kind == "request.get" and MISSING in query:
        status = (2, query.index(MISSING) + 1)
        answered = asked
    else:
        answered = b"".join(base.binding(oid, shared.value_for(kind, index)) for oid, index in zip(oids, query))
    return message(OPERATIONS[kind], ident, *codes, asked), message(TAG_RESP, ident, *status, answered)


def generate_tlvsibling(rng):
    cap = Capture(PROTOCOL, "udp", PORT, rng)
    pool = range(len(base.OID_POOL))
    catalog = {
        kind: [rng.sample(pool, rng.randrange(1, 4)) for _ in range(QUERIES_PER_KIND)] for kind in OPERATIONS
    }
    used = set()
    for stream in range(SESSIONS):
        port = rng.randrange(40000, 60000)
        for _ in range(REQUESTS_PER_SESSION):
            kind = rng.choice(list(OPERATIONS))
            ident = request_ident(rng, used)
            request, response = build_pair(kind, ident, rng.choice(catalog[kind]))
            for to_device, name, payload in (
                (True, kind, request),
                (False, f"response.{kind.split('.', 1)[1]}", response),
            ):
                cap.udp(stream, port, to_device, name, base.tlv_msg(payload))
                cap.messages[-1]["request_id"] = base.minimal_int(ident).hex()
    return cap


def write_truth(path, cap):
    header = {
        "protocol": PROTOCOL, "generator": GENERATOR, "seed": generate.SEED, "transport": "udp",
        "server_port": PORT, "capture": "capture.pcap", "message_count": len(cap.messages),
        "operations": {kind: f"{tag:02x}" for kind, tag in OPERATIONS.items()},
        "response_tag": f"{TAG_RESP:02x}",
        "echoed_id": {"path": "/30/<second level>/02", "occurrence": 0, "widths": [1, 4]},
    }
    lines = [json.dumps(entry, separators=(",", ":")) for entry in cap.messages]
    head = json.dumps(header, separators=(",", ":"))[:-1]
    path.write_text(head + ',"messages":[\n' + ",\n".join(lines) + "\n]}\n", encoding="utf-8")


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0
    widths = set()
    for entry in truth["messages"]:
        payload = generate.application_payload(frames[entry["frame"] - 1])
        if len(payload) != entry["payload_length"]:
            print(f"{PROTOCOL} frame {entry['frame']}: payload length differs")
            problems += 1
        try:
            (_, outer), = base.parse_blocks(payload)
            _, _, (second_tag, second) = base.parse_blocks(outer)
            (id_tag, ident), (first_tag, _), (other_tag, _), _ = base.parse_blocks(second)
        except (ValueError, IndexError) as err:
            print(f"{PROTOCOL} frame {entry['frame']}: does not parse ({err})")
            problems += 1
            continue
        if second_tag != OPERATIONS.get(entry["type"], TAG_RESP):
            print(f"{PROTOCOL} frame {entry['frame']}: {entry['type']} carries operation {second_tag:02x}")
            problems += 1
        if (id_tag, first_tag, other_tag) != (base.TAG_INT,) * 3 or ident.hex() != entry["request_id"]:
            print(f"{PROTOCOL} frame {entry['frame']}: the id does not match the ground truth")
            problems += 1
        widths.add(len(ident))
    if widths != {1, 2, 3, 4}:
        print(f"{PROTOCOL}: id widths seen are {sorted(widths)}, expected 1 to 4")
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
    cap = generate_tlvsibling(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
