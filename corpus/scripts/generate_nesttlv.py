#!/usr/bin/env python3
"""Gera o corpus `nesttlv`: agente de gerência fictício sobre UDP cujas mensagens são blocos tag-comprimento-valor
aninhados (comprimento curto ou longo, identificadores em base 128) e uma tabela de registros de largura fixa.

Reaproveita as peças de `generate.py` (pcap, UDP, gabarito). Não usa rede nem dependências externas.

Uso:
    python3 corpus/scripts/generate_nesttlv.py            # regenera nesttlv/capture.pcap e nesttlv/truth.json
    python3 corpus/scripts/generate_nesttlv.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, write_pcap

generate.GENERATOR = "corpus/scripts/generate_nesttlv.py"
PROTOCOL = "nesttlv"
PORT = 16100
SESSIONS = 8
PAIRS_PER_SESSION = 15
TABLE_SHARE = 0.2
TOKENS = [b"demo-ro", b"demo-rw", b"lab-view"]
# Identificadores fictícios sob um ramo privado de documentação.
OID_POOL = [
    [1, 3, 6, 1, 4, 1, 99999, 1, 1, 0],
    [1, 3, 6, 1, 4, 1, 99999, 1, 2, 3, 0],
    [1, 3, 6, 1, 4, 1, 99999, 2, 1, 1, 7, 0],
    [1, 3, 6, 1, 4, 1, 99999, 2, 1, 2, 300, 1],
    [1, 3, 6, 1, 4, 1, 99999, 3, 4, 1, 5, 6, 70000, 2, 0],
    [1, 3, 6, 1, 4, 1, 99999, 5, 1, 0],
    [1, 3, 6, 1, 4, 1, 99999, 5, 2, 9, 1, 0],
    [1, 3, 6, 1, 4, 1, 99999, 7, 128, 4, 4, 1, 2, 0],
]
TAG_SEQ, TAG_INT, TAG_STR, TAG_NULL, TAG_OID = 0x30, 0x02, 0x04, 0x05, 0x06
TAG_GET, TAG_RESP = 0xA0, 0xA2
OP_TABLE_REQ, OP_TABLE_RESP = 0x21, 0xA1
RECORD_WIDTH = 6


def length_bytes(size):
    """Comprimento curto abaixo de 128; senão `0x80 + n` e n bytes big endian."""
    if size < 0x80:
        return bytes([size])
    body = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 + len(body)]) + body


def block(tag, value):
    return bytes([tag]) + length_bytes(len(value)) + value


def minimal_int(value):
    """Inteiro não negativo na forma mínima, com byte zero à frente quando o bit alto ficaria ligado."""
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return body if body[0] < 0x80 else b"\x00" + body


def base128(value):
    groups = [value & 0x7F]
    value >>= 7
    while value:
        groups.append(0x80 | (value & 0x7F))
        value >>= 7
    return bytes(reversed(groups))


def oid_bytes(arcs):
    return base128(40 * arcs[0] + arcs[1]) + b"".join(base128(arc) for arc in arcs[2:])


def request_id(rng):
    width = rng.randrange(1, 5)
    low = 1 if width == 1 else 1 << (8 * (width - 1))
    return rng.randrange(low, min(1 << (8 * width), 1 << 31))


def binding(oid, value):
    return block(TAG_SEQ, block(TAG_OID, oid_bytes(oid)) + value)


def build_get(rng, ident, token, oids):
    bindings = b"".join(binding(oid, block(TAG_NULL, b"")) for oid in oids)
    inner = block(TAG_INT, minimal_int(ident)) + block(TAG_INT, b"\x00") + block(TAG_INT, b"\x00")
    request = block(TAG_GET, inner + block(TAG_SEQ, bindings))
    return block(TAG_SEQ, block(TAG_INT, b"\x01") + block(TAG_STR, token) + request)


def build_response(rng, ident, token, oids, status):
    bindings = b""
    for oid in oids:
        kind = rng.choice(["int", "str", "str", "empty"])
        if kind == "int":
            value = block(TAG_INT, minimal_int(rng.randrange(0, 1 << rng.choice([7, 15, 31]))))
        elif kind == "str":
            size = rng.choice([3, 8, 20, 45, 60])
            value = block(TAG_STR, bytes(rng.randrange(97, 123) for _ in range(size)))
        else:
            value = block(TAG_NULL, b"")
        bindings += binding(oid, value)
    index = 0 if status == 0 else 1
    inner = block(TAG_INT, minimal_int(ident)) + block(TAG_INT, bytes([status])) + block(TAG_INT, bytes([index]))
    response = block(TAG_RESP, inner + block(TAG_SEQ, bindings))
    return block(TAG_SEQ, block(TAG_INT, b"\x01") + block(TAG_STR, token) + response)


def table_pair(rng, ident):
    table = rng.randrange(1, 4)
    request = Msg()
    request.uint("op", OP_TABLE_REQ, 1)
    request.uint("id", ident, 2)
    request.uint("table", table, 1)
    count = rng.randrange(1, 9)
    response = Msg()
    response.uint("op", OP_TABLE_RESP, 1)
    response.uint("id", ident, 2)
    response.uint("count", count, 1)
    base = len(response.data)
    for row in range(count):
        response.data += row.to_bytes(2, "big") + rng.randrange(1 << 32).to_bytes(4, "big")
    response.fields.append({"name": "records", "offset": base, "length": count * RECORD_WIDTH, "kind": "hex",
                            "value": bytes(response.data[base:]).hex()})
    return request, response


def tlv_msg(blob):
    msg = Msg()
    msg.raw("message", blob)
    return msg


# Gabarito das folhas de cada tipo: caminho e classe.
LEAVES = {
    "request.get": [
        ("/30/02", "constant"),
        ("/30/04", "enumeration"),
        ("/30/a0/02", "unknown"),
        ("/30/a0/30/30[]/06", "identifier"),
        ("/30/a0/30/30[]/05", "constant"),
    ],
    "response.get": [
        ("/30/02", "constant"),
        ("/30/04", "enumeration"),
        ("/30/a2/02", "echo"),
        ("/30/a2/30/30[]/06", "identifier"),
        ("/30/a2/30/30[]/02", "unknown"),
        ("/30/a2/30/30[]/04", "unknown"),
        ("/30/a2/30/30[]/05", "constant"),
    ],
}
CONSTRUCTED = {
    "request.get": ["/30", "/30/a0", "/30/a0/30", "/30/a0/30/30"],
    "response.get": ["/30", "/30/a2", "/30/a2/30", "/30/a2/30/30"],
}


def generate_nesttlv(rng):
    cap = Capture(PROTOCOL, "udp", PORT, rng)
    for stream in range(SESSIONS):
        port = rng.randrange(40000, 60000)
        for _ in range(PAIRS_PER_SESSION):
            ident = request_id(rng)
            if rng.random() < TABLE_SHARE:
                request, response = table_pair(rng, ident % 65536)
                cap.udp(stream, port, True, "request.table", request)
                cap.udp(stream, port, False, "response.table", response)
                continue
            token = rng.choice(TOKENS)
            oids = rng.sample(OID_POOL, rng.randrange(1, 7))
            status = rng.choice([0, 0, 0, 0, 2])
            cap.udp(stream, port, True, "request.get", tlv_msg(build_get(rng, ident, token, oids)))
            cap.udp(stream, port, False, "response.get", tlv_msg(build_response(rng, ident, token, oids, status)))
    return cap


def parse_blocks(blob):
    """Leitor independente: devolve [(tag, valor)] ou levanta ValueError se o trecho não fecha exatamente."""
    pos, out = 0, []
    while pos < len(blob):
        tag = blob[pos]
        pos += 1
        first = blob[pos]
        pos += 1
        size = first
        if first >= 0x80:
            count = first - 0x80
            size = int.from_bytes(blob[pos:pos + count], "big")
            pos += count
        if pos + size > len(blob):
            raise ValueError("block overruns its parent")
        out.append((tag, blob[pos:pos + size]))
        pos += size
    return out


def walk(blob, prefix, leaves, constructed):
    for tag, value in parse_blocks(blob):
        path = f"{prefix}/{tag:02x}"
        if tag in (TAG_SEQ, TAG_GET, TAG_RESP):
            constructed.add(path)
            walk(value, path, leaves, constructed)
        else:
            leaves.add(path)


def write_truth(path, cap):
    header = {
        "protocol": PROTOCOL, "generator": generate.GENERATOR, "seed": generate.SEED, "transport": "udp",
        "server_port": PORT, "capture": "capture.pcap", "message_count": len(cap.messages),
        "structures": {
            "request.get": {"kind": "tlv", "leaves": [{"path": p, "class": c} for p, c in LEAVES["request.get"]]},
            "response.get": {"kind": "tlv", "leaves": [{"path": p, "class": c} for p, c in LEAVES["response.get"]]},
            "response.table": {"kind": "records", "count_field": 2, "record_width": RECORD_WIDTH},
        },
    }
    lines = [json.dumps(message, separators=(",", ":")) for message in cap.messages]
    head = json.dumps(header, separators=(",", ":"))[:-1]
    path.write_text(head + ',"messages":[\n' + ",\n".join(lines) + "\n]}\n", encoding="utf-8")


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0
    long_form = responses = 0
    for message in truth["messages"]:
        payload = generate.application_payload(frames[message["frame"] - 1])
        if len(payload) != message["payload_length"]:
            print(f"{PROTOCOL} frame {message['frame']}: payload length differs")
            problems += 1
        for field in message["fields"]:
            if not generate.field_matches(payload, field):
                print(f"{PROTOCOL} frame {message['frame']}: field {field['name']} differs")
                problems += 1
        kind = message["type"]
        if kind in LEAVES:
            leaves, constructed = set(), set()
            try:
                walk(payload, "", leaves, constructed)
            except (ValueError, IndexError) as err:
                print(f"{PROTOCOL} frame {message['frame']}: does not parse ({err})")
                problems += 1
                continue
            seen = leaves
            # Os caminhos do gabarito repetem a tag das ligações com `[]`; o leitor os vê sem ele.
            normalized = {p.replace("[]", "") for p, _ in LEAVES[kind]}
            if not seen <= normalized:
                print(f"{PROTOCOL} frame {message['frame']}: leaves outside the truth {sorted(seen - normalized)}")
                problems += 1
            if kind == "response.get":
                responses += 1
                long_form += payload[1] >= 0x80
        elif kind == "response.table":
            count = payload[3]
            if len(payload) != 4 + count * RECORD_WIDTH:
                print(f"{PROTOCOL} frame {message['frame']}: record table length differs")
                problems += 1
    if responses and long_form * 5 < responses:
        print(f"{PROTOCOL}: only {long_form} of {responses} responses use the long length form")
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
    cap = generate_nesttlv(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
