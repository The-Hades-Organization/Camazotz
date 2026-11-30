#!/usr/bin/env python3
"""Gera o corpus `mixseg`: protocolo binário fictício com prefixo de tamanho de 2 bytes, nome NUL-terminado seguido de
campos fixos, dois números vizinhos que crescem juntos e um tipo de resposta com mais de 256 bytes.

Reaproveita as peças de `generate.py` (pcap, TCP, gabarito) e mora num script à parte, como o `xorlen`. Não usa rede nem
dependências externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_mixseg.py            # regenera mixseg/capture.pcap e mixseg/truth.json
    python3 corpus/scripts/generate_mixseg.py --check    # confere o que está no disco contra o gabarito e contra a regeneração
"""

import argparse
import json
import random
import string
import struct
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, TcpFlow, write_pcap

generate.GENERATOR = "corpus/scripts/generate_mixseg.py"
PROTOCOL = "mixseg"
PORT = 7700
OPCODES = [0x01, 0x02, 0x03, 0x04]
BLOCK_OPCODE = 0x04  # o tipo de resposta com bloco de leituras (> 256 bytes)
SESSIONS = 2
PAIRS_PER_SESSION = 75
NAME_MIN, NAME_MAX = 3, 24
FLAGS = [0x0000, 0x0001, 0x0003, 0x0010, 0x0102, 0x8000]
STATUSES = [0, 0, 0, 0, 1, 2]
BLOCK_MIN, BLOCK_MAX = 304, 400  # em múltiplos de 8 (registros de 2 números de 4 bytes)
NAME_ALPHABET = string.ascii_lowercase + string.digits + "-_"
TIME_BASE = 1_700_000_000


def type_name(direction, opcode):
    return f"{direction}.op{opcode:02x}"


def make_names(rng):
    """Um nome por mensagem de cada opcode: comprimentos espalhados de 3 a 24, e exatamente um de 24 por opcode."""
    per_opcode = SESSIONS * PAIRS_PER_SESSION // len(OPCODES) + 1
    plan = {}
    for opcode in OPCODES:
        lengths = [NAME_MIN + index % (NAME_MAX - NAME_MIN) for index in range(per_opcode - 1)]  # 3..23 em ciclo
        lengths.append(NAME_MAX)
        rng.shuffle(lengths)
        plan[opcode] = lengths
    return plan


def make_word(rng, size):
    # Primeiro caractere é letra; o resto vem do alfabeto imprimível do conjunto.
    return rng.choice(string.ascii_lowercase) + "".join(rng.choice(NAME_ALPHABET) for _ in range(size - 1))


def request_frame(opcode, req_id, item, name, flags, value_a, value_b):
    msg = Msg()
    msg.uint("length", 1 + 2 + 4 + len(name) + 1 + 2 + 4, 2)
    msg.uint("opcode", opcode, 1)
    msg.uint("request_id", req_id, 2)
    msg.uint("item_id", item, 4)
    msg.ascii("name", name)
    msg.uint("name_end", 0, 1)
    msg.uint("flags", flags, 2)
    msg.uint("value_a", value_a, 2)
    msg.uint("value_b", value_b, 2)
    return msg


def response_frame(rng, state, opcode, req_id, status, name, longest):
    body_size = 0
    if opcode == BLOCK_OPCODE:
        # O mais longo do tipo tem o bloco máximo; os outros ficam abaixo dele, então não há empate.
        top = BLOCK_MAX if longest else BLOCK_MAX - 8
        body_size = rng.randrange(BLOCK_MIN, top + 1, 8)
    msg = Msg()
    length = 1 + 2 + 1 + len(name) + 1 + (body_size if body_size else 8) + 4
    msg.uint("length", length, 2)
    msg.uint("opcode", opcode | 0x80, 1)
    msg.uint("request_id", req_id, 2)
    msg.uint("status", status, 1)
    msg.ascii("name", name)
    msg.uint("name_end", 0, 1)
    if body_size:
        # Registros de 8 bytes (dois números de 4 bytes) que variam devagar; o timestamp vem depois do bloco.
        for index in range(body_size // 8):
            state["rec_a"] += rng.randrange(-3, 6)
            state["rec_b"] += rng.randrange(-2, 5)
            msg.uint(f"block{index}_a", state["rec_a"], 4)
            msg.uint(f"block{index}_b", state["rec_b"], 4)
    else:
        state["read_a"] += rng.randrange(0, 40)
        state["read_b"] += rng.randrange(0, 25)
        msg.uint("reading_a", state["read_a"], 4)
        msg.uint("reading_b", state["read_b"], 4)
    state["time"] += rng.randrange(1, 4)
    msg.uint("timestamp", state["time"], 4)
    return msg


def generate_mixseg(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    names = make_names(rng)
    pool = {}
    items = [rng.getrandbits(32) for _ in range(12)]  # identificadores fictícios, de um conjunto pequeno
    state = {"rec_a": 100_000, "rec_b": 50_000, "read_a": 1_000, "read_b": 500, "time": TIME_BASE}
    # Os dois números do valor crescem juntos: o mesmo contador, passos parecidos, então as estatísticas de coluna
    # não separam um do outro.
    value_a, value_b = 1_000, 1_500
    total = SESSIONS * PAIRS_PER_SESSION
    order = [OPCODES[index % len(OPCODES)] for index in range(total)]
    rng.shuffle(order)
    # Garante opcodes mínimos por sessão sem depender do sorteio: balanceado, só embaralhado.
    used = {opcode: 0 for opcode in OPCODES}
    for stream in range(SESSIONS):
        flow = TcpFlow(cap, stream, rng.randrange(40000, 60000))
        for req_id in range(1, PAIRS_PER_SESSION + 1):
            opcode = order[stream * PAIRS_PER_SESSION + req_id - 1]
            size = names[opcode][used[opcode]]
            used[opcode] += 1
            if size not in pool:
                pool[size] = [make_word(rng, size) for _ in range(6)]
            name = rng.choice(pool[size])
            value_a += rng.randrange(150, 250)
            value_b += rng.randrange(150, 250)
            request = request_frame(opcode, req_id, rng.choice(items), name, rng.choice(FLAGS), value_a, value_b)
            flow.send(True, type_name("request", opcode), request)
            response = response_frame(rng, state, opcode, req_id, rng.choice(STATUSES), name, size == NAME_MAX)
            flow.send(False, type_name("response", opcode), response)
        flow.close()
    return cap


def build_types(messages):
    """Tipo -> direção, opcode e índice da mensagem mais longa do tipo (a de referência)."""
    types = {}
    for index, message in enumerate(messages):
        name = message["type"]
        opcode = message["fields"][1]["value"] & 0x7F
        best = types.get(name)
        if best is None or message["payload_length"] > messages[best["reference_message"]]["payload_length"]:
            types[name] = {"direction": message["direction"], "opcode": opcode, "reference_message": index}
    return dict(sorted(types.items()))


def truth_text(cap):
    """Mesmo formato de `write_truth`, com o mapa `types` entre o cabeçalho e as mensagens."""
    header = {"protocol": cap.protocol, "generator": generate.GENERATOR, "seed": generate.SEED,
              "transport": cap.transport, "server_port": cap.server_port, "capture": "capture.pcap",
              "message_count": len(cap.messages), "types": build_types(cap.messages)}
    lines = [json.dumps(message, separators=(",", ":")) for message in cap.messages]
    head = json.dumps(header, separators=(",", ":"))[:-1]
    return head + ',"messages":[\n' + ",\n".join(lines) + "\n]}\n"


def write_files(folder, cap):
    write_pcap(folder / "capture.pcap", cap.frames)
    (folder / "truth.json").write_text(truth_text(cap), encoding="utf-8")


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0
    longest = {}
    for message in truth["messages"]:
        payload = generate.application_payload(frames[message["frame"] - 1])
        if len(payload) != message["payload_length"]:
            print(f"{PROTOCOL} frame {message['frame']}: payload length differs")
            problems += 1
        for field in message["fields"]:
            if not generate.field_matches(payload, field):
                print(f"{PROTOCOL} frame {message['frame']}: field {field['name']} differs")
                problems += 1
        if struct.unpack(">H", payload[:2])[0] != len(payload) - 2:
            print(f"{PROTOCOL} frame {message['frame']}: length prefix differs")
            problems += 1
        longest.setdefault(message["type"], []).append(len(payload))
    for name, sizes in longest.items():
        if sizes.count(max(sizes)) != 1:
            print(f"{PROTOCOL} type {name}: tie for the longest message")
            problems += 1
        if name == type_name("response", BLOCK_OPCODE) and min(sizes) <= 256:
            print(f"{PROTOCOL} type {name}: a message does not exceed 256 bytes")
            problems += 1
        if len(sizes) < 20:
            print(f"{PROTOCOL} type {name}: fewer than 20 messages")
            problems += 1
    for name, info in truth["types"].items():
        if truth["messages"][info["reference_message"]]["type"] != name:
            print(f"{PROTOCOL} type {name}: reference message has another type")
            problems += 1
    # Regenera em memória e compara bytes com o que está no disco.
    cap = generate_mixseg(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    with tempfile.TemporaryDirectory() as tmp:
        write_files(Path(tmp), cap)
        for name in ("capture.pcap", "truth.json"):
            if (Path(tmp) / name).read_bytes() != (folder / name).read_bytes():
                print(f"{PROTOCOL}: {name} differs from the regenerated bytes")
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
    cap = generate_mixseg(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_files(folder, cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
