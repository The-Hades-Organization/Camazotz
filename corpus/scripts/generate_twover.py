#!/usr/bin/env python3
"""Gera o corpus `twover`: duas versões de um mesmo protocolo binário sintético, para testar `camazotz compare`.

Reaproveita as peças de `generate.py` (pcap, TCP) e mora num script à parte para não mexer no gerador dos outros
protocolos. Não usa rede nem dependências externas. As mudanças entre v1 e v2 são fixas e estão em `CHANGES`; o
`truth.json` é escrito a partir dela.

Uso:
    python3 corpus/scripts/generate_twover.py            # regenera twover/{v1,v2}/capture.pcap e twover/truth.json
    python3 corpus/scripts/generate_twover.py --check    # confere o que está no disco contra o gerador
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, TcpFlow, write_pcap

generate.GENERATOR = "corpus/scripts/generate_twover.py"
PROTOCOL = "twover"
PORT = 7600
OP_HELLO, OP_PING, OP_SET, OP_GET, OP_MODE, OP_CLOSE = 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
RESPONSE_BIT = 0x80
SESSIONS = 8
# As sessões vêm em grupos de 4 (3 longas e 1 curta) idênticos na estrutura: duas metades disjuntas de uma versão veem as
# mesmas operações depois do HELLO e antes do fecho, e o compare não acha mudança entre elas.
GROUP = 4
# Ids de item de SET: 8 valores com todos os bytes diferentes de zero, 1 byte em v1 e 2 em v2. O infer só reconhece
# enumeração em campos de até 2 bytes; um id de 4 bytes viraria um campo `unknown` fundido ao valor.
ITEM_IDS = {"v1": [0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x61, 0x72, 0x83],
            "v2": [0x1B2C, 0x3D4E, 0x5F61, 0x7283, 0x94A5, 0xB6C7, 0xD8E9, 0xFA0B]}
PAIRS_PER_SESSION = 34
# Primeira e última operação livre de cada sessão longa do grupo (a quarta sessão do grupo é a curta).
FIRST_FREE = {"v1": [OP_GET, OP_SET, OP_PING], "v2": [OP_SET, OP_GET, OP_SET]}
LAST_FREE = {"v1": [OP_PING, OP_SET, OP_GET], "v2": [OP_SET, OP_GET, OP_SET]}
# Valores do byte de status das respostas de SET e GET; cada valor aparece em várias mensagens (o compare só
# confia numa enumeração vista em pelo menos 3).
STATUS_VALUES = {"v1": 4, "v2": 6}
CLIENT, DEVICE = "client_to_device", "device_to_client"



def request_key(opcode):
    return f"{CLIENT} request op={opcode:#04x}"


def response_key(opcode):
    return f"{DEVICE} response op={opcode | RESPONSE_BIT:#04x}"


def frame(body):
    """Prefixo de 2 bytes (big-endian) que conta o que vem depois dele."""
    msg = Msg()
    msg.uint("length", len(body.data), 2)
    base = len(msg.data)
    msg.data += body.data
    for field in body.fields:
        msg.fields.append({**field, "offset": field["offset"] + base})
    return msg


class Pool:
    """Entrega os valores de um conjunto fixo em ciclos embaralhados: todos aparecem o mesmo número de vezes (o
    infer vê uma enumeração e não um contador) e as duas versões registram os mesmos valores."""

    def __init__(self, rng, values):
        self.rng, self.values, self.queue = rng, list(values), []

    def next(self):
        if not self.queue:
            self.queue = self.rng.sample(self.values, len(self.values))
        return self.queue.pop()


def request(opcode, version, pools, rng):
    body = Msg()
    body.uint("opcode", opcode, 1)
    if opcode == OP_HELLO:
        body.uint("version", 1 if version == "v1" else 2, 1)
    elif opcode == OP_SET:
        body.uint("item", pools["item"].next(), 1 if version == "v1" else 2)
        body.uint("value", rng.randrange(2**32), 4)
    elif opcode == OP_GET:
        body.uint("channel", pools["channel"].next(), 1)
    elif opcode == OP_MODE:
        body.uint("mode", pools["mode"].next(), 1)
    return frame(body)


def response(opcode, status, rng):
    body = Msg()
    body.uint("opcode", opcode | RESPONSE_BIT, 1)
    body.uint("status", status, 1)
    if opcode == OP_GET:
        body.uint("reading", rng.randrange(2**16), 2)
    return frame(body)


def session_opcodes(version, rng, short, first_free=None, last_free=None):
    """Sequência de operações de uma sessão: HELLO, [MODE em v2], operações livres, CLOSE. A sessão curta não tem
    operações livres: o fecho logo depois da abertura é uma transição real, não um efeito da fusão de estados.
    `first_free` e `last_free` fixam a primeira e a última operação livre: cada operação segue o HELLO (ou o MODE) e
    precede o fecho em pelo menos uma sessão do grupo, em vez de depender do sorteio, e as transições de e para
    esses estados só mudam onde a versão muda."""
    free = [OP_PING, OP_SET, OP_GET, OP_SET, OP_GET] if version == "v1" else [OP_SET, OP_GET, OP_SET, OP_GET]
    opcodes = [OP_HELLO] + ([OP_MODE] if version == "v2" else [])
    if not short:
        opcodes += [rng.choice(free) for _ in range(PAIRS_PER_SESSION - len(opcodes) - 1)]
        opcodes[-1] = last_free
        opcodes[1 + (1 if version == "v2" else 0)] = first_free
    return opcodes + [OP_CLOSE]


def generate_version(version, rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    cap.sessions = []  # chaves de tipo na ordem em que aparecem, uma lista por sessão
    statuses = 0
    pools = {"item": Pool(rng, ITEM_IDS[version]),
             "channel": Pool(rng, range(1, 9)), "mode": Pool(rng, [1, 2, 3])}
    for stream in range(SESSIONS):
        flow = TcpFlow(cap, stream, rng.randrange(40000, 60000))
        cap.sessions.append([])
        slot = stream % GROUP
        short = slot == GROUP - 1
        for opcode in session_opcodes(version, rng, short, first_free=None if short else FIRST_FREE[version][slot],
                                      last_free=None if short else LAST_FREE[version][slot]):
            status = 0
            if opcode in (OP_SET, OP_GET):
                status = statuses % STATUS_VALUES[version]
                statuses += 1
            cap.sessions[-1] += [request_key(opcode), response_key(opcode)]
            flow.send(True, f"request.{opcode:#04x}", request(opcode, version, pools, rng))
            flow.send(False, f"response.{opcode:#04x}", response(opcode, status, rng))
        flow.close()
    return cap


def edges(cap):
    """Pares (pedido, pedido seguinte) de chaves de tipo vistos em sequência, sem as respostas; o início conta como
    `start`."""
    found = set()
    for keys in cap.sessions:
        requests = [key for key in keys if key.startswith(CLIENT)]
        found.update(zip(["start"] + requests, requests))
    return found


def changes(old, new):
    """Mudanças verdadeiras de v1 para v2 no formato do `compare` (sem `uncertain`, sem os detalhes que dependem
    de como o infer descreve o campo). `old` e `new` são as capturas geradas."""
    item = request_key(OP_SET)
    found = [
        {"change": "type_removed", "type": request_key(OP_PING), "breaking": True},
        {"change": "type_removed", "type": response_key(OP_PING), "breaking": False},
        # O byte de versão do HELLO é constante em cada versão do protocolo e muda de valor.
        {"change": "constant_changed", "type": request_key(OP_HELLO), "offset": 3, "breaking": True},
        {"change": "type_added", "type": request_key(OP_MODE), "breaking": False},
        {"change": "type_added", "type": response_key(OP_MODE), "breaking": False},
        # O prefixo de tamanho de `set` é constante (a mensagem tem tamanho fixo) e acompanha o alargamento.
        {"change": "constant_changed", "type": item, "offset": 0, "breaking": True},
        {"change": "field_width_changed", "type": item, "offset": 3, "breaking": True},
        {"change": "field_moved", "type": item, "offset": 4, "breaking": True},
        {"change": "enum_values_removed", "type": item, "offset": 3, "breaking": True},
        {"change": "enum_values_added", "type": item, "offset": 3, "breaking": False},
    ]
    for opcode in (OP_SET, OP_GET):
        found.append({"change": "enum_values_added", "type": response_key(opcode), "offset": 3, "breaking": False})
    for previous, following in sorted(edges(new) - edges(old)):
        found.append({"change": "transition_added", "previous": previous, "next": following, "breaking": False})
    for previous, following in sorted(edges(old) - edges(new)):
        found.append({"change": "transition_removed", "previous": previous, "next": following, "breaking": True})
    return found


def truth(old, new):
    return {"protocol": PROTOCOL, "generator": generate.GENERATOR, "seed": generate.SEED, "old": "v1/capture.pcap",
            "new": "v2/capture.pcap", "changes": changes(old, new)}


def write_truth_file(path, old, new):
    document = truth(old, new)
    lines = [json.dumps(change, separators=(",", ":")) for change in document["changes"]]
    head = json.dumps({key: value for key, value in document.items() if key != "changes"}, separators=(",", ":"))[:-1]
    path.write_text(head + ',"changes":[\n' + ",\n".join(lines) + "\n]}\n", encoding="utf-8")


def generate_both():
    return {version: generate_version(version, random.Random(f"{generate.SEED}-{PROTOCOL}-{version}"))
            for version in ("v1", "v2")}


def check(root):
    problems = 0
    caps = generate_both()
    for version, cap in caps.items():
        expected = [data for _, data in cap.frames]
        on_disk = generate.read_pcap(root / PROTOCOL / version / "capture.pcap")
        if expected != on_disk:
            print(f"{PROTOCOL}/{version}: capture differs from the generator")
            problems += 1
        for message in cap.messages:
            payload = generate.application_payload(on_disk[message["frame"] - 1])
            if int.from_bytes(payload[:2], "big") != len(payload) - 2:
                print(f"{PROTOCOL}/{version} frame {message['frame']}: length prefix differs")
                problems += 1
            for field in message["fields"]:
                if not generate.field_matches(payload, field):
                    print(f"{PROTOCOL}/{version} frame {message['frame']}: field {field['name']} differs")
                    problems += 1
        print(f"{PROTOCOL}/{version}: {len(cap.messages)} messages checked")
    stored = json.loads((root / PROTOCOL / "truth.json").read_text(encoding="utf-8"))
    if stored != truth(caps["v1"], caps["v2"]):
        print(f"{PROTOCOL}: truth.json differs from the generator")
        problems += 1
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the generator")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    caps = generate_both()
    for version, cap in caps.items():
        folder = args.out / PROTOCOL / version
        folder.mkdir(parents=True, exist_ok=True)
        write_pcap(folder / "capture.pcap", cap.frames)
        print(f"{PROTOCOL}/{version}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    write_truth_file(args.out / PROTOCOL / "truth.json", caps["v1"], caps["v2"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
