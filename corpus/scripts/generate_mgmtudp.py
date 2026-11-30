#!/usr/bin/env python3
"""Gera o corpus `mgmtudp`: agente de gerência binário sintético sobre UDP.

O dispositivo escuta numa porta; dois clientes (portas de origem diferentes) fazem `GET`, `SET` e `GETNEXT` sobre duas
tabelas de linhas. O cabeçalho do pedido leva versão, id (4 bytes, ecoado na resposta), opcode, tabela e linha. Um `SET`
carrega valor com prefixo de 2 bytes; a resposta ecoa o id e o opcode (como o tipo de PDU de agentes de gerência); o `GET` seguinte da mesma linha devolve esse valor. Irregularidades de propósito:
um pedido retransmitido com o mesmo id após 400 ms de silêncio (o dispositivo responde os dois), dois pedidos
respondidos fora de ordem e um cliente calado por 90 s que volta depois (duas sessões no idle padrão).

Reaproveita as peças de `generate.py` (pcap, UDP, gabarito). Não usa rede nem dependências externas.

Uso:
    python3 corpus/scripts/generate_mgmtudp.py            # regenera mgmtudp/capture.pcap e mgmtudp/truth.json
    python3 corpus/scripts/generate_mgmtudp.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, write_pcap, write_truth

generate.GENERATOR = "corpus/scripts/generate_mgmtudp.py"
PROTOCOL = "mgmtudp"
PORT = 9161
CLIENT_PORTS = (41001, 41002)
VERSION = 1
GET, SET, GETNEXT = 1, 2, 3
OPCODE_NAMES = {GET: "GET", SET: "SET", GETNEXT: "GETNEXT"}
STATUS_OK, STATUS_NOT_FOUND, STATUS_END_OF_TABLE = 0, 1, 2
TABLES = (1, 2)
ROWS = 8  # linhas 0..7 por tabela, todas semeadas no início
PAIRS = 94
RETRANSMIT_AT = 20
RETRANSMIT_SILENCE_US = 400_000
OUT_OF_ORDER_AT = (40, 70)
SILENT_AT = 55
SILENT_GAP_US = 90_000_000
KEEPALIVE_GAP_US = 22_000_000  # o outro cliente segue ativo, abaixo do idle padrão
REQUEST_GAP_US = (150_000, 600_000)
REPLY_DELAY_US = (2_000, 9_000)
VALUE_SIZE = (4, 12)


class TimedCapture(Capture):
    """Capture com relógio controlável: o silêncio de 400 ms e o de 90 s precisam ser exatos."""

    at_us = None

    def _tick(self):
        self.clock_us = self.at_us
        return self.clock_us


class Device:
    """Estado do agente: duas tabelas semeadas; o `SET` troca o valor e o `GET` seguinte o devolve."""

    def __init__(self, rng):
        self.tables = {t: {row: self._value(rng) for row in range(ROWS)} for t in TABLES}

    @staticmethod
    def _value(rng):
        return b"v" + bytes(rng.randrange(0x100) for _ in range(rng.randrange(*VALUE_SIZE)))

    def next_row(self, table, row):
        later = [r for r in sorted(self.tables[table]) if r > row]
        return later[0] if later else None


def request(ident, opcode, table, row, value=None):
    msg = Msg()
    msg.uint("version", VERSION, 1)
    msg.uint("request_id", ident, 4)
    msg.uint("opcode", opcode, 1)
    msg.uint("table", table, 1)
    msg.uint("row", row, 2)
    if value is not None:
        msg.uint("value_length", len(value), 2)
        msg.raw("value", value)
    return msg


def response(ident, opcode, status, value=b""):
    msg = Msg()
    msg.uint("request_id", ident, 4)
    msg.uint("opcode", opcode, 1)
    msg.uint("status", status, 1)
    msg.uint("value_length", len(value), 2)
    msg.raw("value", value)
    return msg


def answer(device, ident, opcode, table, row, value):
    """Aplica o pedido ao estado e devolve a resposta."""
    if opcode == SET:
        device.tables[table][row] = value
        return response(ident, opcode, STATUS_OK, value)
    if opcode == GET:
        return response(ident, opcode, STATUS_OK, device.tables[table][row])
    following = device.next_row(table, row)
    if following is None:
        return response(ident, opcode, STATUS_END_OF_TABLE)
    return response(ident, opcode, STATUS_OK, following.to_bytes(2, "big") + device.tables[table][following])


class Script:
    """Monta a sequência de pedidos e grava cada datagrama no instante certo."""

    def __init__(self, rng):
        self.rng = rng
        self.cap = TimedCapture(PROTOCOL, "udp", PORT, rng)
        self.device = Device(rng)
        self.now = generate.BASE_TIME_US
        self.used_ids = set()
        self.pending_get = {}  # cliente -> (tabela, linha) para o GET que confere o SET anterior

    def new_id(self):
        """Id de 32 bits sorteado (como nos agentes reais), distinto dos já usados."""
        while True:
            ident = self.rng.getrandbits(32)
            if ident not in self.used_ids:
                self.used_ids.add(ident)
                return ident

    def send(self, client, client_side, kind, msg, at):
        self.cap.at_us = at
        self.cap.udp(client, CLIENT_PORTS[client], client_side, kind, msg)

    def pick(self, client):
        """Escolhe o próximo pedido do cliente: depois de um SET, quase sempre o GET da mesma linha."""
        rng = self.rng
        if client in self.pending_get and rng.random() < 0.85:
            table, row = self.pending_get.pop(client)
            return GET, table, row, None
        self.pending_get.pop(client, None)
        table, row = rng.choice(TABLES), rng.randrange(ROWS)
        roll = rng.random()
        if roll < 0.35:
            self.pending_get[client] = (table, row)
            return SET, table, row, Device._value(rng)
        return (GET if roll < 0.7 else GETNEXT), table, row, None

    def exchange(self, client, at, reply_delay=None):
        """Um pedido e a resposta, na ordem."""
        opcode, table, row, value = self.pick(client)
        ident = self.new_id()
        req = request(ident, opcode, table, row, value)
        self.send(client, True, f"request.{OPCODE_NAMES[opcode]}", req, at)
        delay = reply_delay or self.rng.randrange(*REPLY_DELAY_US)
        self.send(client, False, f"response.{OPCODE_NAMES[opcode]}", answer(self.device, ident, opcode, table, row, value), at + delay)
        return at + delay

    def retransmit(self, client, at):
        """Mesmo pedido (GET, idempotente) duas vezes com o mesmo id; o dispositivo responde os dois."""
        table, row = self.rng.choice(TABLES), self.rng.randrange(ROWS)
        ident = self.new_id()
        req = request(ident, GET, table, row)
        reply = answer(self.device, ident, GET, table, row, None)
        again = at + RETRANSMIT_SILENCE_US
        self.send(client, True, "request.GET", req, at)
        self.send(client, True, "request.GET", request(ident, GET, table, row), again)
        self.send(client, False, "response.GET", reply, again + 3_000)
        self.send(client, False, "response.GET", answer(self.device, ident, GET, table, row, None), again + 5_000)
        return again + 5_000

    def out_of_order(self, client, at):
        """Dois GET seguidos do mesmo cliente; a resposta do segundo sai antes da do primeiro."""
        first, second = [(self.rng.choice(TABLES), self.rng.randrange(ROWS)) for _ in range(2)]
        ids = []
        for offset, (table, row) in enumerate((first, second)):
            ids.append(self.new_id())
            self.send(client, True, "request.GET", request(ids[-1], GET, table, row), at + offset * 3_000)
        for index, (table, row) in ((1, second), (0, first)):
            reply = answer(self.device, ids[index], GET, table, row, None)
            self.send(client, False, "response.GET", reply, at + 9_000 + (1 - index) * 4_000)
        return at + 13_000

    def run(self):
        rng = self.rng
        for index in range(PAIRS):
            self.now += rng.randrange(*REQUEST_GAP_US)
            client = rng.randrange(2)
            if index == SILENT_AT:
                self.run_silence()
                continue
            if index == RETRANSMIT_AT:
                self.now = self.retransmit(client, self.now)
            elif index in OUT_OF_ORDER_AT:
                self.now = self.out_of_order(client, self.now)
            else:
                self.now = self.exchange(client, self.now)
        return self.cap

    def run_silence(self):
        """O cliente 1 não manda nada por 90 s; o cliente 0 segue a cada 22 s, sempre abaixo do idle."""
        end = self.now + SILENT_GAP_US
        while self.now + KEEPALIVE_GAP_US < end:
            self.now += KEEPALIVE_GAP_US
            self.now = self.exchange(0, self.now)
        self.now = end
        self.now = self.exchange(1, self.now)


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0
    requests = {}
    for message in truth["messages"]:
        payload = generate.application_payload(frames[message["frame"] - 1])
        if len(payload) != message["payload_length"]:
            print(f"{PROTOCOL} frame {message['frame']}: payload length differs")
            problems += 1
        for field in message["fields"]:
            if not generate.field_matches(payload, field):
                print(f"{PROTOCOL} frame {message['frame']}: field {field['name']} differs")
                problems += 1
        values = {field["name"]: field["value"] for field in message["fields"]}
        key = (message["stream"], values["request_id"])
        if message["direction"] == generate.DIR_REQUEST:
            requests.setdefault(key, []).append(message["type"].split(".")[1])
        elif key not in requests or requests[key][0] != message["type"].split(".")[1]:
            print(f"{PROTOCOL} frame {message['frame']}: response without a matching request")
            problems += 1
    retransmitted = [key for key, kinds in requests.items() if len(kinds) > 1]
    if len(retransmitted) != 1:
        print(f"{PROTOCOL}: expected exactly one retransmitted request, found {len(retransmitted)}")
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
    cap = Script(random.Random(f"{generate.SEED}-{PROTOCOL}")).run()
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
