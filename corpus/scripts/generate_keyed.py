#!/usr/bin/env python3
"""Gera o corpus `textrpc-keyed`: o formato texto/híbrido do `textrpc` onde o servidor pede em rajada e o dispositivo
responde fora de ordem, então só o id de transação ecoado liga cada resposta ao seu pedido.

Reaproveita as peças de `generate.py` (pcap, TCP, gabarito) e mora num script à parte, como o `crcframe`. Não usa rede
nem dependências externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_keyed.py            # regenera textrpc-keyed/capture.pcap e textrpc-keyed/truth.json
    python3 corpus/scripts/generate_keyed.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import calendar
import datetime
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import CLIENT_IP, Capture, Msg, TcpFlow, write_pcap, write_truth

generate.GENERATOR = "corpus/scripts/generate_keyed.py"
PROTOCOL = "textrpc-keyed"
PORT = 7402
START, SEP, END = b"\x01", b"\x00", b"\x04"
SIZE_DIGITS = 5
CODE_READ, CODE_WRITE = "000", "002"
ROLE_REQUEST, ROLE_RESPONSE = "REQ", "RSP"
SESSIONS = 2
EXTRA_PER_SESSION = 14
BURST_RATE = 0.8  # fração dos lotes com mais de um pedido em rajada
SHUFFLE_RATE = 0.8  # fração das rajadas em que o dispositivo responde fora de ordem
BASE_TIME = datetime.datetime(2026, 11, 28, 9, 0, 0)
BASE62 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
SERVER_ENDPOINT = "198.51.100.7:40000"  # constante, colado ao id nos pedidos
DEVICE_SERIAL = "KEY0A1B2C3"  # fictício, alfanumérico e termina em dígito; colado ao id nas respostas
ID_PREFIX = "kd"  # o id são 6 caracteres: prefixo constante da sessão (4) e contador de 2 em base 62

ITEMS = 8
CHANNELS = 4
UNITS = 2
CONFIG_SECTIONS = ["network", "clock", "limits"]
WRITABLE_ITEMS = [1, 2, 3]
COMMANDS = ["sync", "reset", "mark"]
COMMAND_BODY = {"by": "console-1"}


def js(value):
    return json.dumps(value, separators=(",", ":"))


class World:
    """Estado fictício do dispositivo: o que as escritas mudam e as leituras devolvem."""

    def __init__(self, rng):
        self.rng = rng
        self.quantity = {n: 10 * n for n in range(1, ITEMS + 1)}
        self.config = {
            "network": {"mode": "static", "mtu": 1500, "dns": "192.0.2.53"},
            "clock": {"zone": "UTC", "sync": True, "interval": 60},
            "limits": {"max_items": 64, "max_rate": 5, "burst": 2},
        }
        self.sequence = {n: 0 for n in range(1, CHANNELS + 1)}
        self.uptime = 1000
        self.commands_seen = 0
        self.cursor = 0

    # Cada operação devolve (corpo do pedido, corpo da resposta). Os pedidos de escrita levam o valor no corpo.

    def read(self, path):
        rng = self.rng
        parts = path.strip("/").split("/")
        self.cursor += 1
        asked = js({"cursor": self.cursor})  # nunca repete: o corpo do pedido não pode virar chave de tipo
        if path == "/items":
            return asked, js({"items": [{"id": n, "name": f"item-{n}"} for n in range(1, ITEMS + 1)]})
        if parts[0] == "items":
            n = int(parts[1])
            return asked, js({"id": n, "name": f"item-{n}", "qty": self.quantity[n], "tags": [f"t{n}", "stock"]})
        if path == "/status":
            self.uptime += rng.randrange(5, 40)
            return asked, js({"state": rng.choice(["idle", "busy"]), "uptime": self.uptime})
        if parts[0] == "status":
            unit = int(parts[1])
            return asked, js({"unit": unit, "online": rng.random() > 0.2, "load": round(rng.uniform(0, 1), 2)})
        if parts[0] == "realtime":
            channel = int(parts[1])
            self.sequence[channel] += 1
            reading = {"channel": channel, "value": round(rng.uniform(0, 100), 2), "unit": "u", "seq": self.sequence[channel]}
            return asked, js(reading)
        if path == "/config":
            return asked, js({"sections": CONFIG_SECTIONS, "revision": 3})
        if parts[0] == "config":
            return asked, js(self.config[parts[1]])
        if path == "/info":
            return asked, js({"model": "sim-keyed", "serial": DEVICE_SERIAL, "hw": "r2"})
        if path == "/version":
            return asked, js({"version": "2.4.1", "build": 731})
        if path == "/users":
            return asked, js({"users": [{"name": "admin", "role": "root"}, {"name": "guest", "role": "view"}]})
        if path == "/events":
            return js({"limit": 3, "cursor": self.cursor}), js({"events": [f"event {rng.randrange(1000)}" for _ in range(3)]})
        if path == "/alarms":
            return asked, js({"active": [], "muted": rng.random() > 0.5})
        if path == "/log/tail":
            return js({"lines": 2, "cursor": self.cursor}), js({"lines": [f"line {rng.randrange(1000)}" for _ in range(2)]})
        if path == "/diag":
            return asked, js({"checks": {"disk": "ok", "net": "ok", "temp": rng.randrange(30, 60)}})
        if path == "/stats":
            return asked, js({"rx": rng.randrange(10**6), "tx": rng.randrange(10**6), "errors": rng.randrange(5)})
        if path == "/peers":
            return asked, js({"peers": [{"addr": f"192.0.2.{n}", "up": True} for n in range(20, 20 + rng.randrange(1, 4))]})
        raise ValueError(path)

    def write(self, path):
        rng = self.rng
        parts = path.strip("/").split("/")
        if parts[0] == "items":
            n = int(parts[1])
            value = rng.randrange(0, 100)
            self.quantity[n] = value
            return js({"qty": value}), js({"id": n, "qty": value, "saved": True})
        section = self.config[parts[1]]
        key = rng.choice(sorted(section))
        value = section[key] if isinstance(section[key], bool) else rng.choice([1, 5, 10, 60, 1500])
        if isinstance(section[key], str):
            value = rng.choice(["a", "b", "c"])
        section[key] = value
        return js({key: value}), js({"section": parts[1], "key": key, "applied": True})

    def command(self, name):
        self.commands_seen += 1
        return js(COMMAND_BODY), js({"command": name, "accepted": True, "count": self.commands_seen})


READ_PATHS = (
    ["/items"] + [f"/items/{n}" for n in range(1, ITEMS + 1)]
    + ["/status"] + [f"/status/{n}" for n in range(1, UNITS + 1)]
    + [f"/realtime/{n}" for n in range(1, CHANNELS + 1)]
    + ["/config"] + [f"/config/{name}" for name in CONFIG_SECTIONS]
    + ["/info", "/version", "/users", "/events", "/alarms", "/log/tail", "/diag", "/stats", "/peers"]
)
WRITE_PATHS = [f"/items/{n}" for n in WRITABLE_ITEMS] + [f"/config/{name}" for name in CONFIG_SECTIONS]
COMMAND_PATHS = [f"/commands/{name}" for name in COMMANDS]
ALL_PATHS = sorted(set(READ_PATHS + WRITE_PATHS + COMMAND_PATHS))
# Leituras que mudam a cada chamada entram mais vezes nas rodadas.
HOT_PATHS = [f"/realtime/{n}" for n in range(1, CHANNELS + 1)] + ["/status"]


def transaction_id(session, count):
    return f"{ID_PREFIX}{session:02d}{BASE62[count // 62 % 62]}{BASE62[count % 62]}"


def message(role, ident, endpoint, code, path, params, body, when):
    """Pedido ou resposta; `params` são os dois tokens opcionais (vazio para os caminhos sem eles)."""
    msg = Msg()
    count = 0

    def sep():
        nonlocal count
        count += 1
        msg.raw(f"sep[{count}]", SEP, "constant")

    request = role == ROLE_REQUEST
    msg.raw("start", START, "constant")
    msg.ascii("transaction_id", ident, "counter" if request else "echo")
    if request:
        msg.ascii("server_endpoint", SERVER_ENDPOINT, "constant")
    else:
        msg.ascii("device_serial", DEVICE_SERIAL, "constant")
    sep()
    msg.ascii("client_endpoint", endpoint, "string" if request else "echo")
    sep()
    msg.ascii("code", code, "constant")
    sep()
    msg.ascii("path", path, "constant")
    sep()
    if params:
        epoch, flag = params
        msg.ascii("param_epoch", epoch, "timestamp" if request else "echo")
        sep()
        msg.ascii("param_flag", flag, "string" if request else "echo")
        sep()
    msg.ascii("body_length", f"{len(body):0{SIZE_DIGITS}d}", "size")
    sep()
    msg.ascii("body", body, "string")
    sep()
    msg.ascii("timestamp", when.strftime("%d/%m/%Y %H:%M:%S"), "timestamp")
    msg.raw("end", END, "constant")
    return msg


def operations(rng, world):
    """Pares (código, caminho) de uma sessão: todas as operações uma vez, mais repetições, em ordem sorteada."""
    ops = [(CODE_READ, path) for path in READ_PATHS] + [(CODE_WRITE, path) for path in WRITE_PATHS]
    ops += [(CODE_WRITE, path) for path in COMMAND_PATHS]
    extra = [(CODE_READ, rng.choice(HOT_PATHS if rng.random() < 0.7 else READ_PATHS)) for _ in range(EXTRA_PER_SESSION)]
    queue = ops + extra
    rng.shuffle(queue)
    return queue


def exchange(rng, world, session, count, endpoint, when, op):
    code, path = op
    params = None
    if code == CODE_READ:
        request_body, response_body = world.read(path)
    elif path.startswith("/commands/"):
        request_body, response_body = world.command(path.rsplit("/", 1)[1])
        # Os tokens de parâmetro mudam a cada chamada: o instante em epoch e uma flag sorteada.
        params = (str(calendar.timegm(when.timetuple())), rng.choice(["true", "false"]))
    else:
        request_body, response_body = world.write(path)
    ident = transaction_id(session, count)
    request = message(ROLE_REQUEST, ident, endpoint, code, path, params, request_body, when)
    when = when + datetime.timedelta(seconds=rng.randrange(0, 2))
    response = message(ROLE_RESPONSE, ident, endpoint, code, path, params, response_body, when)
    return f"{code} {path}", request, response


def generate_keyed(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    world = World(rng)
    seconds = 0
    for session in range(1, SESSIONS + 1):
        port = rng.randrange(40000, 60000)
        flow = TcpFlow(cap, session - 1, port)
        client = ".".join(str(b) for b in CLIENT_IP)
        queue = operations(rng, world)
        count = 0
        while queue:
            size = rng.randrange(2, 6) if rng.random() < BURST_RATE else 1
            batch, queue = queue[:size], queue[size:]
            pairs = []
            for op in batch:
                count += 1
                seconds += rng.randrange(1, 6)
                # O endereço do cliente tem largura que varia com o recurso: com ou sem o prefixo de IPv4 mapeado.
                endpoint = f"::ffff:{client}:{port}" if sum(op[1].encode()) % 2 else f"{client}:{port}"
                when = BASE_TIME + datetime.timedelta(seconds=seconds)
                pairs.append(exchange(rng, world, session, count, endpoint, when, op))
            answers = pairs[:]
            if len(pairs) > 1 and rng.random() < SHUFFLE_RATE:
                rng.shuffle(answers)
                if answers == pairs:
                    answers.reverse()
            # O servidor manda a rajada inteira (sentido servidor→dispositivo); o dispositivo responde na ordem sorteada.
            for kind, request, _ in pairs:
                flow.send(False, kind, request)
            for kind, _, response in answers:
                flow.send(True, kind, response)
        flow.close()
    return cap


def fields_of(message_entry):
    return {field["name"]: field["value"] for field in message_entry["fields"]}


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0

    def fail(frame, text):
        nonlocal problems
        print(f"{PROTOCOL} frame {frame}: {text}")
        problems += 1

    pending = {}  # pedidos sem resposta, na ordem de chegada
    out_of_order = 0
    for entry in truth["messages"]:
        payload = generate.application_payload(frames[entry["frame"] - 1])
        if len(payload) != entry["payload_length"]:
            fail(entry["frame"], "payload length differs")
        for field in entry["fields"]:
            if not generate.field_matches(payload, field):
                fail(entry["frame"], f"field {field['name']} differs")
        if payload[:1] != START or payload[-1:] != END or END in payload[:-1]:
            fail(entry["frame"], "start or end byte differs")
        named = fields_of(entry)
        if int(named["body_length"]) != len(named["body"]):
            fail(entry["frame"], "body_length differs from the body size")
        key = (entry["stream"], named["transaction_id"])
        # Os pedidos vão no sentido servidor→dispositivo, que o gerador base chama de DIR_RESPONSE.
        if entry["direction"] == generate.DIR_RESPONSE:
            pending[key] = named
            continue
        oldest = next((k for k in pending if k[0] == entry["stream"]), None)
        request = pending.pop(key, None)
        if request is None:
            fail(entry["frame"], "response without a pending request")
            continue
        if oldest != key:
            out_of_order += 1
        for name in ("client_endpoint", "code", "path", "param_epoch", "param_flag"):
            if request.get(name) != named.get(name):
                fail(entry["frame"], f"{name} was not echoed")
    if pending:
        print(f"{PROTOCOL}: {len(pending)} request(s) without a response")
        problems += 1
    if out_of_order == 0:
        print(f"{PROTOCOL}: no response came out of order")
        problems += 1
    print(f"{PROTOCOL}: {len(truth['messages'])} messages checked, {out_of_order} response(s) out of order")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    cap = generate_keyed(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
