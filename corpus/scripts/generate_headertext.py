#!/usr/bin/env python3
"""Gera o corpus `headertext`: um protocolo de texto inventado em que cada mensagem é uma linha inicial, um bloco de
cabeçalhos `Nome: valor` terminados por CRLF, uma linha vazia e um corpo cujo tamanho vem num cabeçalho.

Reaproveita as peças de `generate.py` (pcap, TCP, gabarito) e mora num script à parte, como o `crcframe`. Não usa rede
nem dependências externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_headertext.py            # regenera headertext/capture.pcap e headertext/truth.json
    python3 corpus/scripts/generate_headertext.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import datetime
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth

generate.GENERATOR = "corpus/scripts/generate_headertext.py"
PROTOCOL = "headertext"
PORT = 7410
VERSION = "HTX/1.0"
CRLF = b"\r\n"
SIZE_HEADER = "Body-Length"
SESSIONS = 2
EXTRA_PER_SESSION = 16
BASE_TIME = datetime.datetime(2026, 11, 29, 9, 0, 0)
DEVICE_ID = "device-1"  # fictício
CLIENT_NAME = "console-1"
ITEMS = 6
SEQ_BASE = {1: 100, 2: 5000}  # cada sessão conta a partir de um valor diferente

# (método, caminho): leituras sem corpo no pedido, escritas com corpo no pedido, e um ping sem corpo nos dois lados.
READ_PATHS = (
    ["/items"] + [f"/items/{n}" for n in range(1, ITEMS + 1)]
    + ["/status", "/config", "/info", "/version", "/stats", "/missing/thing"]
)
WRITE_PATHS = [f"/items/{n}" for n in range(1, 4)] + ["/config"]
PING_PATH = "/ping"
STATUS_TEXT = {200: "OK", 204: "No Content", 404: "Not Found"}


def js(value):
    return json.dumps(value, separators=(",", ":"))


class World:
    """Estado fictício do dispositivo: o que as escritas mudam e as leituras devolvem."""

    def __init__(self, rng):
        self.rng = rng
        self.quantity = {n: 10 * n for n in range(1, ITEMS + 1)}
        self.config = {"mode": "static", "interval": 60, "limit": 5}
        self.uptime = 1000

    def read(self, path):
        rng = self.rng
        parts = path.strip("/").split("/")
        if path == "/items":
            return 200, js({"items": [{"id": n, "name": f"item-{n}"} for n in range(1, ITEMS + 1)]})
        if parts[0] == "items":
            n = int(parts[1])
            return 200, js({"id": n, "name": f"item-{n}", "qty": self.quantity[n], "tags": [f"t{n}", "stock"]})
        if path == "/status":
            self.uptime += rng.randrange(5, 40)
            return 200, js({"state": rng.choice(["idle", "busy"]), "uptime": self.uptime})
        if path == "/config":
            return 200, js(self.config)
        if path == "/info":
            return 200, js({"model": "sim-header", "serial": "HDR0A1B2C3", "hw": "r2"})
        if path == "/version":
            return 200, js({"version": "2.4.1", "build": 731})
        if path == "/stats":
            return 200, js({"rx": rng.randrange(10**6), "tx": rng.randrange(10**6), "errors": rng.randrange(5)})
        return 404, js({"error": "no such resource", "path": path})

    def write(self, path):
        rng = self.rng
        if path == "/config":
            key = rng.choice(sorted(self.config))
            value = rng.choice(["a", "b", "c"]) if isinstance(self.config[key], str) else rng.choice([1, 5, 10, 60])
            self.config[key] = value
            return js({key: value}), 200, js({"applied": True, "key": key})
        n = int(path.rsplit("/", 1)[1])
        value = rng.randrange(0, 100)
        self.quantity[n] = value
        return js({"qty": value}), 200, js({"id": n, "qty": value, "saved": True})


def message(msg, start_line_fields, headers, body):
    """Escreve uma mensagem: linha inicial, cabeçalhos, linha vazia, corpo. `body` vazio não leva o cabeçalho."""
    for index, (name, text) in enumerate(start_line_fields):
        msg.ascii(name, text, "constant" if name in ("method", "version") else "string")
        msg.raw(f"start_sep[{index}]", b" " if index + 1 < len(start_line_fields) else CRLF, "constant")
    for name, text in headers:
        msg.ascii(f"{name}_name", f"{name}: ", "constant")
        msg.ascii(f"{name}_value", text, "string")
        msg.raw(f"{name}_end", CRLF, "constant")
    msg.raw("blank_line", CRLF, "constant")
    if body:
        msg.ascii("body", body, "string")


def request_message(method, path, seq, body, when):
    msg = Msg()
    headers = [("Seq", str(seq)), ("Host", DEVICE_ID), ("Client", CLIENT_NAME)]
    if body:
        headers.append((SIZE_HEADER, str(len(body))))
    message(msg, [("method", method), ("path", path), ("version", VERSION)], headers, body)
    return msg


def response_message(status, seq, body, when):
    msg = Msg()
    headers = [("Seq", str(seq)), ("Server", DEVICE_ID), ("Date", when.strftime("%d/%m/%Y %H:%M:%S"))]
    if body:
        headers.append((SIZE_HEADER, str(len(body))))
    message(msg, [("version", VERSION), ("status", str(status)), ("reason", STATUS_TEXT[status])], headers, body)
    return msg


def operations(rng):
    """Operações de uma sessão: todas as leituras e escritas uma vez, mais repetições, em ordem sorteada."""
    ops = [("READ", path) for path in READ_PATHS] + [("WRITE", path) for path in WRITE_PATHS]
    ops += [("PING", PING_PATH)] * 3
    ops += [("READ", rng.choice(READ_PATHS)) for _ in range(EXTRA_PER_SESSION)]
    rng.shuffle(ops)
    return ops


def exchange(world, session, seq, when, op):
    method, path = op
    if method == "READ":
        status, response_body = world.read(path)
        request_body = ""
    elif method == "WRITE":
        request_body, status, response_body = world.write(path)
    else:
        request_body, status, response_body = "", 204, ""
    request = request_message(method, path, seq, request_body, when)
    response = response_message(status, seq, response_body, when)
    return f"{method} {path}", request, response


def generate_headertext(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    world = World(rng)
    seconds = 0
    for session in range(1, SESSIONS + 1):
        flow = TcpFlow(cap, session - 1, rng.randrange(40000, 60000))
        for count, op in enumerate(operations(rng)):
            seconds += rng.randrange(1, 6)
            when = BASE_TIME + datetime.timedelta(seconds=seconds)
            kind, request, response = exchange(world, session, SEQ_BASE[session] + count, when, op)
            flow.send(True, kind, request)
            flow.send(False, kind, response)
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

    pending = {}
    without_body = with_body = missing = 0
    orders = {}
    for entry in truth["messages"]:
        payload = generate.application_payload(frames[entry["frame"] - 1])
        if len(payload) != entry["payload_length"]:
            fail(entry["frame"], "payload length differs")
        for field in entry["fields"]:
            if not generate.field_matches(payload, field):
                fail(entry["frame"], f"field {field['name']} differs")
        head, blank, body = payload.partition(CRLF + CRLF)
        if not blank:
            fail(entry["frame"], "no blank line after the headers")
            continue
        named = fields_of(entry)
        declared = f"{SIZE_HEADER}: ".encode()
        sizes = [line[len(declared):] for line in head.split(CRLF) if line.startswith(declared)]
        if sizes:
            with_body += 1
            if int(sizes[0]) != len(body):
                fail(entry["frame"], "body length header differs from the body size")
        else:
            without_body += 1
            if body:
                fail(entry["frame"], "a body without the length header")
        seq = named["Seq_value"]
        key = (entry["stream"], seq)
        if entry["direction"] == generate.DIR_REQUEST:
            pending[key] = named
            orders.setdefault(entry["stream"], []).append(named["path"])
            continue
        if pending.pop(key, None) is None:
            fail(entry["frame"], "response without a pending request")
        if named["status"] == "404":
            missing += 1
    if pending:
        print(f"{PROTOCOL}: {len(pending)} request(s) without a response")
        problems += 1
    if len({tuple(order) for order in orders.values()}) < len(orders):
        print(f"{PROTOCOL}: two sessions have the same request order")
        problems += 1
    if not (without_body and with_body and missing):
        print(f"{PROTOCOL}: the capture lacks messages with or without a body or an error response")
        problems += 1
    print(
        f"{PROTOCOL}: {len(truth['messages'])} messages checked, {with_body} with a body, "
        f"{without_body} without, {missing} error response(s)"
    )
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    cap = generate_headertext(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
