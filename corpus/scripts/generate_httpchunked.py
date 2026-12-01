#!/usr/bin/env python3
"""Gera o corpus `httpchunked`: um serviço HTTP genérico e fictício, com várias rotas, em que as respostas vêm com
`Content-Length`, com `Transfer-Encoding: chunked` (um ou vários pedaços, com extensão ou cabeçalho final) ou sem corpo.

Reaproveita as peças de `generate.py` (pcap, TCP, gabarito) e mora num script à parte, como o `headertext`. Não usa
rede nem dependências externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_httpchunked.py            # regenera httpchunked/capture.pcap e truth.json
    python3 corpus/scripts/generate_httpchunked.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth

generate.GENERATOR = "corpus/scripts/generate_httpchunked.py"
PROTOCOL = "httpchunked"
PORT = 8080
VERSION = "HTTP/1.1"
CRLF = b"\r\n"
LENGTH_HEADER = "Content-Length"
TRANSFER_HEADER = "Transfer-Encoding"
SESSIONS = 2
EXTRA_PER_SESSION = 14
HOST = "device-1"  # fictício
SERIAL = "GEN0A1B2C3"  # fictício
ITEMS = 5
TRAILER = "Content-Check"
QUANTITY = 10
STATUS_TEXT = {200: "OK", 204: "No Content", 404: "Not Found"}

# Corpo em pedaços de cada rota: (quantos pedaços, extensão no primeiro, cabeçalho final).
CHUNKED_ROUTES = {
    "/status": (1, "", False),
    "/report": (4, "", False),
    "/events": (3, ";part=first", False),
    "/export": (2, "", True),
}
SIZED_ROUTES = ["/items", "/info", "/missing"] + [f"/items/{n}" for n in range(1, ITEMS + 1)]
WRITE_ROUTES = [f"/items/{n}" for n in range(1, 4)]
DELETE_ROUTE = "/cache"


def js(value):
    return json.dumps(value, separators=(",", ":"))


def read(path):
    """Corpo de cada leitura. É função só do caminho: o replay mede o enquadramento, não o estado do serviço."""
    if path == "/items":
        return 200, js({"items": [{"id": n, "name": f"item-{n}"} for n in range(1, ITEMS + 1)]})
    if path.startswith("/items/"):
        n = int(path.rsplit("/", 1)[1])
        return 200, js({"id": n, "name": f"item-{n}", "qty": QUANTITY * n})
    if path == "/info":
        return 200, js({"model": "sim-chunked", "serial": SERIAL, "hw": "r1"})
    if path == "/status":
        return 200, js({"state": "idle", "uptime": 1024})
    # As rotas longas têm várias linhas, com linhas vazias: nenhuma delas fecha uma mensagem.
    if path == "/report":
        rows = [f"item-{n}: qty {QUANTITY * n}" for n in range(1, ITEMS + 1)]
        total = QUANTITY * sum(range(1, ITEMS + 1))
        return 200, "report\r\n\r\n" + "\r\n".join(rows) + f"\r\ntotal: {total}\r\n"
    if path == "/events":
        return 200, "".join(f"event {n} level {'low' if n % 2 else 'high'} at {1000 - n * 7}\n" for n in range(6))
    if path == "/export":
        return 200, "id,name,qty\n" + "".join(f"{n},item-{n},{QUANTITY * n}\n" for n in range(1, ITEMS + 1))
    return 404, js({"error": "no such resource", "path": path})


def write(path):
    n = int(path.rsplit("/", 1)[1])
    value = QUANTITY * n + n
    return js({"qty": value}), 200, js({"id": n, "qty": value, "accepted": True})


def head(msg, start_fields, headers):
    for index, (name, text) in enumerate(start_fields):
        msg.ascii(name, text, "constant" if name in ("method", "version") else "string")
        msg.raw(f"start_sep[{index}]", b" " if index + 1 < len(start_fields) else CRLF, "constant")
    for name, text in headers:
        msg.ascii(f"{name}_name", f"{name}: ", "constant")
        msg.ascii(f"{name}_value", text, "string")
        msg.raw(f"{name}_end", CRLF, "constant")
    msg.raw("blank_line", CRLF, "constant")


def chunks_of(body, count):
    size = -(-len(body) // count)
    return [body[at:at + size] for at in range(0, len(body), size)]


def request_message(method, path, body):
    msg = Msg()
    headers = [("Host", HOST), ("Accept", "*/*")]
    if body:
        headers += [("Content-Type", "application/json"), (LENGTH_HEADER, str(len(body)))]
    head(msg, [("method", method), ("path", path), ("version", VERSION)], headers)
    if body:
        msg.ascii("body", body, "string")
    return msg


def response_message(status, path, body):
    msg = Msg()
    chunked = CHUNKED_ROUTES.get(path)
    headers = [("Server", HOST)]
    if body:
        headers.append(("Content-Type", "text/plain" if chunked else "application/json"))
    if chunked:
        count, extension, trailer = chunked
        headers.append((TRANSFER_HEADER, "chunked"))
        if trailer:
            headers.append(("Trailer", TRAILER))
    elif body:
        headers.append((LENGTH_HEADER, str(len(body))))
    head(msg, [("version", VERSION), ("status", str(status)), ("reason", STATUS_TEXT[status])], headers)
    if not chunked:
        if body:
            msg.ascii("body", body, "string")
        return msg
    for index, piece in enumerate(chunks_of(body, count)):
        msg.ascii(f"chunk_size[{index}]", f"{len(piece):x}" + (extension if index == 0 else ""), "size")
        msg.raw(f"chunk_size_end[{index}]", CRLF, "constant")
        msg.ascii(f"chunk_data[{index}]", piece, "string")
        msg.raw(f"chunk_end[{index}]", CRLF, "constant")
    msg.ascii("last_chunk", "0", "constant")
    msg.raw("last_chunk_end", CRLF, "constant")
    if trailer:
        msg.ascii("trailer_name", f"{TRAILER}: ", "constant")
        msg.ascii("trailer_value", f"{sum(body.encode('ascii')) % 65536:04x}", "string")
        msg.raw("trailer_end", CRLF, "constant")
    msg.raw("final_line", CRLF, "constant")
    return msg


def operations(rng):
    """Operações de uma sessão: todas as rotas uma vez, mais repetições, em ordem sorteada."""
    reads = SIZED_ROUTES + sorted(CHUNKED_ROUTES)
    ops = [("GET", path) for path in reads] + [("POST", path) for path in WRITE_ROUTES]
    ops += [("DELETE", DELETE_ROUTE)] * 3
    ops += [("GET", path) for path in sorted(CHUNKED_ROUTES)] * 2
    ops += [("GET", rng.choice(reads)) for _ in range(EXTRA_PER_SESSION)]
    rng.shuffle(ops)
    return ops


def exchange(op):
    method, path = op
    request_body = ""
    if method == "GET":
        status, response_body = read(path)
    elif method == "POST":
        request_body, status, response_body = write(path)
    else:
        status, response_body = 204, ""
    return request_message(method, path, request_body), response_message(status, path, response_body)


def generate_httpchunked(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    for session in range(SESSIONS):
        flow = TcpFlow(cap, session, rng.randrange(40000, 60000))
        for op in operations(rng):
            request, response = exchange(op)
            kind = f"{op[0]} {op[1]}"
            flow.send(True, kind, request)
            flow.send(False, kind, response)
        flow.close()
    return cap


def split_body(head_block, body):
    """Confere o corpo contra o cabeçalho; devolve a forma dele (`sized`, `chunked`, `empty`) ou `None` se não fecha."""
    headers = dict(line.split(b": ", 1) for line in head_block.split(CRLF)[1:])
    if headers.get(TRANSFER_HEADER.encode()) == b"chunked":
        while True:
            line, separator, body = body.partition(CRLF)
            if not separator:
                return None
            size = int(line.split(b";")[0], 16)
            if size == 0:
                break
            if body[size:size + 2] != CRLF:
                return None
            body = body[size + 2:]
        return "chunked" if body == CRLF or body.endswith(CRLF + CRLF) else None
    declared = headers.get(LENGTH_HEADER.encode())
    if declared is None:
        return None if body else "empty"
    return "sized" if int(declared) == len(body) else None


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0

    def fail(frame, text):
        nonlocal problems
        print(f"{PROTOCOL} frame {frame}: {text}")
        problems += 1

    shapes = {"sized": 0, "chunked": 0, "empty": 0}
    for entry in truth["messages"]:
        payload = generate.application_payload(frames[entry["frame"] - 1])
        if len(payload) != entry["payload_length"]:
            fail(entry["frame"], "payload length differs")
        for field in entry["fields"]:
            if not generate.field_matches(payload, field):
                fail(entry["frame"], f"field {field['name']} differs")
        head_block, blank, body = payload.partition(CRLF + CRLF)
        shape = split_body(head_block, body) if blank else None
        if shape is None:
            fail(entry["frame"], "the body does not match its headers")
            continue
        if entry["direction"] == generate.DIR_RESPONSE:
            shapes[shape] += 1
    if not all(shapes.values()):
        print(f"{PROTOCOL}: the responses lack one of the body shapes")
        problems += 1
    summary = ", ".join(f"{count} {shape}" for shape, count in shapes.items())
    print(f"{PROTOCOL}: {len(truth['messages'])} messages checked, responses: {summary}")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    cap = generate_httpchunked(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
