#!/usr/bin/env python3
"""Gera o corpus `httpauth`: um serviço HTTP genérico e fictício em que todo pedido vai para o mesmo caminho e prova a
senha, dentro do corpo, com um resumo SHA-256 de nonce, data e senha. Pedido com a senha errada recebe 401.

A senha, o usuário e o serial são fictícios. Reaproveita as peças de `generate.py` (pcap, TCP, gabarito). Não usa rede
nem dependências externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_httpauth.py            # regenera httpauth/capture.pcap e truth.json
    python3 corpus/scripts/generate_httpauth.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import base64
import hashlib
import json
import random
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth

generate.GENERATOR = "corpus/scripts/generate_httpauth.py"
PROTOCOL = "httpauth"
PORT = 8080
CRLF = b"\r\n"
PATH = "/service"
HOST = "device-1"  # fictício
USER = "operator"  # fictício
PASSWORD = "corpus-passphrase"  # fictícia: só existe neste corpus
WRONG_PASSWORD = "not-the-passphrase"
SERIAL = "GEN0A1B2C3"  # fictício
SESSIONS = 4
EXCHANGES_PER_SESSION = 16
# Posições, em cada sessão, dos pedidos feitos com a senha errada.
WRONG_AT = {5, 12}
EPOCH = 1_893_456_000  # 2030-01-01T00:00:00Z
STATUS_TEXT = {200: "OK", 401: "Unauthorized"}

OPERATIONS = {
    "GetInfo": f"<Model>sim-auth</Model><Serial>{SERIAL}</Serial><Hardware>r1</Hardware>",
    "GetStatus": "<State>idle</State><Uptime>1024</Uptime>",
    "GetChannels": "".join(f"<Channel><Id>{n}</Id><Name>channel-{n}</Name></Channel>" for n in range(1, 4)),
    "GetLimits": "<Minimum>0</Minimum><Maximum>100</Maximum>",
}
REFUSAL = "<Fault><Reason>Authentication failed</Reason></Fault>"


def proof(nonce, issued, password):
    return base64.b64encode(hashlib.sha256(nonce + issued.encode() + password.encode()).digest()).decode()


def head(msg, start_fields, headers):
    for index, (name, text) in enumerate(start_fields):
        msg.ascii(name, text, "constant" if name in ("method", "version") else "string")
        msg.raw(f"start_sep[{index}]", b" " if index + 1 < len(start_fields) else CRLF, "constant")
    for name, text in headers:
        msg.ascii(f"{name}_name", f"{name}: ", "constant")
        msg.ascii(f"{name}_value", text, "string")
        msg.raw(f"{name}_end", CRLF, "constant")
    msg.raw("blank_line", CRLF, "constant")


def element(msg, name, value, cls):
    msg.ascii(f"{name}_open", f"<{name}>", "constant")
    msg.ascii(name, value, cls)
    msg.ascii(f"{name}_close", f"</{name}>", "constant")


def request_message(operation, nonce, issued, password):
    parts = [("User", USER, "constant"), ("Proof", proof(nonce, issued, password), "string"),
             ("Nonce", base64.b64encode(nonce).decode(), "string"), ("Issued", issued, "string")]
    auth = "".join(f"<{name}>{value}</{name}>" for name, value, _ in parts)
    length = len(f"<Request><Auth>{auth}</Auth><{operation}/></Request>")
    msg = Msg()
    head(msg, [("method", "POST"), ("path", PATH), ("version", "HTTP/1.1")],
         [("Host", HOST), ("Content-Type", "application/xml"), ("Content-Length", str(length))])
    msg.ascii("body_open", "<Request><Auth>", "constant")
    for name, value, cls in parts:
        element(msg, name, value, cls)
    msg.ascii("auth_close", "</Auth>", "constant")
    msg.ascii("operation", f"<{operation}/>", "string")
    msg.ascii("body_close", "</Request>", "constant")
    return msg


def response_message(status, body):
    msg = Msg()
    head(msg, [("version", "HTTP/1.1"), ("status", str(status)), ("reason", STATUS_TEXT[status])],
         [("Server", HOST), ("Content-Type", "application/xml"), ("Content-Length", str(len(body)))])
    msg.ascii("body", body, "string")
    return msg


def exchange(rng, operation, issued, password):
    nonce = bytes(rng.randrange(256) for _ in range(16))
    request = request_message(operation, nonce, issued, password)
    if password == PASSWORD:
        return request, response_message(200, f"<{operation}Response>{OPERATIONS[operation]}</{operation}Response>")
    return request, response_message(401, REFUSAL)


def generate_httpauth(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    clock = EPOCH
    for session in range(SESSIONS):
        flow = TcpFlow(cap, session, rng.randrange(40000, 60000))
        names = sorted(OPERATIONS)
        ops = [names[n % len(names)] for n in range(EXCHANGES_PER_SESSION)]
        rng.shuffle(ops)
        for position, operation in enumerate(ops):
            clock += rng.randrange(1, 4)
            issued = f"2030-01-01T{(clock - EPOCH) // 3600:02}:{(clock - EPOCH) // 60 % 60:02}:{clock % 60:02}Z"
            wrong = position in WRONG_AT
            request, response = exchange(rng, operation, issued, WRONG_PASSWORD if wrong else PASSWORD)
            kind = f"{operation} wrong password" if wrong else operation
            flow.send(True, kind, request)
            flow.send(False, kind, response)
        flow.close()
    return cap


def value_of(body, name):
    found = re.search(rf"<{name}>([^<]*)</{name}>".encode(), body)
    return found.group(1) if found else b""


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0

    def fail(frame, text):
        nonlocal problems
        print(f"{PROTOCOL} frame {frame}: {text}")
        problems += 1

    proven = None
    counts = {200: 0, 401: 0}
    for entry in truth["messages"]:
        payload = generate.application_payload(frames[entry["frame"] - 1])
        if len(payload) != entry["payload_length"]:
            fail(entry["frame"], "payload length differs")
        for field in entry["fields"]:
            if not generate.field_matches(payload, field):
                fail(entry["frame"], f"field {field['name']} differs")
        head_block, _, body = payload.partition(CRLF + CRLF)
        declared = re.search(rb"Content-Length: (\d+)", head_block)
        if declared is None or int(declared.group(1)) != len(body):
            fail(entry["frame"], "the body does not match its headers")
        if entry["direction"] != generate.DIR_RESPONSE:
            nonce = base64.b64decode(value_of(body, "Nonce"))
            issued = value_of(body, "Issued").decode()
            proven = value_of(body, "Proof").decode() == proof(nonce, issued, PASSWORD)
            continue
        status = int(head_block.split(b" ")[1])
        counts[status] += 1
        if (status == 200) != proven:
            fail(entry["frame"], "the status does not follow from the proof")
    if not all(counts.values()):
        print(f"{PROTOCOL}: the responses lack one of the statuses")
        problems += 1
    summary = ", ".join(f"{count} with {status}" for status, count in counts.items())
    print(f"{PROTOCOL}: {len(truth['messages'])} messages checked, responses: {summary}")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    cap = generate_httpauth(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
