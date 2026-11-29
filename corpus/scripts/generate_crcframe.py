#!/usr/bin/env python3
"""Gera o corpus `crcframe`: protocolo binário sintético com CRC-16 no fim e id de sessão atribuído pelo dispositivo.

Reaproveita as peças de `generate.py` (pcap, TCP, gabarito) e mora num script à parte para não mexer no gerador dos
outros protocolos. Não usa rede nem dependências externas.

Uso:
    python3 corpus/scripts/generate_crcframe.py            # regenera crcframe/capture.pcap e crcframe/truth.json
    python3 corpus/scripts/generate_crcframe.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth

generate.GENERATOR = "corpus/scripts/generate_crcframe.py"
PROTOCOL = "crcframe"
PORT = 7500
START = 0xA5
OP_HELLO, OP_READ, OP_WRITE, OP_PING = 0x01, 0x02, 0x03, 0x04
RESPONSE_BIT = 0x80
NAMES = {OP_HELLO: "hello", OP_READ: "read", OP_WRITE: "write", OP_PING: "ping"}
# CRC-16 com polinômio 0x8005 refletido, valor inicial 0xFFFF e sem xor final; vai no fio com o byte baixo primeiro.
CRC_POLY_REFLECTED = 0xA001
CRC_INIT = 0xFFFF
SESSIONS = 10
PAIRS_PER_SESSION = 12


def crc16(blob):
    crc = CRC_INIT
    for byte in blob:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ CRC_POLY_REFLECTED if crc & 1 else crc >> 1
    return crc


def frame(session, opcode, seq, payload):
    """`payload` é um Msg só com o corpo; devolve o Msg completo, com cabeçalho e CRC sobre tudo que o precede."""
    msg = Msg()
    msg.uint("start", START, 1)
    # O tamanho conta o que vem depois dele: sessão (4), opcode, seq, corpo e CRC (2).
    msg.uint("length", 4 + 1 + 1 + len(payload.data) + 2, 1)
    msg.raw("session_id", session.to_bytes(4, "big"), "session_id")
    msg.uint("opcode", opcode, 1)
    msg.uint("seq", seq, 1)
    base = len(msg.data)
    msg.data += payload.data
    for field in payload.fields:
        msg.fields.append({**field, "offset": field["offset"] + base})
    crc = crc16(bytes(msg.data))
    msg.raw("crc", crc.to_bytes(2, "little"), "checksum")
    return msg


def body(rng, opcode):
    """Devolve (corpo do pedido, corpo da resposta) de uma operação."""
    request, response = Msg(), Msg()
    address = rng.randrange(0, 256)
    if opcode == OP_READ:
        count = rng.randrange(1, 5)
        request.uint("address", address, 2)
        request.uint("count", count, 1)
        response.raw("data", bytes(rng.randrange(256) for _ in range(count * 2)))
    elif opcode == OP_WRITE:
        value = rng.randrange(65536)
        for side in (request, response):
            side.uint("address", address, 2)
            side.uint("value", value, 2)
    else:
        response.uint("status", 0, 1)
    return request, response


def generate_crcframe(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    used = {0}
    for stream in range(SESSIONS):
        flow = TcpFlow(cap, stream, rng.randrange(40000, 60000))
        # O dispositivo atribui o id na resposta ao primeiro pedido; antes disso o cliente manda zero.
        session = rng.randrange(1, 2**32)
        while session in used:
            session = rng.randrange(1, 2**32)
        used.add(session)
        hello = Msg()
        hello.uint("version", 2, 1)
        ack = Msg()
        ack.uint("status", 0, 1)
        flow.send(True, "request.hello", frame(0, OP_HELLO, 0, hello))
        flow.send(False, "response.hello", frame(session, OP_HELLO | RESPONSE_BIT, 0, ack))
        for seq in range(1, PAIRS_PER_SESSION + 1):
            opcode = rng.choice([OP_READ, OP_READ, OP_WRITE, OP_PING])
            request, response = body(rng, opcode)
            flow.send(True, f"request.{NAMES[opcode]}", frame(session, opcode, seq, request))
            flow.send(False, f"response.{NAMES[opcode]}", frame(session, opcode | RESPONSE_BIT, seq, response))
        flow.close()
    return cap


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0
    for message in truth["messages"]:
        payload = generate.application_payload(frames[message["frame"] - 1])
        if len(payload) != message["payload_length"]:
            print(f"{PROTOCOL} frame {message['frame']}: payload length differs")
            problems += 1
        for field in message["fields"]:
            if not generate.field_matches(payload, field):
                print(f"{PROTOCOL} frame {message['frame']}: field {field['name']} differs")
                problems += 1
        if payload[0] != START or payload[1] != len(payload) - 2:
            print(f"{PROTOCOL} frame {message['frame']}: start byte or length differs")
            problems += 1
        if struct.unpack("<H", payload[-2:])[0] != crc16(payload[:-2]):
            print(f"{PROTOCOL} frame {message['frame']}: crc differs")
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
    cap = generate_crcframe(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
