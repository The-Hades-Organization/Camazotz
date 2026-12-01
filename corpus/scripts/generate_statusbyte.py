#!/usr/bin/env python3
"""Gera o corpus `statusbyte`: protocolo binário inventado em que cada mensagem abre com um byte de status (0x80 ou
mais), os dados são de 7 bits e alguns pedidos e respostas são blocos 0xF0 ... 0xF7 sem campo de tamanho.

O número de bytes de dados depende da faixa do status (os 4 bits baixos são um canal). O cliente às vezes manda vários
comandos no mesmo segmento TCP.

Reaproveita as peças de `generate.py` (pcap, TCP, gabarito) e o envio em rajada de `generate_bannerbin.py`. Não usa
rede nem dependências externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_statusbyte.py            # regenera statusbyte/capture.pcap e statusbyte/truth.json
    python3 corpus/scripts/generate_statusbyte.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar os geradores vizinhos

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth
from generate_bannerbin import send_burst

generate.GENERATOR = "corpus/scripts/generate_statusbyte.py"  # depois do import acima, que define o dele
PROTOCOL = "statusbyte"
PORT = 7720
SESSIONS = 3
ROUNDS = 24
CHANNELS = 3
BLOCK_START, BLOCK_END = 0xF0, 0xF7
BLOCK_ID = 0x7D  # identificador fictício que abre o conteúdo de todo bloco
# nome do pedido -> (status do pedido, status da resposta, bytes de dados, tem canal)
COMMANDS = {
    "set": (0x90, 0xA0, 2, True),
    "select": (0xC0, 0xD0, 1, True),
    "ping": (0xF6, 0xFE, 0, False),
}
READ, WRITE = 0x01, 0x02
REPLY = 0x40


def data_byte(rng):
    return rng.randrange(0x00, 0x80)


def short(status, channel, values):
    msg = Msg()
    msg.uint("status", status | channel, 1)
    for index, value in enumerate(values):
        msg.uint(f"data[{index}]", value, 1)
    return msg


def block(opcode, address, payload):
    msg = Msg()
    msg.uint("start", BLOCK_START, 1)
    msg.uint("identifier", BLOCK_ID, 1)
    msg.uint("opcode", opcode, 1)
    msg.uint("address", address, 1)
    if payload:
        msg.raw("payload", bytes(payload))
    msg.uint("end", BLOCK_END, 1)
    return msg


def exchange(rng, name):
    """(tipo, pedido, resposta)."""
    if name == "read":
        address = rng.randrange(8)
        payload = [data_byte(rng) for _ in range(4 + 2 * address)]
        return name, block(READ, address, []), block(REPLY | READ, address, payload)
    if name == "write":
        address = rng.randrange(8)
        payload = [data_byte(rng) for _ in range(rng.randrange(1, 20))]
        return name, block(WRITE, address, payload), block(REPLY | WRITE, address, [0])
    status, reply, count, has_channel = COMMANDS[name]
    channel = rng.randrange(CHANNELS) if has_channel else 0
    values = [data_byte(rng) for _ in range(count)]
    return name, short(status, channel, values), short(reply, channel, values)


def generate_statusbyte(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    for stream in range(SESSIONS):
        flow = TcpFlow(cap, stream, rng.randrange(40000, 60000))
        names = ["set", "select", "ping", "read", "write"] + rng.choices(
            ["set", "select", "ping", "read", "write"], weights=[5, 3, 2, 2, 2], k=ROUNDS - 5
        )
        rng.shuffle(names)
        position = 0
        while position < len(names):
            size = rng.choice([1, 1, 2, 3])
            burst = [exchange(rng, name) for name in names[position:position + size]]
            position += size
            send_burst(flow, True, [(f"request.{name}", request) for name, request, _ in burst])
            for name, _, response in burst:
                flow.send(False, f"response.{name}", response)
        flow.close()
    return cap


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0

    def fail(frame, text):
        nonlocal problems
        print(f"{PROTOCOL} frame {frame}: {text}")
        problems += 1

    blocks = 0
    for message in truth["messages"]:
        payload = generate.application_payload(frames[message["frame"] - 1])
        payload = payload[message.get("payload_offset", 0):][: message["payload_length"]]
        if len(payload) != message["payload_length"]:
            fail(message["frame"], "payload length differs")
            continue
        for field in message["fields"]:
            if not generate.field_matches(payload, field):
                fail(message["frame"], f"field {field['name']} differs")
        inner = payload[1:]
        if payload[0] == BLOCK_START:
            blocks += 1
            if payload[-1] != BLOCK_END:
                fail(message["frame"], "block without its end byte")
            inner = payload[1:-1]
        if payload[0] < 0x80 or any(byte >= 0x80 for byte in inner):
            fail(message["frame"], "status or data byte out of range")
    if not blocks or blocks == len(truth["messages"]):
        print(f"{PROTOCOL}: the capture needs messages both inside and outside blocks")
        problems += 1
    print(f"{PROTOCOL}: {len(truth['messages'])} messages checked, {blocks} blocks")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    cap = generate_statusbyte(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
