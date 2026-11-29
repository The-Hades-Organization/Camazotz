#!/usr/bin/env python3
"""Gera o corpus `bannerbin`: protocolo binário sintético em que o dispositivo fala primeiro.

O dispositivo escuta, manda uma saudação assim que o cliente conecta, atende comandos curtos (1 a 3 bytes de dados entre
um byte de início e um de fim, sem prefixo de tamanho, com dados de 7 bits) e emite um reporte espontâneo com período fixo. O cliente às vezes manda vários
comandos juntos no mesmo segmento TCP.

Reaproveita as peças de `generate.py` (pcap, TCP, gabarito). Não usa rede nem dependências externas.

Uso:
    python3 corpus/scripts/generate_bannerbin.py            # regenera bannerbin/capture.pcap e bannerbin/truth.json
    python3 corpus/scripts/generate_bannerbin.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth

generate.GENERATOR = "corpus/scripts/generate_bannerbin.py"
PROTOCOL = "bannerbin"
PORT = 7700
START, END = 0xF0, 0xF7
GREETING, STATUS, LEVEL, READ, REPORT = ord("G"), ord("S"), ord("L"), ord("R"), ord("T")
RESPONSE_OF = {STATUS: ord("s"), LEVEL: ord("l"), READ: ord("r")}
NAMES = {GREETING: "greeting", STATUS: "status", LEVEL: "level", READ: "read", REPORT: "report"}
BANNER = b"BNR1"
SESSIONS = 8
CYCLES = 10
REPORT_PERIOD_US = 1_000_000  # o reporte espontâneo sai a cada segundo, exato
COMMAND_OFFSET_US = 250_000
REPLY_GAP_US = 20_000
SESSION_GAP_US = 5_000_000
GREETING_DELAY_US = 3_000


class TimedCapture(Capture):
    """Capture com relógio controlável: o período do reporte precisa ser exato, não sorteado."""

    at_us = None

    def _tick(self):
        if self.at_us is None:
            return super()._tick()
        self.clock_us = self.at_us
        return self.clock_us


def frame(opcode, args):
    """`args` é uma lista de (nome, valor, largura); devolve o Msg com os marcadores de início e fim."""
    msg = Msg()
    msg.uint("start", START, 1)
    msg.uint("opcode", opcode, 1)
    for name, value, width in args:
        msg.uint(name, value, width)
    msg.uint("end", END, 1)
    return msg


def operand(rng, low=0x10, high=0x70):
    """Byte de dado de 7 bits: nunca tem o bit alto, então não se confunde com os marcadores de início e fim."""
    return rng.randrange(low, high)


def command(rng):
    """(opcode, pedido, resposta) de um comando sorteado."""
    opcode = rng.choice([STATUS, LEVEL, READ, READ])
    if opcode == STATUS:
        return opcode, frame(opcode, []), frame(RESPONSE_OF[opcode], [("state", operand(rng), 1)])
    if opcode == LEVEL:
        level = operand(rng, 0x20, 0x7E)
        return opcode, frame(opcode, [("level", level, 1)]), frame(RESPONSE_OF[opcode], [("level", level, 1)])
    register = [("register_high", operand(rng), 1), ("register_low", operand(rng), 1)]
    return opcode, frame(opcode, register), frame(RESPONSE_OF[opcode], [("value_high", operand(rng), 1), ("value_low", operand(rng), 1)])


def send_burst(flow, client_side, items):
    """Manda várias mensagens num só segmento TCP; cada uma é gravada no gabarito com o deslocamento dentro dele."""
    blob = Msg()
    for _, msg in items:
        blob.data += msg.data
    frame_number = flow._segment(client_side, generate.TCP_PSH | generate.TCP_ACK, bytes(blob.data))
    if client_side:
        flow.client_seq += len(blob.data)
    else:
        flow.server_seq += len(blob.data)
    offset = 0
    for message_type, msg in items:
        flow.cap.record(frame_number, flow.stream, generate.DIR_REQUEST if client_side else generate.DIR_RESPONSE,
                        message_type, msg)
        flow.cap.messages[-1]["payload_offset"] = offset
        offset += len(msg.data)


def generate_bannerbin(rng):
    cap = TimedCapture(PROTOCOL, "tcp", PORT, rng)
    session_start = generate.BASE_TIME_US
    for stream in range(SESSIONS):
        cap.at_us = None
        cap.clock_us = session_start
        flow = TcpFlow(cap, stream, rng.randrange(40000, 60000))
        connected = cap.clock_us
        # A saudação sai do dispositivo antes de qualquer byte do cliente.
        cap.at_us = connected + GREETING_DELAY_US
        banner = Msg()
        banner.uint("start", START, 1)
        banner.uint("opcode", GREETING, 1)
        banner.raw("banner", BANNER)
        banner.uint("end", END, 1)
        flow.send(False, "greeting", banner)
        origin = connected + GREETING_DELAY_US
        for cycle in range(1, CYCLES + 1):
            cap.at_us = origin + cycle * REPORT_PERIOD_US
            report = frame(REPORT, [("temperature_high", operand(rng, 0x20, 0x24), 1), ("temperature_low", operand(rng), 1)])
            flow.send(False, "report", report)
            burst = [command(rng) for _ in range(rng.choice([1, 1, 2, 3]))]
            cap.at_us = origin + cycle * REPORT_PERIOD_US + COMMAND_OFFSET_US
            send_burst(flow, True, [(f"request.{NAMES[op]}", request) for op, request, _ in burst])
            for index, (op, _, response) in enumerate(burst):
                cap.at_us = origin + cycle * REPORT_PERIOD_US + COMMAND_OFFSET_US + (index + 1) * REPLY_GAP_US
                flow.send(False, f"response.{NAMES[op]}", response)
        cap.at_us = origin + (CYCLES + 1) * REPORT_PERIOD_US
        flow.close()
        session_start = cap.clock_us + SESSION_GAP_US
    return cap


def check(root):
    folder = root / PROTOCOL
    frames = generate.read_pcap(folder / "capture.pcap")
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    problems = 0
    for message in truth["messages"]:
        payload = generate.application_payload(frames[message["frame"] - 1])
        payload = payload[message.get("payload_offset", 0):][: message["payload_length"]]
        if len(payload) != message["payload_length"]:
            print(f"{PROTOCOL} frame {message['frame']}: payload length differs")
            problems += 1
        for field in message["fields"]:
            if not generate.field_matches(payload, field):
                print(f"{PROTOCOL} frame {message['frame']}: field {field['name']} differs")
                problems += 1
        if payload[0] != START or payload[-1] != END or END in payload[1:-1] or START in payload[1:-1]:
            print(f"{PROTOCOL} frame {message['frame']}: start or end marker differs")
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
    cap = generate_bannerbin(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
