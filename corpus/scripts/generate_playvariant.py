#!/usr/bin/env python3
"""Gera o corpus `playvariant`: controle de mídia em texto, no estilo RTSP, em que o dispositivo responde ao mesmo
pedido `PLAY`, com o mesmo status, ora com o cabeçalho `Stream-Info` (sequência e carimbo de tempo), ora sem ele. A
primeira resposta de `PLAY` de cada gravação vem sem o cabeçalho. Serviço, caminhos e nomes são inventados.

Reaproveita as peças de `generate.py` (pcap, TCP, gabarito). Não usa rede nem dependências externas, e a saída é
determinística.

Uso:
    python3 corpus/scripts/generate_playvariant.py            # regenera playvariant/capture*.pcap e truth*.json
    python3 corpus/scripts/generate_playvariant.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar os geradores vizinhos

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth

generate.GENERATOR = "corpus/scripts/generate_playvariant.py"
PROTOCOL = "playvariant"
PORT = 7440
VERSION = "RTSP/1.0"
CRLF = b"\r\n"
SESSIONS = 4
FIRST_SEQ = 101
URL = "rtsp://192.0.2.53/media/1"
CLIENT_NAME = "viewer-1"  # fictício
VARIANT_HEADER = "Stream-Info"
RECORDINGS = (("capture.pcap", "truth.json", "a"), ("capture-b.pcap", "truth-b.json", "b"),
              ("capture-c.pcap", "truth-c.json", "c"))


def text_message(start_line, headers):
    msg = Msg()
    for index, (name, text) in enumerate(start_line):
        msg.ascii(name, text, "constant" if name in ("method", "version") else "string")
        msg.raw(f"start_sep[{index}]", b" " if index + 1 < len(start_line) else CRLF, "constant")
    for name, text in headers:
        msg.ascii(f"{name}_name", f"{name}: ", "constant")
        msg.ascii(f"{name}_value", text, "string")
        msg.raw(f"{name}_end", CRLF, "constant")
    msg.raw("blank_line", CRLF, "constant")
    return msg


def request(method, seq, headers):
    return text_message(
        [("method", method), ("url", URL), ("version", VERSION)],
        [("CSeq", str(seq)), ("User-Agent", CLIENT_NAME)] + headers,
    )


def response(seq, headers):
    return text_message([("version", VERSION), ("status", "200"), ("reason", "OK")], [("CSeq", str(seq))] + headers)


def generate_recording(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    plays = 0
    for stream in range(SESSIONS):
        flow = TcpFlow(cap, stream, rng.randrange(40000, 60000))
        session = f"{rng.getrandbits(32):08X}"
        seq = FIRST_SEQ

        def ask(method, headers=(), reply=()):
            nonlocal seq
            flow.send(True, method, request(method, seq, list(headers)))
            flow.send(False, method, response(seq, list(reply)))
            seq += 1

        def play():
            nonlocal plays
            reply = [("Session", session)]
            # A primeira nunca traz o cabeçalho e a segunda sempre traz; as outras variam com a seed.
            if plays == 1 or (plays > 1 and rng.random() < 0.5):
                info = f"url={URL}/track1;seq={rng.randrange(1000, 65000)};rtptime={rng.randrange(10**8, 10**9)}"
                reply.append((VARIANT_HEADER, info))
            plays += 1
            ask("PLAY", [("Session", session), ("Range", "npt=0.000-")], reply)

        ask("OPTIONS", reply=[("Public", "OPTIONS, SETUP, PLAY, PAUSE, TEARDOWN")])
        ask("SETUP", [("Transport", "RTP/AVP/TCP;interleaved=0-1")],
            [("Transport", "RTP/AVP/TCP;interleaved=0-1"), ("Session", session)])
        play()
        for _ in range(rng.randrange(1, 4)):
            ask("PAUSE", [("Session", session)], [("Session", session)])
            play()
        ask("TEARDOWN", [("Session", session)], [("Session", session)])
        flow.close()
    return cap


def write(root):
    folder = root / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    for capture, truth, label in RECORDINGS:
        cap = generate_recording(random.Random(f"{generate.SEED}-{PROTOCOL}-{label}"))
        write_pcap(folder / capture, cap.frames)
        write_truth(folder / truth, cap)
        text = (folder / truth).read_text(encoding="utf-8")
        text = text.replace('"capture":"capture.pcap"', f'"capture":"{capture}"', 1)
        (folder / truth).write_text(text, encoding="utf-8")
        print(f"{PROTOCOL}/{capture}: {len(cap.messages)} messages, {len(cap.frames)} frames")


def check(root):
    folder = root / PROTOCOL
    problems = 0
    for capture, truth_name, _ in RECORDINGS:
        frames = generate.read_pcap(folder / capture)
        truth = json.loads((folder / truth_name).read_text(encoding="utf-8"))
        plays = []
        for entry in truth["messages"]:
            payload = generate.application_payload(frames[entry["frame"] - 1])
            payload = payload[entry.get("payload_offset", 0):][: entry["payload_length"]]
            bad = len(payload) != entry["payload_length"] or not payload.endswith(CRLF + CRLF)
            bad = bad or not all(generate.field_matches(payload, field) for field in entry["fields"])
            if bad:
                print(f"{PROTOCOL}/{capture} frame {entry['frame']}: differs from the truth")
                problems += 1
            if entry["type"] == "PLAY" and entry["direction"] == generate.DIR_RESPONSE:
                plays.append(f"{VARIANT_HEADER}: ".encode() in payload)
        if not plays or plays[0] or all(plays) or not any(plays):
            print(f"{PROTOCOL}/{capture}: needs PLAY responses with and without the header, the first one without")
            problems += 1
        print(f"{PROTOCOL}/{capture}: {len(truth['messages'])} messages, PLAY with header {sum(plays)}/{len(plays)}")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    write(args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
