#!/usr/bin/env python3
"""Gera o corpus `xorlen`: prefixo de tamanho de 4 bytes seguido de JSON cifrado por XOR autokey.

A chave inicial é pública e fictícia; depois dela a chave é o próprio texto claro já processado. Reaproveita as peças de
`generate.py` (pcap, TCP, gabarito) e mora num script à parte, como o `crcframe`. Não usa rede nem dependências
externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_xorlen.py            # regenera xorlen/capture.pcap e xorlen/truth.json
    python3 corpus/scripts/generate_xorlen.py --check    # confere o que está no disco contra o gabarito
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

generate.GENERATOR = "corpus/scripts/generate_xorlen.py"
PROTOCOL = "xorlen"
PORT = 7600
INITIAL_KEY = b"demo-key"  # pública e fictícia
SESSIONS = 2
PAIRS_PER_SESSION = 24
ITEM_NAMES = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"]
MODES = ["idle", "auto", "manual"]


def js(value):
    return json.dumps(value, separators=(",", ":"))


def autokey_encrypt(plain):
    """XOR autokey: o fluxo de chave é a chave inicial seguida do texto claro."""
    stream = INITIAL_KEY + plain
    return bytes(byte ^ stream[index] for index, byte in enumerate(plain))


def autokey_decrypt(cipher):
    plain = bytearray()
    for index, byte in enumerate(cipher):
        key = INITIAL_KEY[index] if index < len(INITIAL_KEY) else plain[index - len(INITIAL_KEY)]
        plain.append(byte ^ key)
    return bytes(plain)


def frame(document):
    """Prefixo de tamanho (4 bytes, big-endian, só o corpo) e corpo cifrado."""
    plain = js(document).encode("ascii")
    cipher = autokey_encrypt(plain)
    msg = Msg()
    msg.uint("length", len(cipher), 4)
    msg.raw("body", cipher, "encrypted")
    return msg


def exchange(rng, state, command, seq):
    """Devolve (pedido, resposta) de um comando, como documentos JSON."""
    # O nonce e o resumo são hexadecimais sorteados, como os identificadores de um dispositivo real.
    request = {"cmd": command, "seq": seq, "nonce": f"{rng.getrandbits(48):012x}"}
    response = {"seq": seq, "ok": True, "digest": f"{rng.getrandbits(64):016x}"}
    if command == "get_status":
        response["mode"] = state["mode"]
        response["uptime"] = 1000 + seq * 7
    elif command == "get_config":
        response["config"] = {"name": "device-1", "mode": state["mode"], "interval": state["interval"]}
    elif command == "set_mode":
        state["mode"] = rng.choice(MODES)
        request["mode"] = state["mode"]
        response["mode"] = state["mode"]
    elif command == "set_interval":
        state["interval"] = rng.randrange(1, 60)
        request["interval"] = state["interval"]
        response["interval"] = state["interval"]
    elif command == "list_items":
        count = rng.randrange(1, len(ITEM_NAMES) + 1)
        response["items"] = [{"id": index, "name": ITEM_NAMES[index], "level": rng.randrange(100)} for index in range(count)]
    elif command == "read_item":
        index = rng.randrange(len(ITEM_NAMES))
        request["id"] = index
        response["item"] = {"id": index, "name": ITEM_NAMES[index], "level": rng.randrange(100)}
    elif command == "get_log":
        response["lines"] = [f"event {seq}-{line} handled by device-1" for line in range(rng.randrange(1, 12))]
    elif command == "ping":
        pass
    else:
        response["done"] = True
    return request, response


COMMANDS = ["get_status", "get_config", "set_mode", "set_interval", "list_items", "read_item", "get_log", "ping", "reset"]


def generate_xorlen(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    for stream in range(SESSIONS):
        flow = TcpFlow(cap, stream, rng.randrange(40000, 60000))
        state = {"mode": "idle", "interval": 10}
        for seq in range(1, PAIRS_PER_SESSION + 1):
            # Os nove comandos aparecem em toda sessão; o resto da sessão sorteia.
            command = COMMANDS[seq - 1] if seq <= len(COMMANDS) else rng.choice(COMMANDS)
            request, response = exchange(rng, state, command, seq)
            flow.send(True, f"request.{command}", frame(request))
            flow.send(False, f"response.{command}", frame(response))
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
        if struct.unpack(">I", payload[:4])[0] != len(payload) - 4:
            print(f"{PROTOCOL} frame {message['frame']}: length prefix differs")
            problems += 1
        try:
            json.loads(autokey_decrypt(payload[4:]))
        except ValueError:
            print(f"{PROTOCOL} frame {message['frame']}: body does not decrypt to JSON")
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
    cap = generate_xorlen(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
