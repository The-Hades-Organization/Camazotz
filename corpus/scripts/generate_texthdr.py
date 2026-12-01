#!/usr/bin/env python3
"""Gera os corpora `soapweb` e `streamctl`: protocolos de bloco de cabeçalhos inventados, com cabeçalhos de cliente que
mudam de tamanho e de ordem. Três capturas por corpus, cada uma com sua semente.

`soapweb` é HTTP com várias ações em XML por caminho; `streamctl` é um controle de mídia com alvo absoluto na linha de
pedido. Não usa rede nem dependências externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_texthdr.py            # regenera as capturas e os gabaritos
    python3 corpus/scripts/generate_texthdr.py --check    # confere se o disco é igual ao que o gerador produz
"""

import argparse
import hashlib
import random
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth

generate.GENERATOR = "corpus/scripts/generate_texthdr.py"
CRLF = b"\r\n"
RUNS = ("", "-b", "-c")
SESSIONS = 3
ROUNDS = 4

SERVICES = {
    "/svc/device": ("GetClock", "GetDeviceInfo", "GetServices"),
    "/svc/media": ("GetProfiles", "GetStreamAddress"),
    "/svc/event": ("Subscribe", "PullMessages"),
    "/svc/motion": ("GetStatus", "Stop"),
}
AGENTS = ("console/1.0", "monitor-service/2.14.3 (build 77)", "probe")
METHODS = ("OPTIONS", "DESCRIBE", "SETUP", "PLAY", "GET_PARAMETER", "TEARDOWN")
STREAMS = ("stream0", "stream1", "stream2")


def hexa(rng, size):
    return "".join(rng.choice("0123456789abcdef") for _ in range(size))


def message(start_line, headers, body=""):
    msg = Msg()
    msg.ascii("start_line", start_line, "string")
    msg.raw("start_end", CRLF, "constant")
    for index, (name, value) in enumerate(headers):
        msg.ascii(f"header[{index}]", f"{name}: {value}", "string")
        msg.raw(f"header_end[{index}]", CRLF, "constant")
    msg.raw("blank_line", CRLF, "constant")
    if body:
        msg.ascii("body", body, "string")
    return msg


def envelope(content, header=""):
    head = f"<e:Header>{header}</e:Header>" if header else ""
    return f'<?xml version="1.0"?><e:Envelope xmlns:e="urn:example:envelope">{head}<e:Body>{content}</e:Body></e:Envelope>'


def web_exchange(rng, path, action):
    token = f"<e:Token>{hexa(rng, rng.choice((16, 32)))}</e:Token>" if rng.random() < 0.5 else ""
    body = envelope(f'<x:{action} xmlns:x="urn:example{path}"/>', token)
    headers = [("Host", "device-1"), ("Content-Type", "application/soap+xml"), ("User-Agent", rng.choice(AGENTS))]
    rng.shuffle(headers)
    headers.append(("Content-Length", str(len(body))))
    # Cada ação devolve um número próprio de itens: respostas de comprimentos bem diferentes.
    items = sum(map(ord, action)) % 7 + 1
    reply = envelope(
        f"<x:{action}Response>" + "".join(f"<x:Item>value-{n}</x:Item>" for n in range(items)) + f"</x:{action}Response>"
    )
    answer = [("Content-Type", "application/soap+xml"), ("Content-Length", str(len(reply)))]
    return f"{path} {action}", message(f"POST {path} HTTP/1.1", headers, body), message("HTTP/1.1 200 OK", answer, reply)


def web_session(rng, session):
    ops = [(path, action) for path, actions in SERVICES.items() for action in actions] * ROUNDS
    rng.shuffle(ops)
    return [web_exchange(rng, path, action) for path, action in ops]


def stream_exchange(rng, port, agent, cseq, method, stream, signed):
    target = f"stc://127.0.0.1:{port}/{stream}" + ("/track0" if method == "SETUP" else "")
    headers = [("CSeq", str(cseq)), ("User-Agent", agent)]
    if signed:
        auth = f'Digest username="admin", realm="sim", nonce="{hexa(rng, 16)}", response="{hexa(rng, 32)}"'
        headers.append(("Authorization", auth))
    if method == "DESCRIBE":
        headers.append(("Accept", "application/sdp"))
    if method in ("PLAY", "GET_PARAMETER", "TEARDOWN"):
        headers.append(("Session", hexa(rng, 8)))
    rng.shuffle(headers)
    request = message(f"{method} {target} STC/1.0", headers)
    answer, body = [("CSeq", str(cseq))], ""
    status = "200 OK"
    if method == "OPTIONS":
        answer.append(("Public", ", ".join(METHODS)))
    elif method == "DESCRIBE" and not signed:
        status = "401 Unauthorized"
        answer.append(("WWW-Authenticate", f'Digest realm="sim", nonce="{hexa(rng, 16)}"'))
    elif method == "DESCRIBE":
        body = f"v=0\r\ns={stream}\r\nm=video 0 RTP/AVP 96\r\n"
        answer += [("Content-Type", "application/sdp"), ("Content-Length", str(len(body)))]
    elif method == "SETUP":
        answer += [("Transport", "RTP/AVP/TCP;interleaved=0-1"), ("Session", hexa(rng, 8))]
    return method, request, message(f"STC/1.0 {status}", answer, body)


def stream_session(rng, session):
    port, agent = 8554, AGENTS[session % len(AGENTS)]
    exchanges, cseq = [], 0
    for _ in range(ROUNDS):
        stream = rng.choice(STREAMS)
        steps = [("OPTIONS", False), ("DESCRIBE", False), ("DESCRIBE", True), ("SETUP", True), ("PLAY", True)]
        steps += [("GET_PARAMETER", True)] * rng.randrange(1, 3) + [("TEARDOWN", True)]
        for method, signed in steps:
            cseq += 1
            exchanges.append(stream_exchange(rng, port, agent, cseq, method, stream, signed))
    return exchanges


CORPORA = {"soapweb": (7440, web_session), "streamctl": (8554, stream_session)}


def build(protocol, run):
    port, session_of = CORPORA[protocol]
    # A semente vem do nome da captura: três capturas diferentes e reprodutíveis.
    seed = hashlib.sha256(f"{generate.SEED}-{protocol}{run}".encode()).hexdigest()
    rng = random.Random(seed)
    cap = Capture(protocol, "tcp", port, rng)
    for session in range(SESSIONS):
        flow = TcpFlow(cap, session, rng.randrange(40000, 60000))
        for kind, request, response in session_of(rng, session):
            flow.send(True, kind, request)
            flow.send(False, kind, response)
        flow.close()
    return cap


def write(out):
    for protocol in CORPORA:
        folder = out / protocol
        folder.mkdir(parents=True, exist_ok=True)
        for run in RUNS:
            cap = build(protocol, run)
            write_pcap(folder / f"capture{run}.pcap", cap.frames)
            write_truth(folder / f"truth{run}.json", cap)
            print(f"{protocol}{run}: {len(cap.messages)} messages")


def check(root):
    problems = 0
    with tempfile.TemporaryDirectory() as fresh:
        write(Path(fresh))
        for path in sorted(Path(fresh).rglob("*.*")):
            disk = root / path.relative_to(fresh)
            if not disk.is_file() or disk.read_bytes() != path.read_bytes():
                print(f"{disk}: differs from the generator")
                problems += 1
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the generator")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    write(args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
