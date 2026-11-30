#!/usr/bin/env python3
"""Gera o corpus `tlsrpc`: um protocolo de texto (GET/SET/LIST) dentro de TLS, com um key log.

Quatro sessões TCP: duas em TLS 1.3 (uma delas com KeyUpdate do cliente e sem segredos de handshake no log), uma em
TLS 1.2 e uma em TLS 1.3 cujo client random não está no log. Só a biblioteca padrão: ChaCha20-Poly1305 (RFC 8439),
HKDF-Expand-Label (RFC 8446 seção 7.1) e o PRF do TLS 1.2 (RFC 5246 seção 5) são escritos aqui sobre `hmac` e
`hashlib`. Nenhum certificado é verificado e todos os segredos são fictícios e públicos.

Uso:
    python3 corpus/scripts/generate_tlsrpc.py            # regenera tlsrpc/{capture.pcap,keylog.txt,truth.json}
    python3 corpus/scripts/generate_tlsrpc.py --check    # regenera em memória e compara com o que está no disco
"""

import argparse
import hashlib
import hmac
import json
import random
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, TcpFlow

PROTOCOL = "tlsrpc"
PORT = 7700
FILES = ("capture.pcap", "keylog.txt", "truth.json")
PAIRS = 20  # pedidos por sessão decifrável (40 mensagens); a sessão sem chave tem menos
PAIRS_NO_KEY = 8
SPLIT_RATE = 0.12  # fração dos registros que cruzam dois segmentos TCP

SUITE_CHACHA13 = 0x1303
SUITE_CHACHA12 = 0xCCA8
HASH_LEN = 32

CT_CCS, CT_ALERT, CT_HANDSHAKE, CT_APPDATA = 20, 21, 22, 23
HS_CLIENT_HELLO, HS_SERVER_HELLO, HS_ENCRYPTED_EXTENSIONS, HS_CERTIFICATE = 1, 2, 8, 11
HS_SERVER_KEY_EXCHANGE, HS_SERVER_HELLO_DONE, HS_CLIENT_KEY_EXCHANGE, HS_FINISHED, HS_KEY_UPDATE = 12, 14, 16, 20, 24

TO_DEVICE, FROM_DEVICE = "client_to_device", "device_to_client"

KEYS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo", "lima"]
VALUES = ["on", "off", "42", "17.5", "north wing", "standby", "0x1f", "blue", "ready", "calibrated", "7", "zone 3"]


# ---------------------------------------------------------------- ChaCha20-Poly1305 (RFC 8439)


def _rotl(value, count):
    return ((value << count) & 0xFFFFFFFF) | (value >> (32 - count))


def _quarter(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl(state[b] ^ state[c], 7)


def chacha20_block(key, counter, nonce):
    initial = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key))
    initial += [counter] + list(struct.unpack("<3I", nonce))
    state = initial[:]
    for _ in range(10):
        _quarter(state, 0, 4, 8, 12)
        _quarter(state, 1, 5, 9, 13)
        _quarter(state, 2, 6, 10, 14)
        _quarter(state, 3, 7, 11, 15)
        _quarter(state, 0, 5, 10, 15)
        _quarter(state, 1, 6, 11, 12)
        _quarter(state, 2, 7, 8, 13)
        _quarter(state, 3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & 0xFFFFFFFF for a, b in zip(state, initial)])


def chacha20_xor(key, counter, nonce, data):
    out = bytearray()
    for offset in range(0, len(data), 64):
        block = chacha20_block(key, counter + offset // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[offset:offset + 64], block))
    return bytes(out)


def poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    prime = (1 << 130) - 5
    acc = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset:offset + 16]
        acc = (acc + int.from_bytes(chunk + b"\x01", "little")) * r % prime
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(data):
    return b"\x00" * (-len(data) % 16)


def aead_seal(key, nonce, aad, plain):
    """Devolve texto cifrado e etiqueta de 16 bytes."""
    poly_key = chacha20_block(key, 0, nonce)[:32]
    cipher = chacha20_xor(key, 1, nonce, plain)
    mac_data = aad + _pad16(aad) + cipher + _pad16(cipher) + struct.pack("<QQ", len(aad), len(cipher))
    return cipher + poly1305(poly_key, mac_data)


def self_test():
    """Vetor da RFC 8439 seção 2.8.2: sem ele um erro na cifra geraria um corpus que ninguém decifra."""
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    text = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
            b"sunscreen would be it.")
    sealed = aead_seal(key, nonce, aad, text)
    assert sealed[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2", "ChaCha20 does not match RFC 8439"
    assert sealed[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691", "Poly1305 does not match RFC 8439"


# ---------------------------------------------------------------- HKDF-Expand-Label e PRF


def hkdf_expand(prk, info, length):
    out, block = b"", b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def expand_label(secret, label, context, length):
    """HKDF-Expand-Label (RFC 8446 seção 7.1) com SHA-256."""
    full = b"tls13 " + label.encode("ascii")
    info = struct.pack(">HB", length, len(full)) + full + bytes([len(context)]) + context
    return hkdf_expand(secret, info, length)


def prf(secret, label, seed, length):
    """PRF do TLS 1.2 (RFC 5246 seção 5): P_SHA256(secret, label + seed)."""
    seed = label.encode("ascii") + seed
    out, a = b"", seed
    while len(out) < length:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        out += hmac.new(secret, a + seed, hashlib.sha256).digest()
    return out[:length]


# ---------------------------------------------------------------- registros TLS


def record(content_type, version, payload):
    return bytes([content_type]) + struct.pack(">HH", version, len(payload)) + payload


def handshake_message(kind, body):
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def extension(kind, data):
    return struct.pack(">HH", kind, len(data)) + data


def vec8(data):
    return bytes([len(data)]) + data


def vec16(data):
    return struct.pack(">H", len(data)) + data


class Tls13Side:
    """Um sentido de TLS 1.3: segredo, chave, IV e número de sequência de registro."""

    def __init__(self, secret):
        self.seq = 0
        self.set_secret(secret)

    def set_secret(self, secret):
        self.secret = secret
        self.key = expand_label(secret, "key", b"", 32)
        self.iv = expand_label(secret, "iv", b"", 12)
        self.seq = 0

    def update(self):
        """KeyUpdate (RFC 8446 seção 4.6.3): o próximo segredo de tráfego, sequência de volta a zero."""
        self.set_secret(expand_label(self.secret, "traffic upd", b"", HASH_LEN))

    def seal(self, content, inner_type):
        inner = content + bytes([inner_type])
        header = bytes([CT_APPDATA]) + struct.pack(">HH", 0x0303, len(inner) + 16)
        nonce = bytes(a ^ b for a, b in zip(self.iv, b"\x00" * 4 + self.seq.to_bytes(8, "big")))
        self.seq += 1
        return header + aead_seal(self.key, nonce, header, inner)


class Tls12Side:
    """Um sentido de TLS 1.2 com ChaCha20-Poly1305: chave, IV de 12 bytes e sequência."""

    def __init__(self, key, iv):
        self.key, self.iv, self.seq = key, iv, 0

    def seal(self, content, content_type):
        nonce = bytes(a ^ b for a, b in zip(self.iv, b"\x00" * 4 + self.seq.to_bytes(8, "big")))
        aad = self.seq.to_bytes(8, "big") + bytes([content_type]) + struct.pack(">HH", 0x0303, len(content))
        self.seq += 1
        return record(content_type, 0x0303, aead_seal(self.key, nonce, aad, content))


def client_hello(random_bytes, session_id, suites, tls13):
    exts = extension(0x000A, vec16(struct.pack(">H", 0x001D)))  # supported_groups: x25519
    exts += extension(0x000D, vec16(struct.pack(">2H", 0x0804, 0x0403)))  # signature_algorithms
    if tls13:
        exts += extension(0x002B, vec8(struct.pack(">2H", 0x0304, 0x0303)))  # supported_versions
        exts += extension(0x0033, vec16(struct.pack(">HH", 0x001D, 32) + b"\x11" * 32))  # key_share fictício
    else:
        exts += extension(0x000B, vec8(b"\x00"))  # ec_point_formats
    body = struct.pack(">H", 0x0303) + random_bytes + vec8(session_id)
    body += vec16(b"".join(struct.pack(">H", suite) for suite in suites)) + vec8(b"\x00") + vec16(exts)
    return handshake_message(HS_CLIENT_HELLO, body)


def server_hello(random_bytes, session_id, suite, tls13, key_share):
    if tls13:
        exts = extension(0x002B, struct.pack(">H", 0x0304)) + extension(0x0033, struct.pack(">HH", 0x001D, 32) + key_share)
    else:
        exts = extension(0xFF01, b"\x00")  # renegotiation_info vazio
    body = struct.pack(">H", 0x0303) + random_bytes + vec8(session_id) + struct.pack(">H", suite) + b"\x00" + vec16(exts)
    return handshake_message(HS_SERVER_HELLO, body)


# ---------------------------------------------------------------- protocolo interno


class Store:
    """O dispositivo fictício: um dicionário chave/valor com respostas de erro previsíveis."""

    def __init__(self, rng):
        self.rng = rng
        self.data = {key: self.rng.choice(VALUES) for key in rng.sample(KEYS, 4)}

    def exchange(self):
        """Devolve (pedido, resposta) sem o fim de linha."""
        rng = self.rng
        roll = rng.random()
        if roll < 0.40:
            key = rng.choice(KEYS)
            if key in self.data:
                return f"GET {key}", f"OK {self.data[key]}"
            return f"GET {key}", "ERR not_found"
        if roll < 0.85:
            key = rng.choice(KEYS)
            value = rng.choice(VALUES)
            if key == "hotel":
                return f"SET {key} {value}", "ERR read_only"
            self.data[key] = value
            return f"SET {key} {value}", "OK"
        listing = " ".join(sorted(self.data))
        return "LIST", f"OK {listing}" if listing else "OK"


# ---------------------------------------------------------------- fluxo TCP


class Session:
    """Uma conexão TCP: os registros viram segmentos, alguns partidos em dois."""

    def __init__(self, cap, rng, stream):
        self.rng = rng
        self.flow = TcpFlow(cap, stream, rng.randrange(40000, 60000))

    def push(self, client_side, data, split=False):
        cuts = [0, len(data)]
        if split and len(data) > 1:
            cuts.insert(1, self.rng.randrange(1, len(data)))
        for start, end in zip(cuts, cuts[1:]):
            self._segment(client_side, data[start:end])

    def _segment(self, client_side, payload):
        flow = self.flow
        flow._segment(client_side, generate.TCP_PSH | generate.TCP_ACK, payload)
        if client_side:
            flow.client_seq += len(payload)
        else:
            flow.server_seq += len(payload)

    def maybe_split(self):
        return self.rng.random() < SPLIT_RATE


def rand_bytes(rng, count):
    return rng.getrandbits(8 * count).to_bytes(count, "big")


def run_exchanges(sess, store, pairs, client, server, seal_arg, truth, before_request=None):
    """Pares pedido/resposta: um registro por mensagem, cada sentido selando com o seu estado."""
    for index in range(pairs):
        if before_request:
            before_request(index)
        request, response = store.exchange()
        for client_side, text, side in ((True, request, client), (False, response, server)):
            sess.push(client_side, side.seal((text + "\n").encode("ascii"), seal_arg), sess.maybe_split())
            if truth is not None:
                truth.append({"direction": TO_DEVICE if client_side else FROM_DEVICE, "text": text})


# ---------------------------------------------------------------- sessões


def tls13_session(cap, rng, stream, *, hs_in_log, in_log, key_update, ccs, pairs, close, keylog):
    sess = Session(cap, rng, stream)
    store = Store(rng)
    client_random, session_id = rand_bytes(rng, 32), rand_bytes(rng, 32)
    # Os segredos são sorteados: o log dá os segredos diretamente, não importa de onde vieram.
    secrets = {name: rand_bytes(rng, HASH_LEN) for name in ("chs", "shs", "cts", "sts")}
    if in_log:
        entries = [("CLIENT_TRAFFIC_SECRET_0", "cts"), ("SERVER_TRAFFIC_SECRET_0", "sts")]
        if hs_in_log:
            entries = [("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "chs"), ("SERVER_HANDSHAKE_TRAFFIC_SECRET", "shs")] + entries
        for label, name in entries:
            keylog.append(f"{label} {client_random.hex()} {secrets[name].hex()}")
        if hs_in_log:
            # Um rótulo que o decifrador lê e ignora.
            keylog.append(f"EXPORTER_SECRET {client_random.hex()} {rand_bytes(rng, HASH_LEN).hex()}")
    client_hs, server_hs = Tls13Side(secrets["chs"]), Tls13Side(secrets["shs"])
    client, server = Tls13Side(secrets["cts"]), Tls13Side(secrets["sts"])

    hello = client_hello(client_random, session_id, [SUITE_CHACHA13, 0x1301], True)
    sess.push(True, record(CT_HANDSHAKE, 0x0301, hello))
    sess.push(False, record(CT_HANDSHAKE, 0x0303, server_hello(rand_bytes(rng, 32), session_id, SUITE_CHACHA13, True, rand_bytes(rng, 32)))
              + (record(CT_CCS, 0x0303, b"\x01") if ccs else b""))
    encrypted_extensions = handshake_message(HS_ENCRYPTED_EXTENSIONS, vec16(b""))
    # Certificate fictício: contexto vazio, uma entrada de 32 bytes aleatórios e nenhuma extensão.
    entry = (32).to_bytes(3, "big") + rand_bytes(rng, 32) + b"\x00\x00"
    certificate = handshake_message(HS_CERTIFICATE, b"\x00" + len(entry).to_bytes(3, "big") + entry)
    finished = handshake_message(HS_FINISHED, rand_bytes(rng, HASH_LEN))
    # EncryptedExtensions e Certificate num segmento, Finished noutro: mensagens de handshake em registros próprios.
    sess.push(False, server_hs.seal(encrypted_extensions, CT_HANDSHAKE) + server_hs.seal(certificate, CT_HANDSHAKE))
    sess.push(False, server_hs.seal(finished, CT_HANDSHAKE))
    sess.push(True, (record(CT_CCS, 0x0303, b"\x01") if ccs else b"")
              + client_hs.seal(handshake_message(HS_FINISHED, rand_bytes(rng, HASH_LEN)), CT_HANDSHAKE))

    truth = []

    def update_if_due(index):
        if key_update and index == pairs // 2:
            sess.push(True, client.seal(handshake_message(HS_KEY_UPDATE, b"\x00"), CT_HANDSHAKE))
            client.update()

    run_exchanges(sess, store, pairs, client, server, CT_APPDATA, truth, update_if_due)
    if close:
        sess.push(True, client.seal(b"\x01\x00", CT_ALERT))
        sess.push(False, server.seal(b"\x01\x00", CT_ALERT))
    sess.flow.close()
    return {"version": "1.3", "suite": f"0x{SUITE_CHACHA13:04x}", "key": in_log, "client_random_prefix": client_random[:4].hex(),
            "key_update": key_update, "messages": truth if in_log else [], "discarded_messages": 0 if in_log else len(truth)}


def tls12_session(cap, rng, stream, keylog):
    sess = Session(cap, rng, stream)
    store = Store(rng)
    client_random, server_random = rand_bytes(rng, 32), rand_bytes(rng, 32)
    master = rand_bytes(rng, 48)
    keylog.append(f"CLIENT_RANDOM {client_random.hex()} {master.hex()}")
    block = prf(master, "key expansion", server_random + client_random, 88)
    client = Tls12Side(block[0:32], block[64:76])
    server = Tls12Side(block[32:64], block[76:88])

    hello = client_hello(client_random, b"", [SUITE_CHACHA12, 0xC02F], False)
    sess.push(True, record(CT_HANDSHAKE, 0x0301, hello))
    sess.push(False, record(CT_HANDSHAKE, 0x0303, server_hello(server_random, rand_bytes(rng, 32), SUITE_CHACHA12, False, b"")))
    certificate = handshake_message(HS_CERTIFICATE, b"\x00\x01\x08\x00\x01\x05" + rand_bytes(rng, 261))  # lista de 1 certificado fictício
    key_exchange = handshake_message(
        HS_SERVER_KEY_EXCHANGE, b"\x03\x00\x1d\x20" + rand_bytes(rng, 32) + struct.pack(">H", 0x0804) + vec16(rand_bytes(rng, 128)))
    done = handshake_message(HS_SERVER_HELLO_DONE, b"")
    sess.push(False, record(CT_HANDSHAKE, 0x0303, certificate))
    sess.push(False, record(CT_HANDSHAKE, 0x0303, key_exchange + done))
    client_kx = handshake_message(HS_CLIENT_KEY_EXCHANGE, vec8(rand_bytes(rng, 32)))
    sess.push(True, record(CT_HANDSHAKE, 0x0303, client_kx) + record(CT_CCS, 0x0303, b"\x01")
              + client.seal(handshake_message(HS_FINISHED, rand_bytes(rng, 12)), CT_HANDSHAKE))
    sess.push(False, record(CT_CCS, 0x0303, b"\x01") + server.seal(handshake_message(HS_FINISHED, rand_bytes(rng, 12)), CT_HANDSHAKE))

    truth = []
    run_exchanges(sess, store, PAIRS, client, server, CT_APPDATA, truth)
    sess.push(True, client.seal(b"\x01\x00", CT_ALERT))
    sess.push(False, server.seal(b"\x01\x00", CT_ALERT))
    sess.flow.close()
    return {"version": "1.2", "suite": f"0x{SUITE_CHACHA12:04x}", "key": True, "client_random_prefix": client_random[:4].hex(),
            "key_update": False, "messages": truth, "discarded_messages": 0}


# ---------------------------------------------------------------- geração e arquivos


def pcap_bytes(frames):
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))  # linktype 1 = Ethernet
    for ts_us, data in frames:
        out += struct.pack("<IIII", ts_us // 1_000_000, ts_us % 1_000_000, len(data), len(data)) + data
    return bytes(out)


def build():
    """Devolve {nome de arquivo: bytes}, tudo em memória."""
    self_test()
    rng = random.Random(f"{generate.SEED}-{PROTOCOL}")
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    keylog = ["# Fictitious secrets generated for the tlsrpc test corpus. Public test data, not tied to any real key."]
    sessions = [
        tls13_session(cap, rng, 0, hs_in_log=True, in_log=True, key_update=False, ccs=True, pairs=PAIRS, close=True, keylog=keylog),
        tls13_session(cap, rng, 1, hs_in_log=False, in_log=True, key_update=True, ccs=False, pairs=PAIRS, close=True, keylog=keylog),
        tls12_session(cap, rng, 2, keylog),
        tls13_session(cap, rng, 3, hs_in_log=False, in_log=False, key_update=False, ccs=True, pairs=PAIRS_NO_KEY, close=False, keylog=keylog),
    ]
    for index, session in enumerate(sessions):
        session["session"] = index
    truth = {
        "protocol": PROTOCOL,
        "generator": "corpus/scripts/generate_tlsrpc.py",
        "seed": generate.SEED,
        "transport": "tcp",
        "server_port": PORT,
        "capture": "capture.pcap",
        "keylog": "keylog.txt",
        "text_terminator": "\\n (not included in text)",
        "message_count": sum(len(session["messages"]) for session in sessions),
        "sessions": [
            {key: session[key] for key in ("session", "version", "suite", "key", "client_random_prefix", "key_update",
                                           "discarded_messages", "messages")}
            for session in sessions
        ],
    }
    return {
        "capture.pcap": pcap_bytes(cap.frames),
        "keylog.txt": ("\n".join(keylog) + "\n").encode("ascii"),
        "truth.json": (json.dumps(truth, indent=1) + "\n").encode("utf-8"),
    }


def check(root):
    folder = root / PROTOCOL
    problems = 0
    for name, expected in build().items():
        path = folder / name
        if not path.exists() or path.read_bytes() != expected:
            print(f"{PROTOCOL}/{name}: differs from what the generator produces")
            problems += 1
    print(f"{PROTOCOL}: {len(FILES)} files checked")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="regenerate in memory and compare with the files on disk")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    files = build()
    for name, blob in files.items():
        (folder / name).write_bytes(blob)
    print(f"{PROTOCOL}: {len(files)} files written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
