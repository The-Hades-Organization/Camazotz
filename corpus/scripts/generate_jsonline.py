#!/usr/bin/env python3
"""Gera o corpus `jsonline`: um dispositivo que escuta na TCP e fala JSON por linha. O cliente manda
`{"id":N,"method":"...","params":[...]}`, o dispositivo responde `{"id":N,"result":[...]}` ou `{"id":N,"error":{...}}`
e, depois de algumas escritas, publica notificações espontâneas sem id (`{"method":"...","params":[...]}`).

Cada método aparece poucas vezes (o caso que a inferência precisa tratar: poucas trocas por tipo) e as duas sessões
percorrem as operações em ordem diferente. Reaproveita as peças de `generate.py` (pcap, TCP, gabarito). Não usa rede
nem dependências externas, e a saída é determinística.

Uso:
    python3 corpus/scripts/generate_jsonline.py            # regenera jsonline/capture.pcap e jsonline/truth.json
    python3 corpus/scripts/generate_jsonline.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # não deixa __pycache__ ao importar o gerador vizinho

import generate
from generate import Capture, Msg, TcpFlow, write_pcap, write_truth

generate.GENERATOR = "corpus/scripts/generate_jsonline.py"
PROTOCOL = "jsonline"
PORT = 7501
SESSIONS = 2
NEWLINE = b"\n"
ITEMS = 6
CHANNELS = 3
SECTIONS = ["network", "clock", "limits"]
REPEATS = 2  # quantas vezes cada operação entra por sessão (com parâmetros diferentes)

ERR_METHOD = {"code": -32601, "message": "method not found"}
ERR_PARAMS = {"code": -32602, "message": "invalid params"}
UNKNOWN_METHODS = ["reboot_now", "factory_reset"]


def js(value):
    return json.dumps(value, separators=(",", ":"))


class World:
    """Estado fictício do dispositivo: o que as escritas mudam e as leituras devolvem."""

    def __init__(self, rng):
        self.rng = rng
        self.quantity = {n: 10 * n for n in range(1, ITEMS + 1)}
        self.config = {
            "network": {"mode": "static", "mtu": 1500},
            "clock": {"zone": "UTC", "interval": 60},
            "limits": {"max_items": 64, "max_rate": 5},
        }
        self.uptime = 1000
        self.resets = 0
        self.syncs = 0

    def call(self, method, params):
        """Resultado do método, ou o erro (objeto) quando o método ou os parâmetros não valem."""
        rng = self.rng
        if method == "get_status":
            self.uptime += rng.randrange(5, 40)
            return {"result": [{"state": rng.choice(["idle", "busy"]), "uptime": self.uptime}]}
        if method == "get_info":
            return {"result": [{"model": "sim-jsonline", "serial": "JL0A1B2C3", "hw": "r2"}]}
        if method == "get_version":
            return {"result": ["2.4.1", 731]}
        if method == "list_items":
            return {"result": [[{"id": n, "name": f"item-{n}"} for n in range(1, ITEMS + 1)]]}
        if method == "get_item":
            if len(params) != 1 or params[0] not in self.quantity:
                return {"error": ERR_PARAMS}
            n = params[0]
            return {"result": [{"id": n, "name": f"item-{n}", "qty": self.quantity[n]}]}
        if method == "set_item":
            if len(params) != 2 or params[0] not in self.quantity or not isinstance(params[1], int):
                return {"error": ERR_PARAMS}
            self.quantity[params[0]] = params[1]
            return {"result": [{"id": params[0], "qty": params[1], "saved": True}]}
        if method == "get_config":
            if len(params) != 1 or params[0] not in self.config:
                return {"error": ERR_PARAMS}
            return {"result": [self.config[params[0]]]}
        if method == "set_config":
            if len(params) != 3 or params[0] not in self.config or params[1] not in self.config[params[0]]:
                return {"error": ERR_PARAMS}
            self.config[params[0]][params[1]] = params[2]
            return {"result": [{"section": params[0], "key": params[1], "applied": True}]}
        if method == "get_reading":
            if len(params) != 1 or params[0] not in range(1, CHANNELS + 1):
                return {"error": ERR_PARAMS}
            return {"result": [{"channel": params[0], "value": round(rng.uniform(0, 100), 2), "unit": "u"}]}
        if method == "get_stats":
            return {"result": [{"rx": rng.randrange(10**6), "tx": rng.randrange(10**6), "errors": rng.randrange(5)}]}
        if method == "reset_counters":
            self.resets += 1
            return {"result": [{"reset": True, "count": self.resets}]}
        if method == "sync_clock":
            self.syncs += 1
            return {"result": [{"synced": True, "count": self.syncs}]}
        if method == "list_peers":
            return {"result": [[{"addr": f"192.0.2.{n}", "up": True} for n in range(20, 20 + rng.randrange(1, 4))]]}
        return {"error": ERR_METHOD}


WRITES = {"set_item", "set_config", "reset_counters", "sync_clock"}


def params_for(method, rng):
    """Parâmetros de cada chamada; mudam entre as repetições para o corpo do pedido nunca ser a chave."""
    if method == "get_item":
        return [rng.randrange(1, ITEMS + 1)]
    if method == "set_item":
        return [rng.randrange(1, ITEMS + 1), rng.randrange(0, 100)]
    if method == "get_config":
        return [rng.choice(SECTIONS)]
    if method == "set_config":
        section = rng.choice(SECTIONS)
        return [section, WRITABLE_KEY[section], rng.choice([1, 5, 10, 60])]
    if method == "get_reading":
        return [rng.randrange(1, CHANNELS + 1)]
    if method == "sync_clock":
        return [1_700_000_000 + 60 * rng.randrange(1, 10**4)]
    return []


WRITABLE_KEY = {"network": "mtu", "clock": "interval", "limits": "max_rate"}
VALID_METHODS = ["get_status", "get_info", "get_version", "list_items", "get_item", "set_item", "get_config",
                 "set_config", "get_reading", "get_stats", "reset_counters", "sync_clock", "list_peers"]
BAD_PARAMS = [("get_item", ["x"]), ("get_item", [99]), ("get_reading", [0]), ("set_item", [1])]
NOTIFICATIONS = {
    "set_item": ("item_changed", lambda p: [{"id": p[0], "qty": p[1]}]),
    "set_config": ("config_changed", lambda p: [{"section": p[0], "key": p[1]}]),
    "reset_counters": ("counters_reset", lambda p: []),
    "sync_clock": ("clock_synced", lambda p: [{"epoch": p[0]}]),
}


def line(obj):
    """Uma mensagem: o objeto JSON numa linha, terminada em `\\n`. O gabarito grava o id, o método e o corpo."""
    msg = Msg()
    msg.ascii("json", js(obj), "string")
    msg.raw("newline", NEWLINE, "constant")
    return msg


def operations(rng):
    """Sequência de chamadas de uma sessão: cada método entra REPEATS vezes, com erros misturados, em ordem sorteada."""
    queue = [(method, None) for method in VALID_METHODS for _ in range(REPEATS)]
    queue += [(method, params) for method, params in BAD_PARAMS]
    queue += [(rng.choice(UNKNOWN_METHODS), []) for _ in range(3)]
    rng.shuffle(queue)
    return queue


def generate_jsonline(rng):
    cap = Capture(PROTOCOL, "tcp", PORT, rng)
    world = World(rng)
    for session in range(SESSIONS):
        flow = TcpFlow(cap, session, rng.randrange(40000, 60000))
        ident = 0
        for method, params in operations(rng):
            ident += 1
            if params is None:
                params = params_for(method, rng)
            outcome = world.call(method, params)
            request = {"id": ident, "method": method, "params": params}
            flow.send(True, f"request {method}", line(request))
            answer = {"id": ident, **outcome}
            kind = "error" if "error" in outcome else "result"
            flow.send(False, f"{kind} {method}", line(answer))
            if method in NOTIFICATIONS and kind == "result":
                name, build = NOTIFICATIONS[method]
                flow.send(False, f"notification {name}", line({"method": name, "params": build(params)}))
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

    pending = {}  # pedidos sem resposta por sessão
    methods = set()
    unsolicited = 0
    errors = 0
    for entry in truth["messages"]:
        payload = generate.application_payload(frames[entry["frame"] - 1])
        if len(payload) != entry["payload_length"]:
            fail(entry["frame"], "payload length differs")
        for field in entry["fields"]:
            if not generate.field_matches(payload, field):
                fail(entry["frame"], f"field {field['name']} differs")
        if not payload.endswith(NEWLINE) or NEWLINE in payload[:-1]:
            fail(entry["frame"], "the message is not exactly one line")
        body = json.loads(payload[:-1])
        if entry["direction"] == generate.DIR_REQUEST:
            pending[(entry["stream"], body["id"])] = body
            methods.add(body["method"])
        elif "id" not in body:
            unsolicited += 1
        else:
            request = pending.pop((entry["stream"], body["id"]), None)
            if request is None:
                fail(entry["frame"], "response without a pending request")
            errors += "error" in body
    if pending:
        print(f"{PROTOCOL}: {len(pending)} request(s) without a response")
        problems += 1
    if len(methods) < 10:
        print(f"{PROTOCOL}: only {len(methods)} methods")
        problems += 1
    if unsolicited == 0 or errors == 0:
        print(f"{PROTOCOL}: missing notifications ({unsolicited}) or errors ({errors})")
        problems += 1
    print(f"{PROTOCOL}: {len(truth['messages'])} messages checked, {len(methods)} methods, {errors} errors, "
          f"{unsolicited} notifications")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=generate.CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check(args.out) else 0
    cap = generate_jsonline(random.Random(f"{generate.SEED}-{PROTOCOL}"))
    folder = args.out / PROTOCOL
    folder.mkdir(parents=True, exist_ok=True)
    write_pcap(folder / "capture.pcap", cap.frames)
    write_truth(folder / "truth.json", cap)
    print(f"{PROTOCOL}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
