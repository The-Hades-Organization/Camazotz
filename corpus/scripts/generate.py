#!/usr/bin/env python3
"""Gera o corpus público: capturas sintéticas de DNS, MQTT, Modbus/TCP e textrpc (mais a variante realista textrpc-real, em gravação do relay) com o gabarito de campos.

Não usa rede nem dependências externas: os pacotes são montados byte a byte e o gabarito é gravado
no mesmo instante em que cada campo é escrito, então a verdade e o fio não divergem.

Uso:
    python3 corpus/scripts/generate.py            # regenera as capturas e os gabaritos
    python3 corpus/scripts/generate.py --check    # confere o que está no disco contra o gabarito
"""

import argparse
import calendar
import datetime
import json
import random
import struct
import sys
from pathlib import Path

SEED = 20261128
GENERATOR = "corpus/scripts/generate.py"
CORPUS_DIR = Path(__file__).resolve().parent.parent

# Endereços de documentação (RFC 5737) e MACs administrados localmente: nada aqui identifica ninguém.
CLIENT_IP = bytes([192, 0, 2, 10])
SERVER_IP = bytes([192, 0, 2, 53])
CLIENT_MAC = bytes.fromhex("020000000010")
SERVER_MAC = bytes.fromhex("020000000053")
BASE_TIME_US = 1_700_000_000_000_000

DIR_REQUEST = "client_to_server"
DIR_RESPONSE = "server_to_client"

TCP_FIN, TCP_SYN, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x08, 0x10


class Msg:
    """Bytes de uma mensagem de aplicação mais a lista de campos com deslocamento e tamanho."""

    def __init__(self):
        self.data = bytearray()
        self.fields = []

    def _add(self, name, blob, kind, value, cls=None):
        field = {"name": name, "offset": len(self.data), "length": len(blob), "kind": kind, "value": value}
        if cls is not None:
            # Classe semântica do campo: só os protocolos que a declaram (textrpc) a gravam no gabarito.
            field["class"] = cls
        self.fields.append(field)
        self.data += blob

    def uint(self, name, value, size):
        self._add(name, value.to_bytes(size, "big"), "uint", value)

    def ascii(self, name, text, cls=None):
        self._add(name, text.encode("ascii"), "ascii", text, cls)

    def raw(self, name, blob, cls=None):
        self._add(name, bytes(blob), "hex", bytes(blob).hex(), cls)

    def dns_name(self, name, dotted, pointer=None):
        # Com `pointer`, grava só o ponteiro de compressão (RFC 1035, 4.1.4) para um nome já escrito.
        if pointer is not None:
            self._add(name, (0xC000 | pointer).to_bytes(2, "big"), "dns_name", dotted)
            return
        blob = b"".join(bytes([len(label)]) + label.encode("ascii") for label in dotted.split(".")) + b"\x00"
        self._add(name, blob, "dns_name", dotted)


def checksum16(blob):
    if len(blob) % 2:
        blob += b"\x00"
    total = sum(struct.unpack(f"!{len(blob) // 2}H", blob))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4_packet(proto, src, dst, ident, body_builder):
    """`body_builder(pseudo_header_sem_tamanho)` devolve o segmento de transporte já com checksum."""
    pseudo = src + dst + bytes([0, proto])
    body = body_builder(pseudo)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, 0x4000, 64, proto, 0, src, dst)
    header = header[:10] + struct.pack("!H", checksum16(header)) + header[12:]
    return header + body


def ethernet(src_mac, dst_mac, packet):
    return dst_mac + src_mac + b"\x08\x00" + packet


def udp_segment(sport, dport, payload):
    def build(pseudo):
        length = 8 + len(payload)
        raw = struct.pack("!HHHH", sport, dport, length, 0) + payload
        csum = checksum16(pseudo + struct.pack("!H", length) + raw) or 0xFFFF
        return raw[:6] + struct.pack("!H", csum) + raw[8:]

    return build


def tcp_segment(sport, dport, seq, ack, flags, payload):
    def build(pseudo):
        length = 20 + len(payload)
        raw = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0) + payload
        csum = checksum16(pseudo + struct.pack("!H", length) + raw)
        return raw[:16] + struct.pack("!H", csum) + raw[18:]

    return build


class Capture:
    def __init__(self, protocol, transport, server_port, rng):
        self.protocol = protocol
        self.transport = transport
        self.server_port = server_port
        self.rng = rng
        self.frames = []
        self.messages = []
        self.clock_us = BASE_TIME_US
        self.ip_id = 1

    def _tick(self):
        self.clock_us += self.rng.randrange(1_000, 60_000)
        return self.clock_us

    def _emit(self, client_side, builder):
        src_ip, dst_ip = (CLIENT_IP, SERVER_IP) if client_side else (SERVER_IP, CLIENT_IP)
        src_mac, dst_mac = (CLIENT_MAC, SERVER_MAC) if client_side else (SERVER_MAC, CLIENT_MAC)
        proto = 17 if self.transport == "udp" else 6
        packet = ipv4_packet(proto, src_ip, dst_ip, self.ip_id, builder)
        self.ip_id = (self.ip_id + 1) & 0xFFFF
        self.frames.append((self._tick(), ethernet(src_mac, dst_mac, packet)))
        return len(self.frames)

    def record(self, frame, stream, direction, message_type, msg):
        self.messages.append(
            {
                "frame": frame,
                "stream": stream,
                "direction": direction,
                "type": message_type,
                "payload_length": len(msg.data),
                "fields": msg.fields,
            }
        )

    def udp(self, stream, client_port, client_side, message_type, msg):
        ports = (client_port, self.server_port) if client_side else (self.server_port, client_port)
        frame = self._emit(client_side, udp_segment(ports[0], ports[1], bytes(msg.data)))
        self.record(frame, stream, DIR_REQUEST if client_side else DIR_RESPONSE, message_type, msg)


class TcpFlow:
    def __init__(self, capture, stream, client_port):
        self.cap = capture
        self.stream = stream
        self.client_port = client_port
        self.client_seq = capture.rng.randrange(1, 2**31)
        self.server_seq = capture.rng.randrange(1, 2**31)
        self._handshake()

    def _segment(self, client_side, flags, payload=b""):
        sport, dport = (self.client_port, self.cap.server_port)
        if not client_side:
            sport, dport = dport, sport
        seq, ack = (self.client_seq, self.server_seq) if client_side else (self.server_seq, self.client_seq)
        return self.cap._emit(client_side, tcp_segment(sport, dport, seq, ack, flags, payload))

    def _handshake(self):
        self._segment(True, TCP_SYN)
        self.client_seq += 1
        self._segment(False, TCP_SYN | TCP_ACK)
        self.server_seq += 1
        self._segment(True, TCP_ACK)

    def send(self, client_side, message_type, msg):
        frame = self._segment(client_side, TCP_PSH | TCP_ACK, bytes(msg.data))
        if client_side:
            self.client_seq += len(msg.data)
        else:
            self.server_seq += len(msg.data)
        self.cap.record(frame, self.stream, DIR_REQUEST if client_side else DIR_RESPONSE, message_type, msg)

    def close(self):
        self._segment(True, TCP_FIN | TCP_ACK)
        self.client_seq += 1
        self._segment(False, TCP_FIN | TCP_ACK)
        self.server_seq += 1
        self._segment(True, TCP_ACK)


# ---------------------------------------------------------------- DNS (RFC 1035, RFC 3596)

DNS_NAMES = ["example.com", "www.example.com", "mail.example.org", "api.example.net", "host-1.test.example",
             "time.example.com", "files.example.org", "db.internal.example", "cdn.example.net", "ns1.example.org"]
DNS_TYPES = {"A": 1, "MX": 15, "TXT": 16, "AAAA": 28}
DNS_CLASS_IN = 1
DNS_FLAG_QR, DNS_FLAG_RD, DNS_FLAG_RA = 0x8000, 0x0100, 0x0080
DNS_RCODE_NXDOMAIN = 3
DNS_QUESTION_OFFSET = 12  # a primeira pergunta começa logo depois do cabeçalho de 12 bytes


def dns_header(msg, ident, flags, qd, an):
    msg.uint("id", ident, 2)
    msg.uint("flags", flags, 2)
    msg.uint("qdcount", qd, 2)
    msg.uint("ancount", an, 2)
    msg.uint("nscount", 0, 2)
    msg.uint("arcount", 0, 2)


def dns_question(msg, name, qtype):
    msg.dns_name("question[0].qname", name)
    msg.uint("question[0].qtype", DNS_TYPES[qtype], 2)
    msg.uint("question[0].qclass", DNS_CLASS_IN, 2)


def dns_answer(msg, rng, index, name, qtype):
    prefix = f"answer[{index}]"
    msg.dns_name(f"{prefix}.name", name, pointer=DNS_QUESTION_OFFSET)
    msg.uint(f"{prefix}.type", DNS_TYPES[qtype], 2)
    msg.uint(f"{prefix}.class", DNS_CLASS_IN, 2)
    msg.uint(f"{prefix}.ttl", rng.choice([30, 60, 300, 3600]), 4)
    if qtype == "A":
        msg.uint(f"{prefix}.rdlength", 4, 2)
        msg.raw(f"{prefix}.rdata", bytes([198, 51, 100, rng.randrange(1, 255)]))
    elif qtype == "AAAA":
        msg.uint(f"{prefix}.rdlength", 16, 2)
        msg.raw(f"{prefix}.rdata", bytes.fromhex("20010db8000000000000000000000000")[:15] + bytes([rng.randrange(1, 255)]))
    elif qtype == "MX":
        # preferência (2) + nome "mail" com ponteiro para o domínio da pergunta (1 + 4 + 2 bytes)
        msg.uint(f"{prefix}.rdlength", 9, 2)
        msg.uint(f"{prefix}.preference", rng.choice([5, 10, 20]), 2)
        msg.raw(f"{prefix}.exchange", b"\x04mail" + (0xC000 | DNS_QUESTION_OFFSET).to_bytes(2, "big"))
    else:
        text = f"v=test{rng.randrange(1000)}"
        msg.uint(f"{prefix}.rdlength", 1 + len(text), 2)
        msg.uint(f"{prefix}.txt_length", len(text), 1)
        msg.ascii(f"{prefix}.txt", text)


def generate_dns(rng, pairs=150):
    cap = Capture("dns", "udp", 53, rng)
    for stream in range(pairs):
        name = rng.choice(DNS_NAMES)
        qtype = rng.choice(list(DNS_TYPES))
        ident = rng.randrange(65536)
        client_port = rng.randrange(40000, 60000)

        query = Msg()
        dns_header(query, ident, DNS_FLAG_RD, 1, 0)
        dns_question(query, name, qtype)
        cap.udp(stream, client_port, True, f"query.{qtype}", query)

        nxdomain = rng.random() < 0.1
        answers = 0 if nxdomain else (rng.choice([1, 2]) if qtype in ("A", "AAAA") else 1)
        flags = DNS_FLAG_QR | DNS_FLAG_RD | DNS_FLAG_RA | (DNS_RCODE_NXDOMAIN if nxdomain else 0)
        response = Msg()
        dns_header(response, ident, flags, 1, answers)
        dns_question(response, name, qtype)
        for index in range(answers):
            dns_answer(response, rng, index, name, qtype)
        cap.udp(stream, client_port, False, "response.NXDOMAIN" if nxdomain else f"response.{qtype}", response)
    return cap


# ---------------------------------------------------------------- MQTT 3.1.1 (OASIS)

MQTT_CONNECT, MQTT_CONNACK, MQTT_PUBLISH, MQTT_PUBACK = 1, 2, 3, 4
MQTT_SUBSCRIBE, MQTT_SUBACK, MQTT_PINGREQ, MQTT_PINGRESP, MQTT_DISCONNECT = 8, 9, 12, 13, 14
MQTT_PROTOCOL_LEVEL = 4
MQTT_CLEAN_SESSION = 0x02
MQTT_TYPE_NAMES = {1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 8: "SUBSCRIBE", 9: "SUBACK",
                   12: "PINGREQ", 13: "PINGRESP", 14: "DISCONNECT"}


def mqtt_remaining_length(value):
    # Comprimento variável: 7 bits por byte, bit alto indica continuação (seção 2.2.3).
    out = bytearray()
    while True:
        digit, value = value % 128, value // 128
        out.append(digit | 0x80 if value else digit)
        if not value:
            return bytes(out)


def mqtt_message(packet_type, flags, body):
    """`body` é um Msg só com o corpo; devolve o Msg completo com o cabeçalho fixo na frente."""
    msg = Msg()
    msg.uint("fixed_header.type_and_flags", (packet_type << 4) | flags, 1)
    msg.raw("fixed_header.remaining_length", mqtt_remaining_length(len(body.data)))
    base = len(msg.data)
    msg.data += body.data
    for field in body.fields:
        msg.fields.append({**field, "offset": field["offset"] + base})
    msg.fields[1] = {**msg.fields[1], "kind": "mqtt_varint", "value": len(body.data)}
    return msg


def mqtt_utf8(msg, name, text):
    msg.uint(f"{name}_length", len(text), 2)
    msg.ascii(name, text)


def generate_mqtt(rng, sessions=14):
    cap = Capture("mqtt", "tcp", 1883, rng)
    for stream in range(sessions):
        flow = TcpFlow(cap, stream, rng.randrange(40000, 60000))
        client_id = f"sim-client-{stream:02d}"
        topic = f"lab/sensor/{stream}"
        packet_id = 0

        body = Msg()
        mqtt_utf8(body, "protocol_name", "MQTT")
        body.uint("protocol_level", MQTT_PROTOCOL_LEVEL, 1)
        body.uint("connect_flags", MQTT_CLEAN_SESSION, 1)
        body.uint("keep_alive", 60, 2)
        mqtt_utf8(body, "client_id", client_id)
        flow.send(True, "CONNECT", mqtt_message(MQTT_CONNECT, 0, body))

        body = Msg()
        body.uint("session_present", 0, 1)
        body.uint("return_code", 0, 1)
        flow.send(False, "CONNACK", mqtt_message(MQTT_CONNACK, 0, body))

        packet_id += 1
        body = Msg()
        body.uint("packet_id", packet_id, 2)
        mqtt_utf8(body, "topic_filter", topic + "/#")
        body.uint("requested_qos", 1, 1)
        flow.send(True, "SUBSCRIBE", mqtt_message(MQTT_SUBSCRIBE, 0x02, body))

        body = Msg()
        body.uint("packet_id", packet_id, 2)
        body.uint("granted_qos", 1, 1)
        flow.send(False, "SUBACK", mqtt_message(MQTT_SUBACK, 0, body))

        for _ in range(rng.randrange(6, 10)):
            kind = rng.choice(["pub0", "pub1", "pub1", "ping", "push"])
            if kind == "ping":
                flow.send(True, "PINGREQ", mqtt_message(MQTT_PINGREQ, 0, Msg()))
                flow.send(False, "PINGRESP", mqtt_message(MQTT_PINGRESP, 0, Msg()))
                continue
            qos = 0 if kind == "pub0" else 1
            client_side = kind != "push"
            # Um payload longo de vez em quando força o comprimento restante em dois bytes.
            size = rng.choice([8, 16, 32, 200, 300]) if rng.random() < 0.3 else rng.choice([8, 16, 32])
            payload = f'{{"t":{rng.randrange(100, 400) / 10}}}'.ljust(size, " ")
            body = Msg()
            mqtt_utf8(body, "topic", f"{topic}/{rng.choice(['temp', 'hum', 'state'])}")
            if qos:
                packet_id += 1
                body.uint("packet_id", packet_id, 2)
            body.ascii("payload", payload)
            flags = (qos << 1) | (1 if rng.random() < 0.1 else 0)
            flow.send(client_side, f"PUBLISH.qos{qos}", mqtt_message(MQTT_PUBLISH, flags, body))
            if qos:
                ack = Msg()
                ack.uint("packet_id", packet_id, 2)
                flow.send(not client_side, "PUBACK", mqtt_message(MQTT_PUBACK, 0, ack))

        flow.send(True, "DISCONNECT", mqtt_message(MQTT_DISCONNECT, 0, Msg()))
        flow.close()
    return cap


# ---------------------------------------------------------------- Modbus/TCP (Modbus Application Protocol 1.1b3)

MODBUS_PROTOCOL_ID = 0
MODBUS_EXCEPTION_BIT = 0x80
MODBUS_FUNCTIONS = {1: "ReadCoils", 2: "ReadDiscreteInputs", 3: "ReadHoldingRegisters", 4: "ReadInputRegisters",
                    5: "WriteSingleCoil", 6: "WriteSingleRegister", 15: "WriteMultipleCoils",
                    16: "WriteMultipleRegisters"}
MODBUS_ILLEGAL_ADDRESS, MODBUS_ILLEGAL_VALUE = 2, 3


def modbus_frame(tid, unit, pdu):
    """`pdu` é um Msg só com a PDU; devolve o Msg completo com o cabeçalho MBAP."""
    msg = Msg()
    msg.uint("mbap.transaction_id", tid, 2)
    msg.uint("mbap.protocol_id", MODBUS_PROTOCOL_ID, 2)
    msg.uint("mbap.length", 1 + len(pdu.data), 2)
    msg.uint("mbap.unit_id", unit, 1)
    base = len(msg.data)
    msg.data += pdu.data
    for field in pdu.fields:
        msg.fields.append({**field, "offset": field["offset"] + base})
    return msg


def modbus_pair(rng, tid, unit, function):
    """Devolve (nome da requisição, PDU da requisição, PDU da resposta) para uma função."""
    address = rng.randrange(0, 200)
    request, response = Msg(), Msg()
    request.uint("function_code", function, 1)
    request.uint("address", address, 2)
    if function in (1, 2, 3, 4):
        quantity = rng.randrange(1, 17 if function <= 2 else 11)
        request.uint("quantity", quantity, 2)
        response.uint("function_code", function, 1)
        count = (quantity + 7) // 8 if function <= 2 else quantity * 2
        response.uint("byte_count", count, 1)
        response.raw("data", bytes(rng.randrange(256) for _ in range(count)))
    elif function == 5:
        value = rng.choice([0xFF00, 0x0000])
        request.uint("value", value, 2)
        response.uint("function_code", function, 1)
        response.uint("address", address, 2)
        response.uint("value", value, 2)
    elif function == 6:
        value = rng.randrange(65536)
        request.uint("value", value, 2)
        response.uint("function_code", function, 1)
        response.uint("address", address, 2)
        response.uint("value", value, 2)
    else:
        quantity = rng.randrange(1, 9 if function == 15 else 6)
        count = (quantity + 7) // 8 if function == 15 else quantity * 2
        request.uint("quantity", quantity, 2)
        request.uint("byte_count", count, 1)
        request.raw("data", bytes(rng.randrange(256) for _ in range(count)))
        response.uint("function_code", function, 1)
        response.uint("address", address, 2)
        response.uint("quantity", quantity, 2)
    return request, response


def generate_modbus(rng, pairs=150, streams=3):
    cap = Capture("modbus", "tcp", 502, rng)
    flows = [TcpFlow(cap, stream, rng.randrange(40000, 60000)) for stream in range(streams)]
    tids = [0] * streams
    for _ in range(pairs):
        stream = rng.randrange(streams)
        tids[stream] += 1
        tid, unit, function = tids[stream], rng.randrange(1, 4), rng.choice(list(MODBUS_FUNCTIONS))
        request, response = modbus_pair(rng, tid, unit, function)
        name = MODBUS_FUNCTIONS[function]
        flows[stream].send(True, f"request.{name}", modbus_frame(tid, unit, request))
        if rng.random() < 0.05:
            response = Msg()
            response.uint("function_code", function | MODBUS_EXCEPTION_BIT, 1)
            response.uint("exception_code", rng.choice([MODBUS_ILLEGAL_ADDRESS, MODBUS_ILLEGAL_VALUE]), 1)
            flows[stream].send(False, f"response.{name}.exception", modbus_frame(tid, unit, response))
        else:
            flows[stream].send(False, f"response.{name}", modbus_frame(tid, unit, response))
    for flow in flows:
        flow.close()
    return cap


# ---------------------------------------------------------------- textrpc (protocolo sintético texto/híbrido)
#
# Formato inventado para o corpus; não reproduz nenhum protocolo real. O dispositivo é o cliente TCP (disca para o
# servidor) e o servidor faz os pedidos:
#   0x01 | id (6 dígitos ASCII) | 0x00 | endereço:porta do cliente | 0x00 | REQ/RSP | 0x00 | caminho | 0x00 |
#   tamanho do corpo (5 dígitos ASCII) | 0x00 | corpo JSON | 0x00 | dd/mm/aaaa | 0x00 | hh:mm:ss | 0x04
# A resposta repete o id, o endereço do cliente e o caminho do pedido.

TEXTRPC_PORT = 7400
TEXTRPC_START, TEXTRPC_SEP, TEXTRPC_END = b"\x01", b"\x00", b"\x04"
TEXTRPC_ID_DIGITS, TEXTRPC_SIZE_DIGITS = 6, 5
TEXTRPC_PATHS = ["/Device/Info", "/Device/Status", "/Config/Get", "/Config/Set", "/Sensor/Read", "/Sensor/List",
                 "/Log/Tail", "/Time/Sync", "/Firmware/Version", "/Session/Keepalive", "/Network/Stats", "/Reboot"]
TEXTRPC_CHANNELS = ["ch0", "ch1", "ch2", "ch3"]
TEXTRPC_CONFIG_KEYS = ["interval", "unit", "label", "threshold"]
TEXTRPC_BASE_TIME = datetime.datetime(2026, 11, 28, 9, 0, 0)


def textrpc_json(value):
    return json.dumps(value, separators=(",", ":"))


def textrpc_body_pair(rng, path, when):
    """Devolve (corpo do pedido, corpo da resposta) como JSON em texto; pedidos repetidos reaproveitam poucos valores."""
    channel = rng.choice(TEXTRPC_CHANNELS)
    key = rng.choice(TEXTRPC_CONFIG_KEYS)
    if path == "/Device/Info":
        return "{}", textrpc_json({"model": "sim-device", "serial": "SIM0000000%d" % rng.randrange(1, 4), "hw": "r1"})
    if path == "/Device/Status":
        return "{}", textrpc_json({"uptime": rng.randrange(100, 90000), "state": rng.choice(["idle", "busy", "fault"])})
    if path == "/Config/Get":
        return textrpc_json({"key": key}), textrpc_json({"key": key, "value": rng.choice([1, 5, 10, "mm", "main"])})
    if path == "/Config/Set":
        value = rng.choice([1, 5, 10, "mm", "main"])
        return textrpc_json({"key": key, "value": value}), textrpc_json({"key": key, "applied": True})
    if path == "/Sensor/Read":
        reading = {"channel": channel, "value": round(rng.uniform(0, 100), 2), "ok": rng.random() > 0.1}
        return textrpc_json({"channel": channel}), textrpc_json(reading)
    if path == "/Sensor/List":
        count = rng.randrange(1, len(TEXTRPC_CHANNELS) + 1)
        return "{}", textrpc_json({"channels": TEXTRPC_CHANNELS[:count], "count": count})
    if path == "/Log/Tail":
        lines = rng.randrange(1, 4)
        entries = [f"event {rng.randrange(1000)}" for _ in range(lines)]
        return textrpc_json({"lines": lines}), textrpc_json({"entries": entries})
    if path == "/Time/Sync":
        # A resposta traz o instante do dispositivo em epoch (segundos) e em ISO 8601, derivados de `when` (sem sorteio).
        epoch = calendar.timegm(when.timetuple())
        return textrpc_json({"epoch": 1_700_000_000 + rng.randrange(100_000)}), textrpc_json(
            {"offset_ms": rng.randrange(-50, 50), "epoch": epoch, "at": when.strftime("%Y-%m-%dT%H:%M:%SZ")})
    if path == "/Firmware/Version":
        return "{}", textrpc_json({"version": "1.%d.%d" % (rng.randrange(0, 4), rng.randrange(0, 10)), "build": rng.randrange(100, 999)})
    if path == "/Session/Keepalive":
        return "{}", textrpc_json({"alive": True})
    if path == "/Network/Stats":
        return "{}", textrpc_json({"rx": rng.randrange(10**6), "tx": rng.randrange(10**6), "errors": rng.randrange(5)})
    return textrpc_json({"delay": rng.choice([0, 5])}), textrpc_json({"accepted": True})


def textrpc_message(role, ident, endpoint, path, body, when):
    msg = Msg()
    sep_count = 0

    def sep():
        nonlocal sep_count
        sep_count += 1
        msg.raw(f"sep[{sep_count}]", TEXTRPC_SEP, "constant")

    msg.raw("start", TEXTRPC_START, "constant")
    msg.ascii("transaction_id", f"{ident:0{TEXTRPC_ID_DIGITS}d}", "counter" if role == "REQ" else "echo")
    sep()
    msg.ascii("client_endpoint", endpoint, "string" if role == "REQ" else "echo")
    sep()
    msg.ascii("role", role, "constant")
    sep()
    msg.ascii("path", path, "constant")
    sep()
    msg.ascii("body_length", f"{len(body):0{TEXTRPC_SIZE_DIGITS}d}", "size")
    sep()
    msg.ascii("body", body, "string")
    sep()
    msg.ascii("date", when.strftime("%d/%m/%Y"), "timestamp")
    sep()
    msg.ascii("time", when.strftime("%H:%M:%S"), "timestamp")
    msg.raw("end", TEXTRPC_END, "constant")
    return msg


def generate_textrpc(rng, sessions=8, pairs_per_session=19):
    cap = Capture("textrpc", "tcp", TEXTRPC_PORT, rng)
    ident = 0
    seconds = 0
    for stream in range(sessions):
        # A porta efêmera do cliente muda a cada sessão e aparece no cabeçalho de todas as mensagens dela.
        client_port = rng.randrange(40000, 60000)
        flow = TcpFlow(cap, stream, client_port)
        endpoint = f"{'.'.join(str(b) for b in CLIENT_IP)}:{client_port}"
        for _ in range(pairs_per_session + rng.randrange(0, 3)):
            ident += 1
            seconds += rng.randrange(1, 6)
            path = rng.choice(TEXTRPC_PATHS)
            when = TEXTRPC_BASE_TIME + datetime.timedelta(seconds=seconds)
            request_body, response_body = textrpc_body_pair(rng, path, when)
            # O servidor pede (sentido servidor→cliente) e o dispositivo responde.
            flow.send(False, path, textrpc_message("REQ", ident, endpoint, path, request_body, when))
            if rng.random() < 0.05:
                response_body = textrpc_json({"error": rng.choice(["busy", "unsupported", "bad_request"])})
            when += datetime.timedelta(seconds=rng.randrange(0, 2))
            flow.send(True, path, textrpc_message("RSP", ident, endpoint, path, response_body, when))
        flow.close()
    return cap


# ---------------------------------------------------------------- textrpc-real (variante realista, gravação do relay)
#
# O mesmo formato texto/híbrido do textrpc, com o que o tráfego real tem e o sintético não: a resposta do dispositivo
# traz um token extra (serial) depois do id; o endereço tem dois formatos; alguns recursos levam um token extra antes
# do tamanho decimal (que então não fica em offset fixo); os corpos vão de dezenas de bytes a ~10 KB; o primeiro pedido
# de cada sessão é um handshake de caminho próprio; e o arquivo é uma gravação do relay (blocos de leitura de até
# ~1,4 KB), não um pcap. Tudo fictício e gerado localmente.
# O id de transação vem colado ao token seguinte, sem separador: ao endereço do servidor (constante) no pedido e ao
# serial (alfanumérico, termina em dígito) na resposta; o endereço do cliente vai em token separado. O id são 6
# caracteres alfanuméricos: 4 constantes na sessão e um contador de 2 em base 62 (ordem 0-9, a-z, A-Z). O
# handshake tem outro layout que os demais recursos (sem o token de escopo nem o extra) e aparece uma vez por sessão.
#   pedido:   0x01 | id+endereço do servidor | 0 | endereço do cliente | 0 | REQ | 0 | caminho | 0 | [escopo | 0] | [extra | 0] | tamanho | 0 | corpo | 0 | data | 0 | hora | 0x04
#   resposta: 0x01 | id+serial | 0 | endereço | 0 | RSP | 0 | caminho | 0 | [escopo | 0] | [extra | 0] | tamanho | 0 | corpo | ...

REAL_PORT = 7401
REAL_RELAY_MAGIC = b"CMZRELAY"
REAL_RELAY_VERSION = 1
REAL_ROLE_CLIENT = 1  # o dispositivo é o cliente TCP: disca para o servidor
REAL_DIR_TO_DEVICE, REAL_DIR_FROM_DEVICE = 0, 1
REAL_CHUNK_MAX = 1400
REAL_CHUNK_MIN = 900
REAL_BURST_RATE = 0.25  # fração dos pedidos enviados em rajada (sem esperar a resposta), que junta mensagens no fluxo
REAL_ERROR_RATE = 0.05
REAL_HANDSHAKE = "/Session/Hello"
REAL_SCOPE = "api"  # token constante antes do extra em todo recurso, menos no handshake
REAL_SERIAL = "SIM7K2Q9Z3"  # alfanumérico, termina em dígito
REAL_SERVER_ENDPOINT = "::ffff:198.51.100.7:40000"  # endereço do servidor, constante, colado ao id no pedido
REAL_ID_PREFIX = "770"  # o id são 6 caracteres: prefixo constante de 4 (este + o dígito da sessão) e contador de 2 em base 62
REAL_BASE62 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def real_transaction_id(session, count):
    """Id alfanumérico de largura fixa: prefixo da sessão e contador de 2 caracteres em base 62 (0-9, a-z, A-Z)."""
    return f"{REAL_ID_PREFIX}{session}{REAL_BASE62[count // 62 % 62]}{REAL_BASE62[count % 62]}"
REAL_BASE_TIME_NS = 1_700_000_000_000_000_000
REAL_BASE_TIME = datetime.datetime(2026, 11, 28, 9, 0, 0)
# (caminho, token extra antes do tamanho: None = ausente, "" = vazio, "0" = um dígito, endereço ::ffff:, corpo da resposta min-max)
REAL_PARAMS_PATH = "/Param/Query"
REAL_PARAMS = "params"  # marca do recurso com dois tokens de parâmetro
REAL_RESOURCES = [
    ("/Device/Info", "0", True, (60, 160)),
    ("/Device/Status", None, False, (50, 140)),
    ("/Config/Get", "", True, (50, 200)),
    ("/Config/Set", "", False, (50, 120)),
    ("/Config/All", "0", True, (1200, 2600)),
    ("/Sensor/Read", None, True, (80, 240)),
    ("/Sensor/List", None, False, (200, 600)),
    ("/Sensor/History", "0", False, (3000, 5200)),
    ("/Log/Tail", "", True, (400, 1500)),
    ("/Log/Dump", None, True, (7000, 10200)),
    ("/Time/Sync", "0", False, (50, 100)),
    ("/Firmware/Version", None, False, (60, 140)),
    ("/Network/Stats", "", True, (120, 400)),
    ("/Network/Peers", None, True, (600, 2200)),
    ("/Storage/Usage", "0", False, (100, 300)),
    ("/Alarm/List", "", False, (300, 1800)),
    ("/Alarm/Ack", None, True, (50, 90)),
    ("/Calibration/Table", "0", True, (2500, 4500)),
    ("/Reboot", None, False, (50, 80)),
    # Dois tokens de parâmetro de um caractere; vazios no primeiro pedido da sessão depois do handshake.
    (REAL_PARAMS_PATH, REAL_PARAMS, True, (60, 160)),
]
REAL_REQUEST_ARGS = ["channel", "limit", "offset", "filter", "unit", "scope"]
REAL_REQUEST_VALUES = ["ch0", "ch1", "ch2", "ch3", 10, 50, 100, "all", "mm", "main", "recent"]


def real_request_body(rng, ident):
    args = {name: rng.choice(REAL_REQUEST_VALUES) for name in rng.sample(REAL_REQUEST_ARGS, rng.randrange(1, 4))}
    return textrpc_json({"client": "console-1", "ref": ident, "args": args})


def real_response_body(rng, path, size_range):
    """JSON de resposta com tamanho alvo dentro da faixa do recurso: uma lista de leituras até atingir o alvo."""
    target = rng.randrange(size_range[0], size_range[1] + 1)
    key = path.strip("/").lower().replace("/", "_")
    rows = []
    body = {"status": "ok", "resource": key, "rows": rows}
    while len(textrpc_json(body)) < target:
        rows.append({"i": len(rows), "v": round(rng.uniform(0, 1000), 3), "tag": "r%04d" % rng.randrange(10**4)})
    # A última linha pode passar do teto da faixa; nesse caso sai.
    encoded = textrpc_json(body)
    if len(encoded) > size_range[1]:
        rows.pop()
        encoded = textrpc_json(body)
    return encoded


def real_message(role, ident, serial, endpoint, resource, body, when, empty_params=False):
    path, extra, _, _ = resource
    msg = Msg()
    sep_count = 0

    def sep():
        nonlocal sep_count
        sep_count += 1
        msg.raw(f"sep[{sep_count}]", TEXTRPC_SEP, "constant")

    msg.raw("start", TEXTRPC_START, "constant")
    msg.ascii("transaction_id", ident, "counter" if role == "REQ" else "echo")
    if role == "RSP":
        msg.ascii("device_serial", serial, "constant")
    else:
        msg.ascii("server_endpoint", REAL_SERVER_ENDPOINT, "constant")
    sep()
    msg.ascii("client_endpoint", endpoint, "string" if role == "REQ" else "echo")
    sep()
    msg.ascii("role", role, "constant")
    sep()
    msg.ascii("path", path, "constant")
    sep()
    if path != REAL_HANDSHAKE:
        msg.ascii("scope", REAL_SCOPE, "constant")
        sep()
    if extra == REAL_PARAMS:
        for number in (1, 2):
            msg.ascii(f"param{number}", "" if empty_params else "0", "string")
            sep()
    elif extra is not None:
        msg.ascii("extra", extra, "constant")
        sep()
    msg.ascii("body_length", f"{len(body):0{TEXTRPC_SIZE_DIGITS}d}", "size")
    sep()
    msg.ascii("body", body, "string")
    sep()
    msg.ascii("date", when.strftime("%d/%m/%Y"), "timestamp")
    sep()
    msg.ascii("time", when.strftime("%H:%M:%S"), "timestamp")
    msg.raw("end", TEXTRPC_END, "constant")
    return msg


class RelayRecording:
    """Gravação no formato do relay: blocos de leitura por (sessão, sentido) e o gabarito de cada mensagem."""

    def __init__(self, name, rng):
        self.name = name
        self.rng = rng
        self.records = []  # (sessão, instante em ns, sentido, bytes)
        self.messages = []
        self.clock_ns = REAL_BASE_TIME_NS
        self.stream_len = {}

    def _tick(self):
        self.clock_ns += self.rng.randrange(200_000, 40_000_000)
        return self.clock_ns

    def _chunks(self, blob):
        """Parte `blob` em blocos de leitura: cada um de até REAL_CHUNK_MAX bytes, como saíram de um `read`."""
        out, pos = [], 0
        while pos < len(blob):
            size = min(len(blob) - pos, self.rng.randrange(REAL_CHUNK_MIN, REAL_CHUNK_MAX + 1))
            out.append(blob[pos:pos + size])
            pos += size
        return out

    def send(self, session, direction, group):
        """Grava um grupo de mensagens enviadas em sequência, sem espera entre elas (uma só, ou uma rajada)."""
        key = (session, direction)
        for message_type, msg in group:
            offset = self.stream_len.get(key, 0)
            self.stream_len[key] = offset + len(msg.data)
            self.messages.append({
                "file": self.name, "session": session,
                "direction": DIR_RESPONSE if direction == REAL_DIR_TO_DEVICE else DIR_REQUEST,
                "type": message_type, "payload_length": len(msg.data), "stream_offset": offset, "fields": msg.fields,
            })
        for chunk in self._chunks(b"".join(bytes(msg.data) for _, msg in group)):
            self.records.append((session, self._tick(), direction, chunk))

    def write(self, path):
        with open(path, "wb") as out:
            out.write(REAL_RELAY_MAGIC + bytes([REAL_RELAY_VERSION, REAL_ROLE_CLIENT]))
            for session, instant, direction, blob in self.records:
                out.write(struct.pack(">QQBI", session, instant, direction, len(blob)) + blob)


def generate_textrpc_real_file(name, sessions, requests_per_session):
    """Uma gravação: cada sessão começa pelo handshake e pede os recursos, às vezes em rajada de 2 ou 3 pedidos."""
    rng = random.Random(f"{SEED}-textrpc-real-{name}")
    recording = RelayRecording(name, rng)
    handshake = (REAL_HANDSHAKE, None, False, (60, 120))
    seconds = 0
    for session in range(1, sessions + 1):
        count = 0
        port = rng.randrange(40000, 60000)
        client = ".".join(str(b) for b in CLIENT_IP)
        queue = [handshake]
        # Todo recurso aparece ao menos uma vez por rodada; o resto é sorteio, então a frequência varia.
        order = REAL_RESOURCES[:]
        rng.shuffle(order)
        params = next(item for item in REAL_RESOURCES if item[0] == REAL_PARAMS_PATH)
        order = [item for item in order if item is not params]
        queue.append(params)  # o primeiro pedido depois do handshake traz os parâmetros vazios
        while len(queue) < requests_per_session:
            queue.append(order[(len(queue) - 2) % len(order)] if len(queue) <= len(order) else rng.choice(REAL_RESOURCES))
        queue[len(queue) // 2] = params  # e o recurso volta, na forma cheia
        empty_next = True
        while queue:
            burst = 1 if queue[0] is handshake or rng.random() >= REAL_BURST_RATE else rng.randrange(2, 4)
            batch, queue = queue[:burst], queue[burst:]
            requests, responses = [], []
            for resource in batch:
                empty = resource[0] == REAL_PARAMS_PATH and empty_next
                empty_next = empty_next and resource[0] != REAL_PARAMS_PATH
                count += 1
                ident = real_transaction_id(session, count + 1)
                seconds += rng.randrange(1, 6)
                path, _, mapped, size_range = resource
                endpoint = f"::ffff:{client}:{port}" if mapped else f"{client}:{port}"
                when = REAL_BASE_TIME + datetime.timedelta(seconds=seconds)
                requests.append((path, real_message("REQ", ident, REAL_SERIAL, endpoint, resource, real_request_body(rng, ident), when, empty)))
                response_body = real_response_body(rng, path, size_range)
                if path != REAL_HANDSHAKE and rng.random() < REAL_ERROR_RATE:
                    response_body = textrpc_json({"status": "error", "reason": rng.choice(["busy", "unsupported", "bad_request"]), "retry": True})
                when += datetime.timedelta(seconds=rng.randrange(0, 2))
                responses.append((path, real_message("RSP", ident, REAL_SERIAL, endpoint, resource, response_body, when, empty)))
            recording.send(session, REAL_DIR_TO_DEVICE, requests)
            recording.send(session, REAL_DIR_FROM_DEVICE, responses)
    return recording


REAL_FILES = {"single-session.cmzrelay": (1, 90), "multi-session.cmzrelay": (6, 15)}


def generate_textrpc_real(out_root):
    folder = out_root / "textrpc-real"
    folder.mkdir(parents=True, exist_ok=True)
    recordings = [generate_textrpc_real_file(name, *shape) for name, shape in REAL_FILES.items()]
    for recording in recordings:
        recording.write(folder / recording.name)
        print(f"textrpc-real/{recording.name}: {len(recording.messages)} messages, {len(recording.records)} records")
    header = {"protocol": "textrpc-real", "generator": GENERATOR, "seed": SEED, "transport": "tcp", "server_port": REAL_PORT,
              "device_role": "client", "recordings": list(REAL_FILES), "message_count": sum(len(r.messages) for r in recordings)}
    lines = [json.dumps(m, separators=(",", ":")) for r in recordings for m in r.messages]
    head = json.dumps(header, separators=(",", ":"))[:-1]
    (folder / "truth.json").write_text(head + ',"messages":[\n' + ",\n".join(lines) + "\n]}\n", encoding="utf-8")


# ---------------------------------------------------------------- saída

def write_pcap(path, frames):
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))  # linktype 1 = Ethernet
        for ts_us, data in frames:
            out.write(struct.pack("<IIII", ts_us // 1_000_000, ts_us % 1_000_000, len(data), len(data)))
            out.write(data)


def write_truth(path, cap):
    """Um objeto por linha: o arquivo fica pequeno e o diff do git legível."""
    header = {"protocol": cap.protocol, "generator": GENERATOR, "seed": SEED, "transport": cap.transport,
              "server_port": cap.server_port, "capture": "capture.pcap", "message_count": len(cap.messages)}
    lines = [json.dumps(message, separators=(",", ":")) for message in cap.messages]
    head = json.dumps(header, separators=(",", ":"))[:-1]
    path.write_text(head + ',"messages":[\n' + ",\n".join(lines) + "\n]}\n", encoding="utf-8")


GENERATORS = {"dns": generate_dns, "mqtt": generate_mqtt, "modbus": generate_modbus, "textrpc": generate_textrpc}


def generate_all(out_root):
    for protocol, generate in GENERATORS.items():
        cap = generate(random.Random(f"{SEED}-{protocol}"))
        folder = out_root / protocol
        folder.mkdir(parents=True, exist_ok=True)
        write_pcap(folder / "capture.pcap", cap.frames)
        write_truth(folder / "truth.json", cap)
        print(f"{protocol}: {len(cap.messages)} messages, {len(cap.frames)} frames")
    generate_textrpc_real(out_root)


# ---------------------------------------------------------------- conferência

def read_pcap(path):
    blob = path.read_bytes()
    magic, _, _, _, _, _, linktype = struct.unpack("<IHHiIII", blob[:24])
    if magic != 0xA1B2C3D4 or linktype != 1:
        raise ValueError(f"{path}: not a little-endian Ethernet pcap")
    frames, pos = [], 24
    while pos < len(blob):
        _, _, caplen, _ = struct.unpack("<IIII", blob[pos:pos + 16])
        frames.append(blob[pos + 16:pos + 16 + caplen])
        pos += 16 + caplen
    return frames


def application_payload(frame):
    """Confere o cabeçalho IPv4 e devolve a carga de aplicação do quadro."""
    ip = frame[14:]
    header_len = (ip[0] & 0x0F) * 4
    if checksum16(ip[:header_len]) != 0:
        raise ValueError("IPv4 header checksum is wrong")
    total = struct.unpack("!H", ip[2:4])[0]
    segment = ip[header_len:total]
    if ip[9] == 17:
        return segment[8:]
    return segment[(segment[12] >> 4) * 4:]


def decode_dns_name(payload, offset):
    labels, jumps = [], 0
    while True:
        length = payload[offset]
        if length & 0xC0 == 0xC0:
            offset = ((length & 0x3F) << 8) | payload[offset + 1]
            jumps += 1
            if jumps > 8:
                raise ValueError("too many compression pointers")
        elif length == 0:
            return ".".join(labels)
        else:
            labels.append(payload[offset + 1:offset + 1 + length].decode("ascii"))
            offset += 1 + length


def field_matches(payload, field):
    chunk = payload[field["offset"]:field["offset"] + field["length"]]
    if len(chunk) != field["length"]:
        return False
    kind, value = field["kind"], field["value"]
    if kind == "uint":
        return int.from_bytes(chunk, "big") == value
    if kind == "ascii":
        return chunk.decode("ascii") == value
    if kind == "hex":
        return chunk.hex() == value
    if kind == "dns_name":
        return decode_dns_name(payload, field["offset"]) == value
    if kind == "mqtt_varint":
        number, shift = 0, 0
        for byte in chunk:
            number |= (byte & 0x7F) << shift
            shift += 7
        return number == value
    raise ValueError(f"unknown field kind {kind}")


def check_textrpc_framing(message, payload):
    """Confere o que o gabarito promete sobre o enquadramento: início, fim, tamanho decimal e campo repetido."""
    problems = []
    fields = {field["name"]: field for field in message["fields"]}
    if payload[:1] != TEXTRPC_START or payload[-1:] != TEXTRPC_END:
        problems.append("start or end byte")
    body = fields["body"]
    declared = int(payload[fields["body_length"]["offset"]:][:TEXTRPC_SIZE_DIGITS])
    if declared != body["length"]:
        problems.append("body_length")
    if TEXTRPC_END in payload[:-1]:
        problems.append("end byte inside the message")
    return problems


def check_all(root):
    problems = 0
    for protocol in GENERATORS:
        frames = read_pcap(root / protocol / "capture.pcap")
        truth = json.loads((root / protocol / "truth.json").read_text(encoding="utf-8"))
        for message in truth["messages"]:
            payload = application_payload(frames[message["frame"] - 1])
            if len(payload) != message["payload_length"]:
                print(f"{protocol} frame {message['frame']}: payload length differs")
                problems += 1
            for field in message["fields"]:
                if not field_matches(payload, field):
                    print(f"{protocol} frame {message['frame']}: field {field['name']} differs")
                    problems += 1
            if protocol == "textrpc":
                for problem in check_textrpc_framing(message, payload):
                    print(f"{protocol} frame {message['frame']}: {problem} differs")
                    problems += 1
        print(f"{protocol}: {len(truth['messages'])} messages checked")
    return problems


def read_relay(path):
    """Lê a gravação do relay: papel e lista de (sessão, sentido, bytes)."""
    blob = path.read_bytes()
    if blob[:8] != REAL_RELAY_MAGIC or blob[8] != REAL_RELAY_VERSION:
        raise ValueError(f"{path}: not a relay recording")
    records, pos = [], 10
    while pos < len(blob):
        session, _, direction, size = struct.unpack(">QQBI", blob[pos:pos + 21])
        records.append((session, direction, blob[pos + 21:pos + 21 + size]))
        pos += 21 + size
    return blob[9], records


def check_textrpc_real(root):
    problems = 0
    truth = json.loads((root / "textrpc-real" / "truth.json").read_text(encoding="utf-8"))
    for name in truth["recordings"]:
        role, records = read_relay(root / "textrpc-real" / name)
        streams, joined, split = {}, 0, 0
        if role != REAL_ROLE_CLIENT:
            print(f"textrpc-real/{name}: wrong device role")
            problems += 1
        for session, direction, blob in records:
            if not 0 < len(blob) <= REAL_CHUNK_MAX:
                print(f"textrpc-real/{name}: record of {len(blob)} bytes")
                problems += 1
            streams.setdefault((session, direction), bytearray()).extend(blob)
        messages = [m for m in truth["messages"] if m["file"] == name]
        # Blocos que partem uma mensagem ou juntam duas: o corpus precisa exercitar os dois casos.
        bounds = {}
        for message in messages:
            key = (message["session"], REAL_DIR_TO_DEVICE if message["direction"] == DIR_RESPONSE else REAL_DIR_FROM_DEVICE)
            bounds.setdefault(key, set()).add(message["stream_offset"] + message["payload_length"])
        for key in streams:
            at = 0
            for session, direction, blob in records:
                if (session, direction) != key:
                    continue
                if at + len(blob) not in bounds[key]:
                    split += 1
                if any(at < end < at + len(blob) for end in bounds[key]):
                    joined += 1
                at += len(blob)
        for message in messages:
            key = (message["session"], REAL_DIR_TO_DEVICE if message["direction"] == DIR_RESPONSE else REAL_DIR_FROM_DEVICE)
            payload = bytes(streams[key][message["stream_offset"]:message["stream_offset"] + message["payload_length"]])
            if len(payload) != message["payload_length"]:
                print(f"textrpc-real/{name}: payload length differs at {message['stream_offset']}")
                problems += 1
                continue
            for field in message["fields"]:
                if not field_matches(payload, field):
                    print(f"textrpc-real/{name}: field {field['name']} differs at {message['stream_offset']}")
                    problems += 1
            for problem in check_textrpc_framing(message, payload):
                print(f"textrpc-real/{name}: {problem} differs at {message['stream_offset']}")
                problems += 1
        if not split or not joined:
            print(f"textrpc-real/{name}: the records neither split a message nor join two")
            problems += 1
        print(f"textrpc-real/{name}: {len(messages)} messages checked, {split} records end inside a message, "
              f"{joined} join two messages")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify the files on disk against the ground truth")
    parser.add_argument("--out", type=Path, default=CORPUS_DIR, help="output directory (default: corpus/)")
    args = parser.parse_args()
    if args.check:
        return 1 if check_all(args.out) + check_textrpc_real(args.out) else 0
    generate_all(args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
