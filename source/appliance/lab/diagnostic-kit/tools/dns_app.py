"""Run the qualified web app with a DNS fixture confined to its loopback."""

from http.server import HTTPServer
import ipaddress
import os
from pathlib import Path
import secrets
import socket
from socketserver import BaseRequestHandler, UDPServer
import struct
import subprocess
from threading import Thread

from app import Handler as QualifiedHandler, QUERY


DATABASE_NAME = "database.subnetzero.test"
DATABASE_IPV4 = ipaddress.IPv4Address("172.28.232.20")
MODE_FILE = Path("/opt/vn/dns-state/mode")
DNS_ADDRESS = ("127.0.0.1", 1053)
HEADER = struct.Struct("!6H")
QUESTION_TYPE = struct.Struct("!2H")
RECORD_FIELDS = struct.Struct("!HHIH")
TYPE_A, TYPE_SOA, CLASS_IN = 1, 6, 1
QR, AA, TC, RD = 0x8000, 0x0400, 0x0200, 0x0100
SERVFAIL, NXDOMAIN, REFUSED = 2, 3, 5


class DNSLookupError(Exception):
    """The lab resolver could not produce the expected database address."""


def wire_name(name):
    labels = name.encode("ascii").split(b".")
    return b"".join(bytes((len(label),)) + label for label in labels) + b"\0"


QUESTION = wire_name(DATABASE_NAME) + QUESTION_TYPE.pack(TYPE_A, CLASS_IN)
DATABASE_LABELS = tuple(DATABASE_NAME.encode("ascii").split(b"."))
# Both TTLs are zero so a negative reply can never persist between lab cases.
ZONE_SOA_DATA = (
    wire_name("dns.subnetzero.test") + wire_name("hostmaster.subnetzero.test")
    + struct.pack("!5I", 1, 60, 60, 300, 0)
)
ZONE_SOA = wire_name("subnetzero.test") + RECORD_FIELDS.pack(
    TYPE_SOA, CLASS_IN, 0, len(ZONE_SOA_DATA)
) + ZONE_SOA_DATA


def parse_question(packet):
    labels = []
    offset = HEADER.size
    while offset < len(packet):
        size = packet[offset]
        offset += 1
        if not size:
            if offset - HEADER.size <= 255 and offset + QUESTION_TYPE.size <= len(packet):
                query_type, query_class = QUESTION_TYPE.unpack_from(packet, offset)
                return tuple(labels), query_type, query_class, offset + QUESTION_TYPE.size
            break
        if size > 63 or offset + size >= len(packet) or offset + size - HEADER.size >= 255:
            break
        labels.append(packet[offset:offset + size].lower())
        offset += size
    return None


def dns_response(packet, mode_file):
    if len(packet) < HEADER.size:
        return None
    transaction, flags, questions, answers, authority, _ = HEADER.unpack_from(packet)
    if flags & (QR | 0x7800) or (questions, answers, authority) != (1, 0, 0):
        return None
    parsed = parse_question(packet)
    if parsed is None:
        return None
    labels, query_type, query_class, end = parsed
    question = packet[HEADER.size:end]
    reply_flags = QR | (flags & RD)

    if (labels, query_type, query_class) != (DATABASE_LABELS, TYPE_A, CLASS_IN):
        return HEADER.pack(transaction, reply_flags | REFUSED, 1, 0, 0, 0) + question

    try:
        mode = mode_file.read_bytes()
    except OSError:
        mode = None
    if mode == b"present":
        # The owner-name pointer references the start of the echoed question.
        answer = b"\xc0\x0c" + RECORD_FIELDS.pack(TYPE_A, CLASS_IN, 0, 4) + DATABASE_IPV4.packed
        return HEADER.pack(transaction, reply_flags | AA, 1, 1, 0, 0) + question + answer
    if mode == b"absent":
        return HEADER.pack(transaction, reply_flags | AA | NXDOMAIN, 1, 0, 1, 0) + question + ZONE_SOA
    return HEADER.pack(transaction, reply_flags | SERVFAIL, 1, 0, 0, 0) + question


class DNSHandler(BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        response = dns_response(query, MODE_FILE)
        if response is not None:
            sock.sendto(response, self.client_address)


def resolve_database(address=DNS_ADDRESS):
    transaction = secrets.randbits(16)
    query = HEADER.pack(transaction, 0, 1, 0, 0, 0) + QUESTION
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(1)
            client.connect(address)
            client.send(query)
            reply = client.recv(512)
    except OSError as error:
        raise DNSLookupError("lookup failed") from error

    offset = HEADER.size + len(QUESTION)
    if len(reply) < offset:
        raise DNSLookupError("returned an incomplete response")
    received, flags, questions, answers, authority, additional = HEADER.unpack_from(reply)
    if (
        received != transaction or not flags & QR or flags & TC or questions != 1
        or reply[HEADER.size:offset] != QUESTION
    ):
        raise DNSLookupError("returned an unexpected response")
    code = flags & 0xF
    if code == NXDOMAIN and flags & AA and not answers:
        raise DNSLookupError("NXDOMAIN")
    if code:
        raise DNSLookupError(f"returned RCODE {code}")
    if (
        not flags & AA or (answers, authority, additional) != (1, 0, 0)
        or len(reply) != offset + 2 + RECORD_FIELDS.size + 4
        or reply[offset:offset + 2] != b"\xc0\x0c"
    ):
        raise DNSLookupError("returned no usable A answer")
    answer_type, answer_class, _, size = RECORD_FIELDS.unpack_from(reply, offset + 2)
    if (answer_type, answer_class, size) != (TYPE_A, CLASS_IN, 4) or reply[-4:] != DATABASE_IPV4.packed:
        raise DNSLookupError("returned an unexpected address")
    return str(ipaddress.IPv4Address(reply[-4:]))


class Handler(QualifiedHandler):
    def do_GET(self):
        if self.path != "/items":
            super().do_GET()
            return

        try:
            address = resolve_database()
        except DNSLookupError as error:
            self.log_error("DNS %s for %s", error, DATABASE_NAME)
            self.reply(503, {"error": "database unavailable"})
            return

        try:
            result = subprocess.run(
                ["psql", "-XqAtw", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-c", QUERY],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
                env={**os.environ, "PGHOST": DATABASE_NAME, "PGHOSTADDR": address},
            )
        except (subprocess.SubprocessError, OSError) as error:
            self.log_error("database query failed (%s)", type(error).__name__)
            self.reply(503, {"error": "database unavailable"})
            return

        items = []
        for line in result.stdout.splitlines():
            item_id, label = line.split("\t", 1)
            items.append({"id": int(item_id), "label": label})
        self.reply(200, items)


def main():
    with UDPServer(DNS_ADDRESS, DNSHandler) as dns, HTTPServer((os.environ["HTTP_BIND"], 8080), Handler) as http:
        worker = Thread(target=dns.serve_forever, name="subnetzero-dns", daemon=True)
        worker.start()
        try:
            http.serve_forever()
        finally:
            dns.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
