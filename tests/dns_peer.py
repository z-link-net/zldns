"""Controlled DNS peer for the isolated zldns application test."""
import selectors
import socket
import struct
import sys
import time
from pathlib import Path


host, port, provider, sync_dir = sys.argv[1:]


def read_exact(connection, length):
    packet = bytearray()
    while len(packet) < length:
        block = connection.recv(length - len(packet))
        if not block:
            raise EOFError("short TCP query")
        packet.extend(block)
    return bytes(packet)


def answer(query, transport):
    index = 12
    labels = []
    while query[index]:
        size = query[index]
        index += 1
        labels.append(query[index:index + size].decode("ascii"))
        index += size
    name = ".".join(labels)
    record_type, record_class = struct.unpack_from("!HH", query, index + 1)
    assert record_class == 1
    print(f"{transport} {name} {record_type}", flush=True)
    if name in ("timeout.test", "cancel.test", "cancel-both.test"):
        return name, record_type, None
    if name == "switch.test" and host == "127.0.0.1":
        return name, record_type, None
    if name == "both.test":
        markers = Path(sync_dir)
        (markers / provider).touch()
        other = markers / ("posix" if provider == "zlstack" else "zlstack")
        deadline = time.monotonic() + 2
        while not other.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("parallel query did not reach the other DNS peer")
            time.sleep(0.005)
    question = query[12:index + 5]
    if name == "fallback.test" and transport == "UDP":
        return name, record_type, query[:2] + struct.pack("!5H", 0x8380, 1, 0, 0, 0) + question
    if name == "aaaa-only.test" and record_type == 1:
        return name, record_type, query[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 0) + question
    address = {
        1: socket.inet_pton(socket.AF_INET, "203.0.113.7" if provider == "zlstack" else "203.0.113.8"),
        28: socket.inet_pton(socket.AF_INET6, "2001:db8::31" if provider == "zlstack" else "2001:db8::32"),
    }[record_type]
    return name, record_type, (
        query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question
        + struct.pack("!HHHIH", 0xC00C, record_type, 1, 60, len(address)) + address
    )


family = socket.AF_INET6 if ":" in host else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as udp, \
        socket.socket(family, socket.SOCK_STREAM) as tcp, \
        selectors.DefaultSelector() as selector:
    udp.bind((host, int(port)))
    tcp.bind((host, int(port)))
    tcp.listen()
    selector.register(udp, selectors.EVENT_READ)
    selector.register(tcp, selectors.EVENT_READ)
    print("READY", flush=True)
    dual_replies = {}
    while True:
        for event, _ in selector.select():
            if event.fileobj is udp:
                packet, source = udp.recvfrom(512)
                name, record_type, response = answer(packet, "UDP")
                if name == "dual.test":
                    dual_replies[record_type] = (response, source)
                    if len(dual_replies) == 2:
                        for reply, destination in dual_replies.values():
                            udp.sendto(reply, destination)
                        dual_replies.clear()
                    continue
                if response is not None:
                    udp.sendto(response, source)
            else:
                connection, _ = tcp.accept()
                with connection:
                    connection.settimeout(2)
                    length, = struct.unpack("!H", read_exact(connection, 2))
                    _, _, response = answer(read_exact(connection, length), "TCP")
                    if response is not None:
                        connection.sendall(struct.pack("!H", len(response)) + response)
