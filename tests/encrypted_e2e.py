"""Verify encrypted DNS exchanges and the persistent TTL cache on loopback."""
import asyncio
from collections import Counter
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile


def reply(packet, mode, received):
    end = 12
    labels = []
    while packet[end]:
        size = packet[end]
        labels.append(packet[end + 1:end + 1 + size].decode().lower())
        end += size + 1
    name = ".".join(labels)
    record_type, record_class = struct.unpack_from("!HH", packet, end + 1)
    assert record_class == 1
    received[mode, name, record_type] += 1
    if name == "drop.test":
        return None
    answer_type = record_type
    ttl = 0 if name == "zero.test" else 60
    if name == "alias.test":
        answer_type, ttl = 5, 2
        value = b"\x09canonical\x04test\x00"
    else:
        addr = "203.0.113.9" if record_type == 1 else "2001:db8::9"
        value = socket.inet_pton(socket.AF_INET if record_type == 1 else socket.AF_INET6, addr)
    header = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    rr = struct.pack("!HHHIH", 0xC00C, answer_type, 1, ttl, len(value)) + value
    return header + packet[12:end + 5] + rr


async def check(app, root):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    received = Counter()

    async def stream(reader, writer, mode):
        try:
            if mode == "https":
                headers = await reader.readuntil(b"\r\n\r\n")
                lines = headers.decode().lower().split("\r\n")
                assert lines[0] == "post /dns-query http/1.1"
                assert "content-type: application/dns-message" in lines
                length = next(int(line.split(":")[1]) for line in lines if line.startswith("content-length:"))
            else:
                length, = struct.unpack("!H", await reader.readexactly(2))
            response = reply(await reader.readexactly(length), mode, received)
            if response is None:
                await asyncio.sleep(2)
                return
            if mode == "https":
                cache_headers = b""
                if b"\x07nostore" in response:
                    cache_headers = b"Cache-Control: no-store\r\n"
                if b"\x08http-age" in response:
                    cache_headers = b"Age: 60\r\n"
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n" +
                             cache_headers + f"Content-Length: {len(response)}\r\n\r\n".encode() + response)
            else:
                writer.write(struct.pack("!H", len(response)) + response)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            return
        finally:
            writer.close()

    https = await asyncio.start_server(lambda r, w: stream(r, w, "https"), "127.0.0.1", 0, ssl=context)
    tls = await asyncio.start_server(lambda r, w: stream(r, w, "tls"), "127.0.0.1", 0, ssl=context)
    ports = {"https": https.sockets[0].getsockname()[1], "tls": tls.sockets[0].getsockname()[1]}

    async def query(mode, name, code=0, *, identity="localhost", timeout=5000, record_type="a"):
        cfg = root / f"{mode}.toml"
        cfg.write_text(f'backend = "{mode}"\nrecord_type = "{record_type}"\n'
                       f'timeout_ms = {timeout}\ndiagnostics = true\n'
                       f'[encrypted]\naddress = "127.0.0.1"\nserver_name = "{identity}"\n'
                       f'port = {ports[mode]}\nca_file = "{cert}"\n'
                       f'[cache]\ndirectory = "{root / "cache"}"\n')
        proc = await asyncio.create_subprocess_exec(
            app, "query", name, "--config", str(cfg), stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=12)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        print(mode, name, proc.returncode, stdout.decode().strip(), stderr.decode().strip(), flush=True)
        assert proc.returncode == code, (name, code, proc.returncode, stdout, stderr)
        return stdout, stderr

    try:
        for mode in ports:
            addresses, diagnostics = await query(mode, "both.test", record_type="both")
            assert addresses == b"203.0.113.9\n2001:db8::9\n"
            assert b"cache=hit" not in diagnostics
            addresses, diagnostics = await query(mode, "BOTH.test.", record_type="both")
            assert diagnostics.count(b"cache=hit") == 2
            assert received[mode, "both.test", 1] == received[mode, "both.test", 28] == 1
            await query(mode, "both.test", 5, identity="wrong.test")

        for name in ("zero.test", "nostore.test", "http-age.test"):
            await query("https", name)
            _, diagnostics = await query("https", name)
            assert b"cache=hit" not in diagnostics
            assert received["https", name, 1] == 2

        await query("tls", "alias.test")
        _, diagnostics = await query("tls", "alias.test")
        assert b"cache=hit" in diagnostics and received["tls", "canonical.test", 1] == 1
        await asyncio.sleep(2.1)
        _, diagnostics = await query("tls", "alias.test")
        assert b"cache=hit" not in diagnostics and received["tls", "canonical.test", 1] == 2

    finally:
        https.close()
        tls.close()
        await https.wait_closed()
        await tls.wait_closed()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="zldns-encrypted-") as directory:
        asyncio.run(check(str(Path(sys.argv[1]).resolve()), Path(directory)))
    print("ENCRYPTED_DNS_GATE=PASS")
