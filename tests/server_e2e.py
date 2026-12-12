"""Exercise the secure listeners with independent clients and a controlled DNS upstream."""

import asyncio
import base64
from collections import Counter
import pathlib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated



def packet(name, qtype, ident=0):
    labels = [label.encode("ascii") for label in name.split(".")]
    question = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    return struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + question + struct.pack("!2H", qtype, 1)


def upstream_reply(query, transport, counts):
    end = query.index(0, 12)
    name = query[13:13 + query[12]].decode()
    qtype, = struct.unpack_from("!H", query, end + 1)
    counts[transport, name] += 1
    if name == "drop":
        return None
    question = query[12:end + 5]
    if name == "fallback" and transport == "udp":
        return query[:2] + struct.pack("!5H", 0x8380, 1, 0, 0, 0) + question
    if qtype == 1:
        data = socket.inet_pton(socket.AF_INET, "203.0.113.44")
    elif qtype == 28:
        data = socket.inet_pton(socket.AF_INET6, "2001:db8::44")
    elif qtype == 16:
        data = b"\x05hello"
    else:
        raise AssertionError(f"unexpected query type {qtype}")
    answer = struct.pack("!HHHIH", 0xC00C, qtype, 1, 30, len(data)) + data
    return query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question + answer


def assert_answer(reply, query, data):
    assert reply[:2] == query[:2]
    assert reply[2:8] == b"\x81\x80\x00\x01\x00\x01"
    assert reply[12:len(query)] == query[12:]
    assert reply.endswith(data)


async def read_message(reader):
    size, = struct.unpack("!H", await reader.readexactly(2))
    return await reader.readexactly(size)


def framed(data):
    return struct.pack("!H", len(data)) + data


class QuicClient(QuicConnectionProtocol):
    alpn = None
    termination = None

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.alpn = event.alpn_protocol
        if isinstance(event, ConnectionTerminated):
            self.termination = event.error_code
        super().quic_event_received(event)


async def quic_exchange(protocol, request):
    reader, writer = await protocol.create_stream()
    writer.write(framed(request))
    writer.write_eof()
    return await read_message(reader)


async def exercise(app, tmp):
    key, cert = tmp / "key.pem", tmp / "cert.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
        "-out", str(cert), "-keyout", str(key),
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    counts = Counter()

    async def upstream_tcp(reader, writer):
        try:
            data = upstream_reply(await read_message(reader), "tcp", counts)
            if data is not None:
                writer.write(framed(data))
                await writer.drain()
        finally:
            writer.close()

    class UpstreamUdp(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, remote):
            reply = upstream_reply(data, "udp", counts)
            if reply is not None:
                # The relay must ignore a response with the wrong transaction ID.
                wrong = (int.from_bytes(reply[:2], "big") ^ 0xFFFF).to_bytes(2, "big")
                self.transport.sendto(wrong + reply[2:], remote)
                if b"\x06bad-id" not in data:
                    self.transport.sendto(reply, remote)

    loop = asyncio.get_running_loop()
    upstream = await asyncio.start_server(upstream_tcp, "::1", 0)
    upstream_port = upstream.sockets[0].getsockname()[1]
    udp, _ = await loop.create_datagram_endpoint(UpstreamUdp, local_addr=("::1", upstream_port))

    def port(kind=socket.SOCK_STREAM):
        with socket.socket(socket.AF_INET, kind) as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    https_port, tls_port, quic_port = port(), port(), port(socket.SOCK_DGRAM)
    config = tmp / "server.toml"
    config.write_text(
        f'[server]\naddresses = ["127.0.0.1", "::1"]\n'
        f'https_port = {https_port}\ntls_port = {tls_port}\nquic_port = {quic_port}\n'
        f'cert_file = "{cert}"\nkey_file = "{key}"\nupstream_address = "::1"\n'
        f'upstream_port = {upstream_port}\ntimeout_ms = 800\n'
    )
    process = await asyncio.create_subprocess_exec(
        app, "serve", "--config", str(config),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )

    context = ssl.create_default_context(cafile=cert)
    a = socket.inet_pton(socket.AF_INET, "203.0.113.44")
    aaaa = socket.inet_pton(socket.AF_INET6, "2001:db8::44")

    async def http(host, request):
        reader, writer = await asyncio.open_connection(host, https_port, ssl=context, server_hostname="localhost")
        try:
            writer.write(request)
            await writer.drain()
            headers = await reader.readuntil(b"\r\n\r\n")
            size = next(int(h.split(b":", 1)[1]) for h in headers.split(b"\r\n") if h.lower().startswith(b"content-length:"))
            return headers, await reader.readexactly(size)
        finally:
            writer.close()
            await writer.wait_closed()

    try:
        ready = await asyncio.wait_for(process.stdout.readline(), 5)
        assert ready == b"ZLDNS_SERVER_READY\n", ready
        req = packet("example.test", 1, 123)
        headers, reply = await http("127.0.0.1", (
            b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\n"
            + f"Content-Length: {len(req)}\r\n\r\n".encode() + req
        ))
        assert b"200 OK" in headers and b"Content-Type: application/dns-message" in headers
        assert_answer(reply, req, a)
        req = packet("example.test", 28)
        encoded = base64.urlsafe_b64encode(req).rstrip(b"=")
        headers, reply = await http("::1", b"GET /dns-query?dns=" + encoded + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert b"200 OK" in headers
        assert_answer(reply, req, aaaa)
        headers, _ = await http("127.0.0.1", b"GET /dns-query?dns=wrong+ HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert b"400 Bad Request" in headers
        print("DOH_GET_POST_IPV4_IPV6=PASS", flush=True)

        dot_context = ssl.create_default_context(cafile=cert)
        dot_context.set_alpn_protocols(["dot"])
        reader, writer = await asyncio.open_connection("::1", tls_port, ssl=dot_context, server_hostname="localhost")
        try:
            assert writer.get_extra_info("ssl_object").selected_alpn_protocol() == "dot"
            first, second = packet("fallback.test", 1, 888), packet("example.test", 16, 999)
            writer.write(framed(first) + framed(second))
            await writer.drain()
            assert_answer(await read_message(reader), first, a)
            assert_answer(await read_message(reader), second, b"\x05hello")
            assert counts["udp", "fallback"] == counts["tcp", "fallback"] == 1
            invalid_reply = packet("bad-id.test", 1, 777)
            writer.write(framed(invalid_reply))
            await writer.drain()
            failure = await read_message(reader)
            assert failure[:2] == invalid_reply[:2] and failure[3] & 15 == 2
        finally:
            writer.close()
            await writer.wait_closed()
        print("DOT_REUSE_TCP_FALLBACK_RESPONSE_MATCHING=PASS", flush=True)

        quic = QuicConfiguration(is_client=True, alpn_protocols=["doq"], server_name="localhost")
        quic.load_verify_locations(cafile=str(cert))
        for address in ("127.0.0.1", "::1"):
            async with connect(address, quic_port, configuration=quic, create_protocol=QuicClient) as protocol:
                assert protocol.alpn == "doq"
                one, two = packet("quic.test", 1), packet("quic.test", 28)
                r1, r2 = await asyncio.gather(quic_exchange(protocol, one), quic_exchange(protocol, two))
                assert_answer(r1, one, a)
                assert_answer(r2, two, aaaa)
                fail = await quic_exchange(protocol, packet("drop.test", 1))
                assert fail[:2] == b"\0\0" and fail[3] & 15 == 2
        print("DOQ_STREAMS_IPV4_IPV6=PASS", flush=True)

        async with connect("127.0.0.1", quic_port, configuration=quic, create_protocol=QuicClient) as protocol:
            _, writer = await protocol.create_stream()
            writer.write(framed(packet("bad.test", 1, 313)))
            writer.write_eof()
            await asyncio.wait_for(protocol.wait_closed(), 3)
            assert protocol.termination == 2, protocol.termination
        print("DOQ_PROTOCOL_ERROR=PASS", flush=True)

        query_config = tmp / "query-quic.toml"
        query_config.write_text(
            f'backend = "quic"\nrecord_type = "a"\n'
            f'[encrypted]\naddress = "127.0.0.1"\nserver_name = "localhost"\n'
            f'port = {quic_port}\nca_file = "{cert}"\n'
        )
        query = await asyncio.create_subprocess_exec(
            app, "query", "example.test", "--config", str(query_config),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await query.communicate()
        assert query.returncode == 0, (stdout, stderr)
        assert b"203.0.113.44" in stdout, stdout
        print("DOQ_NATIVE_CLIENT=PASS", flush=True)

        pqc_dir = tmp / "pqc"
        generated = await asyncio.create_subprocess_exec(
            app, "gen-pqc-cert", str(pqc_dir),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        gen_out, gen_err = await generated.communicate()
        assert generated.returncode == 0, (gen_out, gen_err)
        pqc_port = port(socket.SOCK_DGRAM)
        pqc_tls_port = port()
        pqc_https_port = port()
        pqc_server_config = tmp / "pqc-server.toml"
        pqc_server_config.write_text(
            f'[server]\naddresses = ["127.0.0.1"]\nquic_port = {pqc_port}\n'
            f'tls_port = {pqc_tls_port}\nhttps_port = {pqc_https_port}\n'
            f'cert_file = "{pqc_dir}/cert.pem"\nkey_file = "{pqc_dir}/key.pem"\n'
            f'upstream_address = "::1"\nupstream_port = {upstream_port}\ntimeout_ms = 800\n'
        )
        pqc_process = await asyncio.create_subprocess_exec(
            app, "serve", "--config", str(pqc_server_config),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            pqc_ready = await asyncio.wait_for(pqc_process.stdout.readline(), 5)
            assert pqc_ready == b"ZLDNS_SERVER_READY\n", pqc_ready
            pqc_query_config = tmp / "pqc-query.toml"
            pqc_query_config.write_text(
                f'backend = "quic"\nrecord_type = "a"\n'
                f'[encrypted]\naddress = "127.0.0.1"\nserver_name = "localhost"\n'
                f'port = {pqc_port}\nca_file = "{pqc_dir}/cert.pem"\nallow_mldsa = true\n'
            )
            pqc_query = await asyncio.create_subprocess_exec(
                app, "query", "example.test", "--config", str(pqc_query_config),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            pqc_out, pqc_err = await pqc_query.communicate()
            assert pqc_query.returncode == 0, (pqc_out, pqc_err)
            assert b"203.0.113.44" in pqc_out, pqc_out

            for backend, port_number in (("tls", pqc_tls_port), ("https", pqc_https_port)):
                pqc_tcp_config = tmp / f"pqc-{backend}-query.toml"
                pqc_tcp_config.write_text(
                    f'backend = "{backend}"\nrecord_type = "a"\n'
                    f'[encrypted]\naddress = "127.0.0.1"\nserver_name = "localhost"\n'
                    f'port = {port_number}\nca_file = "{pqc_dir}/cert.pem"\nallow_mldsa = true\n'
                )
                pqc_tcp_query = await asyncio.create_subprocess_exec(
                    app, "query", "example.test", "--config", str(pqc_tcp_config),
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                tcp_out, tcp_err = await pqc_tcp_query.communicate()
                assert pqc_tcp_query.returncode == 0, (backend, tcp_out, tcp_err)
                assert b"203.0.113.44" in tcp_out, (backend, tcp_out)

                pqc_tcp_config.write_text(
                    f'backend = "{backend}"\nrecord_type = "a"\n'
                    f'[encrypted]\naddress = "127.0.0.1"\nserver_name = "localhost"\n'
                    f'port = {port_number}\nca_file = "{pqc_dir}/cert.pem"\nallow_mldsa = false\n'
                )
                rejected = await asyncio.create_subprocess_exec(
                    app, "query", "example.test", "--config", str(pqc_tcp_config),
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                rejected_out, rejected_err = await rejected.communicate()
                assert rejected.returncode == 5, (backend, rejected_out, rejected_err)
                assert b"DisallowedSignatureAlgorithm" in rejected_err, (backend, rejected_err)
        finally:
            pqc_process.terminate()
            await pqc_process.wait()
        pqc_stderr = await pqc_process.stderr.read()
        assert not pqc_stderr.strip(), pqc_stderr
        print("DOQ_MLDSA_EXPERIMENTAL=PASS", flush=True)
        print("DOT_DOH_MLDSA_EXPERIMENTAL=PASS", flush=True)

        chain_dir = tmp / "pqc-chain"
        generated_chain = await asyncio.create_subprocess_exec(
            app, "gen-pqc-chain", str(chain_dir), "localhost", "365",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        chain_gen_out, chain_gen_err = await generated_chain.communicate()
        assert generated_chain.returncode == 0, (chain_gen_out, chain_gen_err)
        chain_port = port(socket.SOCK_DGRAM)
        chain_tls_port = port()
        chain_https_port = port()
        chain_server_config = tmp / "pqc-chain-server.toml"
        chain_server_config.write_text(
            f'[server]\naddresses = ["127.0.0.1"]\nquic_port = {chain_port}\n'
            f'tls_port = {chain_tls_port}\nhttps_port = {chain_https_port}\n'
            f'cert_file = "{chain_dir}/chain.pem"\nkey_file = "{chain_dir}/key.pem"\n'
            f'upstream_address = "::1"\nupstream_port = {upstream_port}\ntimeout_ms = 800\n'
        )
        chain_process = await asyncio.create_subprocess_exec(
            app, "serve", "--config", str(chain_server_config),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            chain_ready = await asyncio.wait_for(chain_process.stdout.readline(), 5)
            assert chain_ready == b"ZLDNS_SERVER_READY\n", chain_ready
            for backend, port_number in (("quic", chain_port), ("tls", chain_tls_port), ("https", chain_https_port)):
                chain_query_config = tmp / f"pqc-chain-{backend}-query.toml"
                chain_query_config.write_text(
                    f'backend = "{backend}"\nrecord_type = "a"\n'
                    f'[encrypted]\naddress = "127.0.0.1"\nserver_name = "localhost"\n'
                    f'port = {port_number}\nca_file = "{chain_dir}/ca.pem"\nallow_mldsa = true\n'
                )
                chain_query = await asyncio.create_subprocess_exec(
                    app, "query", "example.test", "--config", str(chain_query_config),
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                chain_out, chain_err = await chain_query.communicate()
                assert chain_query.returncode == 0, (backend, chain_out, chain_err)
                assert b"203.0.113.44" in chain_out, (backend, chain_out)

            missing_ocsp_config = tmp / "pqc-chain-missing-ocsp-query.toml"
            missing_ocsp_config.write_text(
                f'backend = "tls"\nrecord_type = "a"\n'
                f'[encrypted]\naddress = "127.0.0.1"\nserver_name = "localhost"\n'
                f'port = {chain_tls_port}\nca_file = "{chain_dir}/ca.pem"\nallow_mldsa = true\nrequire_ocsp = true\n'
            )
            missing_ocsp = await asyncio.create_subprocess_exec(
                app, "query", "example.test", "--config", str(missing_ocsp_config),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            missing_out, missing_err = await missing_ocsp.communicate()
            assert missing_ocsp.returncode == 5, (missing_out, missing_err)
            assert b"OcspStapleMissing" in missing_err, missing_err
        finally:
            chain_process.terminate()
            await chain_process.wait()
        chain_stderr = await chain_process.stderr.read()
        assert not chain_stderr.strip(), chain_stderr
        print("PQC_CHAIN_EXPERIMENTAL=PASS", flush=True)

        hierarchy_dir = tmp / "pqc-hierarchy"
        generated_hierarchy = await asyncio.create_subprocess_exec(
            app, "gen-pqc-hierarchy", str(hierarchy_dir), "localhost", "365",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        hierarchy_gen_out, hierarchy_gen_err = await generated_hierarchy.communicate()
        assert generated_hierarchy.returncode == 0, (hierarchy_gen_out, hierarchy_gen_err)
        hierarchy_port = port(socket.SOCK_DGRAM)
        hierarchy_tls_port = port()
        hierarchy_https_port = port()
        hierarchy_server_config = tmp / "pqc-hierarchy-server.toml"
        hierarchy_server_config.write_text(
            f'[server]\naddresses = ["127.0.0.1"]\nquic_port = {hierarchy_port}\n'
            f'tls_port = {hierarchy_tls_port}\nhttps_port = {hierarchy_https_port}\n'
            f'cert_file = "{hierarchy_dir}/chain.pem"\nkey_file = "{hierarchy_dir}/key.pem"\n'
            f'ocsp_file = "{hierarchy_dir}/ocsp.der"\n'
            f'upstream_address = "::1"\nupstream_port = {upstream_port}\ntimeout_ms = 800\n'
        )
        hierarchy_process = await asyncio.create_subprocess_exec(
            app, "serve", "--config", str(hierarchy_server_config),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            hierarchy_ready = await asyncio.wait_for(hierarchy_process.stdout.readline(), 5)
            assert hierarchy_ready == b"ZLDNS_SERVER_READY\n", hierarchy_ready
            for backend, port_number in (("quic", hierarchy_port), ("tls", hierarchy_tls_port), ("https", hierarchy_https_port)):
                hierarchy_query_config = tmp / f"pqc-hierarchy-{backend}-query.toml"
                hierarchy_query_config.write_text(
                    f'backend = "{backend}"\nrecord_type = "a"\n'
                    f'[encrypted]\naddress = "127.0.0.1"\nserver_name = "localhost"\n'
                    f'port = {port_number}\nca_file = "{hierarchy_dir}/ca.pem"\nallow_mldsa = true\nrequire_ocsp = true\ncrl_file = "{hierarchy_dir}/crl.der"\n'
                )
                hierarchy_query = await asyncio.create_subprocess_exec(
                    app, "query", "example.test", "--config", str(hierarchy_query_config),
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                hierarchy_out, hierarchy_err = await hierarchy_query.communicate()
                assert hierarchy_query.returncode == 0, (backend, hierarchy_out, hierarchy_err)
                assert b"203.0.113.44" in hierarchy_out, (backend, hierarchy_out)

            revoked_crl_config = tmp / "pqc-revoked-crl-query.toml"
            revoked_crl_config.write_text(
                f'backend = "tls"\nrecord_type = "a"\n'
                f'[encrypted]\naddress = "127.0.0.1"\nserver_name = "localhost"\n'
                f'port = {hierarchy_tls_port}\nca_file = "{hierarchy_dir}/ca.pem"\n'
                f'allow_mldsa = true\nrequire_ocsp = true\ncrl_file = "{hierarchy_dir}/crl-revoked.der"\n'
            )
            revoked_crl = await asyncio.create_subprocess_exec(
                app, "query", "example.test", "--config", str(revoked_crl_config),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            revoked_out, revoked_err = await revoked_crl.communicate()
            assert revoked_crl.returncode == 5, (revoked_out, revoked_err)
            assert b"CertificateRevoked" in revoked_err, revoked_err
        finally:
            hierarchy_process.terminate()
            await hierarchy_process.wait()
        hierarchy_stderr = await hierarchy_process.stderr.read()
        assert not hierarchy_stderr.strip(), hierarchy_stderr
        print("PQC_INTERMEDIATE_EXPERIMENTAL=PASS", flush=True)
        print("PQC_OCSP_EXPERIMENTAL=PASS", flush=True)
        print("PQC_CRL_EXPERIMENTAL=PASS", flush=True)

        idle_reader, idle_writer = await asyncio.open_connection("127.0.0.1", tls_port, ssl=context, server_hostname="localhost")
        try:
            process.terminate()
            assert await asyncio.wait_for(process.wait(), 3) == 0
            try:
                assert await asyncio.wait_for(idle_reader.read(1), 3) == b""
            except (ConnectionResetError, asyncio.IncompleteReadError):
                # A reset also proves the idle connection was not left half-open;
                # some kernels surface shutdown as RST instead of FIN.
                pass
        finally:
            idle_writer.close()
        stderr_text = await process.stderr.read()
        assert not stderr_text.strip(), stderr_text
        print("DNS_SERVER_GATE=PASS", flush=True)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
        stderr = await process.stderr.read()
        if stderr:
            print(stderr.decode(), file=sys.stderr)
        udp.close()
        upstream.close()
        await upstream.wait_closed()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="zldns-server-") as directory:
        asyncio.run(asyncio.wait_for(exercise(str(pathlib.Path(sys.argv[1]).resolve()), pathlib.Path(directory)), 60))
