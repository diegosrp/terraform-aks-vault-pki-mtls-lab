import asyncio
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import vault_proxy


class VaultProxyTests(unittest.IsolatedAsyncioTestCase):
    """Verify that the proxy relays bytes without terminating TLS."""

    async def test_forwards_bytes_without_modifying_them(self):
        """Relay arbitrary bytes between a client and a test upstream."""
        async def upstream(reader, writer):
            """Return reversed bytes to distinguish the upstream response."""
            data = await reader.read(1024)
            writer.write(data[::-1])
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        upstream_server = await asyncio.start_server(upstream, "127.0.0.1", 0)
        self.addAsyncCleanup(upstream_server.wait_closed)
        self.addCleanup(upstream_server.close)
        upstream_port = upstream_server.sockets[0].getsockname()[1]
        with patch.dict(os.environ, {"VAULT_ADDRESS": f"https://127.0.0.1:{upstream_port}"}):
            proxy = await asyncio.start_server(vault_proxy.handle_client, "127.0.0.1", 0)
            try:
                port = proxy.sockets[0].getsockname()[1]
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(b"\x00TLS bytes\xff")
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"\xffsetyb SLT\x00")
                writer.close()
                await writer.wait_closed()
            finally:
                proxy.close()
                await proxy.wait_closed()

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for the TLS proxy test")
    async def test_preserves_end_to_end_tls_and_localhost_hostname(self):
        """Verify TLS and localhost hostname validation across the proxy."""
        async def upstream(reader, writer):
            """Read an encrypted request and send the expected response."""
            self.assertEqual(await reader.read(1024), b"request")
            writer.write(b"response")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        with tempfile.TemporaryDirectory() as directory:
            certificate = Path(directory) / "cert.pem"
            key = Path(directory) / "key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(key), "-out", str(certificate), "-days", "1",
                 "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.load_cert_chain(certificate, key)
            upstream_server = await asyncio.start_server(upstream, "127.0.0.1", 0, ssl=server_tls)
            upstream_port = upstream_server.sockets[0].getsockname()[1]
            with patch.dict(os.environ, {"VAULT_ADDRESS": f"https://127.0.0.1:{upstream_port}"}):
                proxy = await asyncio.start_server(vault_proxy.handle_client, "127.0.0.1", 0)
                try:
                    port = proxy.sockets[0].getsockname()[1]
                    client_tls = ssl.create_default_context(cafile=str(certificate))
                    reader, writer = await asyncio.open_connection(
                        "127.0.0.1", port, ssl=client_tls, server_hostname="localhost"
                    )
                    writer.write(b"request")
                    await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"response")
                    writer.close()
                    await writer.wait_closed()
                finally:
                    proxy.close()
                    upstream_server.close()
                    await proxy.wait_closed()
                    await upstream_server.wait_closed()
