import http.client
import contextlib
import io
import json
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from app import server


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for mTLS integration tests")
class ClientIdentityTests(unittest.TestCase):
    """Exercise real TLS handshakes with local identities, without Kubernetes."""

    @classmethod
    def setUpClass(cls):
        """Generate a CA and test identities, then start the backend."""
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp_dir.cleanup)
        cls.directory = Path(cls.temp_dir.name)

        def openssl(*args):
            """Run OpenSSL while retaining errors for test failures."""
            subprocess.run(
                ["openssl", *args],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )

        def key(name):
            """Generate an EC private key for one test identity."""
            path = cls.directory / f"{name}.key"
            openssl("ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", str(path))
            return path

        ca_key = key("ca")
        ca_cert = cls.directory / "ca.crt"
        openssl(
            "req", "-new", "-x509", "-key", str(ca_key), "-subj", "/CN=Test CA",
            "-days", "1", "-out", str(ca_cert),
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        )

        def issue(name, common_name, dns_name, usage):
            """Issue a test certificate with the requested SAN and TLS purpose."""
            private_key = key(name)
            csr = cls.directory / f"{name}.csr"
            cert = cls.directory / f"{name}.crt"
            extensions = cls.directory / f"{name}.ext"
            lines = [
                "basicConstraints=critical,CA:FALSE",
                "keyUsage=critical,digitalSignature",
                f"extendedKeyUsage={usage}",
                "subjectKeyIdentifier=hash",
                "authorityKeyIdentifier=keyid,issuer",
            ]
            if dns_name:
                lines.append(f"subjectAltName=DNS:{dns_name}")
            extensions.write_text("\n".join(lines) + "\n")
            openssl("req", "-new", "-key", str(private_key), "-subj", f"/CN={common_name}", "-out", str(csr))
            openssl(
                "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
                "-set_serial", str(len(name) + 100), "-days", "1",
                "-extfile", str(extensions), "-out", str(cert),
            )
            return cert, private_key

        backend_cert, backend_key = issue("backend", "localhost", "localhost", "serverAuth")
        cls.clients = {
            "frontend": issue("frontend", server.EXPECTED_CLIENT_DNS, server.EXPECTED_CLIENT_DNS, "clientAuth"),
            "other": issue("other", "other", "other.vault-mtls-demo.svc.cluster.local", "clientAuth"),
            "cn_only": issue("cn_only", server.EXPECTED_CLIENT_DNS, None, "clientAuth"),
        }

        backend_dir = cls.directory / "backend"
        backend_dir.mkdir()
        shutil.copyfile(backend_cert, backend_dir / "tls.crt")
        shutil.copyfile(backend_key, backend_dir / "tls.key")
        shutil.copyfile(ca_cert, backend_dir / "ca.crt")
        cls.ca_cert = ca_cert
        cert_dir_patch = patch.object(server, "CERT_DIR", str(backend_dir))
        cert_dir_patch.start()
        cls.addClassCleanup(cert_dir_patch.stop)

        cls.httpd = server.RotatingMTLSServer(("127.0.0.1", 0), server.BackendHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.addClassCleanup(cls.httpd.server_close)
        cls.addClassCleanup(cls.thread.join)
        cls.addClassCleanup(cls.httpd.shutdown)

    def request(self, client):
        """Perform one HTTPS request with the selected client certificate, or without one."""
        context = ssl.create_default_context(cafile=str(self.ca_cert))
        if client:
            certificate, private_key = self.clients[client]
            context.load_cert_chain(str(certificate), str(private_key))
        connection = http.client.HTTPSConnection("localhost", self.httpd.server_port, context=context, timeout=5)
        self.addCleanup(connection.close)
        connection.connect()
        negotiated_version = connection.sock.version()
        connection.request("GET", "/check")
        response = connection.getresponse()
        return response.status, response.read(), negotiated_version

    def test_authorized_frontend_san_succeeds(self):
        """Accept the expected frontend DNS SAN and report handshake details."""
        status, body, negotiated_version = self.request("frontend")

        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["authorized_client_dns"], server.EXPECTED_CLIENT_DNS)
        self.assertIsNotNone(negotiated_version)
        self.assertEqual(payload["tls_version"], negotiated_version)

    def test_other_client_signed_by_the_same_ca_is_forbidden(self):
        """Reject a trusted client whose DNS SAN is not authorized."""
        status, _, _ = self.request("other")
        self.assertEqual(status, 403)

    def test_expected_common_name_without_san_is_forbidden(self):
        """Reject a matching common name without the required DNS SAN."""
        status, _, _ = self.request("cn_only")
        self.assertEqual(status, 403)

    def test_rotation_retains_last_valid_context_until_key_matches(self):
        """Keep the previous context until the replacement certificate and key match."""
        frontend_cert, frontend_key = self.clients["frontend"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            backend = self.directory / "backend"
            for name in ("tls.crt", "tls.key", "ca.crt"):
                shutil.copyfile(backend / name, path / name)
            with patch.object(server, "CERT_DIR", directory):
                cache = server.TLSContextCache(server_side=True)
                original = cache.get()
                shutil.copyfile(frontend_cert, path / "tls.crt")
                with contextlib.redirect_stderr(io.StringIO()) as errors:
                    self.assertIs(cache.get(), original)
                self.assertIn("Certificate reload failed", errors.getvalue())
                shutil.copyfile(frontend_key, path / "tls.key")
                self.assertIsNot(cache.get(), original)

