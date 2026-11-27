import base64
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path


@unittest.skipUnless(
    shutil.which("vault") and shutil.which("openssl"),
    "Vault and OpenSSL are required for PKI integration tests",
)
class VaultRoleTests(unittest.TestCase):
    """Exercise bootstrap PKI and viewer policy against a disposable local Vault."""

    @classmethod
    def setUpClass(cls):
        """Start local Vault and apply the PKI roles and viewer policy from bootstrap."""
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp_dir.cleanup)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        cls.env = os.environ.copy()
        cls.env.update({
            "VAULT_ADDR": f"http://127.0.0.1:{port}",
            "VAULT_TOKEN": secrets.token_urlsafe(24),
        })
        cls.env["VAULT_DEV_ROOT_TOKEN_ID"] = cls.env["VAULT_TOKEN"]
        process = subprocess.Popen(
            ["vault", "server", "-dev", f"-dev-listen-address=127.0.0.1:{port}"],
            cwd=cls.temp_dir.name,
            env=cls.env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        def stop_vault():
            """Terminate the disposable Vault process even when a test fails."""
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)

        cls.addClassCleanup(stop_vault)
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError(f"Local Vault exited with status {process.returncode}")
            try:
                with urllib.request.urlopen(f"{cls.env['VAULT_ADDR']}/v1/sys/health", timeout=1):
                    break
            except (urllib.error.URLError, TimeoutError):
                time.sleep(0.1)
        else:
            raise RuntimeError("Local Vault did not become ready")

        cls.vault("secrets", "enable", "pki")
        cls.vault("write", "pki/root/generate/internal", "common_name=Test CA", "ttl=24h")
        # Apply the same role definitions used in deployment, excluding unrelated VM setup commands.
        bootstrap = (
            Path(__file__).resolve().parents[1] / "infra/templates/vault-bootstrap.sh.tftpl"
        ).read_text()
        start = bootstrap.index("vault write pki/roles/frontend")
        end = bootstrap.index("\n\nvault policy write frontend", start)
        subprocess.run(
            ["bash", "-eu", "-c", bootstrap[start:end]],
            env=cls.env,
            cwd=cls.temp_dir.name,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        start = bootstrap.index("vault policy write pki-viewer")
        end = bootstrap.index("\n\nvault write auth/jwt/role/frontend", start)
        subprocess.run(
            ["bash", "-eu", "-c", bootstrap[start:end]],
            env=cls.env,
            cwd=cls.temp_dir.name,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )

    @classmethod
    def vault(cls, *args, check=True):
        """Run one Vault CLI command against the isolated development server."""
        return subprocess.run(
            ["vault", *args],
            env=cls.env,
            cwd=cls.temp_dir.name,
            check=check,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def issue(self, role, *args, check=True):
        """Request a leaf certificate from the selected workload role."""
        return self.vault("write", "-format=json", f"pki/issue/{role}", *args, check=check)

    @unittest.skipUnless(shutil.which("jq") and shutil.which("curl"), "jq and curl are required")
    def test_bootstrap_cleanup_revokes_and_recovers_with_real_vault(self):
        """Revoke an active token and resume cleanup after prior revocation."""
        bootstrap = (
            Path(__file__).resolve().parents[1] / "infra/templates/vault-bootstrap.sh.tftpl"
        ).read_text()
        start = bootstrap.index("finish_bootstrap() {")
        end = bootstrap.index("\n\nif [ -f /var/lib/vault-demo-bootstrap-cleanup-pending ]", start)
        function = bootstrap[start:end].replace("%%{http_code}", "%{http_code}")
        for already_revoked in (False, True):
            with self.subTest(already_revoked=already_revoked), tempfile.TemporaryDirectory() as directory:
                token = json.loads(self.vault(
                    "token", "create", "-orphan", "-policy=root", "-format=json"
                ).stdout)["auth"]["client_token"]
                if already_revoked:
                    self.vault("token", "revoke", token)
                init_file = Path(directory) / "init.json"
                pending = Path(directory) / "pending"
                complete = Path(directory) / "complete"
                ca_file = Path(directory) / "ca.pem"
                ca_file.write_text(self.vault("read", "-field=certificate", "pki/cert/ca").stdout)
                init_file.write_text(json.dumps({"root_token": token}))
                pending.touch()
                env = dict(self.env, VAULT_CACERT=str(ca_file),
                           INIT_FILE=str(init_file), PENDING_FILE=str(pending),
                           COMPLETE_FILE=str(complete))
                result = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c",
                     function + '\nfinish_bootstrap "$INIT_FILE" "$PENDING_FILE" "$COMPLETE_FILE"'],
                    env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(complete.exists())
                self.assertFalse(init_file.exists())
                self.assertFalse(pending.exists())
                request = urllib.request.Request(
                    f"{self.env['VAULT_ADDR']}/v1/auth/token/lookup-self",
                    headers={"X-Vault-Token": token},
                )
                with self.assertRaises(urllib.error.HTTPError) as error:
                    urllib.request.urlopen(request)
                self.assertEqual(error.exception.code, 403)
                error.exception.close()

    def test_roles_issue_only_their_own_dns_name_and_tls_purpose(self):
        """Issue each workload's DNS identity with its intended TLS purpose."""
        for role, expected_purpose in (("frontend", "TLS Web Client Authentication"),
                                       ("backend", "TLS Web Server Authentication")):
            name = f"{role}.vault-mtls-demo.svc.cluster.local"
            with self.subTest(role=role):
                result = self.issue(role, f"common_name={name}", "ttl=1h")
                certificate = json.loads(result.stdout)["data"]["certificate"]
                extensions = subprocess.run(
                    ["openssl", "x509", "-noout", "-ext", "subjectAltName,extendedKeyUsage"],
                    input=certificate,
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                ).stdout
                self.assertIn(f"DNS:{name}", extensions)
                self.assertIn(expected_purpose, extensions)
                other_purpose = (
                    "TLS Web Server Authentication" if role == "frontend"
                    else "TLS Web Client Authentication"
                )
                self.assertNotIn(other_purpose, extensions)

    def test_roles_reject_other_names_and_sans(self):
        """Reject cross-workload, wildcard, additional DNS, and IP identities."""
        frontend = "frontend.vault-mtls-demo.svc.cluster.local"
        backend = "backend.vault-mtls-demo.svc.cluster.local"
        cases = (
            ("frontend", f"common_name={backend}"),
            ("backend", f"common_name={frontend}"),
            ("frontend", "common_name=localhost"),
            ("frontend", f"common_name=*.{frontend}"),
            ("frontend", f"common_name={frontend}", f"alt_names={backend}"),
            ("frontend", f"common_name={frontend}", "ip_sans=127.0.0.1"),
        )
        for role, *args in cases:
            with self.subTest(role=role, args=args):
                result = self.issue(role, *args, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("not allowed", result.stderr.lower())

    def test_viewer_can_read_certificates_but_cannot_issue_or_revoke(self):
        """Allow PKI inspection without allowing issuance or revocation."""
        issued = json.loads(self.issue(
            "frontend", "common_name=frontend.vault-mtls-demo.svc.cluster.local"
        ).stdout)["data"]
        token = json.loads(self.vault(
            "token", "create", "-format=json", "-policy=pki-viewer", "-ttl=5m"
        ).stdout)["auth"]["client_token"]
        env = dict(self.env, VAULT_TOKEN=token)

        def viewer(*args):
            """Run a Vault command using the restricted viewer token."""
            return subprocess.run(
                ["vault", *args], env=env, cwd=self.temp_dir.name, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )

        for args in (
            ("read", "sys/internal/ui/mounts"),
            ("list", "pki/certs"),
            ("read", f"pki/cert/{issued['serial_number']}"),
            ("read", "pki/roles/frontend"),
            ("list", "pki/issuers"),
            ("read", "pki/config/urls"),
        ):
            with self.subTest(args=args):
                result = viewer(*args)
                self.assertEqual(result.returncode, 0, result.stderr)

        for args in (
            ("write", "pki/issue/frontend",
             "common_name=frontend.vault-mtls-demo.svc.cluster.local"),
            ("write", "pki/revoke", f"serial_number={issued['serial_number']}"),
        ):
            with self.subTest(args=args):
                result = viewer(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("permission denied", result.stderr.lower())

    def test_viewer_jwt_requires_its_service_account_and_audience(self):
        """Bind viewer login to the expected service account and audience."""
        private_key = Path(self.temp_dir.name) / "jwt-key.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
             "rsa_keygen_bits:2048", "-out", str(private_key)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        public_key = subprocess.run(
            ["openssl", "pkey", "-in", str(private_key), "-pubout"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ).stdout
        self.vault("auth", "enable", "jwt")
        subprocess.run(
            ["vault", "write", "auth/jwt/config", "-"],
            input=json.dumps({"jwt_validation_pubkeys": [public_key], "bound_issuer": "test"}),
            env=self.env, cwd=self.temp_dir.name, check=True, text=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        bootstrap = (
            Path(__file__).resolve().parents[1] / "infra/templates/vault-bootstrap.sh.tftpl"
        ).read_text()
        start = bootstrap.index("vault write auth/jwt/role/pki-viewer")
        end = bootstrap.index("\n\n# Enable local audit", start)
        subprocess.run(
            ["bash", "-eu", "-c", bootstrap[start:end]],
            env=self.env, cwd=self.temp_dir.name, check=True, text=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )

        def encoded(value):
            """Encode a JWT component without Base64 padding."""
            return base64.urlsafe_b64encode(value).rstrip(b"=")

        def login(subject, audience):
            """Sign a test JWT and submit it to the viewer login role."""
            claims = {
                "iss": "test", "sub": subject, "aud": [audience],
                "iat": int(time.time()), "exp": int(time.time()) + 600,
            }
            message = b".".join((
                encoded(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()),
                encoded(json.dumps(claims).encode()),
            ))
            signature = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(private_key)],
                input=message, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            ).stdout
            request = urllib.request.Request(
                f"{self.env['VAULT_ADDR']}/v1/auth/jwt/login",
                data=json.dumps({
                    "role": "pki-viewer",
                    "jwt": (message + b"." + encoded(signature)).decode(),
                }).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request) as response:
                return json.load(response)

        subject = "system:serviceaccount:vault-mtls-demo:vault-ui"
        self.assertIn("pki-viewer", login(subject, "vault")["auth"]["policies"])
        for invalid_subject, invalid_audience in (
            ("system:serviceaccount:vault-mtls-demo:frontend", "vault"),
            (subject, "other"),
        ):
            with self.subTest(subject=invalid_subject, audience=invalid_audience):
                with self.assertRaises(urllib.error.HTTPError) as error:
                    login(invalid_subject, invalid_audience)
                self.assertEqual(error.exception.code, 400)
                error.exception.close()
