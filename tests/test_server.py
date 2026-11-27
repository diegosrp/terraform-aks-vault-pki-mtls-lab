import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from app import server


class DashboardTests(unittest.TestCase):
    """Verify dashboard mode rendering and safe certificate metadata."""

    def test_vault_mode_shows_only_vault_theme_and_active_mode(self):
        """Show the Vault theme, memory-backed storage, and renewal countdown."""
        with patch.object(server, "USE_VAULT", True):
            page = server.render_page()

        self.assertIn("VAULT PKI ACTIVE", page)
        self.assertIn('class="vault-mode"', page)
        self.assertIn('src="/assets/vault.svg" alt="HashiCorp Vault logo"', page)
        self.assertIn("Memory-backed volume", page)
        self.assertIn('id="countdown" class="status-value" role="timer"', page)
        self.assertNotIn('src="/assets/kubernetes.svg"', page)
        self.assertNotIn("STATIC CERTIFICATE ACTIVE", page)
        self.assertNotIn("Warning: this static certificate", page)

    def test_static_mode_shows_warning_theme_and_active_mode(self):
        """Show static Secret storage and the rotation warning."""
        with patch.object(server, "USE_VAULT", False):
            page = server.render_page()

        self.assertIn("STATIC CERTIFICATE ACTIVE", page)
        self.assertIn('class="static-mode"', page)
        self.assertIn('src="/assets/kubernetes.svg" alt="Kubernetes logo"', page)
        self.assertIn("Kubernetes Secret", page)
        self.assertNotIn('src="/assets/vault.svg"', page)
        self.assertNotIn('id="countdown"', page)
        self.assertIn("does not rotate automatically", page)
        self.assertNotIn("VAULT PKI ACTIVE", page)

    def test_page_does_not_render_private_key_material(self):
        """Ensure the UI does not render private key material."""
        page = server.render_page()

        self.assertNotIn("PRIVATE KEY", page)

    def test_certificate_summary_exposes_the_peer_expiry_as_utc_epoch_seconds(self):
        """Convert the certificate expiry to Unix seconds for the countdown."""
        summary = server.peer_certificate_summary({"notAfter": "Jan  1 00:00:00 2030 GMT"})

        self.assertEqual(summary["not_after"], "Jan  1 00:00:00 2030 GMT")
        self.assertEqual(summary["not_after_epoch"], 1893456000)


class DashboardAssetTests(unittest.TestCase):
    """Exercise dashboard assets and status through an HTTP server."""

    @classmethod
    def setUpClass(cls):
        """Start an ephemeral HTTP server using the dashboard handler."""
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.FrontendHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls):
        """Stop the HTTP server and release its socket."""
        cls.httpd.shutdown()
        cls.thread.join()
        cls.httpd.server_close()

    def test_logos_are_served_as_svg(self):
        """Serve both mode-specific logos as SVG."""
        for name in ("vault", "kubernetes"):
            with self.subTest(name=name):
                with urllib.request.urlopen(f"{self.base_url}/assets/{name}.svg") as response:
                    self.assertEqual(response.headers.get_content_type(), "image/svg+xml")
                    self.assertIn(b"<svg", response.read())

    def test_other_asset_paths_are_not_served(self):
        """Reject paths outside the explicitly mapped logos."""
        with self.assertRaises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(f"{self.base_url}/assets/unknown.svg")
        self.assertEqual(error.exception.code, 404)
        error.exception.close()

    def test_status_returns_503_when_certificates_are_unavailable(self):
        """Report unavailable workload certificates without crashing the handler."""
        with patch.object(server.frontend_tls_context, "get", side_effect=FileNotFoundError("missing")):
            with self.assertRaises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(f"{self.base_url}/api/status")
        self.assertEqual(error.exception.code, 503)
        error.exception.close()


class HealthTests(unittest.TestCase):
    """Check that liveness and listener readiness are independent."""

    def test_readiness_waits_for_listener_without_failing_liveness(self):
        """Keep liveness healthy until the application listener becomes ready."""
        ready = threading.Event()
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.HealthHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(httpd.shutdown)
        base_url = f"http://127.0.0.1:{httpd.server_port}"
        with patch.object(server, "READY", ready):
            with urllib.request.urlopen(f"{base_url}/healthz") as response:
                self.assertEqual(response.status, 200)
            with self.assertRaises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(f"{base_url}/readyz")
            self.assertEqual(error.exception.code, 503)
            error.exception.close()
            ready.set()
            with urllib.request.urlopen(f"{base_url}/readyz") as response:
                self.assertEqual(response.status, 200)


if __name__ == "__main__":
    unittest.main()
