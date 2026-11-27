import contextlib
import importlib.util
import io
import json
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch


path = Path(__file__).resolve().parents[1] / "scripts" / "vault_ui.py"
spec = importlib.util.spec_from_file_location("vault_ui", path)
vault_ui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vault_ui)


class VaultUiTests(unittest.TestCase):
    """Exercise Vault UI authentication and tunnel cleanup with mocked tools."""

    def test_success_uses_temporary_token_and_cleans_up_tunnel(self):
        """Exchange the JWT for a viewer token and stop the tunnel on interruption."""
        proxy = MagicMock()
        proxy.poll.return_value = None
        proxy.wait.side_effect = [KeyboardInterrupt, 0]
        health = io.BytesIO(b"{}")
        login = io.BytesIO(json.dumps({"auth": {"client_token": "viewer-token"}}).encode())
        output = io.StringIO()
        with (
            patch.object(vault_ui.shutil, "which", return_value="/tool"),
            patch.object(vault_ui, "output", return_value="example"),
            patch.object(vault_ui.ssl, "create_default_context"),
            patch.object(vault_ui, "run", return_value="service-account-jwt") as run,
            patch.object(vault_ui.subprocess, "Popen", return_value=proxy),
            patch.object(vault_ui.urllib.request, "urlopen", side_effect=[health, login]) as urlopen,
            patch.object(vault_ui.webbrowser, "open", return_value=True),
            contextlib.redirect_stdout(output),
        ):
            with self.assertRaises(KeyboardInterrupt):
                vault_ui.main()

        payload = json.loads(urlopen.call_args_list[1].args[0].data)
        self.assertEqual(payload, {"role": "pki-viewer", "jwt": "service-account-jwt"})
        self.assertIn("viewer-token", output.getvalue())
        self.assertNotIn("service-account-jwt", output.getvalue())
        self.assertTrue(any("create" in call.args for call in run.call_args_list))
        proxy.terminate.assert_called_once()

    def test_tls_failure_does_not_request_a_token(self):
        """Avoid requesting a token when Vault TLS verification fails."""
        proxy = MagicMock()
        proxy.poll.return_value = None
        with (
            patch.object(vault_ui.shutil, "which", return_value="/tool"),
            patch.object(vault_ui, "output", return_value="example"),
            patch.object(vault_ui.ssl, "create_default_context"),
            patch.object(vault_ui, "run") as run,
            patch.object(vault_ui.subprocess, "Popen", return_value=proxy),
            patch.object(
                vault_ui.urllib.request, "urlopen",
                side_effect=urllib.error.URLError("certificate verify failed"),
            ),
            patch.object(vault_ui.time, "sleep"),
        ):
            with self.assertRaisesRegex(RuntimeError, "certificate verify failed"):
                vault_ui.main()

        self.assertFalse(any("create" in call.args for call in run.call_args_list))
        proxy.terminate.assert_called_once()
