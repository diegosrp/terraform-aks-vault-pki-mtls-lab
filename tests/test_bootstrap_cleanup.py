import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(shutil.which("jq"), "jq is required for bootstrap cleanup tests")
class BootstrapCleanupTests(unittest.TestCase):
    """Exercise interrupted bootstrap cleanup with controlled command responses."""

    def setUp(self):
        """Create isolated marker files and extract the cleanup function."""
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.init_file = self.directory / "init.json"
        self.pending = self.directory / "pending"
        self.complete = self.directory / "complete"
        self.revocations = self.directory / "revocations"
        self.init_file.write_text(json.dumps({"root_token": "test-token"}))
        self.pending.touch()
        bootstrap = (
            Path(__file__).resolve().parents[1] / "infra/templates/vault-bootstrap.sh.tftpl"
        ).read_text()
        start = bootstrap.index("finish_bootstrap() {")
        end = bootstrap.index("\n\nif [ -f /var/lib/vault-demo-bootstrap-cleanup-pending ]", start)
        self.function = bootstrap[start:end]

    def cleanup(self, status, revoke_result=0):
        """Run cleanup with simulated token lookup and revocation results."""
        script = """
set -euo pipefail
curl() { printf '%s' "$HTTP_STATUS"; }
vault() { printf 'revoke\\n' >> "$REVOCATIONS"; return "$REVOKE_RESULT"; }
""" + self.function + """
finish_bootstrap "$INIT_FILE" "$PENDING_FILE" "$COMPLETE_FILE"
"""
        env = dict(os.environ, HTTP_STATUS=str(status), REVOKE_RESULT=str(revoke_result),
                   INIT_FILE=str(self.init_file), PENDING_FILE=str(self.pending),
                   COMPLETE_FILE=str(self.complete), REVOCATIONS=str(self.revocations),
                   VAULT_ADDR="https://vault.example", VAULT_CACERT="ca.pem")
        return subprocess.run(["bash", "-c", script], env=env, text=True, capture_output=True)

    def test_active_token_is_revoked_before_initialization_file_is_removed(self):
        """Verify an active bootstrap token is revoked before its file is removed."""
        result = self.cleanup(200)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.revocations.read_text(), "revoke\n")
        self.assertFalse(self.init_file.exists())
        self.assertFalse(self.pending.exists())
        self.assertTrue(self.complete.exists())

    def test_revoked_token_and_missing_file_are_recoverable(self):
        """Allow cleanup to resume after revocation or file removal."""
        result = self.cleanup(403)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.init_file.exists())
        self.assertTrue(self.complete.exists())
        self.assertFalse(self.revocations.exists())
        self.complete.rename(self.pending)
        result = self.cleanup(200)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.complete.exists())

    def test_verification_or_revocation_failure_keeps_pending_material(self):
        """Preserve recovery material when lookup or revocation fails."""
        for status, revoke_result in ((500, 0), (200, 1)):
            with self.subTest(status=status, revoke_result=revoke_result):
                result = self.cleanup(status, revoke_result)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(self.init_file.exists())
                self.assertTrue(self.pending.exists())
                self.assertFalse(self.complete.exists())
