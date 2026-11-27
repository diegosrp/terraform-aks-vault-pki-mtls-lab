#!/usr/bin/env python3
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
URL = "https://localhost:8200"


def run(*args, env=None):
    """Run a local CLI from the repository root and return its trimmed output."""
    return subprocess.run(
        args, cwd=ROOT, env=env, check=True, text=True, stdout=subprocess.PIPE
    ).stdout.strip()


def output(name):
    """Read an infrastructure output from the local Terraform state."""
    return run("terraform", "-chdir=infra", "output", "-raw", name)


def main():
    """Open a private Vault UI tunnel and obtain a short-lived read-only token."""
    for tool in ("az", "terraform", "kubectl", "kubelogin"):
        if not shutil.which(tool):
            raise RuntimeError(f"Required command not found: {tool}")

    ca = output("vault_ca_certificate_pem")
    context = ssl.create_default_context(cadata=ca)
    # Keep the UI tunnel's AKS credentials separate from the user's current kubeconfig.
    with tempfile.TemporaryDirectory(prefix="vault-ui-") as temp_dir:
        env = os.environ.copy()
        env["KUBECONFIG"] = str(Path(temp_dir) / "config")
        run(
            "az", "aks", "get-credentials", "--resource-group",
            output("resource_group_name"), "--name", output("aks_name"),
            "--file", env["KUBECONFIG"], env=env,
        )
        run("kubelogin", "convert-kubeconfig", "-l", "azurecli", env=env)
        run(
            "kubectl", "-n", "vault-mtls-demo", "rollout", "status",
            "deployment/vault-proxy", "--timeout=120s", env=env,
        )
        proxy = subprocess.Popen(
            [
                "kubectl", "-n", "vault-mtls-demo", "port-forward",
                "--address=127.0.0.1", "deployment/vault-proxy", "8200:8200",
            ],
            cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
        )
        try:
            last_error = None
            for _ in range(60):
                if proxy.poll() is not None:
                    raise RuntimeError("kubectl port-forward exited; check whether port 8200 is in use")
                try:
                    with urllib.request.urlopen(
                        f"{URL}/v1/sys/health", context=context, timeout=2
                    ):
                        break
                except urllib.error.HTTPError as error:
                    raise RuntimeError(f"Vault health check failed: HTTP {error.code}") from error
                except (urllib.error.URLError, TimeoutError) as error:
                    last_error = error
                    time.sleep(0.5)
            else:
                raise RuntimeError(f"Vault did not become reachable through the tunnel: {last_error}")

            # Exchange the dedicated ServiceAccount JWT for a short-lived viewer token.
            jwt = run(
                "kubectl", "-n", "vault-mtls-demo", "create", "token", "vault-ui",
                "--audience=vault", "--duration=10m", env=env,
            )
            request = urllib.request.Request(
                f"{URL}/v1/auth/jwt/login",
                data=json.dumps({"role": "pki-viewer", "jwt": jwt}).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request, context=context, timeout=10) as response:
                token = json.load(response)["auth"]["client_token"]
            print(
                f"\nVault UI: {URL}/ui/\n"
                "Select Token and paste this short-lived, read-only token:\n"
                f"{token}\n"
                "The token expires after 5 minutes. Do not share it.\n"
                "Trust the lab CA in your browser if prompted; see the README.\n"
                "Press Ctrl+C to close the tunnel.",
                flush=True,
            )
            if not webbrowser.open(f"{URL}/ui/"):
                print("Open the URL above in your browser.", flush=True)
            proxy.wait()
            raise RuntimeError(f"kubectl port-forward exited with status {proxy.returncode}")
        finally:
            # Do not leave the private tunnel running after an error or interrupt.
            if proxy.poll() is None:
                proxy.terminate()
                try:
                    proxy.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proxy.kill()
                    proxy.wait()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nVault UI tunnel closed.", file=sys.stderr)
    except (RuntimeError, subprocess.CalledProcessError, urllib.error.URLError) as error:
        print(f"Vault UI access failed: {error}", file=sys.stderr)
        sys.exit(1)
