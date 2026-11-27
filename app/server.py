import html
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


# Read mode and service settings from the pod environment; mount certificate material at a fixed path.
ROLE = os.environ.get("ROLE", "frontend")
USE_VAULT = os.environ.get("USE_VAULT", "true").lower() == "true"
BACKEND_URL = os.environ.get(
    "BACKEND_URL",
    "https://backend.vault-mtls-demo.svc.cluster.local:8443",
)
EXPECTED_CLIENT_DNS = os.environ.get(
    "EXPECTED_CLIENT_DNS",
    "frontend.vault-mtls-demo.svc.cluster.local",
)
CERT_DIR = "/certs"
ASSET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
LOGO_FILES = {
    "/assets/vault.svg": "vault.svg",
    "/assets/kubernetes.svg": "kubernetes.svg",
}
READY = threading.Event()


def certificate_files_exist():
    """Return whether the certificate, private key, and trusted CA have all been delivered."""
    required = ["tls.crt", "tls.key", "ca.crt"]
    return all(os.path.isfile(os.path.join(CERT_DIR, name)) for name in required)


def wait_for_certificates(timeout_seconds=600):
    """Wait for Vault Agent to render certificates before starting the mTLS listener."""
    deadline = time.monotonic() + timeout_seconds
    while not certificate_files_exist():
        if time.monotonic() >= deadline:
            raise RuntimeError("Workload certificate files were not delivered in time.")
        time.sleep(2)


def peer_certificate_summary(cert):
    """Extract display-safe identity and expiry details without exposing private-key material."""
    def flatten(entries):
        """Flatten the subject or issuer tuples returned by Python's TLS API."""
        return ", ".join(
            f"{key}={value}"
            for group in entries
            for key, value in group
        )

    not_after = cert.get("notAfter")
    return {
        "issuer": flatten(cert.get("issuer", ())),
        "serial_number": cert.get("serialNumber", "unavailable"),
        "not_after": not_after or "unavailable",
        "not_after_epoch": ssl.cert_time_to_seconds(not_after) if not_after else None,
        "subject": flatten(cert.get("subject", ())),
    }


class TLSContextCache:
    """Keep the last valid certificate pair while Agent replaces its files."""

    def __init__(self, server_side):
        """Choose the TLS role and initialize an empty, thread-safe cache."""
        self.server_side = server_side
        self.context = None
        self.lock = threading.Lock()

    def get(self):
        """Reload certificate files or retain the last valid context on an incomplete update."""
        with self.lock:
            try:
                ca_file = os.path.join(CERT_DIR, "ca.crt")
                if self.server_side:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_verify_locations(cafile=ca_file)
                    context.verify_mode = ssl.CERT_REQUIRED
                else:
                    context = ssl.create_default_context(cafile=ca_file)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.load_cert_chain(
                    certfile=os.path.join(CERT_DIR, "tls.crt"),
                    keyfile=os.path.join(CERT_DIR, "tls.key"),
                )
            except OSError as error:
                if self.context is None:
                    raise
                print(f"Certificate reload failed; using last valid TLS context: {error}", file=sys.stderr, flush=True)
                return self.context
            self.context = context
            return context


frontend_tls_context = TLSContextCache(server_side=False)


class HealthHandler(BaseHTTPRequestHandler):
    """Serve the non-TLS health endpoint used by Kubernetes probes."""

    def do_GET(self):
        """Report liveness independently from application listener readiness."""
        if self.path == "/readyz" and not READY.is_set():
            self.send_error(503, "Application listener is not ready")
            return
        if self.path not in ("/healthz", "/readyz"):
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, _format, *_args):
        """Suppress repetitive probe request logs."""
        return


class BackendHandler(BaseHTTPRequestHandler):
    """Require a trusted client certificate and authorize only the frontend DNS SAN."""

    def do_GET(self):
        """Return handshake details only for the authorized frontend certificate."""
        # Expose only the mTLS verification endpoint; reject every other route.
        if self.path != "/check":
            self.send_error(404)
            return

        connection = self.connection
        if not isinstance(connection, ssl.SSLSocket):
            self.send_error(403)
            return

        peer = connection.getpeercert()
        if not peer or ("DNS", EXPECTED_CLIENT_DNS) not in peer.get("subjectAltName", ()):
            self.send_error(403)
            return

        payload = {
            "handshake": "mutual TLS succeeded",
            "authorized_client_dns": EXPECTED_CLIENT_DNS,
            "tls_version": connection.version(),
            "client_certificate": peer_certificate_summary(peer),
            "service": "backend",
        }
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        """Suppress default HTTP access logs for the demo endpoint."""
        return


class RotatingMTLSServer(ThreadingHTTPServer):
    """Create a fresh TLS server context per connection to pick up rotated certificate files."""

    def __init__(self, *args, **kwargs):
        """Create a server-side TLS cache for accepted connections."""
        self.tls_context = TLSContextCache(server_side=True)
        super().__init__(*args, **kwargs)

    def get_request(self):
        """Wrap each accepted socket with the current valid server TLS context."""
        connection, address = super().get_request()
        try:
            return self.tls_context.get().wrap_socket(
                connection,
                server_side=True,
                do_handshake_on_connect=False,
            ), address
        except (OSError, ValueError):
            connection.close()
            raise


class FrontendHandler(BaseHTTPRequestHandler):
    """Serve the dashboard and proxy its status request to the mTLS-protected backend."""

    def do_GET(self):
        """Route dashboard, asset, health, and backend-status requests."""
        # Serve only bundled logos, health/status endpoints, and the dashboard page.
        if self.path in LOGO_FILES:
            with open(os.path.join(ASSET_DIR, LOGO_FILES[self.path]), "rb") as logo:
                body = logo.read()
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"ok")
            return

        if self.path == "/api/status":
            self.send_status()
            return

        if self.path != "/":
            self.send_error(404)
            return

        body = render_page().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_status(self):
        """Call the backend with the current client certificate and return its handshake details."""
        try:
            context = frontend_tls_context.get()
            with urllib.request.urlopen(
                BACKEND_URL + "/check",
                context=context,
                timeout=5,
            ) as response:
                status = json.loads(response.read())
                status["mode"] = "Vault PKI" if USE_VAULT else "Static certificate"
                status["certificate_ttl"] = "1 hour (renewed by Vault Agent)" if USE_VAULT else "Long-lived, manually rotated"
                body = json.dumps(status).encode()
                self.send_response(200)
        except (OSError, ssl.SSLError, urllib.error.URLError, TimeoutError, ValueError):
            body = json.dumps({
                "error": "The mTLS handshake is not ready. Check certificate delivery and workload status.",
                "mode": "Vault PKI" if USE_VAULT else "Static certificate",
            }).encode()
            self.send_response(503)

        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        """Suppress default HTTP access logs for the dashboard."""
        return


def render_page():
    """Render a dashboard whose theme and certificate details reflect the selected mode."""
    mode_name = "Vault PKI" if USE_VAULT else "Static certificate"
    mode_tag = "VAULT PKI ACTIVE" if USE_VAULT else "STATIC CERTIFICATE ACTIVE"
    brand = "HashiCorp Vault" if USE_VAULT else "Kubernetes"
    logo = "/assets/vault.svg" if USE_VAULT else "/assets/kubernetes.svg"
    source = "Vault PKI" if USE_VAULT else "Kubernetes Secret"
    lifetime = "1 hour" if USE_VAULT else "1 year"
    rotation = "Automatic" if USE_VAULT else "Manual"
    description = (
        "Vault issues short-lived certificates, and Vault Agent replaces them automatically."
        if USE_VAULT
        else "This demonstration uses a long-lived certificate stored as a Kubernetes Secret."
    )
    warning = (
        ""
        if USE_VAULT
        else '<div class="warning">Warning: this static certificate does not rotate automatically. '
             "Use only for this lab; never use a long-lived key for production.</div>"
    )
    theme = "vault-mode" if USE_VAULT else "static-mode"
    countdown_card = (
        '<div class="status-item"><div id="countdown-label" class="status-label">Client certificate expires in</div>'
        '<div id="countdown" class="status-value" role="timer" aria-labelledby="countdown-label">—</div></div>'
        if USE_VAULT else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AKS PKI / mTLS Demo</title>
  <style>
    /* Define shared typography and separate visual tokens for the two certificate modes. */
    :root {{ font-family: Inter, ui-sans-serif, system-ui, -apple-system, sans-serif; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; min-height: 100vh; background: var(--page); color: var(--text); }}
    .vault-mode {{ color-scheme: dark; --page: #111317; --surface: #1c1f24; --raised: #25282e; --text: #f6f7f8; --muted: #bec2c9; --border: #3a3e45; --accent: #ffec6e; --accent-ink: #17191c; --badge: #403c22; --success: #87e2b2; --error: #ffb1ad; }}
    .static-mode {{ color-scheme: light; --page: #f2f6fd; --surface: #fff; --raised: #f5f8fe; --text: #17233c; --muted: #52617a; --border: #d7e1ef; --accent: #326ce5; --accent-ink: #fff; --badge: #e7efff; --success: #147047; --error: #b42318; }}
    /* Lay out the page header and central content area. */
    .topbar {{ border-bottom: 1px solid var(--border); background: var(--surface); }}
    .topbar-inner {{ max-width: 1160px; margin: auto; padding: 18px 28px; display: flex; justify-content: space-between; align-items: center; gap: 16px; }}
    .brand {{ display: flex; align-items: center; gap: 12px; font-weight: 750; }}
    .mark {{ display: grid; place-items: center; width: 42px; height: 42px; border-radius: 11px; background: var(--accent); }}
    .mark img {{ width: 25px; height: 25px; }}
    .static-mode .mark img {{ filter: brightness(0) invert(1); }}
    .brand small {{ display: block; margin-top: 3px; color: var(--muted); font-size: 12px; font-weight: 500; }}
    .top-label {{ color: var(--muted); font-size: 12px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; text-align: right; }}
    main {{ max-width: 1160px; margin: 0 auto; padding: 64px 28px 48px; }}
    .eyebrow {{ color: var(--muted); font-size: 12px; font-weight: 750; letter-spacing: .14em; text-transform: uppercase; }}
    h1 {{ font-size: clamp(36px, 5vw, 60px); line-height: 1.06; letter-spacing: -.045em; margin: 16px 0; }}
    .intro {{ color: var(--muted); font-size: 17px; max-width: 700px; line-height: 1.6; }}
    /* Style the active-mode panel and its source/lifetime summary. */
    .mode-card {{ margin-top: 36px; border-radius: 18px; border: 1px solid var(--border); background: var(--surface); overflow: hidden; box-shadow: 0 16px 48px #0000000c; }}
    .card-accent {{ height: 5px; background: var(--accent); }}
    .card-content {{ padding: clamp(22px, 4vw, 36px); }}
    .card-heading {{ display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 18px; }}
    .mode-tag {{ display: inline-flex; align-items: center; gap: 8px; border-radius: 999px; padding: 8px 12px; background: var(--badge); color: var(--text); font-size: 11px; font-weight: 800; letter-spacing: .08em; }}
    .mode-tag::before {{ content: ""; width: 7px; height: 7px; border-radius: 50%; background: var(--accent); }}
    .mode-card h2 {{ margin: 18px 0 8px; font-size: 28px; letter-spacing: -.03em; }}
    .mode-card p {{ color: var(--muted); line-height: 1.6; max-width: 670px; margin: 0; }}
    .source-label {{ color: var(--muted); font-size: 11px; font-weight: 750; letter-spacing: .08em; text-transform: uppercase; }}
    .source-name {{ margin-top: 6px; font-size: 14px; font-weight: 750; }}
    .details {{ margin-top: 26px; display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }}
    .detail {{ padding: 15px 17px; border: 1px solid var(--border); border-radius: 10px; background: var(--raised); }}
    .detail strong {{ display: block; margin-top: 7px; font-size: 15px; }}
    .warning {{ margin-top: 22px; border: 1px solid #d5a548; border-radius: 10px; background: #fff4d6; color: #684908; padding: 13px 15px; line-height: 1.5; }}
    /* Present the server-observed mTLS identity and handshake result as status cards. */
    .status-heading {{ margin: 32px 0 14px; font-size: 13px; font-weight: 750; letter-spacing: .06em; text-transform: uppercase; }}
    .status {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }}
    .status-item {{ border: 1px solid var(--border); border-radius: 10px; background: var(--raised); padding: 16px; min-width: 0; }}
    .status-identity {{ margin-bottom: 12px; }}
    .status-label {{ color: var(--muted); font-size: 11px; font-weight: 750; text-transform: uppercase; letter-spacing: .07em; }}
    .status-value {{ margin-top: 9px; font-size: 14px; line-height: 1.4; font-weight: 700; overflow-wrap: anywhere; }}
    .status-meta {{ margin-top: 5px; color: var(--muted); font-size: 13px; }}
    #countdown {{ font-variant-numeric: tabular-nums; }}
    .success {{ color: var(--success); }}
    .error {{ color: var(--error); }}
    .footnote {{ margin-top: 26px; color: var(--muted); font-size: 13px; line-height: 1.6; }}
    /* Stack content on narrow screens so the status remains readable on mobile. */
    @media (max-width: 600px) {{
      .topbar-inner {{ padding: 16px 20px; }}
      .top-label {{ display: none; }}
      main {{ padding: 42px 20px; }}
      .details {{ grid-template-columns: 1fr; }}
      .card-heading {{ display: block; }}
      .card-source {{ margin-top: 20px; }}
    }}
  </style>
</head>
<body class="{theme}">
  <!-- Identify which certificate source is active for this deployment. -->
  <header class="topbar"><div class="topbar-inner">
    <div class="brand">
      <span class="mark"><img src="{logo}" alt="{html.escape(brand)} logo"></span>
      <span>{html.escape(brand)}<small>AKS PKI / mTLS Lab</small></span>
    </div>
    <span class="top-label">Workload identity demo</span>
  </div></header>
  <main>
    <!-- Summarize certificate source, lifetime, rotation, and storage. -->
    <div class="eyebrow">Security lab / certificate lifecycle</div>
    <h1>Service identity, made visible.</h1>
    <p class="intro">A frontend and backend authenticate each other with mutual TLS. Explore the certificate source active in this deployment.</p>
    <section class="mode-card">
      <div class="card-accent"></div>
      <div class="card-content">
        <div class="card-heading">
          <div>
            <span class="mode-tag">{html.escape(mode_tag)}</span>
            <h2>{html.escape(mode_name)}</h2>
            <p>{html.escape(description)}</p>
          </div>
          <div class="card-source"><div class="source-label">Certificate source</div><div class="source-name">{html.escape(source)}</div></div>
        </div>
        <!-- Compare the active mode's lifetime, rotation policy, and certificate storage. -->
        <div class="details">
          <div class="detail"><div class="source-label">Certificate lifetime</div><strong>{html.escape(lifetime)}</strong></div>
          <div class="detail"><div class="source-label">Rotation</div><strong>{html.escape(rotation)}</strong></div>
          <div class="detail"><div class="source-label">Storage</div><strong>{'Memory-backed volume' if USE_VAULT else 'Kubernetes Secret'}</strong></div>
        </div>
        {warning}
        <!-- Show the backend's observed client identity and negotiated TLS details. -->
        <div class="status-heading">Frontend to backend (mTLS)</div>
        <div class="status-item status-identity">
          <div class="status-label">Authorized client (DNS SAN)</div>
          <div id="client-identity" class="status-value">—</div>
        </div>
        <div class="status" aria-live="polite">
          <div class="status-item">
            <div class="status-label">mTLS handshake</div><div id="handshake" class="status-value">Checking…</div>
            <div class="status-meta">Negotiated protocol: <span id="tls-version">—</span></div>
          </div>
          <div class="status-item"><div class="status-label">Client certificate issuer</div><div id="issuer" class="status-value">—</div></div>
          <div class="status-item"><div class="status-label">Certificate serial</div><div id="serial" class="status-value">—</div></div>
          <div class="status-item"><div class="status-label">Certificate expires</div><div id="expires" class="status-value">—</div></div>
          {countdown_card}
        </div>
      </div>
    </section>
    <p class="footnote">The UI uses self-signed HTTPS for this lab. Do not enter credentials. Certificate private keys are never displayed or returned by the API.</p>
  </main>
  <script>
    // Keep the remaining certificate lifetime visible between backend status refreshes.
    const handshake = document.getElementById("handshake");
    const countdown = document.getElementById("countdown");
    let expiresAt = null;

    function updateCountdown() {{
      // Convert the certificate expiry timestamp to a readable hours/minutes/seconds value.
      if (!Number.isFinite(expiresAt)) {{
        countdown.textContent = "Unavailable";
        return;
      }}
      const seconds = Math.ceil(expiresAt - Date.now() / 1000);
      if (seconds <= 0) {{
        countdown.textContent = "Expired";
        return;
      }}
      const parts = [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60];
      countdown.textContent = parts.map(value => String(value).padStart(2, "0")).join(":");
    }}

    function showStatus(message, status) {{
      // Use textContent so certificate fields are displayed as text, not interpreted as HTML.
      const certificate = status?.client_certificate;
      handshake.textContent = message;
      handshake.classList.toggle("success", Boolean(certificate));
      handshake.classList.toggle("error", !certificate);
      document.getElementById("client-identity").textContent = status?.authorized_client_dns || "Unavailable";
      document.getElementById("tls-version").textContent = status?.tls_version || "Unavailable";
      document.getElementById("issuer").textContent = certificate?.issuer || "Unavailable";
      document.getElementById("serial").textContent = certificate?.serial_number || "Unavailable";
      document.getElementById("expires").textContent = certificate?.not_after || "Unavailable";
      expiresAt = certificate?.not_after_epoch;
      if (countdown) updateCountdown();
    }}

    async function refreshStatus() {{
      // Report handshake failures without exposing backend details or certificate secrets.
      try {{
        const response = await fetch("/api/status", {{cache: "no-store"}});
        const data = await response.json();
        if (response.ok && data.client_certificate) {{
          showStatus("mTLS handshake succeeded", data);
        }} else {{
          showStatus(data.error || "Handshake failed");
        }}
      }} catch {{
        showStatus("Status unavailable");
      }} finally {{
        if (countdown) setTimeout(refreshStatus, 15000);
      }}
    }}

    // Load status immediately, then keep the countdown and backend status current.
    refreshStatus();
    if (countdown) setInterval(updateCountdown, 1000);
  </script>
</body>
</html>"""


def serve_health():
    """Start the HTTP probe server independently of the application endpoint."""
    health_server = ThreadingHTTPServer(("0.0.0.0", 8444), HealthHandler)
    threading.Thread(target=health_server.serve_forever, daemon=True).start()


def run_backend():
    """Wait for workload certificate files, then serve the backend mTLS endpoint."""
    wait_for_certificates()
    server = RotatingMTLSServer(("0.0.0.0", 8443), BackendHandler)
    server.tls_context.get()
    READY.set()
    server.serve_forever()


def run_frontend():
    """Serve the dashboard over HTTPS using its separate browser-facing certificate."""
    server = ThreadingHTTPServer(("0.0.0.0", 8443), FrontendHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile="/ui-tls/tls.crt", keyfile="/ui-tls/tls.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    READY.set()
    server.serve_forever()


if __name__ == "__main__":
    # Every pod exposes health checks; ROLE selects the frontend or backend main listener.
    serve_health()
    if ROLE == "backend":
        run_backend()
    else:
        run_frontend()
