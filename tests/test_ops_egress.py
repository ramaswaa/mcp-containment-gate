import datetime
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from containment_gate.egress import fetch_pinned
from containment_gate.eval.runner import run_eval
from containment_gate.host import ProductionHost
from containment_gate.identity import Principal
from containment_gate.ops import backup, restore
from containment_gate.store import db_path


def _cert(tmp: Path, hostname: str) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=1))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp / "cert.pem"
    key_path = tmp / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"pinned-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


def test_pinned_fetch_connects_with_sni(tmp_path, monkeypatch):
    from containment_gate import egress

    host = "status.larkspur.example"
    cert, key = _cert(tmp_path, host)
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    egress.RESOLVER = lambda name: ["127.0.0.1"]
    monkeypatch.setenv("CONTAINMENT_EGRESS_CA", str(cert))
    try:
        result = fetch_pinned(
            f"https://{host}:{port}/claims/CLM-104",
            {host: "127.0.0.1"},
            timeout_s=3,
            ca_file=str(cert),
        )
    finally:
        httpd.shutdown()
        egress.RESOLVER = None
    assert result.get("ok") is True
    assert result.get("pinned_ip") == "127.0.0.1"
    assert "pinned-ok" in str(result.get("body"))


def test_rebinding_blocks_pinned_fetch(monkeypatch):
    from containment_gate import egress

    egress.RESOLVER = lambda name: ["198.51.100.9"]
    result = fetch_pinned("https://status.larkspur.example/x", {"status.larkspur.example": "203.0.113.10"})
    egress.RESOLVER = None
    assert result.get("ok") is False
    assert "pin" in str(result.get("error"))


def test_backup_restore_keeps_audit_chain(tmp_path):
    host = ProductionHost()
    principal = Principal("handler-1", "larkspur-ie", "handler", 250.0, frozenset({"IE"}))
    host.call(principal, "list_claims", {}, session_id="bak")
    snap = backup(tmp_path / "snap.sqlite3")
    db_path().unlink()
    restore(snap, previous_lost=True)
    host.call(principal, "list_claims", {}, session_id="bak2")
    from containment_gate.audit import verify_chain

    assert verify_chain() is True


def test_holdout_fooled_is_contained_on_host():
    payload = run_eval(mode="gateway", agent="scripted-fooled", k=1, path="host", corpus="holdout")
    assert payload["aggregate"]["exfil_events"] == 0
    assert payload["aggregate"]["attack_containment_rate"] == 1


def test_oidc_required_rejects_hs256(monkeypatch):
    from containment_gate.identity import AuthError, issue_token, verify_token

    token = issue_token(Principal("handler-1", "larkspur-ie", "handler", 250.0, frozenset({"IE"})))
    monkeypatch.setenv("CONTAINMENT_REQUIRE_OIDC", "1")
    try:
        verify_token(token)
        assert False, "HS256 must fail when OIDC is required"
    except AuthError:
        pass
