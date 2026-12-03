"""Serve HTTP boundary: `cli serve --transport streamable-http` behind Auth0 (synthetic settings).

Starts the real CLI on a free loopback port in an isolated HOME and checks: the protected
resource metadata is served for the public origin, an MCP request without a token gets 401
with a resource_metadata challenge, a wrong Host is refused, and the state files are private.
"""
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PUBLIC_ORIGIN = "https://gateway.example.invalid"
PUBLIC_HOST = "gateway.example.invalid"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(url, *, method="GET", host=PUBLIC_HOST, body=None):
    headers = {"Host": host, "Accept": "application/json, text/event-stream"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = body
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def wait_for_port(port, proc, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f"serve exited early with {proc.returncode}")
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.2)
    raise SystemExit("serve did not open the port")


def main():
    with tempfile.TemporaryDirectory(prefix="gateway-serve-auth-boundary-") as tmp:
        isolated = Path(tmp)
        auth = isolated / "auth.json"
        auth.write_text(json.dumps({"issuer": "https://issuer.example.invalid/",
                                    "public_origin": PUBLIC_ORIGIN,
                                    "owner_sub": "google-oauth2|synthetic-owner"}))
        os.chmod(auth, 0o600)
        state = isolated / "state"
        port = free_port()
        env = dict(os.environ, HOME=tmp, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "mcp_gateway.cli", "serve", "--transport", "streamable-http",
             "--port", str(port), "--auth-config", str(auth), "--state-dir", str(state)],
            env=env, cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            wait_for_port(port, proc)
            base = f"http://127.0.0.1:{port}"
            status, _, body = request(base + "/.well-known/oauth-protected-resource/mcp")
            assert status == 200, status
            assert json.loads(body)["resource"] == PUBLIC_ORIGIN + "/mcp"
            print("PASS: protected resource metadata served for the public origin")

            init = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
            status, headers, _ = request(base + "/mcp", method="POST", body=init)
            assert status == 401, status
            assert "resource_metadata" in headers.get("www-authenticate", ""), headers
            print("PASS: MCP request without a token gets 401 with resource_metadata challenge")

            status, _, _ = request(base + "/mcp", method="POST", body=init, host="evil.example.invalid")
            assert status == 403, status
            print("PASS: wrong Host header is refused before MCP handling")

            for path in ("state", "state/registry.db", "state/audit.db"):
                target = isolated / path
                if target.exists():
                    assert stat.S_IMODE(target.stat().st_mode) & 0o077 == 0, path
            print("PASS: state directory and databases are owner-only when present")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    main()
