from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
from pathlib import Path

from cryptography.fernet import Fernet
from key_value.aio.stores.filetree import FileTreeStore, FileTreeV1KeySanitizationStrategy
from key_value.aio.wrappers.encryption import FernetEncryptionWrapper

ROOT = Path(__file__).resolve().parents[3]
CREDENTIAL_SCRIPT = ROOT / "scripts" / "credential-store.ps1"
CREDENTIAL_PREFIX = "LocalMcpGateway:"
_POWERSHELL_CANDIDATE = Path("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
MASTER_KEY_NAME = "vault.master_key"
_SECRET_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


def secure_umask() -> None:
    os.umask(0o077)


def _powershell_executable() -> str:
    executable = shutil.which("powershell.exe")
    if executable is not None:
        return executable
    if _POWERSHELL_CANDIDATE.is_file():
        return str(_POWERSHELL_CANDIDATE)
    raise RuntimeError("Windows PowerShell executable is unavailable")


class WindowsCredentialStore:
    """WSL bridge to Windows Credential Manager; secret values travel on stdin."""

    def __init__(self, script_path: Path = CREDENTIAL_SCRIPT):
        self.script_path = Path(script_path)
        if not self.script_path.is_file():
            raise RuntimeError(f"Credential Manager bridge is missing: {self.script_path}")

    @staticmethod
    def _target(name: str) -> str:
        if not _SECRET_NAME.fullmatch(name):
            raise ValueError("Secret names must match [a-z][a-z0-9_.-]{0,63}")
        return CREDENTIAL_PREFIX + name

    def _run(self, operation: str, name: str, payload: bytes | None = None) -> str:
        secure_umask()
        win_script = subprocess.run(["wslpath", "-w", str(self.script_path)], check=True,
                                    capture_output=True, text=True, timeout=10).stdout.strip()
        encoded = base64.b64encode(payload).decode("ascii") if payload is not None else ""
        # systemd services often omit Windows paths from PATH even though
        # WSL interop is enabled. Resolve the standard PowerShell location too.
        powershell = _powershell_executable()
        result = subprocess.run(
            [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", win_script, "-Operation", operation, "-Target", self._target(name)],
            input=encoded, capture_output=True, text=True, timeout=20,
        )
        if result.returncode != 0:
            raise RuntimeError(f"Windows Credential Manager {operation} failed (exit {result.returncode})")
        return result.stdout.strip()

    def get(self, name: str) -> bytes | None:
        value = self._run("get", name)
        if value == "MISSING":
            return None
        try:
            return base64.b64decode(value, validate=True)
        except Exception as exc:
            raise RuntimeError("Credential Manager returned an invalid secret encoding") from exc

    def set(self, name: str, value: bytes | str) -> None:
        payload = value.encode("utf-8") if isinstance(value, str) else value
        if self._run("set", name, payload) != "OK":
            raise RuntimeError("Credential Manager did not confirm secret storage")

    def exists(self, name: str) -> bool:
        return self._run("exists", name) == "PRESENT"

    def delete(self, name: str) -> bool:
        return self._run("delete", name) == "DELETED"

    def init_master_key(self) -> bool:
        if self.exists(MASTER_KEY_NAME):
            return False
        self.set(MASTER_KEY_NAME, Fernet.generate_key())
        return True

    def master_key(self) -> bytes:
        key = self.get(MASTER_KEY_NAME)
        if key is None:
            raise RuntimeError("Vault is not initialized. Run: mcp-gateway vault init")
        try:
            Fernet(key)
        except Exception as exc:
            raise RuntimeError("The stored vault master key is invalid") from exc
        return key


def token_storage(service_id: str, *, credential_store: WindowsCredentialStore | None = None):
    """Return an encrypted, service-isolated FastMCP OAuth token store."""
    root = Path.home() / ".local" / "share" / "local-mcp-gateway" / "tokens" / service_id
    return encrypted_file_store(root, credential_store=credential_store)


def encrypted_file_store(root: Path, *, credential_store=None, sanitize_keys=False):
    """Use the existing encrypted FileTreeStore with an explicitly scoped directory."""
    secure_umask()
    key = (credential_store or WindowsCredentialStore()).master_key()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    root.chmod(0o700)
    metadata = root / ".metadata"
    metadata.mkdir(exist_ok=True, mode=0o700)
    metadata.chmod(0o700)
    file_store = FileTreeStore(data_directory=root, metadata_directory=metadata,
                               key_sanitization_strategy=FileTreeV1KeySanitizationStrategy(root) if sanitize_keys else None)
    return FernetEncryptionWrapper(key_value=file_store, fernet=Fernet(key))
