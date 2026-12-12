from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CredentialStorageError(RuntimeError):
    pass


class AppCredentials:
    """Persistent, separately revocable app access and private admin sessions."""

    def __init__(self, path: Path, secret: str, admin_secret: str | None = None) -> None:
        self.path = path
        self.key = hashlib.sha256(secret.encode()).digest()
        self.lock = threading.RLock()
        binding = hashlib.sha256((admin_secret if admin_secret is not None else secret).encode()).hexdigest()
        self.state: dict = {"adminCookie": secrets.token_urlsafe(32), "apps": {}, "adminBinding": binding}
        if path.exists():
            envelope = json.loads(path.read_text())
            raw = AESGCM(self.key).decrypt(
                base64.b64decode(envelope["nonce"]),
                base64.b64decode(envelope["data"]), b"pbxsense-app-credentials-v1",
            )
            loaded = json.loads(raw)
            if not isinstance(loaded, dict) or not isinstance(loaded.get("apps"), dict):
                raise ValueError("Invalid app credential state")
            self.state = loaded
            if loaded.get("adminBinding") != binding:
                self.state = {"adminCookie": secrets.token_urlsafe(32), "apps": {}, "adminBinding": binding}
                self._save()
            else:
                apps = self._current_apps()
                if apps != loaded["apps"]:
                    self._commit(apps)
        else:
            self._save()

    def _commit(self, apps: dict) -> None:
        candidate = {**self.state, "apps": apps}
        try:
            self._save(candidate)
        except OSError as exc:
            raise CredentialStorageError("App credential changes could not be saved") from exc
        self.state = candidate

    def _save(self, candidate: dict | None = None) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        nonce = secrets.token_bytes(12)
        data = AESGCM(self.key).encrypt(
            nonce, json.dumps(candidate if candidate is not None else self.state).encode(),
            b"pbxsense-app-credentials-v1",
        )
        temporary = self.path.with_suffix(".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump({"nonce": base64.b64encode(nonce).decode(),
                       "data": base64.b64encode(data).decode()}, handle)
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.path)

    def cookie(self) -> str:
        return self.state["adminCookie"]

    def _activation_token(self, activation: str, salt: str) -> str:
        message = json.dumps(["app-pair-v1", activation, salt]).encode()
        digest = hmac.digest(self.key, message, "sha256")
        return "app_" + base64.urlsafe_b64encode(digest).decode().rstrip("=")

    def _current_apps(self) -> dict:
        # Older releases could issue multiple hashes per activation. Keep
        # established devices and only the newest still-pending credential.
        now = time.time()
        apps = {}
        pending = {}
        claimed = set()
        for key, row in self.state["apps"].items():
            activation = row["activation"]
            if row["device"]:
                apps[key] = row.copy()
                claimed.add(activation)
            elif row["expires"] > now:
                if activation:
                    pending[activation] = (key, row)
                else:
                    apps[key] = row.copy()
        for activation, (key, row) in pending.items():
            if activation not in claimed:
                apps[key] = row.copy()
        return apps

    def issue(self, activation: str = "") -> str:
        with self.lock:
            apps = self._current_apps()
            if activation:
                for key, row in list(apps.items()):
                    if row["activation"] != activation:
                        continue
                    if row["device"]:
                        raise ValueError("This activation is already in use")
                    if row.get("salt"):
                        return self._activation_token(activation, row["salt"])
                    del apps[key]  # Legacy pending hashes cannot be reissued.
            if len(apps) >= 500:
                raise ValueError("App credential limit reached")
            salt = secrets.token_urlsafe(32)
            token = self._activation_token(activation, salt) if activation else "app_" + salt
            apps[hashlib.sha256(token.encode()).hexdigest()] = {
                "activation": activation, "device": "", "expires": time.time() + 900,
                **({"salt": salt} if activation else {}),
            }
            self._commit(apps)
            return token

    def accepts(self, token: str) -> bool:
        with self.lock:
            row = self.state["apps"].get(hashlib.sha256(token.encode()).hexdigest())
            return bool(row and (row.get("device") or row["expires"] > time.time()))

    def activate(self, token: str) -> None:
        with self.lock:
            digest = hashlib.sha256(token.encode()).hexdigest()
            row = self.state["apps"].get(digest)
            if row and not row["device"] and self.accepts(token):
                self._commit({**self.state["apps"], digest: {**row, "device": "local_" + digest}})

    def bind(self, token: str, device: str) -> bool:
        with self.lock:
            row = self.state["apps"].get(hashlib.sha256(token.encode()).hexdigest())
            if not device or not row or not self.accepts(token):
                return False
            # Cloud device IDs must be learned from the signed Agent listing,
            # never chosen by an app during its first registration.
            if row["activation"] and (not row["device"] or row["device"].startswith("local_")):
                return False
            if not row["activation"] and not re.fullmatch(r"[0-9a-f]{12}", device):
                return False
            if row["device"] and not row["device"].startswith("local_") and row["device"] != device:
                return False
            if row["device"] != device:
                digest = hashlib.sha256(token.encode()).hexdigest()
                self._commit({**self.state["apps"], digest: {**row, "device": device}})
            return True

    def sync_devices(self, devices: list) -> None:
        with self.lock:
            apps = self._current_apps()
            for device in devices:
                activation = device.get("activationId", "")
                for row in apps.values():
                    if activation and row["activation"] == activation and (not row["device"] or row["device"].startswith("local_")):
                        row["device"] = str(device.get("revokeId") or device["id"])
                    if row["device"] == device.get("id") and device.get("revokeId"):
                        if row.get("revokeId") != device["revokeId"]:
                            row["revokeId"] = device["revokeId"]
            if apps != self.state["apps"]:
                self._commit(apps)

    def revoke(self, device: str) -> None:
        with self.lock:
            # Fail closed for older relays that cannot identify an Internet-only QR.
            apps = {key: row for key, row in self.state["apps"].items()
                                  if row["device"] and not row["device"].startswith("local_")
                                  and row["device"] != device and row.get("revokeId") != device}
            self._commit(apps)
