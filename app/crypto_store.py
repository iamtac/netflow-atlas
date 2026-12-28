from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.fernet import Fernet


class CryptoVault:
    """Fernet-encrypted credential vault with optional session-only in-memory mode."""

    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.key_path = self.data_dir / ".vault.key"
        self.vault_path = self.data_dir / "credentials.enc"
        self._fernet = self._load_or_create_key()
        self._session_store: Dict[str, Dict[str, Any]] = {}

    def _load_or_create_key(self) -> Fernet:
        if self.key_path.exists():
            key = self.key_path.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            self.key_path.write_bytes(key)
            try:
                os.chmod(self.key_path, 0o600)
            except OSError:
                pass
        return Fernet(key)

    def _load_persisted(self) -> Dict[str, Dict[str, Any]]:
        if not self.vault_path.exists():
            return {}
        try:
            encrypted = self.vault_path.read_bytes()
            if not encrypted:
                return {}
            raw = self._fernet.decrypt(encrypted)
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def _save_persisted(self, items: Dict[str, Dict[str, Any]]) -> None:
        raw = json.dumps(items).encode("utf-8")
        encrypted = self._fernet.encrypt(raw)
        self.vault_path.write_bytes(encrypted)
        try:
            os.chmod(self.vault_path, 0o600)
        except OSError:
            pass

    def put(self, cred_id: str, record: Dict[str, Any], persist: bool = True) -> None:
        if persist:
            items = self._load_persisted()
            items[cred_id] = record
            self._save_persisted(items)
            self._session_store.pop(cred_id, None)
        else:
            self._session_store[cred_id] = record
            items = self._load_persisted()
            if cred_id in items:
                del items[cred_id]
                self._save_persisted(items)

    def get(self, cred_id: str) -> Optional[Dict[str, Any]]:
        if cred_id in self._session_store:
            return self._session_store[cred_id]
        items = self._load_persisted()
        return items.get(cred_id)

    def list_all(self) -> Dict[str, Dict[str, Any]]:
        combined = self._load_persisted()
        combined.update(self._session_store)
        return combined

    def delete(self, cred_id: str) -> bool:
        removed = False
        if cred_id in self._session_store:
            del self._session_store[cred_id]
            removed = True
        items = self._load_persisted()
        if cred_id in items:
            del items[cred_id]
            self._save_persisted(items)
            removed = True
        return removed
