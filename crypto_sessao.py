"""Criptografia leve (demonstração acadêmica): AES não é usado aqui; XOR com chave derivada por SHA-256.
Produção: TLS em socket ou biblioteca dedicada."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any, Optional

DEFAULT_KEY_MATERIAL = "SEGREDO_LEILAO_G1"


def _key_bytes(material: str) -> bytes:
    return hashlib.sha256(material.encode("utf-8")).digest()


def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def encrypt_json(obj: Any, key_material: str) -> str:
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    enc = xor_bytes(raw, _key_bytes(key_material))
    return base64.b64encode(enc).decode("ascii")


def decrypt_json(s: str, key_material: str) -> Optional[Any]:
    try:
        enc = base64.b64decode(s.encode("ascii"))
        raw = xor_bytes(enc, _key_bytes(key_material))
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def load_key_material(path: str = "chave_sessao.txt") -> str:
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as f:
            line = f.readline().strip()
            if line:
                return line
    return os.environ.get("AUCTION_KEY", DEFAULT_KEY_MATERIAL)
