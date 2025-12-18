# MIT License © 2025 Motohiro Suzuki
"""
Stage139: Signature adapter (dependency-free)

- HMAC-SHA256 を「署名」として扱う（デモ）
- Stage139はERROR/例外正規化が目的なので、署名部は安定優先
"""

from __future__ import annotations

import hmac
import hashlib


def sign(key: bytes, msg: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    if not isinstance(msg, (bytes, bytearray)):
        raise TypeError("msg must be bytes")
    return hmac.new(key, msg, hashlib.sha256).digest()


def verify(key: bytes, msg: bytes, sig: bytes) -> bool:
    if not isinstance(sig, (bytes, bytearray)):
        return False
    expected = sign(key, msg)
    return hmac.compare_digest(expected, sig)
