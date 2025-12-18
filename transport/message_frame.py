# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import enum
import struct
from dataclasses import dataclass
from typing import Tuple, Optional

MAGIC = b"QSP1"
VERSION = 1

# Header:
# magic(4) ver(1) type(1) flags(2) session_id(16) seq(4) epoch(4) payload_len(4) sig_len(4)
_HDR_STRUCT = struct.Struct("!4sBBH16sIIII")
HDR_SIZE = _HDR_STRUCT.size

# Stage139: hard limits to prevent memory DoS
MAX_PAYLOAD_LEN = 1024 * 1024  # 1 MiB
MAX_SIG_LEN = 64 * 1024        # 64 KiB


class QSPFrameType(enum.IntEnum):
    HANDSHAKE = 1
    TEXT = 2
    REKEY = 3
    CLOSE = 4
    ERROR = 5


@dataclass(frozen=True)
class QSPFrameHeader:
    version: int
    frame_type: QSPFrameType
    flags: int
    session_id: bytes  # 16 bytes
    seq: int
    epoch: int
    payload_len: int
    sig_len: int


class FrameDecodeError(Exception):
    """
    Stage139: decode errors are normalized to (code, detail, header?).
    """
    def __init__(self, code: str, detail: str = "", header: Optional[QSPFrameHeader] = None) -> None:
        super().__init__(f"{code}: {detail}".strip())
        self.code = code
        self.detail = detail
        self.header = header


def _pack_header(h: QSPFrameHeader) -> bytes:
    if len(h.session_id) != 16:
        raise ValueError("session_id must be 16 bytes")
    return _HDR_STRUCT.pack(
        MAGIC,
        h.version & 0xFF,
        int(h.frame_type) & 0xFF,
        h.flags & 0xFFFF,
        h.session_id,
        h.seq & 0xFFFFFFFF,
        h.epoch & 0xFFFFFFFF,
        h.payload_len & 0xFFFFFFFF,
        h.sig_len & 0xFFFFFFFF,
    )


def _unpack_header(b: bytes) -> QSPFrameHeader:
    try:
        magic, ver, ftype, flags, sid, seq, epoch, plen, slen = _HDR_STRUCT.unpack(b)
    except Exception as e:
        raise FrameDecodeError("SHORT_HEADER", "header unpack failed") from e

    if magic != MAGIC:
        raise FrameDecodeError("BAD_MAGIC", "magic mismatch")
    if ver != VERSION:
        raise FrameDecodeError("BAD_VERSION", f"version={ver}")

    try:
        ftype_enum = QSPFrameType(ftype)
    except Exception as e:
        # Unknown type is protocol-level; still return header with raw type mapped?
        # We normalize as UNKNOWN_FRAME by raising decode error with a header-like object.
        raise FrameDecodeError("UNKNOWN_FRAME", f"frame_type={ftype}") from e

    h = QSPFrameHeader(
        version=ver,
        frame_type=ftype_enum,
        flags=flags,
        session_id=sid,
        seq=seq,
        epoch=epoch,
        payload_len=plen,
        sig_len=slen,
    )

    # Stage139: enforce limits
    if h.payload_len > MAX_PAYLOAD_LEN:
        raise FrameDecodeError("LEN_TOO_LARGE", f"payload_len={h.payload_len}", header=h)
    if h.sig_len > MAX_SIG_LEN:
        raise FrameDecodeError("LEN_TOO_LARGE", f"sig_len={h.sig_len}", header=h)

    return h


def encode_frame(
    frame_type: QSPFrameType,
    session_id: bytes,
    seq: int,
    epoch: int,
    payload: bytes,
    signature: bytes = b"",
    flags: int = 0,
) -> bytes:
    payload = payload or b""
    signature = signature or b""
    h = QSPFrameHeader(
        version=VERSION,
        frame_type=frame_type,
        flags=flags,
        session_id=session_id,
        seq=seq,
        epoch=epoch,
        payload_len=len(payload),
        sig_len=len(signature),
    )
    # Enforce same limits on encode
    if h.payload_len > MAX_PAYLOAD_LEN:
        raise ValueError("payload too large")
    if h.sig_len > MAX_SIG_LEN:
        raise ValueError("signature too large")

    return _pack_header(h) + payload + signature


async def read_frame(reader: asyncio.StreamReader) -> Tuple[QSPFrameHeader, bytes, bytes]:
    """
    Stage139: read + decode with normalized exceptions (FrameDecodeError),
    so server can respond with ERROR / CLOSE rather than "handler crashed".
    """
    try:
        hdr_bytes = await reader.readexactly(HDR_SIZE)
    except asyncio.IncompleteReadError as e:
        raise FrameDecodeError("SHORT_HEADER", "incomplete header") from e

    h = _unpack_header(hdr_bytes)

    try:
        payload = await reader.readexactly(h.payload_len) if h.payload_len else b""
        sig = await reader.readexactly(h.sig_len) if h.sig_len else b""
    except asyncio.IncompleteReadError as e:
        raise FrameDecodeError("LEN_MISMATCH", "incomplete payload/signature", header=h) from e

    return h, payload, sig
