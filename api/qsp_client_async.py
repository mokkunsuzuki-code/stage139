# MIT License © 2025 Motohiro Suzuki
"""
Stage139: QSP Async Client

- Stage138の成功パスを維持
- Stage139のERRORフレームを理解して表示（受信したら例外）
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import dataclass
from typing import Optional, Tuple

from transport.message_frame import (
    QSPFrameType,
    encode_frame,
    read_frame,
)

log = logging.getLogger(__name__)


@dataclass
class _State:
    session_id: bytes
    seq: int = 0
    epoch: int = 1


class QSPClientAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9033) -> None:
        self.host = host
        self.port = port
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.st = _State(session_id=os.urandom(16), seq=0, epoch=1)

    def _next_seq(self) -> int:
        self.st.seq += 1
        return self.st.seq

    async def _send_frame(self, frame_type: QSPFrameType, payload: bytes = b"", signature: bytes = b"", flags: int = 0) -> None:
        if not self.writer:
            raise RuntimeError("writer is not ready. call connect() first.")
        seq = self._next_seq()
        epoch = self.st.epoch
        blob = encode_frame(
            frame_type=frame_type,
            session_id=self.st.session_id,
            seq=seq,
            epoch=epoch,
            payload=payload,
            signature=signature,
            flags=flags,
        )
        self.writer.write(blob)
        await self.writer.drain()

    async def _recv_frame(self):
        if not self.reader:
            raise RuntimeError("reader is not ready. call connect() first.")
        return await read_frame(self.reader)

    def _raise_error_frame(self, payload: bytes) -> None:
        try:
            obj = json.loads(payload.decode("utf-8"))
            code = obj.get("code", "ERROR")
            detail = obj.get("detail", "")
        except Exception:
            code = "ERROR"
            detail = payload.decode("utf-8", errors="replace")
        raise RuntimeError(f"[SERVER_ERROR] code={code} detail={detail}")

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        log.info("[CLIENT] Connected to %s:%s", self.host, self.port)

        await self._send_frame(QSPFrameType.HANDSHAKE, payload=b"HELLO_STAGE139")

        hdr, payload, sig = await self._recv_frame()
        if hdr.frame_type == QSPFrameType.ERROR:
            self._raise_error_frame(payload)

        log.info("[CLIENT] HANDSHAKE ok: payload_len=%d sig_len=%d", len(payload), len(sig))

    async def send_text(self, text: str) -> str:
        await self._send_frame(QSPFrameType.TEXT, payload=text.encode("utf-8"))
        hdr, payload, sig = await self._recv_frame()

        if hdr.frame_type == QSPFrameType.ERROR:
            self._raise_error_frame(payload)

        return payload.decode("utf-8", errors="replace")

    async def rekey(self) -> int:
        await self._send_frame(QSPFrameType.REKEY, payload=b"REKEY")
        hdr, payload, sig = await self._recv_frame()

        if hdr.frame_type == QSPFrameType.ERROR:
            self._raise_error_frame(payload)

        self.st.epoch += 1
        return self.st.epoch

    async def close(self) -> None:
        try:
            if self.writer:
                await self._send_frame(QSPFrameType.CLOSE, payload=b"BYE")
        except Exception:
            pass

        try:
            if self.writer:
                self.writer.close()
                await self.writer.wait_closed()
        finally:
            self.reader = None
            self.writer = None
            log.info("[CLIENT] closed")
