# MIT License © 2025 Motohiro Suzuki
"""
Stage139: QSP Async Server

- Stage138の正規セッション成功パスを維持
- Stage139: ERRORフレーム + 例外正規化
  例外を "handler crashed" にせず、可能な範囲で ERROR→CLOSE に統一
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Optional

from qsp_core.key_manager import KeyManager
from qsp_core.sig_adapter import sign, verify

from transport.message_frame import (
    QSPFrameType,
    encode_frame,
    read_frame,
    FrameDecodeError,
)

LOG = logging.getLogger("ST139.SERVER")


def _default_initial_key() -> bytes:
    import hashlib
    return hashlib.sha256(b"stage139-default-initial-key").digest()


def _err_payload(code: str, detail: str = "", close: bool = True) -> bytes:
    obj = {"code": code, "detail": detail, "close": bool(close)}
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


class QSPServerAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9033, initial_key: Optional[bytes] = None) -> None:
        self.host = host
        self.port = port
        self.initial_key = initial_key or _default_initial_key()
        self._server: Optional[asyncio.base_events.Server] = None
        self.km = KeyManager.create(self.initial_key)

        # Stage139: session state
        self._established = False
        self._last_seq = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        addr = self._server.sockets[0].getsockname() if self._server and self._server.sockets else (self.host, self.port)
        LOG.info("Listening on %r", addr)
        async with self._server:
            await self._server.serve_forever()

    def _reset_session_state(self) -> None:
        self._established = False
        self._last_seq = 0
        # keep km but session_id will be set on HANDSHAKE success

    def _seq_ok(self, seq: int) -> bool:
        # Stage139 minimal: require strictly increasing
        return seq > self._last_seq

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        LOG.info("Session opened: %r", peer)
        self._reset_session_state()

        try:
            while True:
                try:
                    hdr, payload, sig_bytes = await read_frame(reader)
                except FrameDecodeError as e:
                    # Stage139: normalize decode failures
                    # If header is not available or session not established -> cannot safely sign/target session
                    LOG.info("DECODE_ERROR code=%s peer=%r detail=%s", e.code, peer, e.detail)

                    # For early decode issues, we usually just close quietly.
                    # If already established, we can send a signed ERROR.
                    if self._established:
                        await self._send_error(writer, code=e.code, detail=e.detail, close=True)
                        await self._send_close(writer, reason=e.code)
                    break
                except asyncio.IncompleteReadError:
                    break

                # ---- state gate: INIT only allows HANDSHAKE ----
                if not self._established and hdr.frame_type != QSPFrameType.HANDSHAKE:
                    LOG.info("STATE_VIOLATION peer=%r got=%s", peer, hdr.frame_type)
                    # can respond only if we have session_id pinned (we don't yet). close.
                    # Still, we can send unsigned-ish? We keep rule: only send signed frames from server.
                    # So: just close.
                    break

                # ---- seq monotonic check ----
                if not self._seq_ok(int(hdr.seq)):
                    LOG.info("SEQ_VIOLATION peer=%r seq=%d last=%d", peer, hdr.seq, self._last_seq)
                    if self._established:
                        await self._send_error(writer, "SEQ_REPLAY_OR_REORDER", f"seq={hdr.seq} last={self._last_seq}", close=True)
                        await self._send_close(writer, "SEQ_REPLAY_OR_REORDER")
                    break
                self._last_seq = int(hdr.seq)

                # ---- signature verify (server side) ----
                msg = self.km.sign_message_bytes(
                    frame_type=int(hdr.frame_type),
                    flags=int(getattr(hdr, "flags", 0)),
                    seq=int(hdr.seq),
                    epoch=int(hdr.epoch),
                    payload=payload,
                )
                ok = verify(self.km.sig, msg, sig_bytes)
                LOG.info("%s verify=%s sid=%s seq=%d epoch=%d bytes=%d",
                         hdr.frame_type, ok, hdr.session_id[:6], hdr.seq, hdr.epoch, len(payload))

                if not ok:
                    code = "BAD_SIG_HANDSHAKE" if hdr.frame_type == QSPFrameType.HANDSHAKE and not self._established else "BAD_SIG"
                    if self._established:
                        await self._send_error(writer, code, "", close=True)
                        await self._send_close(writer, code)
                    # If handshake failed before establishment, just close (client will see IncompleteReadError)
                    break

                # ---- handle frames ----
                if hdr.frame_type == QSPFrameType.HANDSHAKE:
                    # Establish session: pin session_id to client's value
                    self.km.session_id = hdr.session_id
                    self._established = True

                    reply = json.dumps({"ok": True, "epoch": self.km.epoch}).encode()
                    await self._send(writer, QSPFrameType.HANDSHAKE, reply)
                    continue

                if hdr.frame_type == QSPFrameType.TEXT:
                    txt = payload.decode("utf-8", errors="replace")
                    ack = ("ACK:" + txt).encode("utf-8", errors="replace")
                    await self._send(writer, QSPFrameType.TEXT, ack)
                    continue

                if hdr.frame_type == QSPFrameType.REKEY:
                    new_epoch = self.km.bump_epoch()
                    reply = json.dumps({"rekey": True, "epoch": new_epoch}).encode()
                    await self._send(writer, QSPFrameType.REKEY, reply)
                    continue

                if hdr.frame_type == QSPFrameType.CLOSE:
                    break

                # unknown frame -> ERROR + CLOSE (established only)
                if self._established:
                    await self._send_error(writer, "UNKNOWN_FRAME", f"type={int(hdr.frame_type)}", close=True)
                    await self._send_close(writer, "UNKNOWN_FRAME")
                break

        except Exception as e:
            # Stage139: avoid noisy stacktrace unless truly unexpected
            LOG.exception("INTERNAL_ERROR peer=%r", peer)
            try:
                if self._established:
                    await self._send_error(writer, "INTERNAL_ERROR", type(e).__name__, close=True)
                    await self._send_close(writer, "INTERNAL_ERROR")
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            LOG.info("Session closed: %r", peer)

    async def _send(self, writer: asyncio.StreamWriter, frame_type: QSPFrameType, payload: bytes, flags: int = 0) -> None:
        seq = self.km.next_seq()
        epoch = self.km.epoch

        msg = self.km.sign_message_bytes(int(frame_type), flags, seq, epoch, payload)
        sig_bytes = sign(self.km.sig, msg)

        blob = encode_frame(
            frame_type=frame_type,
            flags=flags,
            session_id=self.km.session_id,
            seq=seq,
            epoch=epoch,
            payload=payload,
            signature=sig_bytes,
        )
        writer.write(blob)
        await writer.drain()

    async def _send_error(self, writer: asyncio.StreamWriter, code: str, detail: str = "", close: bool = True) -> None:
        payload = _err_payload(code, detail, close)
        await self._send(writer, QSPFrameType.ERROR, payload)

    async def _send_close(self, writer: asyncio.StreamWriter, reason: str = "") -> None:
        await self._send(writer, QSPFrameType.CLOSE, reason.encode("utf-8", errors="replace"))
