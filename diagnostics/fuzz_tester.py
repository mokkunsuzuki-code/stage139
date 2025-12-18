# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import os
import struct
import random


async def send_random_garbage(host: str, port: int, rounds: int = 60) -> None:
    modes = ["random_bytes", "short_header", "bad_magic", "bad_len"]

    for r in range(1, rounds + 1):
        mode = random.choice(modes)
        reader, writer = await asyncio.open_connection(host, port)

        try:
            if mode == "random_bytes":
                writer.write(os.urandom(random.randint(1, 128)))

            elif mode == "short_header":
                writer.write(os.urandom(random.randint(1, 11)))  # header is 32 bytes (HDR_SIZE) but still "short"
                # (We intentionally send too short to trigger SHORT_HEADER)

            elif mode == "bad_magic":
                # magic wrong but header size ok (match old struct: !I B B H I ... is NOT used here)
                # For Stage139 transport struct: "!4sBBH16sIIII"
                # We'll craft minimal header with wrong magic but valid sizes.
                bad_magic = b"BAD!"
                ver = 1
                ftype = 1
                flags = 0
                sid = os.urandom(16)
                seq = 1
                epoch = 1
                plen = 0
                slen = 0
                hdr = struct.pack("!4sBBH16sIIII", bad_magic, ver, ftype, flags, sid, seq, epoch, plen, slen)
                writer.write(hdr)

            elif mode == "bad_len":
                # claims huge payload to trigger LEN_TOO_LARGE
                hdr = struct.pack("!4sBBH16sIIII", b"QSP1", 1, 1, 0, os.urandom(16), 1, 1, 0x7FFFFFFF, 0)
                writer.write(hdr)

            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

        print(f"[ST139][FUZZ][INFO] ROUND {r} mode={mode}")
