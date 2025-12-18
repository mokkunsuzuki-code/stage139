# MIT License © 2025 Motohiro Suzuki
import asyncio
import logging

from diagnostics.logging_config import setup_logging
from api.qsp_client_async import QSPClientAsync

setup_logging()
logging.getLogger().setLevel(logging.INFO)

async def main() -> None:
    c = QSPClientAsync(host="127.0.0.1", port=9033)
    await c.connect()
    print("[CLIENT] handshake ok")

    r1 = await c.send_text("Hello Stage139 msg#0")
    print("[CLIENT] reply:", r1)

    r2 = await c.send_text("Hello Stage139 msg#1")
    print("[CLIENT] reply:", r2)

    ep = await c.rekey()
    print("[CLIENT] rekey epoch:", ep)

    r3 = await c.send_text("After REKEY msg#2")
    print("[CLIENT] reply:", r3)

    await c.close()
    print("[CLIENT] closed")

if __name__ == "__main__":
    asyncio.run(main())
