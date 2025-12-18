# MIT License © 2025 Motohiro Suzuki
import asyncio
import logging

from diagnostics.logging_config import setup_logging
from diagnostics.fuzz_tester import send_random_garbage

setup_logging()
logging.getLogger().setLevel(logging.INFO)

async def main() -> None:
    await send_random_garbage(host="127.0.0.1", port=9033, rounds=60)

if __name__ == "__main__":
    asyncio.run(main())
