# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import time


async def run_bench(send_one, rounds: int = 200) -> tuple[float, float]:
    start = time.perf_counter()
    for i in range(rounds):
        await send_one(i)
    total = time.perf_counter() - start
    rps = rounds / total if total > 0 else 0.0
    return total, rps
