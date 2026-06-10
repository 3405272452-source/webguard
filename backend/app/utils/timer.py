"""高精度计时工具。"""

from __future__ import annotations

import time
from contextlib import contextmanager
from typing import Iterator, List


@contextmanager
def measure(sink: List[float]) -> Iterator[None]:
    """上下文管理器：将本段代码耗时（毫秒）追加到 sink。"""
    start = time.perf_counter()
    try:
        yield
    finally:
        sink.append((time.perf_counter() - start) * 1000.0)


def now_ms() -> float:
    return time.perf_counter() * 1000.0
