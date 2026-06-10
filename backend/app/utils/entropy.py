"""熵相关工具。"""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(text: str) -> float:
    """计算字符串的香农熵（bit/字符）。

    熵越高通常意味着随机性/编码痕迹越强，是混淆载荷的有效信号之一。
    """
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy
