"""文本处理通用函数。"""

from __future__ import annotations

import difflib


def safe_truncate(text: str, max_len: int) -> str:
    """限制文本长度，保证后续处理延迟可控。"""
    if text is None:
        return ""
    if len(text) <= max_len:
        return text
    return text[:max_len]


def similarity(a: str, b: str) -> float:
    """两段文本的快速相似度（0~1）。"""
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b).ratio()
