"""混淆策略集合。

每个策略都是 (payload, rng) -> obfuscated_payload 的纯字符串变换，仅在本地样本上运行，
不向任何外部系统发送请求。这些变换用于：
1. 生成混淆测试集，评估检测系统鲁棒性；
2. 对抗增强训练，提升模型对未知混淆的泛化能力。

注意：这里的变换刻意覆盖“可被归一化还原（编码/实体）”与“无法被还原、需靠 n-gram 鲁棒性
应对（大小写/空白/噪声/分割）”两大类，以便系统性验证防御效果。
"""

from __future__ import annotations

import random
from typing import Callable, Dict, List
from urllib.parse import quote

ZERO_WIDTH = ["\u200b", "\u200c", "\u200d"]


def url_encode(payload: str, rng: random.Random) -> str:
    return quote(payload, safe="")


def double_url_encode(payload: str, rng: random.Random) -> str:
    return quote(quote(payload, safe=""), safe="")


def html_entity(payload: str, rng: random.Random) -> str:
    out = []
    for ch in payload:
        # 对部分字符做实体化，保留可读性的同时制造混淆
        if ch.isalnum() and rng.random() < 0.5:
            out.append(ch)
        else:
            out.append(f"&#{ord(ch)};")
    return "".join(out)


def unicode_escape(payload: str, rng: random.Random) -> str:
    out = []
    for ch in payload:
        if rng.random() < 0.6:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def case_randomize(payload: str, rng: random.Random) -> str:
    return "".join(c.upper() if (c.isalpha() and rng.random() < 0.5) else c.lower() for c in payload)


def space_insert(payload: str, rng: random.Random) -> str:
    fillers = [" ", "/**/", "\t", "%20", "+"]
    return payload.replace(" ", rng.choice(fillers)) if " " in payload else payload


def comment_insert(payload: str, rng: random.Random) -> str:
    # 在部分空白处插入 SQL/通用注释痕迹
    parts = payload.split(" ")
    if len(parts) <= 1:
        return payload
    glued = []
    for i, p in enumerate(parts):
        glued.append(p)
        if i < len(parts) - 1:
            glued.append(rng.choice(["/**/", "/*x*/", " "]))
    return "".join(glued)


def noise_insert(payload: str, rng: random.Random) -> str:
    out = []
    for ch in payload:
        out.append(ch)
        if rng.random() < 0.12:
            out.append(rng.choice(ZERO_WIDTH))
    return "".join(out)


def string_split(payload: str, rng: random.Random) -> str:
    # 对长度>=4 的字母词做 SQL 风格 /**/ 切分，模拟关键字拼接绕过
    import re

    def repl(m: "re.Match[str]") -> str:
        w = m.group(0)
        if len(w) < 4 or rng.random() < 0.4:
            return w
        cut = rng.randint(1, len(w) - 1)
        return w[:cut] + "/**/" + w[cut:]

    return re.sub(r"[A-Za-z]{4,}", repl, payload)


STRATEGY_MAP: Dict[str, Callable[[str, random.Random], str]] = {
    "url_encode": url_encode,
    "double_url_encode": double_url_encode,
    "html_entity": html_entity,
    "unicode_escape": unicode_escape,
    "case_randomize": case_randomize,
    "space_insert": space_insert,
    "comment_insert": comment_insert,
    "noise_insert": noise_insert,
    "string_split": string_split,
}

ALL_STRATEGIES: List[str] = list(STRATEGY_MAP.keys())

# 语义可逆（归一化基本可还原）的策略
REVERSIBLE_STRATEGIES = {"url_encode", "double_url_encode", "html_entity", "unicode_escape"}
