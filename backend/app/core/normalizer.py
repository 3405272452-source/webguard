"""多阶段混淆归一化模块。

目标：把经过编码 / 实体化 / 大小写扰动 / 拼接分割 / 噪声插入等混淆的载荷，
还原为更接近“明文攻击语义”的规范形式，从而让规则与模型更易识别。

设计要点：
- 迭代解码（URL / HTML 实体 / Unicode 转义）直到收敛或达到上限，捕捉多层编码。
- 记录每一步是否发生变化，用于可解释展示与“归一化前后差异”特征。
- 只做字符串层面的还原，不执行任何输入内容、不发起网络请求（安全边界）。

注意：归一化产出两份文本——
  normalized：保留大小写的还原结果（用于展示/相似度）。
  matched   ：小写化结果（用于 token 命中、特征统计）。
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from typing import Callable, List, Tuple
from urllib.parse import unquote, unquote_plus

from ..config import MAX_DECODE_ROUNDS
from ..core.constants import NOISE_HINT_CHARS

# Unicode / Hex 转义还原
_RE_UNICODE = re.compile(r"\\u([0-9a-fA-F]{4})")
_RE_HEX = re.compile(r"\\x([0-9a-fA-F]{2})")
# SQL 行内注释 /**/ 常被用于分割关键字，归一化时折叠为空
_RE_SQL_INLINE_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
# 多余空白
_RE_WS = re.compile(r"\s+")


@dataclass
class NormalizationStep:
    name: str
    changed: bool
    before: str = ""
    after: str = ""


@dataclass
class NormalizationResult:
    raw: str
    normalized: str            # 保留大小写
    matched: str               # 小写，供匹配
    decode_rounds: int
    changed: bool
    steps: List[NormalizationStep] = field(default_factory=list)


def _decode_unicode(text: str) -> str:
    text = _RE_UNICODE.sub(lambda m: chr(int(m.group(1), 16)), text)
    text = _RE_HEX.sub(lambda m: chr(int(m.group(1), 16)), text)
    return text


def _strip_noise(text: str) -> str:
    return "".join(ch for ch in text if ch not in NOISE_HINT_CHARS)


def _decode_round(text: str) -> Tuple[str, List[str]]:
    """执行一轮解码（URL + HTML 实体 + Unicode 转义），返回新文本与本轮触发的步骤名。"""
    triggered: List[str] = []

    url_decoded = unquote_plus(text)
    if url_decoded != text:
        triggered.append("url_decode")
        text = url_decoded

    html_decoded = html.unescape(text)
    if html_decoded != text:
        triggered.append("html_unescape")
        text = html_decoded

    uni_decoded = _decode_unicode(text)
    if uni_decoded != text:
        triggered.append("unicode_unescape")
        text = uni_decoded

    return text, triggered


def normalize(text: str, max_rounds: int = MAX_DECODE_ROUNDS) -> NormalizationResult:
    """对单个字段值执行多阶段归一化。"""
    raw = text or ""
    steps: List[NormalizationStep] = []
    current = raw

    # 0. 去首尾不可见字符 + 去零宽噪声
    stripped = _strip_noise(current).strip()
    steps.append(NormalizationStep("strip_noise", stripped != current, current[:80], stripped[:80]))
    current = stripped

    # 1. 迭代解码，捕捉多层编码
    decode_rounds = 0
    for _ in range(max_rounds):
        before = current
        decoded, triggered = _decode_round(current)
        if decoded == before:
            break
        decode_rounds += 1
        current = decoded
        for name in triggered:
            steps.append(NormalizationStep(f"{name}#round{decode_rounds}", True, before[:80], current[:80]))

    # 2. 移除 SQL 行内注释（关键字分割混淆，如 UNION/**/SELECT、UN/**/ION）
    no_comment = _RE_SQL_INLINE_COMMENT.sub("", current)
    if no_comment != current:
        steps.append(NormalizationStep("collapse_sql_comment", True, current[:80], no_comment[:80]))
        current = no_comment

    # 3. 压缩多余空白
    collapsed = _RE_WS.sub(" ", current).strip()
    if collapsed != current:
        steps.append(NormalizationStep("collapse_whitespace", True, current[:80], collapsed[:80]))
        current = collapsed

    normalized = current
    matched = current.lower()
    if matched != normalized:
        steps.append(NormalizationStep("lowercase", True, normalized[:80], matched[:80]))

    return NormalizationResult(
        raw=raw,
        normalized=normalized,
        matched=matched,
        decode_rounds=decode_rounds,
        changed=(matched != raw),
        steps=steps,
    )
