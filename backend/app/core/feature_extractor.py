"""特征提取模块。

输出两部分：
1. 固定顺序的数值特征向量（统计特征 + 编码混淆特征 + 攻击语义特征 + 双视图差异特征）。
2. 供 TF-IDF 使用的归一化文本。

关键思想（提升对未知混淆的泛化）：
- 同时对“原始文本”和“归一化文本”抽取统计量，二者差异本身就是“存在混淆行为”的强信号。
- 语义 token 命中只在归一化文本上做，避免被编码/大小写绕过。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from ..core import constants as C
from ..core.normalizer import NormalizationResult
from ..utils.entropy import shannon_entropy
from ..utils.text import similarity

# 数值特征的固定顺序（训练与推理必须一致）
FEATURE_NAMES: List[str] = [
    # —— 基础统计（归一化文本）——
    "length",
    "digit_ratio",
    "alpha_ratio",
    "special_char_ratio",
    "space_ratio",
    "max_special_run",
    "entropy",
    "uppercase_ratio",
    # —— 编码 / 混淆特征（原始文本）——
    "raw_length",
    "url_encoded_count",
    "double_url_encoded_count",
    "html_entity_count",
    "unicode_escape_count",
    "hex_literal_count",
    "decode_rounds",
    "case_mixed_score",
    "comment_marker_count",
    "noise_char_count",
    # —— 双视图差异（混淆行为本身的信号）——
    "len_delta_ratio",
    "raw_norm_similarity",
    "raw_special_ratio",
    # —— 攻击语义（归一化文本）——
    "sql_token_hits",
    "xss_token_hits",
    "command_token_hits",
    "path_traversal_hits",
    "template_token_hits",
    "dangerous_function_hits",
    "total_token_hits",
    "risk_token_density",
]

N_FEATURES = len(FEATURE_NAMES)


@dataclass
class FeatureBundle:
    numeric: Dict[str, float]          # 数值特征字典
    family_hits: Dict[str, int]        # 各攻击家族命中数，供类型归因
    tfidf_text: str                    # 供 TF-IDF 的文本（归一化小写）


def _ratio(count: int, total: int) -> float:
    return count / total if total else 0.0


def _count_tokens(text: str, tokens: List[str]) -> int:
    return sum(text.count(tok) for tok in tokens)


def _max_special_run(text: str) -> int:
    m = max((len(x.group(0)) for x in C.RE_SPECIAL_RUN.finditer(text)), default=0)
    return m


def _case_mixed_score(text: str) -> float:
    """词内大小写混合程度。case_randomize 混淆会让该值显著升高。"""
    import re

    words = re.findall(r"[A-Za-z]{3,}", text)
    if not words:
        return 0.0
    mixed = 0
    for w in words:
        has_upper = any(c.isupper() for c in w)
        has_lower = any(c.islower() for c in w)
        # 既非全大写也非全小写，且内部存在大小写交替
        if has_upper and has_lower and not w.istitle():
            mixed += 1
    return mixed / len(words)


def extract_features(norm: NormalizationResult) -> FeatureBundle:
    """从归一化结果中提取全部特征。"""
    raw = norm.raw
    normalized = norm.normalized
    matched = norm.matched
    length = len(normalized)
    raw_length = len(raw)

    digits = sum(c.isdigit() for c in normalized)
    alphas = sum(c.isalpha() for c in normalized)
    spaces = sum(c.isspace() for c in normalized)
    uppers = sum(c.isupper() for c in normalized)
    specials = sum(c in C.SPECIAL_CHARS for c in normalized)
    raw_specials = sum(c in C.SPECIAL_CHARS for c in raw)

    # 攻击语义命中（基于小写归一化文本）
    family_hits = {fam: _count_tokens(matched, toks) for fam, toks in C.TOKEN_FAMILIES.items()}
    sql_hits = family_hits["sql_injection"]
    xss_hits = family_hits["xss"]
    cmd_hits = family_hits["command_injection"]
    path_hits = family_hits["path_traversal"]
    tpl_hits = family_hits["template_injection"]
    danger_hits = _count_tokens(matched, C.DANGEROUS_FUNCTIONS)
    total_hits = sql_hits + xss_hits + cmd_hits + path_hits + tpl_hits

    numeric: Dict[str, float] = {
        "length": float(length),
        "digit_ratio": _ratio(digits, length),
        "alpha_ratio": _ratio(alphas, length),
        "special_char_ratio": _ratio(specials, length),
        "space_ratio": _ratio(spaces, length),
        "max_special_run": float(_max_special_run(normalized)),
        "entropy": shannon_entropy(normalized),
        "uppercase_ratio": _ratio(uppers, length),

        "raw_length": float(raw_length),
        "url_encoded_count": float(len(C.RE_URL_ENCODED.findall(raw))),
        "double_url_encoded_count": float(len(C.RE_DOUBLE_URL_ENCODED.findall(raw))),
        "html_entity_count": float(len(C.RE_HTML_ENTITY.findall(raw))),
        "unicode_escape_count": float(len(C.RE_UNICODE_ESCAPE.findall(raw))),
        "hex_literal_count": float(len(C.RE_HEX_LITERAL.findall(matched))),
        "decode_rounds": float(norm.decode_rounds),
        "case_mixed_score": _case_mixed_score(raw),
        "comment_marker_count": float(len(C.RE_SQL_COMMENT.findall(matched))),
        "noise_char_count": float(sum(c in C.NOISE_HINT_CHARS for c in raw)),

        "len_delta_ratio": _ratio(abs(raw_length - length), max(raw_length, 1)),
        "raw_norm_similarity": similarity(raw[:512].lower(), matched[:512]),
        "raw_special_ratio": _ratio(raw_specials, raw_length),

        "sql_token_hits": float(sql_hits),
        "xss_token_hits": float(xss_hits),
        "command_token_hits": float(cmd_hits),
        "path_traversal_hits": float(path_hits),
        "template_token_hits": float(tpl_hits),
        "dangerous_function_hits": float(danger_hits),
        "total_token_hits": float(total_hits),
        "risk_token_density": _ratio(total_hits, max(len(matched.split()), 1)),
    }

    return FeatureBundle(numeric=numeric, family_hits=family_hits, tfidf_text=matched)


def numeric_vector(numeric: Dict[str, float]) -> List[float]:
    """按固定顺序导出数值向量。"""
    return [numeric[name] for name in FEATURE_NAMES]
