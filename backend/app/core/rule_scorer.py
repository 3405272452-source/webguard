"""规则评分模块。

基于手工特征给出一个 0~1 的规则风险分，作为模型的补充，并提供可解释的命中规则。
规则分对“明显的攻击结构”敏感，能在模型不确定时提供稳健下限，提升鲁棒性。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from .feature_extractor import FeatureBundle


@dataclass
class RuleResult:
    rule_score: float
    matched_rules: List[Dict[str, str]]


def _clamp(x: float) -> float:
    return max(0.0, min(1.0, x))


def score_rules(bundle: FeatureBundle) -> RuleResult:
    f = bundle.numeric
    matched: List[Dict[str, str]] = []

    # 1. 风险 token 命中
    total_hits = f["total_token_hits"]
    risk_token_score = _clamp(total_hits / 3.0)
    if total_hits > 0:
        # 找出命中最多的家族
        fam = max(bundle.family_hits, key=lambda k: bundle.family_hits[k])
        if bundle.family_hits[fam] > 0:
            matched.append({
                "name": "high_risk_token_family",
                "field": fam,
                "severity": "high" if total_hits >= 2 else "medium",
            })
    if f["dangerous_function_hits"] > 0:
        risk_token_score = _clamp(risk_token_score + 0.3)
        matched.append({"name": "dangerous_function", "field": "normalized", "severity": "high"})

    # 2. 编码混淆程度
    obf = (f["url_encoded_count"] + f["html_entity_count"] * 1.5
           + f["unicode_escape_count"] * 1.5 + f["double_url_encoded_count"] * 2
           + f["decode_rounds"] * 2)
    obfuscation_score = _clamp(obf / 8.0)
    if f["decode_rounds"] >= 2 or f["double_url_encoded_count"] > 0:
        matched.append({"name": "multi_layer_encoding", "field": "raw", "severity": "medium"})

    # 3. 结构异常（连续特殊字符 / 大小写混合 / 注释痕迹）
    structure_score = _clamp(
        f["max_special_run"] / 8.0 * 0.5
        + f["case_mixed_score"] * 0.3
        + min(f["comment_marker_count"], 3) / 3.0 * 0.2
    )
    if f["case_mixed_score"] > 0.3:
        matched.append({"name": "case_randomization", "field": "raw", "severity": "low"})
    if f["comment_marker_count"] > 0:
        matched.append({"name": "comment_marker", "field": "normalized", "severity": "low"})

    # 4. 特殊字符比例
    special_char_score = _clamp(f["special_char_ratio"] * 2.5)

    # 5. 归一化前后差异（混淆行为）
    normalization_delta_score = _clamp(
        f["len_delta_ratio"] * 1.5 + (1.0 - f["raw_norm_similarity"]) * 0.8
    )
    if f["len_delta_ratio"] > 0.2:
        matched.append({"name": "normalization_changed_payload", "field": "raw", "severity": "low"})

    rule_score = _clamp(
        0.30 * risk_token_score
        + 0.20 * obfuscation_score
        + 0.18 * structure_score
        + 0.17 * special_char_score
        + 0.15 * normalization_delta_score
    )

    return RuleResult(rule_score=round(rule_score, 4), matched_rules=matched)
