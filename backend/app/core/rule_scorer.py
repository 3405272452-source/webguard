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

    # 1b. 命令注入专项规则（针对反弹shell、编码命令等复杂模式）
    cmd_score = 0.0
    if f["command_token_hits"] > 0:
        cmd_score = _clamp(f["command_token_hits"] / 2.0)
        if f["command_token_hits"] >= 2:
            matched.append({"name": "command_injection_pattern", "field": "normalized", "severity": "high"})
        # 检测反弹shell特征
        if f["raw_special_ratio"] > 0.3 and f["entropy"] > 4.0:
            cmd_score = _clamp(cmd_score + 0.3)
            matched.append({"name": "reverse_shell_heuristic", "field": "raw", "severity": "high"})
        # 检测编码/混淆命令
        if f["decode_rounds"] > 0 and f["command_token_hits"] > 0:
            cmd_score = _clamp(cmd_score + 0.2)
            matched.append({"name": "obfuscated_command", "field": "raw", "severity": "medium"})

    # 1c. SQL注入专项规则
    sql_score = 0.0
    if f["sql_token_hits"] > 0:
        sql_score = _clamp(f["sql_token_hits"] / 2.5)
        if f["sql_token_hits"] >= 3:
            matched.append({"name": "sql_injection_pattern", "field": "normalized", "severity": "high"})
        # 检测时间盲注
        if "sleep(" in str(bundle.tfidf_text) or "benchmark(" in str(bundle.tfidf_text):
            sql_score = _clamp(sql_score + 0.3)
            matched.append({"name": "time_based_sql_injection", "field": "normalized", "severity": "high"})
        # 检测联合查询
        if "union" in str(bundle.tfidf_text) and "select" in str(bundle.tfidf_text):
            sql_score = _clamp(sql_score + 0.3)
            matched.append({"name": "union_select_sql_injection", "field": "normalized", "severity": "high"})

    # 1d. XSS专项规则
    xss_score = 0.0
    if f["xss_token_hits"] > 0:
        xss_score = _clamp(f["xss_token_hits"] / 2.5)
        if f["xss_token_hits"] >= 3:
            matched.append({"name": "xss_pattern", "field": "normalized", "severity": "high"})
        # 检测DOM型XSS
        if "document." in str(bundle.tfidf_text) or "window." in str(bundle.tfidf_text):
            xss_score = _clamp(xss_score + 0.2)
            matched.append({"name": "dom_xss_heuristic", "field": "normalized", "severity": "medium"})

    # 1e. 路径遍历专项规则
    path_score = 0.0
    if f["path_traversal_hits"] > 0:
        path_score = _clamp(f["path_traversal_hits"] / 2.0)
        if f["path_traversal_hits"] >= 2:
            matched.append({"name": "path_traversal_pattern", "field": "normalized", "severity": "high"})
        # 检测PHP封装器
        if "php://" in str(bundle.tfidf_text) or "expect://" in str(bundle.tfidf_text):
            path_score = _clamp(path_score + 0.3)
            matched.append({"name": "php_wrapper_traversal", "field": "normalized", "severity": "high"})

    # 1f. 模板注入专项规则
    tpl_score = 0.0
    if f["template_token_hits"] > 0:
        tpl_score = _clamp(f["template_token_hits"] / 2.0)
        if f["template_token_hits"] >= 2:
            matched.append({"name": "template_injection_pattern", "field": "normalized", "severity": "high"})
        # 检测SSTI利用链
        if "__subclasses__" in str(bundle.tfidf_text) or "__globals__" in str(bundle.tfidf_text):
            tpl_score = _clamp(tpl_score + 0.3)
            matched.append({"name": "ssti_exploit_chain", "field": "normalized", "severity": "high"})

    # 综合风险token评分（取各类型的最大值）
    risk_token_score = max(risk_token_score, cmd_score, sql_score, xss_score, path_score, tpl_score)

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

    # 6. 高熵检测（随机化/编码载荷）
    entropy_score = 0.0
    if f["entropy"] > 5.0:
        entropy_score = _clamp((f["entropy"] - 5.0) / 3.0)
        matched.append({"name": "high_entropy_payload", "field": "raw", "severity": "low"})

    # 7. 长度异常检测
    length_score = 0.0
    if f["length"] > 500 and f["special_char_ratio"] > 0.2:
        length_score = 0.3
        matched.append({"name": "long_complex_payload", "field": "raw", "severity": "low"})

    rule_score = _clamp(
        0.25 * risk_token_score
        + 0.18 * obfuscation_score
        + 0.15 * structure_score
        + 0.14 * special_char_score
        + 0.13 * normalization_delta_score
        + 0.08 * entropy_score
        + 0.07 * length_score
    )

    return RuleResult(rule_score=round(rule_score, 4), matched_rules=matched)
