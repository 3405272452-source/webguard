"""结果解释模块。

把归一化、特征、规则命中与模型置信度汇总成面向用户/评委的自然语言解释。
"""

from __future__ import annotations

from typing import Dict, List

from .feature_extractor import FeatureBundle
from .normalizer import NormalizationResult
from .rule_scorer import RuleResult

_ATTACK_TYPE_CN = {
    "normal": "正常请求",
    "sql_injection": "SQL 注入",
    "xss": "跨站脚本(XSS)",
    "command_injection": "命令注入",
    "path_traversal": "路径穿越",
    "template_injection": "模板注入(SSTI)",
    "unknown_attack": "未知类型攻击",
}


def top_key_features(bundle: FeatureBundle, top_k: int = 6) -> List[Dict[str, object]]:
    """挑选对判定最有解释力的特征。"""
    f = bundle.numeric
    candidates = [
        ("sql_token_hits", f["sql_token_hits"]),
        ("xss_token_hits", f["xss_token_hits"]),
        ("command_token_hits", f["command_token_hits"]),
        ("path_traversal_hits", f["path_traversal_hits"]),
        ("template_token_hits", f["template_token_hits"]),
        ("dangerous_function_hits", f["dangerous_function_hits"]),
        ("decode_rounds", f["decode_rounds"]),
        ("html_entity_count", f["html_entity_count"]),
        ("special_char_ratio", f["special_char_ratio"]),
        ("max_special_run", f["max_special_run"]),
        ("case_mixed_score", f["case_mixed_score"]),
        ("risk_token_density", f["risk_token_density"]),
    ]
    result = []
    for name, value in sorted(candidates, key=lambda x: x[1], reverse=True)[:top_k]:
        impact = "high" if value >= 2 else ("medium" if value > 0 else "low")
        result.append({"name": name, "value": round(float(value), 4), "impact": impact})
    return result


def build_explanation(
    norm: NormalizationResult,
    bundle: FeatureBundle,
    rule: RuleResult,
    is_attack: bool,
    attack_type: str,
    final_score: float,
    rule_score: float,
    model_score: float,
) -> Dict[str, object]:
    f = bundle.numeric
    reasons: List[str] = []

    if norm.decode_rounds > 0:
        reasons.append(
            f"输入经过 {norm.decode_rounds} 轮解码后发生明显变化，存在多层编码/实体化混淆特征。"
        )
    if f["case_mixed_score"] > 0.3:
        reasons.append("文本存在明显的大小写随机扰动痕迹，疑似绕过关键字匹配。")
    if f["total_token_hits"] > 0:
        fam = max(bundle.family_hits, key=lambda k: bundle.family_hits[k])
        reasons.append(
            f"归一化文本中出现 {_ATTACK_TYPE_CN.get(fam, fam)} 相关高风险语义片段（命中 {int(f['total_token_hits'])} 处）。"
        )
    if f["special_char_ratio"] > 0.25:
        reasons.append("特殊字符比例明显高于正常请求，结构异常。")
    if f["len_delta_ratio"] > 0.2:
        reasons.append("归一化前后长度差异较大，说明原始载荷被刻意混淆。")

    cn_type = _ATTACK_TYPE_CN.get(attack_type, attack_type)
    if is_attack:
        summary = f"系统判定该请求为高风险 Web 攻击载荷，疑似类型：{cn_type}。"
        recommendation = "建议拦截该请求，并记录原始请求摘要用于后续分析与溯源。"
        if not reasons:
            reasons.append("模型在融合特征空间中给出了较高攻击置信度。")
    else:
        summary = "未发现明显攻击语义片段，编码混淆与特殊字符比例均处于正常范围。"
        recommendation = "可放行该请求，建议继续保留检测日志。"
        if not reasons:
            reasons.append("文本结构、编码层数与风险 token 命中均处于正常区间。")

    reasons.append(
        f"规则评分 {rule_score:.2f}，模型评分 {model_score:.2f}，融合后最终风险分 {final_score:.2f}。"
    )

    return {
        "summary": summary,
        "reasons": reasons,
        "recommendation": recommendation,
        "attack_type_cn": cn_type,
    }
