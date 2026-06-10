"""检测主流程编排。

把 parser -> normalizer -> feature_extractor -> rule_scorer -> detector -> explainer
串成单次检测。一个请求可能含多个待检测字段，逐字段检测后取风险最高的字段作为最终判定。

该流程同时被 /api/detect 接口与批量评估器复用，保证训练/推理/评估口径一致。
"""

from __future__ import annotations

import time
from typing import Dict, List, Optional

from ..config import (
    DECISION_THRESHOLD,
    FUSION_MODEL_WEIGHT,
    FUSION_RULE_WEIGHT,
    MAX_DECODE_ROUNDS,
    MAX_INPUT_LENGTH,
    RISK_LOW_MAX,
    RISK_MEDIUM_MAX,
)
from ..utils.text import safe_truncate
from .detector import Detector, detector as default_detector
from .explainer import build_explanation, top_key_features
from .feature_extractor import FeatureBundle, extract_features
from .normalizer import NormalizationResult, normalize
from .parser import parse_request
from .rule_scorer import RuleResult, score_rules


def _risk_level(score: float) -> str:
    if score < RISK_LOW_MAX:
        return "low"
    if score < RISK_MEDIUM_MAX:
        return "medium"
    return "high"


def _attribute_type(bundle: FeatureBundle, model_type: Optional[str]) -> str:
    """攻击类型归因：优先模型，模型为 normal 时回退到 token 家族命中。"""
    if model_type and model_type != "normal":
        return model_type
    if bundle.family_hits:
        fam = max(bundle.family_hits, key=lambda k: bundle.family_hits[k])
        if bundle.family_hits[fam] > 0:
            return fam
    return "unknown_attack"


class FieldDetection:
    def __init__(self, field: str, raw: str) -> None:
        self.field = field
        self.raw = raw
        self.norm: Optional[NormalizationResult] = None
        self.bundle: Optional[FeatureBundle] = None
        self.rule: Optional[RuleResult] = None
        self.rule_score = 0.0
        self.model_score = 0.0
        self.final_score = 0.0
        self.attack_type = "normal"
        self.model_available = False


def detect(
    input_type: str,
    content: str,
    enable_normalization: bool = True,
    enable_explanation: bool = True,
    det: Detector = None,
) -> Dict:
    """单次检测主流程，返回结构化结果字典。"""
    det = det or default_detector
    start = time.perf_counter()

    content = safe_truncate(content, MAX_INPUT_LENGTH)
    parsed = parse_request(input_type, content)

    field_results: List[FieldDetection] = []
    for df in parsed.detect_fields:
        fr = FieldDetection(df.field, df.value)
        max_rounds = MAX_DECODE_ROUNDS if enable_normalization else 0
        fr.norm = normalize(df.value, max_rounds=max_rounds)
        fr.bundle = extract_features(fr.norm)
        fr.rule = score_rules(fr.bundle)
        fr.rule_score = fr.rule.rule_score

        model_result = det.score(fr.bundle)
        if model_result is not None:
            fr.model_available = True
            fr.model_score = model_result.model_score
            fr.final_score = round(
                FUSION_RULE_WEIGHT * fr.rule_score + FUSION_MODEL_WEIGHT * fr.model_score, 4
            )
            fr.attack_type = _attribute_type(fr.bundle, model_result.attack_type)
        else:
            fr.model_score = 0.0
            fr.final_score = fr.rule_score
            fr.attack_type = _attribute_type(fr.bundle, None)
        field_results.append(fr)

    # 取风险最高的字段作为请求级判定
    winner = max(field_results, key=lambda x: x.final_score)
    is_attack = winner.final_score >= DECISION_THRESHOLD
    attack_type = winner.attack_type if is_attack else "normal"
    risk_level = _risk_level(winner.final_score)

    latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

    result: Dict = {
        "is_attack": is_attack,
        "risk_level": risk_level,
        "attack_type": attack_type,
        "confidence": round(winner.final_score, 4),
        "latency_ms": latency_ms,
        "parsed_fields": [
            {
                "field": fr.field,
                "raw_value": safe_truncate(fr.raw, 256),
                "normalized_value": safe_truncate(fr.norm.normalized, 256),
                "final_score": fr.final_score,
            }
            for fr in field_results
        ],
        "normalization": {
            "raw": safe_truncate(winner.norm.raw, 512),
            "normalized": safe_truncate(winner.norm.normalized, 512),
            "decode_rounds": winner.norm.decode_rounds,
            "changed": winner.norm.changed,
            "transform_steps": [
                {"name": s.name, "before": s.before, "after": s.after}
                for s in winner.norm.steps if s.changed
            ],
        },
        "scores": {
            "rule_score": winner.rule_score,
            "model_score": winner.model_score,
            "final_score": winner.final_score,
        },
        "key_features": top_key_features(winner.bundle),
        "matched_rules": winner.rule.matched_rules,
        "model_available": winner.model_available,
    }

    if enable_explanation:
        explanation = build_explanation(
            winner.norm, winner.bundle, winner.rule,
            is_attack, attack_type, winner.final_score,
            winner.rule_score, winner.model_score,
        )
        result["explanation"] = explanation["summary"]
        result["explanation_detail"] = explanation

    return result
