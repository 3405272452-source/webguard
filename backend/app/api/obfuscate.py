"""混淆生成接口。

生成混淆变体，并可选地对每个变体执行检测，用于前端“混淆实验室”对比展示
（规则基线 vs 完整系统）。
"""

from __future__ import annotations

from fastapi import APIRouter

from ..adversarial.generator import generate_variants
from ..adversarial.strategies import ALL_STRATEGIES
from ..core.pipeline import detect as run_detect
from ..schemas.request import ObfuscateRequest

router = APIRouter()


@router.get("/strategies")
def list_strategies():
    return {"strategies": ALL_STRATEGIES}


@router.post("/obfuscate")
def obfuscate(req: ObfuscateRequest):
    variants = generate_variants(
        req.base_payload,
        strategies=req.strategies,
        count=req.count,
        combine=req.combine,
        seed=req.seed,
    )
    out = []
    for v in variants:
        item = {
            "id": v.id,
            "payload": v.payload,
            "strategies": v.strategies,
            "semantic_preserved": v.semantic_preserved,
        }
        if req.detect_variants:
            det = run_detect("raw", v.payload, enable_explanation=False)
            item["detection"] = {
                "is_attack": det["is_attack"],
                "risk_level": det["risk_level"],
                "attack_type": det["attack_type"],
                "confidence": det["confidence"],
                "rule_score": det["scores"]["rule_score"],
                "model_score": det["scores"]["model_score"],
                "latency_ms": det["latency_ms"],
            }
        out.append(item)

    # 基线对比：原始载荷的检测结果
    base_det = run_detect("raw", req.base_payload, enable_explanation=False)
    return {
        "base_payload": req.base_payload,
        "base_detection": {
            "is_attack": base_det["is_attack"],
            "risk_level": base_det["risk_level"],
            "attack_type": base_det["attack_type"],
            "confidence": base_det["confidence"],
        },
        "generated_count": len(out),
        "variants": out,
    }
