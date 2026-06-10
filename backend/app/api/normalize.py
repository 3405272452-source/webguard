"""归一化接口。"""

from __future__ import annotations

from fastapi import APIRouter

from ..core.normalizer import normalize
from ..schemas.request import NormalizeRequest

router = APIRouter()


@router.post("/normalize")
def normalize_endpoint(req: NormalizeRequest):
    result = normalize(req.content, max_rounds=req.max_decode_rounds)
    return {
        "raw": result.raw,
        "normalized": result.normalized,
        "decode_rounds": result.decode_rounds,
        "changed": result.changed,
        "steps": [
            {"name": s.name, "changed": s.changed, "before": s.before, "after": s.after}
            for s in result.steps
        ],
    }
