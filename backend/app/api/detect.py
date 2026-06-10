"""单条检测接口。"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter

from ..core.pipeline import detect as run_detect
from ..schemas.request import DetectRequest

router = APIRouter()

_counter = {"n": 0}


@router.post("/detect")
def detect(req: DetectRequest):
    _counter["n"] += 1
    result = run_detect(
        req.input_type, req.content,
        enable_normalization=req.enable_normalization,
        enable_explanation=req.enable_explanation,
    )
    rid = f"det_{datetime.now().strftime('%Y%m%d')}_{_counter['n']:06d}"
    return {"request_id": rid, **result}
