"""演示样本接口。"""

from __future__ import annotations

import json

from fastapi import APIRouter

from ..config import DEMO_DIR

router = APIRouter()


@router.get("/demo-samples")
def demo_samples():
    f = DEMO_DIR / "demo_samples.json"
    if not f.exists():
        return {"samples": []}
    return {"samples": json.loads(f.read_text(encoding="utf-8"))}
