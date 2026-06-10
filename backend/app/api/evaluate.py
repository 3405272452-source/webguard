"""批量评估接口。"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException

from ..config import BACKEND_DIR, REPORTS_DIR
from ..model.evaluator import evaluate_path, evaluate_samples
from ..schemas.request import EvaluateRequest

router = APIRouter()


@router.post("/evaluate")
def evaluate(req: EvaluateRequest):
    if req.dataset is not None:
        return evaluate_samples(req.dataset)
    dataset_path = req.dataset_path or str(BACKEND_DIR / "data" / "demo" / "eval_samples.json")
    p = Path(dataset_path)
    if not p.is_absolute():
        p = BACKEND_DIR / dataset_path
    if not p.exists():
        raise HTTPException(status_code=404, detail=f"数据集不存在: {p}")
    return evaluate_path(str(p), save_report=req.save_report)


@router.get("/metrics/latest")
def latest_metrics():
    import json

    f = REPORTS_DIR / "evaluation_report.json"
    if not f.exists():
        return {"available": False}
    data = json.loads(f.read_text(encoding="utf-8"))
    return {"available": True, **data}
