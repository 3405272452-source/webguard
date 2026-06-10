"""健康检查接口。"""

from __future__ import annotations

from fastapi import APIRouter

from ..core.detector import detector

router = APIRouter()


@router.get("/health")
def health():
    return {
        "status": "ok",
        "service": "webguard",
        "model_loaded": detector.loaded,
        "version": "1.0.0",
        "model_meta": detector.metadata if detector.loaded else {},
    }
