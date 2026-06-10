"""请求体 Schema。"""

from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field


class DetectRequest(BaseModel):
    input_type: str = Field(default="raw", description="url / body / headers / raw")
    content: str = Field(default="", description="待检测内容")
    enable_normalization: bool = True
    enable_explanation: bool = True


class NormalizeRequest(BaseModel):
    content: str = ""
    max_decode_rounds: int = 3


class ObfuscateRequest(BaseModel):
    base_payload: str
    strategies: Optional[List[str]] = None
    count: int = 10
    combine: bool = True
    detect_variants: bool = True
    seed: Optional[int] = None


class EvaluateRequest(BaseModel):
    dataset_path: Optional[str] = None
    dataset: Optional[List[dict]] = None
    save_report: bool = True
