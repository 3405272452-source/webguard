"""机器学习检测模块。

封装模型工件（TF-IDF 向量器 / 数值特征标准化器 / 多分类器）的加载与推理。
模型采用多分类 LogisticRegression（类别含 normal 与各攻击家族），因此一次推理
即可得到“是否攻击 + 攻击类型”。模型在进程启动时预加载，推理阶段不触网。

未加载模型时优雅降级：返回 None，由上层 pipeline 仅用规则分判定。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Dict, List, Optional

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack

from ..config import (
    CLASSIFIER_PATH,
    METADATA_PATH,
    SCALER_PATH,
    VECTORIZER_PATH,
)
from .feature_extractor import FeatureBundle, numeric_vector


@dataclass
class ModelResult:
    model_score: float                 # 攻击概率 = 1 - P(normal)
    attack_type: str                   # argmax 攻击家族（normal 表示未命中攻击类）
    class_probs: Dict[str, float]      # 各类别概率


class Detector:
    def __init__(self) -> None:
        self.vectorizer = None
        self.scaler = None
        self.classifier = None
        self.classes: List[str] = []
        self.metadata: Dict = {}
        self.loaded = False

    def load(self) -> bool:
        try:
            self.vectorizer = joblib.load(VECTORIZER_PATH)
            self.scaler = joblib.load(SCALER_PATH)
            self.classifier = joblib.load(CLASSIFIER_PATH)
            self.classes = list(self.classifier.classes_)
            if METADATA_PATH.exists():
                self.metadata = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
            self.loaded = True
        except Exception:
            self.loaded = False
        return self.loaded

    def _build_matrix(self, bundle: FeatureBundle):
        numeric = np.asarray([numeric_vector(bundle.numeric)], dtype=np.float64)
        scaled = self.scaler.transform(numeric)
        tfidf = self.vectorizer.transform([bundle.tfidf_text])
        return hstack([csr_matrix(scaled), tfidf]).tocsr()

    def score(self, bundle: FeatureBundle) -> Optional[ModelResult]:
        if not self.loaded:
            return None
        matrix = self._build_matrix(bundle)
        proba = self.classifier.predict_proba(matrix)[0]
        class_probs = {cls: float(p) for cls, p in zip(self.classes, proba)}
        normal_p = class_probs.get("normal", 0.0)
        model_score = 1.0 - normal_p
        # 攻击类型：在非 normal 类别里取概率最大者
        attack_classes = {k: v for k, v in class_probs.items() if k != "normal"}
        attack_type = max(attack_classes, key=attack_classes.get) if attack_classes else "normal"
        return ModelResult(
            model_score=round(model_score, 4),
            attack_type=attack_type,
            class_probs={k: round(v, 4) for k, v in class_probs.items()},
        )


# 进程级单例（在 FastAPI 启动时 load）
detector = Detector()
