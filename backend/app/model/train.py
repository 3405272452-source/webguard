"""模型训练。

流程：读取训练样本 -> 归一化 -> 手工数值特征 + 字符级 TF-IDF -> 拼接 ->
训练多分类 LogisticRegression -> 保存 vectorizer / scaler / classifier / metadata。

多分类类别 = {normal, sql_injection, xss, command_injection, path_traversal, template_injection}，
一次推理即可得到“是否攻击 + 攻击类型”。
"""

from __future__ import annotations

import json
import time
from typing import Dict, List, Tuple

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from ..config import (
    CLASSIFIER_PATH,
    METADATA_PATH,
    SCALER_PATH,
    TFIDF_MAX_FEATURES,
    TFIDF_NGRAM_RANGE,
    VECTORIZER_PATH,
    ensure_dirs,
)
from ..core.feature_extractor import FEATURE_NAMES, extract_features, numeric_vector
from ..core.normalizer import normalize


def featurize(payloads: List[str]) -> Tuple[np.ndarray, List[str]]:
    """把原始载荷批量转为 (数值矩阵, tfidf 文本列表)。"""
    numeric_rows: List[List[float]] = []
    tfidf_texts: List[str] = []
    for p in payloads:
        norm = normalize(p)
        bundle = extract_features(norm)
        numeric_rows.append(numeric_vector(bundle.numeric))
        tfidf_texts.append(bundle.tfidf_text)
    return np.asarray(numeric_rows, dtype=np.float64), tfidf_texts


def _load_samples(path) -> List[Dict]:
    return json.loads(open(path, "r", encoding="utf-8").read())


def train(train_path, val_path=None) -> Dict:
    ensure_dirs()
    samples = _load_samples(train_path)
    payloads = [s["payload"] for s in samples]
    # 多分类标签：正常样本 label=0 -> 'normal'，攻击样本用 attack_type
    labels = [s["attack_type"] if s["label"] == 1 else "normal" for s in samples]

    t0 = time.perf_counter()
    numeric, tfidf_texts = featurize(payloads)

    scaler = StandardScaler()
    numeric_scaled = scaler.fit_transform(numeric)

    vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=TFIDF_NGRAM_RANGE,
        max_features=TFIDF_MAX_FEATURES,
        min_df=2,
        lowercase=False,  # 文本已在归一化阶段小写
        sublinear_tf=True,
    )
    tfidf = vectorizer.fit_transform(tfidf_texts)

    X = hstack([csr_matrix(numeric_scaled), tfidf]).tocsr()
    y = np.asarray(labels)

    # 计算类别权重（手动设置，确保normal类权重适当降低，攻击类权重提升）
    from collections import Counter
    class_counts = Counter(labels)
    total = len(labels)
    # 使用平方根平滑的逆频率权重
    custom_weights = {cls: (total / (len(class_counts) * count)) ** 0.5 
                       for cls, count in class_counts.items()}
    
    classifier = LogisticRegression(
        C=2.0,  # 降低正则化强度，允许更复杂的决策边界
        max_iter=3000,
        class_weight=custom_weights,
        n_jobs=-1,
        solver="lbfgs",
        multi_class="multinomial",
        tol=1e-4,
    )
    classifier.fit(X, y)
    train_seconds = round(time.perf_counter() - t0, 2)

    joblib.dump(vectorizer, VECTORIZER_PATH)
    joblib.dump(scaler, SCALER_PATH)
    joblib.dump(classifier, CLASSIFIER_PATH)

    metadata = {
        "version": "1.0.0",
        "model_type": "LogisticRegression(multinomial)",
        "feature_names": FEATURE_NAMES,
        "n_numeric_features": len(FEATURE_NAMES),
        "tfidf_features": int(tfidf.shape[1]),
        "tfidf_ngram_range": list(TFIDF_NGRAM_RANGE),
        "classes": list(classifier.classes_),
        "n_train_samples": len(samples),
        "train_seconds": train_seconds,
    }
    METADATA_PATH.write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")

    # 验证集快速评估（可选）
    if val_path is not None:
        from .metrics import binary_metrics

        val = _load_samples(val_path)
        v_numeric, v_texts = featurize([s["payload"] for s in val])
        v_X = hstack([csr_matrix(scaler.transform(v_numeric)), vectorizer.transform(v_texts)]).tocsr()
        pred = classifier.predict(v_X)
        y_true = [s["label"] for s in val]
        y_pred = [0 if p == "normal" else 1 for p in pred]
        metadata["val_metrics"] = binary_metrics(y_true, y_pred)

    return metadata
