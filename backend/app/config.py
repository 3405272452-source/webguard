"""全局配置与路径常量。

集中管理目录、模型文件名与运行参数，避免散落在各模块中。
"""

from __future__ import annotations

from pathlib import Path

# backend/ 根目录
BACKEND_DIR = Path(__file__).resolve().parents[1]

DATA_DIR = BACKEND_DIR / "data"
MODELS_DIR = BACKEND_DIR / "models"
REPORTS_DIR = BACKEND_DIR / "reports"

# 数据子目录
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"
DEMO_DIR = DATA_DIR / "demo"

# 模型文件
VECTORIZER_PATH = MODELS_DIR / "vectorizer.joblib"
SCALER_PATH = MODELS_DIR / "scaler.joblib"
CLASSIFIER_PATH = MODELS_DIR / "classifier.joblib"
METADATA_PATH = MODELS_DIR / "metadata.json"

# 运行参数
MAX_INPUT_LENGTH = 4096          # 超长输入截断，保证延迟稳定
MAX_DECODE_ROUNDS = 3            # 归一化最大解码轮数
TFIDF_MAX_FEATURES = 3000        # 字符级 TF-IDF 维度上限（控制延迟）
TFIDF_NGRAM_RANGE = (2, 4)       # 字符 n-gram 范围

# 风险等级阈值
RISK_LOW_MAX = 0.40
RISK_MEDIUM_MAX = 0.70

# 二分类判定阈值（final_score >= 该值判为攻击）
DECISION_THRESHOLD = 0.50

# 融合权重 final = w_rule * rule + w_model * model
FUSION_RULE_WEIGHT = 0.35
FUSION_MODEL_WEIGHT = 0.65

# 攻击类别（多分类标签，索引 0 固定为 normal）
ATTACK_CLASSES = [
    "normal",
    "sql_injection",
    "xss",
    "command_injection",
    "path_traversal",
    "template_injection",
]


def ensure_dirs() -> None:
    """确保运行所需目录存在。"""
    for d in (DATA_DIR, MODELS_DIR, REPORTS_DIR, RAW_DIR, PROCESSED_DIR, DEMO_DIR):
        d.mkdir(parents=True, exist_ok=True)
