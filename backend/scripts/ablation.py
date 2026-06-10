"""消融与基线对比实验。

对比以下方案在“高强度混淆”和“未知载荷泛化”测试集上的表现：
1. 静态正则基线（仅关键字匹配，不做归一化）
2. 仅规则评分（无 ML 模型）
3. ML 模型但关闭归一化
4. 完整 WebGuard（归一化 + 规则 + 模型）

证明归一化与模型融合对鲁棒性的贡献。

用法：
    python scripts/ablation.py
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.config import PROCESSED_DIR, REPORTS_DIR, ensure_dirs  # noqa: E402
from app.core.detector import Detector  # noqa: E402
from app.core.pipeline import detect  # noqa: E402
from app.model.metrics import binary_metrics  # noqa: E402

# 简单静态正则关键字基线（传统 WAF 思路，对编码/大小写无能为力）
import re  # noqa: E402

BASELINE_PATTERNS = [re.compile(p, re.IGNORECASE) for p in [
    r"union\s+select", r"or\s+1=1", r"<script", r"onerror=", r"javascript:",
    r";\s*cat\s+/etc", r"\.\./\.\./", r"\{\{.*\}\}", r"drop\s+table", r"sleep\(",
    r"/etc/passwd", r"exec\(", r"alert\(",
]]


def baseline_predict(text: str) -> int:
    return 1 if any(p.search(text) for p in BASELINE_PATTERNS) else 0


def run_method(samples, method: str, det):
    y_true, y_pred, lat = [], [], []
    for s in samples:
        content = s.get("payload", "")
        y_true.append(int(s.get("label", 0)))
        t0 = time.perf_counter()
        if method == "regex_baseline":
            pred = baseline_predict(content)
        elif method == "rule_only":
            pred = 1 if detect("raw", content, det=Detector())["is_attack"] else 0
        elif method == "no_norm":
            pred = 1 if detect("raw", content, enable_normalization=False, det=det)["is_attack"] else 0
        else:  # full
            pred = 1 if detect("raw", content, det=det)["is_attack"] else 0
        lat.append((time.perf_counter() - t0) * 1000.0)
        y_pred.append(pred)
    m = binary_metrics(y_true, y_pred)
    m["avg_latency_ms"] = round(sum(lat) / len(lat), 4) if lat else 0.0
    return m


def main():
    ensure_dirs()
    det = Detector()
    if not det.load():
        print("未找到模型，请先训练。")
        sys.exit(1)

    methods = [
        ("静态正则基线", "regex_baseline"),
        ("仅规则评分", "rule_only"),
        ("模型(无归一化)", "no_norm"),
        ("完整 WebGuard", "full"),
    ]
    datasets = [("高强度混淆", "test_heavy_obf"), ("未知载荷泛化", "test_unknown_obf")]

    lines = ["# WebGuard 消融与基线对比报告", ""]
    for dlabel, dname in datasets:
        path = PROCESSED_DIR / f"{dname}.json"
        if not path.exists():
            continue
        samples = json.loads(path.read_text(encoding="utf-8"))
        lines.append(f"## 测试集：{dlabel}（{len(samples)} 条）")
        lines.append("")
        lines.append("| 方案 | 召回率 | 误报率 | F1 | 平均耗时(ms) |")
        lines.append("|---|---|---|---|---|")
        print(f"\n=== {dlabel} ===")
        for mlabel, mkey in methods:
            m = run_method(samples, mkey, det)
            lines.append(f"| {mlabel} | {m['recall']:.4f} | {m['false_positive_rate']:.4f} | "
                         f"{m['f1']:.4f} | {m['avg_latency_ms']:.3f} |")
            print(f"{mlabel:16s} recall={m['recall']:.4f} fpr={m['false_positive_rate']:.4f} f1={m['f1']:.4f}")
        lines.append("")

    out = REPORTS_DIR / "ablation_report.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"\n消融报告: {out}")


if __name__ == "__main__":
    main()
