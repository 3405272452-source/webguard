"""评估脚本：对各测试集运行检测并生成对比报告。

生成：
- 各测试集指标汇总（含未知载荷泛化集）
- reports/evaluation_report.md（默认评估集详细报告）
- reports/ablation_report.md（消融/基线对比）

用法：
    python scripts/evaluate.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.config import DEMO_DIR, PROCESSED_DIR, REPORTS_DIR, ensure_dirs  # noqa: E402
from app.core.detector import Detector  # noqa: E402
from app.model.evaluator import evaluate_path, evaluate_samples, render_markdown  # noqa: E402

TEST_SETS = [
    ("基础攻击(无混淆)", "test_basic_attack"),
    ("基础混淆", "test_basic_obf"),
    ("高强度混淆", "test_heavy_obf"),
    ("未知载荷泛化", "test_unknown_obf"),
    ("高噪声正常", "test_normal_noisy"),
]


def main():
    ensure_dirs()
    det = Detector()
    if not det.load():
        print("未找到模型，请先运行: python scripts/train_model.py")
        sys.exit(1)

    # 1. 各测试集指标
    summary_rows = []
    detail = {}
    for label, name in TEST_SETS:
        path = PROCESSED_DIR / f"{name}.json"
        if not path.exists():
            continue
        samples = json.loads(path.read_text(encoding="utf-8"))
        rep = evaluate_samples(samples, det=det)
        detail[name] = rep
        summary_rows.append((label, rep))
        print(f"[{label}] recall={rep['recall']:.4f} fpr={rep['false_positive_rate']:.4f} "
              f"f1={rep['f1']:.4f} avg={rep['avg_latency_ms']:.3f}ms p95={rep['p95_latency_ms']:.3f}ms")

    # 2. 默认评估集详细报告
    eval_path = DEMO_DIR / "eval_samples.json"
    if eval_path.exists():
        evaluate_path(str(eval_path), save_report=True, det=det)

    # 3. 汇总报告
    lines = ["# WebGuard 多测试集评估汇总", "", "| 测试集 | 召回率 | 误报率 | F1 | 平均耗时(ms) | P95(ms) |",
             "|---|---|---|---|---|---|"]
    for label, rep in summary_rows:
        lines.append(f"| {label} | {rep['recall']:.4f} | {rep['false_positive_rate']:.4f} | "
                     f"{rep['f1']:.4f} | {rep['avg_latency_ms']:.3f} | {rep['p95_latency_ms']:.3f} |")
    lines.append("")
    (REPORTS_DIR / "test_summary.md").write_text("\n".join(lines), encoding="utf-8")
    (REPORTS_DIR / "test_summary.json").write_text(
        json.dumps(detail, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n汇总报告: {REPORTS_DIR / 'test_summary.md'}")


if __name__ == "__main__":
    main()
