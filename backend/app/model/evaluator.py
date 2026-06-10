"""批量评估器。

对样本集逐条调用检测主流程，计算整体指标、延迟分布以及按攻击类型 / 混淆类型分组的
召回率，并可生成 Markdown 报告。被 /api/evaluate 与 scripts/evaluate.py 复用。
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional

from ..config import REPORTS_DIR, ensure_dirs
from ..core.detector import detector as default_detector
from ..core.pipeline import detect
from .metrics import binary_metrics, latency_stats


def evaluate_samples(samples: List[Dict], det=None) -> Dict:
    det = det or default_detector
    y_true: List[int] = []
    y_pred: List[int] = []
    latencies: List[float] = []

    # 分组统计：按攻击类型与混淆类型记录 (命中数, 总数)
    by_attack: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    by_obf: Dict[str, List[int]] = defaultdict(lambda: [0, 0])

    for s in samples:
        input_type = s.get("input_type", "raw")
        content = s.get("payload", s.get("raw_request", ""))
        t0 = time.perf_counter()
        res = detect(input_type, content, det=det)
        latencies.append((time.perf_counter() - t0) * 1000.0)

        true_label = int(s.get("label", 0))
        pred_label = 1 if res["is_attack"] else 0
        y_true.append(true_label)
        y_pred.append(pred_label)

        # 召回相关分组只统计攻击样本
        if true_label == 1:
            atype = s.get("attack_type", "unknown_attack")
            otype = s.get("obfuscation_type", "none")
            by_attack[atype][1] += 1
            by_obf[otype][1] += 1
            if pred_label == 1:
                by_attack[atype][0] += 1
                by_obf[otype][0] += 1

    metrics = binary_metrics(y_true, y_pred)
    lat = latency_stats(latencies)

    by_attack_type = [
        {"attack_type": k, "recall": round(v[0] / v[1], 4) if v[1] else 0.0, "count": v[1]}
        for k, v in sorted(by_attack.items())
    ]
    by_obfuscation_type = [
        {"obfuscation_type": k, "recall": round(v[0] / v[1], 4) if v[1] else 0.0, "count": v[1]}
        for k, v in sorted(by_obf.items())
    ]

    return {
        "total": len(samples),
        **{k: metrics[k] for k in
           ("accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate")},
        "confusion": {k: metrics[k] for k in ("tp", "fp", "tn", "fn")},
        **lat,
        "by_attack_type": by_attack_type,
        "by_obfuscation_type": by_obfuscation_type,
    }


def render_markdown(report: Dict, title: str = "WebGuard 评估报告") -> str:
    lines = [f"# {title}", ""]
    lines.append(f"- 样本总数: **{report['total']}**")
    lines.append(f"- 准确率 Accuracy: **{report['accuracy']:.4f}**")
    lines.append(f"- 精确率 Precision: **{report['precision']:.4f}**")
    lines.append(f"- 召回率 Recall: **{report['recall']:.4f}**")
    lines.append(f"- F1: **{report['f1']:.4f}**")
    lines.append(f"- 误报率 FPR: **{report['false_positive_rate']:.4f}**")
    lines.append(f"- 漏报率 FNR: **{report['false_negative_rate']:.4f}**")
    lines.append("")
    lines.append("## 延迟（单请求端到端）")
    lines.append(f"- 平均: **{report['avg_latency_ms']:.3f} ms**")
    lines.append(f"- P50: **{report['p50_latency_ms']:.3f} ms**")
    lines.append(f"- P95: **{report['p95_latency_ms']:.3f} ms**")
    lines.append(f"- 最大: **{report['max_latency_ms']:.3f} ms**")
    lines.append("")
    c = report["confusion"]
    lines.append("## 混淆矩阵")
    lines.append("| | 预测攻击 | 预测正常 |")
    lines.append("|---|---|---|")
    lines.append(f"| 实际攻击 | {c['tp']} (TP) | {c['fn']} (FN) |")
    lines.append(f"| 实际正常 | {c['fp']} (FP) | {c['tn']} (TN) |")
    lines.append("")
    lines.append("## 按攻击类型召回率")
    lines.append("| 攻击类型 | 召回率 | 样本数 |")
    lines.append("|---|---|---|")
    for row in report["by_attack_type"]:
        lines.append(f"| {row['attack_type']} | {row['recall']:.4f} | {row['count']} |")
    lines.append("")
    lines.append("## 按混淆类型召回率")
    lines.append("| 混淆类型 | 召回率 | 样本数 |")
    lines.append("|---|---|---|")
    for row in report["by_obfuscation_type"]:
        lines.append(f"| {row['obfuscation_type']} | {row['recall']:.4f} | {row['count']} |")
    lines.append("")
    return "\n".join(lines)


def evaluate_path(dataset_path: str, save_report: bool = True, det=None) -> Dict:
    samples = json.loads(Path(dataset_path).read_text(encoding="utf-8"))
    report = evaluate_samples(samples, det=det)
    if save_report:
        ensure_dirs()
        md = render_markdown(report)
        out = REPORTS_DIR / "evaluation_report.md"
        out.write_text(md, encoding="utf-8")
        (REPORTS_DIR / "evaluation_report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        report["report_path"] = str(out)
    return report
