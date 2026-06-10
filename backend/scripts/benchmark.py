"""性能基准：预热后连续检测，统计单请求耗时分布。

用法：
    python scripts/benchmark.py
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.config import DEMO_DIR, REPORTS_DIR, ensure_dirs  # noqa: E402
from app.core.detector import Detector  # noqa: E402
from app.core.pipeline import detect  # noqa: E402
from app.model.metrics import latency_stats  # noqa: E402


def main():
    ensure_dirs()
    det = Detector()
    if not det.load():
        print("未找到模型，请先训练。")
        sys.exit(1)

    samples = json.loads((DEMO_DIR / "eval_samples.json").read_text(encoding="utf-8"))
    payloads = [s.get("payload", "") for s in samples][:1000]
    if not payloads:
        print("无样本")
        return

    # 预热
    for p in payloads[:100]:
        detect("raw", p, enable_explanation=False, det=det)

    # 正式计时
    lat = []
    for p in payloads:
        t0 = time.perf_counter()
        detect("raw", p, enable_explanation=False, det=det)
        lat.append((time.perf_counter() - t0) * 1000.0)

    stats = latency_stats(lat)
    total = sum(lat)
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    print(f"总样本: {len(lat)}，总耗时: {total:.1f} ms")

    lines = ["# WebGuard 性能基准报告", "",
             f"- 样本数: **{len(lat)}**",
             f"- 平均耗时: **{stats['avg_latency_ms']:.3f} ms**",
             f"- P50: **{stats['p50_latency_ms']:.3f} ms**",
             f"- P95: **{stats['p95_latency_ms']:.3f} ms**",
             f"- 最大: **{stats['max_latency_ms']:.3f} ms**",
             f"- 总耗时: **{total:.1f} ms**", "",
             f"约束 ≤10ms：平均 {'达标' if stats['avg_latency_ms'] <= 10 else '未达标'}，"
             f"P95 {'达标' if stats['p95_latency_ms'] <= 10 else '未达标'}。"]
    (REPORTS_DIR / "benchmark_report.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"性能报告: {REPORTS_DIR / 'benchmark_report.md'}")


if __name__ == "__main__":
    main()
