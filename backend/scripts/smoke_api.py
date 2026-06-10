"""API 冒烟测试：用 TestClient 验证主要接口可用。"""

from __future__ import annotations

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

c = TestClient(app)

with c:
    h = c.get("/api/health").json()
    print("health.model_loaded =", h["model_loaded"])

    r = c.post("/api/detect", json={
        "input_type": "raw",
        "content": "%253Cscript%253Ealert(1)%253C/script%253E",
    }).json()
    print("detect:", r["is_attack"], r["attack_type"], r["confidence"], f"{r['latency_ms']}ms")

    n = c.post("/api/normalize", json={"content": "%253Cscript%253E"}).json()
    print("normalize:", n["normalized"], "rounds=", n["decode_rounds"])

    o = c.post("/api/obfuscate", json={"base_payload": "' OR 1=1--", "count": 3}).json()
    print("obfuscate variants:", o["generated_count"],
          "| base is_attack:", o["base_detection"]["is_attack"])

    e = c.post("/api/evaluate", json={"save_report": False}).json()
    print("evaluate: total=", e["total"], "recall=", e["recall"], "fpr=", e["false_positive_rate"])

    s = c.get("/api/demo-samples").json()
    print("demo-samples:", len(s["samples"]))

print("API 冒烟测试完成。")
